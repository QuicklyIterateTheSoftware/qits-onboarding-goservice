// Command qits-onboarding-goservice is qits-onboarding (epic qits-2749):
// one-time onboarding tokens for a person, a device, a workstation or a
// target, minted, listed and revoked on the private API under
// /onboarding/api, and redeemed for a tunnel on qits-public and the public
// ingress under /onboarding (the page, the one-line script, the redeem and the node
// helper), a redeemed PERSON token's peer handed to the user who registered
// with it (internal/adopt), every call audited in ob_audit. Every token
// carries a download key the service signs (internal/downloadkeys), and the
// service tells both public entries its public key and the keys that ended.
package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"qits.wohlben.eu/qits-integrations-golib/auth"
	"qits.wohlben.eu/qits-integrations-golib/db"
	"qits.wohlben.eu/qits-integrations-golib/health"
	"qits.wohlben.eu/qits-integrations-golib/httpx"
	"qits.wohlben.eu/qits-integrations-golib/publicclaim"
	"qits.wohlben.eu/qits-integrations-golib/telemetry"
	"qits.wohlben.eu/qits-integrations-golib/tlscert"
	"qits.wohlben.eu/qits-integrations-golib/tlsserve"
	"qits.wohlben.eu/qits-integrations-golib/trust"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/adopt"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/api"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/audit"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/clients"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/config"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/downloadkeys"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/ingress"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/public"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/store"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/tokens"
	"qits.wohlben.eu/qits-onboarding-goservice/migrations"
)

func main() { os.Exit(start()) }

func start() int {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	err := run(ctx, nil)
	stop()
	if err != nil {
		fmt.Fprintf(os.Stderr, "qits-onboarding-goservice stopped: %v\n", err)
		slog.Error("qits-onboarding-goservice stopped", "error", err)
		return 1
	}
	return 0
}

// run serves until ctx ends. listening, when set, is told the plain and the
// TLS address (nil without a certificate).
func run(ctx context.Context, listening func(plain, secure net.Addr)) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	creds, err := auth.FromEnv()
	if err != nil {
		return err
	}
	// A nil *ClientCredentials must not become a non-nil interface.
	var tokenSource httpx.TokenSource
	if creds != nil {
		tokenSource = creds
	}
	certificate, err := certificateFromEnv(cfg, creds)
	if err != nil {
		return err
	}
	shutdownTel, err := telemetry.Setup(ctx, telemetry.Options{Tokens: creds})
	switch {
	case errors.Is(err, telemetry.ErrNoEndpoint):
		shutdownTel = func(context.Context) error { return nil }
	case err != nil:
		return err
	}
	defer func() { _ = shutdownTel(context.Background()) }()
	log := telemetry.Logger(cfg.AppName)
	slog.SetDefault(log)

	pool, err := db.OpenFromEnv(ctx)
	if err != nil {
		return fmt.Errorf("open the database: %w", err)
	}
	defer pool.Close()
	pool.Patience = cfg.DBRetryDeadline
	if _, err := db.Migrate(ctx, pool, migrations.FS, db.MigrateOptions{}); err != nil {
		return fmt.Errorf("apply the migrations: %w", err)
	}

	queries := store.New(pool)
	// The signing key of the download keys: the stored one, made by the first
	// task that found none. It goes nowhere but into the service.
	signingKey, err := downloadkeys.Load(ctx, pool, nil, time.Now())
	if err != nil {
		return err
	}
	issuer := &publicclaim.Issuer{
		PublicKeys: []ed25519.PublicKey{signingKey.Public()},
		Ended: func(ctx context.Context) ([]publicclaim.Ended, error) {
			return downloadkeys.Ended(ctx, queries, time.Now())
		},
	}
	recorder := &audit.Recorder{Queries: queries, Log: log}
	networkAccess := clients.NewNetworkAccess(cfg.NetworkAccessURL, tokenSource)
	idp := clients.NewIdp(cfg.IdpURL, tokenSource)
	service := &tokens.Service{
		Queries:   queries,
		Audit:     recorder,
		Targets:   clients.NewSystem(cfg.SystemURL, tokenSource),
		Config:    cfg,
		Pool:      pool,
		Tunnels:   networkAccess,
		Registers: idp,
		Key:       signingKey,
		EndKey:    issuer.End,
	}

	// A redeemed token's key ends 15 minutes after the redeem; every task
	// looks every 30 s, and an id ended twice is ended once at the entry.
	ender := &downloadkeys.Ender{Queries: queries, End: issuer.End, Log: log}
	ender.Start()
	enderCtx, stopEnder := context.WithCancel(ctx)
	ended := make(chan struct{})
	go func() { defer close(ended); ender.Run(enderCtx) }()
	defer func() { stopEnder(); <-ended }()

	// The PERSON hand-over: every 60 s, on one replica at a time, a redeemed
	// PERSON token's peer goes to the user who registered with its register
	// token (internal/adopt). It stops, and is waited for, before
	// the pool closes.
	adopter := &adopt.Adopter{Pool: pool, Queries: queries, Registers: idp, Owners: networkAccess,
		Audit: recorder, Log: log, Actor: adopt.DefaultActor}
	if creds != nil && creds.ClientID != "" {
		adopter.Actor = creds.ClientID
	}
	adoptCtx, stopAdopt := context.WithCancel(ctx)
	adopted := make(chan struct{})
	go func() { defer close(adopted); adopter.Run(adoptCtx) }()
	defer func() { stopAdopt(); <-adopted }()

	// The node helper, fetched from network-access at boot and hourly, and
	// served to the public from memory (internal/public).
	helper := &public.Helper{Fetch: networkAccess.NodeTunnel, Log: log}
	go helper.Run(ctx)
	publicHandler, err := public.Handler(public.Deps{
		Links:  public.LinksOf(cfg),
		Redeem: service.Redeem,
		Helper: helper,
		Audit:  recorder.Record,
		Log:    log,
	})
	if err != nil {
		return err
	}

	var probes health.Registry
	probes.AddReadiness("database", pool.Ping)
	probes.AddReadiness("qits-node-tunnel", helper.Ready)
	if certificate != nil {
		probes.AddReadiness("public-certificate", func(context.Context) error {
			if !certificate.Ready() {
				return errors.New("no public certificate yet")
			}
			return nil
		})
	}
	validator := auth.NewValidator()
	app := api.New(api.Deps{Auth: validator, Tokens: service, Audit: recorder, Probes: &probes, Log: log})
	handler := ingress.Wrap(app, ingressOptions(cfg, certificate, validator, creds, log))

	plain, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		return err
	}
	opts := tlsserve.Options{PlainListener: plain, Log: log, Linger: 30 * time.Second, ShutdownDelay: -1}
	var secure net.Addr
	if certificate != nil {
		tl, err := net.Listen("tcp", cfg.TLSAddr)
		if err != nil {
			plain.Close()
			return err
		}
		opts.Source, opts.TLSListener, opts.ShutdownDelay, secure = certificate, tl, 0, tl.Addr()
	}
	log.Info("qits-onboarding-goservice listening", "addr", plain.Addr().String(), "tls", secure != nil,
		"gate", certificate != nil && cfg.Ingress.Gate, "public_base", cfg.PublicBase)
	if listening != nil {
		listening(plain.Addr(), secure)
	}
	// The claim of /onboarding on both public entries, beside the service's
	// own server and never in its way. It releases and drains when ctx ends, or
	// when the server fails, before run returns.
	claimCtx, stopClaim := context.WithCancel(ctx)
	claimed := startPublicClaim(claimCtx, cfg, creds, publicHandler, issuer, log)
	err = tlsserve.Serve(ctx, handler, opts)
	stopClaim()
	awaitPublicClaim(claimed, publicClaimWait, log)
	return err
}

// publicClaimWait bounds the wait for the release and drain on shutdown:
// publicclaim's ReleaseGrace (1 s) and DrainTimeout (20 s), and some slack,
// within the task's stop grace period. Both entries drain at the same time.
var publicClaimWait = 25 * time.Second

// The registrations at the two public entries. Variables so that a test can
// point them at its own entries.
var (
	serveQitsPublic    = publicclaim.Serve
	servePublicIngress = publicclaim.ServeIngress
)

// startPublicClaim claims public.Prefix on qits-public (QITS_DOMAIN) and
// registers it at the public ingress (QITS_PUBLIC_ENDPOINT_HOST and _PORT,
// which the deployer sets for .config/qits/endpoints.yml) with the workload
// certificate, and serves h at both until ctx ends (qits-5347). It runs only
// with the switch on (QITS_PUBLIC_CLAIM_ENABLED, default true) and the
// service's own client; else it returns nil. A failure at one entry only
// logs: the other and the private side serve without it. The channel closes
// when both have released and drained. The service is an issuer of download
// keys at both (`issuer: true` in public.yml and endpoints.yml): one Issuer
// serves both, so a key that ends is refused at both.
func startPublicClaim(ctx context.Context, cfg config.Config, creds *auth.ClientCredentials, h http.Handler,
	issuer *publicclaim.Issuer, log *slog.Logger) <-chan struct{} {
	if !cfg.PublicClaim {
		log.Info("the public claim is off (QITS_PUBLIC_CLAIM_ENABLED=false)")
		return nil
	}
	if creds == nil {
		log.Warn("no public claim: no idp client (QITS_RESOURCE_IDP_*) for the workload certificate")
		return nil
	}
	workload := &trust.Workload{URL: trust.WorkloadURL(), Tokens: creds}
	go workload.Run(ctx)
	opts := publicclaim.Options{
		Prefixes: []string{public.Prefix},
		Handler:  h,
		Workload: workload,
		Issuer:   issuer,
		Log:      log,
	}
	var both sync.WaitGroup
	if publicclaim.DefaultAddress() == "" {
		log.Info("no claim on qits-public: no public address (QITS_DOMAIN)")
	} else {
		both.Go(func() {
			if err := serveQitsPublic(ctx, opts); err != nil {
				log.Error("the public claim did not start; the service serves without it", "error", err)
			}
		})
	}
	both.Go(func() {
		if err := servePublicIngress(ctx, opts); err != nil {
			log.Error("the registration at the public ingress did not start; the service serves without it", "error", err)
		}
	})
	done := make(chan struct{})
	go func() {
		defer close(done)
		both.Wait()
	}()
	return done
}

// awaitPublicClaim waits for the claim to release and drain, at most wait.
func awaitPublicClaim(done <-chan struct{}, wait time.Duration, log *slog.Logger) {
	if done == nil {
		return
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-done:
	case <-t.C:
		log.Warn("the public claim did not drain in time", "waited", wait)
	}
}

// certificateFromEnv holds the public certificate in memory (`tls: wildcard`,
// `certificate_reload: memory`). Nil when the deployer named no files, or with
// QITS_INGRESS_TLS_ENABLED=false.
func certificateFromEnv(cfg config.Config, creds *auth.ClientCredentials) (*tlscert.Holder, error) {
	if !cfg.Ingress.TLS {
		return nil, nil
	}
	if strings.TrimSpace(os.Getenv(tlscert.EnvCertFile)) == "" && strings.TrimSpace(os.Getenv(tlscert.EnvKeyFile)) == "" {
		return nil, nil
	}
	return tlscert.New(tlscert.Options{Tokens: creds})
}

// ingressOptions: with a certificate, the gate (unless turned off) and CORS
// (unless turned off); without one, nothing.
func ingressOptions(cfg config.Config, certificate *tlscert.Holder, validator *auth.Validator,
	creds *auth.ClientCredentials, log *slog.Logger) ingress.Options {
	if certificate == nil {
		return ingress.Options{}
	}
	o := ingress.Options{CORS: cfg.Ingress.CORS, Domain: cfg.Domain}
	if cfg.Ingress.Gate {
		o.Gate = &auth.Normalizer{Validator: validator, Client: creds, Log: log}
		o.Session = &auth.SessionGate{Client: creds, Paths: ingress.SessionPaths, Log: log}
	}
	return o
}
