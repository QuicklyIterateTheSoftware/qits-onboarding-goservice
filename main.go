// Command qits-onboarding-goservice is qits-onboarding (epic qits-2749):
// one-time onboarding tokens for a person, a device, a workstation or a
// target, minted, listed and revoked on the private API under
// /onboarding/api, every call audited in ob_audit.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"qits.wohlben.eu/qits-integrations-golib/auth"
	"qits.wohlben.eu/qits-integrations-golib/db"
	"qits.wohlben.eu/qits-integrations-golib/health"
	"qits.wohlben.eu/qits-integrations-golib/httpx"
	"qits.wohlben.eu/qits-integrations-golib/telemetry"
	"qits.wohlben.eu/qits-integrations-golib/tlscert"
	"qits.wohlben.eu/qits-integrations-golib/tlsserve"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/api"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/audit"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/clients"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/config"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/ingress"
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
	recorder := &audit.Recorder{Queries: queries, Log: log}
	service := &tokens.Service{
		Queries: queries,
		Audit:   recorder,
		Targets: clients.NewSystem(cfg.SystemURL, tokenSource),
		Config:  cfg,
	}

	var probes health.Registry
	probes.AddReadiness("database", pool.Ping)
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
	return tlsserve.Serve(ctx, handler, opts)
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
