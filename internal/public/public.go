// Package public is what qits-onboarding answers on qits-public, at
// https://public.qits.<QITS_DOMAIN>/onboarding (qits-4239), and on the public
// ingress, at https://qits.public.<QITS_DOMAIN>:8443/onboarding (qits-5347).
// The prefix is declared in .config/qits/public.yml and endpoints.yml and
// claimed with qits-integrations-golib publicclaim, which strips every
// credential before a request reaches Handler: every request here is
// anonymous, from the public internet.
//
// Handler is a mux of its own, never the service's private one:
//
//	GET  /onboarding                  the one-line script; a browser (Accept: text/html) gets 308 to /onboarding/
//	GET  /onboarding/                 the redeem page
//	POST /onboarding/redeem           a token, a public key and a name buy a tunnel (OPTIONS: CORS)
//	GET  /onboarding/qits-node-tunnel the node helper, from memory
//
// Everything else is 404, /onboarding/api and /onboarding/q above all. Every
// answer carries Cache-Control: no-store.
package public

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"qits.wohlben.eu/qits-integrations-golib/apicall"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/apigen"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/audit"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/config"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/tokens"
)

// Prefix is the claimed prefix, as public.yml and endpoints.yml declare it.
const Prefix = "/onboarding"

// MaxRedeemBytes bounds a redeem's body; more answers 413.
const MaxRedeemBytes = 4 << 10

// redeemTimeout bounds one redeem, the calls to network-access and qits-idp
// included. It does not end when the caller goes away: a redeem half done
// would leave a peer to revoke.
const redeemTimeout = 45 * time.Second

var (
	//go:embed static/index.html
	pageTemplate string
	//go:embed static/qrcode.js
	qrcodeJS string
	//go:embed static/onboarding.sh
	scriptTemplate string
)

// Links are the addresses the page and the script hand out.
type Links struct {
	// Base is the public base, <public origin>/onboarding (config.Config).
	Base string
	// CLI is the qits CLI on the public host; CLI+".json" says its sha256.
	CLI string
	// APK is the qits app for Android on the public host.
	APK string
	// System is qits-system, reached by a node over its new tunnel.
	System string
	// TargetsPage is where a node's line comes from.
	TargetsPage string
}

// LinksOf are the links the configuration names.
func LinksOf(cfg config.Config) Links {
	return Links{Base: cfg.PublicBase, CLI: cfg.CLIURL, APK: cfg.APKURL, System: cfg.SystemPageURL, TargetsPage: cfg.TargetsPageURL}
}

// Script is the one-line script rendered with l. Every value lands in single
// quotes, so one that holds a quote, a backslash or a line break is refused.
func Script(l Links) (string, error) {
	values := map[string]string{"BASE": l.Base, "CLI_URL": l.CLI, "SYSTEM_URL": l.System, "TARGETS_PAGE": l.TargetsPage}
	pairs := make([]string, 0, 2*len(values))
	for k, v := range values {
		if v == "" || strings.ContainsAny(v, "'\\\n\r") {
			return "", fmt.Errorf("the script's %s %q is empty or not a plain address", k, v)
		}
		pairs = append(pairs, "{{"+k+"}}", v)
	}
	return strings.NewReplacer(pairs...).Replace(scriptTemplate), nil
}

// Page is the redeem page rendered with l.
func Page(l Links) (string, error) {
	cfg, err := json.Marshal(map[string]string{"base": l.Base, "cli": l.CLI, "apk": l.APK})
	if err != nil {
		return "", err
	}
	return strings.NewReplacer("{{CONFIG}}", string(cfg), "{{QRCODE}}", qrcodeJS).Replace(pageTemplate), nil
}

// Deps are what Handler needs.
type Deps struct {
	Links Links
	// Redeem spends a token (tokens.Service.Redeem).
	Redeem func(ctx context.Context, req apigen.RedeemRequest) (*tokens.Redemption, error)
	// Helper holds the node helper; nil before the first fetch.
	Helper interface{ Bytes() []byte }
	// Audit records the redeems refused before they reach Redeem (a body
	// that is too large or not JSON).
	Audit func(ctx context.Context, e audit.Entry)
	Log   *slog.Logger
}

// Mux is the part of *http.ServeMux Register needs (contracts.Mux is one).
type Mux interface {
	Handle(pattern string, handler http.Handler)
	HandleFunc(pattern string, handler func(http.ResponseWriter, *http.Request))
}

// Register registers the public routes on mux: the operations of
// docs/openapi.yml, and what the page (404) and the redeem (405) answer to the
// methods that are none.
func Register(mux Mux, d Deps) error {
	script, err := Script(d.Links)
	if err != nil {
		return err
	}
	page, err := Page(d.Links)
	if err != nil {
		return err
	}
	h := &handler{d: d, script: []byte(script), page: []byte(page)}
	gate := func(op apicall.Operation, next http.Handler) http.Handler {
		if op != apigen.OpRedeemToken && op != apigen.OpRedeemTokenPreflight {
			return next
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// The page runs in an opaque origin (qits-public's sandbox), so its fetch
			// carries Origin: null; no credentials are involved.
			w.Header().Set("Access-Control-Allow-Origin", "*")
			next.ServeHTTP(w, r)
		})
	}
	apigen.RegisterOnboardingPublic(mux, h, gate, h.failed)
	// With the page's path known for every method, Go's mux redirects the bare
	// prefix there whatever the method, where the answer is 404.
	mux.HandleFunc(Prefix+"/{$}", http.NotFound)
	mux.HandleFunc(Prefix+"/redeem", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Allow", "POST, OPTIONS")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusMethodNotAllowed)
		_ = json.NewEncoder(w).Encode(apigen.Error{Error: "method-not-allowed"})
	})
	return nil
}

// Handler answers the public routes and nothing else.
func Handler(d Deps) (http.Handler, error) {
	mux := http.NewServeMux()
	if err := Register(mux, d); err != nil {
		return nil, err
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if hh, pattern := mux.Handler(r); pattern != "" {
			hh.ServeHTTP(w, r)
			return
		}
		// Not the mux's 405 or redirects: a route the public side does not
		// serve is not there.
		http.NotFound(w, r)
	}), nil
}

type handler struct {
	d      Deps
	script []byte
	page   []byte
}

func (h *handler) log() *slog.Logger {
	if h.d.Log != nil {
		return h.d.Log
	}
	return slog.Default()
}

// GetOnboardingScript is the bare prefix: the script for curl, the page for a browser.
func (h *handler) GetOnboardingScript(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Vary", "Accept")
	if strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/html") {
		w.Header().Set("Location", Prefix+"/")
		w.WriteHeader(http.StatusPermanentRedirect)
		return
	}
	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(h.script)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(h.script)
	}
}

// GetRedeemPage is the page.
func (h *handler) GetRedeemPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Length", strconv.Itoa(len(h.page)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(h.page)
	}
}

// GetNodeTunnel is the node helper, from memory.
func (h *handler) GetNodeTunnel(w http.ResponseWriter, r *http.Request) {
	var b []byte
	if h.d.Helper != nil {
		b = h.d.Helper.Bytes()
	}
	if b == nil {
		w.Header().Set("Retry-After", "30")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, "qits-node-tunnel is not here yet; try again in 30 s\n")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="qits-node-tunnel"`)
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(b)
	}
}

// RedeemTokenPreflight is the redeem's CORS preflight.
func (h *handler) RedeemTokenPreflight(context.Context, apigen.RedeemTokenPreflightCall) (apigen.RedeemTokenPreflightAnswer, error) {
	return apigen.RedeemTokenPreflight204().
		With("Access-Control-Allow-Methods", "POST").
		With("Access-Control-Allow-Headers", "Content-Type, Qits-Key").
		With("Access-Control-Max-Age", "600"), nil
}

// RedeemToken spends a token. It answers peerId, tunnelIp and edge exactly as
// network-access answered them (the GET /peers/{id}/tunnel shape), then what
// comes next.
func (h *handler) RedeemToken(ctx context.Context, call apigen.RedeemTokenCall) (apigen.RedeemTokenAnswer, error) {
	req, err := call.Body(MaxRedeemBytes)
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		const detail = "the body is larger than 4 KiB"
		h.refuse(ctx, detail)
		return apigen.RedeemToken413(apigen.Error{Detail: detail, Error: "too-large"}), nil
	}
	if mt, _, perr := mime.ParseMediaType(call.ContentType()); err != nil || perr != nil || mt != "application/json" {
		const detail = "the body is not JSON {token, publicKey, name[, client]} (Content-Type: application/json)"
		h.refuse(ctx, detail)
		return apigen.RedeemToken400(apigen.Error{Detail: detail, Error: "bad-request"}), nil
	}

	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), redeemTimeout)
	defer cancel()
	out, err := h.d.Redeem(rctx, req)
	var bad *tokens.BadRequest
	var refused *tokens.Refused
	var again *tokens.TryAgain
	switch {
	case err == nil:
		return apigen.RedeemToken201(apigen.Redeemed{Kind: out.Kind, PeerID: out.Tunnel.PeerID,
			TunnelIP: out.Tunnel.TunnelIP, Edge: out.Tunnel.Edge, Next: out.Next}), nil
	case errors.As(err, &bad):
		return apigen.RedeemToken400(apigen.Error{Detail: bad.Detail, Error: "bad-request"}), nil
	case errors.As(err, &refused):
		// One answer for unknown, used, expired and revoked.
		return apigen.RedeemToken403(apigen.Error{Error: "token-refused"}), nil
	case errors.Is(err, tokens.ErrNameTaken):
		return apigen.RedeemToken409(apigen.Error{Error: "name-taken"}), nil
	case !errors.As(err, &again):
		h.log().ErrorContext(ctx, "a redeem failed", "error", err)
	}
	return apigen.RedeemToken503(apigen.Error{Error: "try-again"}).With("Retry-After", "5"), nil
}

// failed is the 500 of an answer that could not be written.
func (h *handler) failed(r *http.Request, err error) any {
	h.log().ErrorContext(r.Context(), "a public request failed", "path", r.URL.Path, "error", err)
	return apigen.Error{Error: "internal"}
}

// refuse audits a redeem refused before it reached the domain.
func (h *handler) refuse(ctx context.Context, detail string) {
	if h.d.Audit == nil {
		return
	}
	h.d.Audit(ctx, audit.Entry{Actor: tokens.PublicActor, Operation: apigen.AuditEntryOperationRedeem, Outcome: apigen.AuditEntryOutcomeRefused,
		Reason: audit.ReasonBadRequest, Detail: detail})
}
