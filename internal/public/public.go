// Package public is what qits-onboarding answers on qits-public, at
// https://public.qits.<QITS_DOMAIN>/onboarding (qits-4239). The prefix is
// declared in .config/qits/public.yml and claimed with qits-integrations-golib
// publicclaim, which strips every credential before a request reaches
// Handler: every request here is anonymous, from the public internet.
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

	"qits.wohlben.eu/qits-onboarding-goservice/internal/audit"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/config"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/tokens"
)

// Prefix is the claimed prefix, as public.yml declares it.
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
	// Base is the public base, https://public.qits.<domain>/onboarding.
	Base string
	// CLI is the qits CLI on qits-public; CLI+".json" says its sha256.
	CLI string
	// APK is the qits app for Android on qits-public.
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
	Redeem func(ctx context.Context, req tokens.RedeemRequest) (*tokens.Redemption, error)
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

// Register registers the public routes on mux. /onboarding/ and
// /onboarding/redeem are registered for every method: the page answers GET
// and HEAD and 404 to the rest, the redeem OPTIONS and POST and 405 to the
// rest.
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
	mux.HandleFunc("GET "+Prefix, h.entry)
	mux.HandleFunc(Prefix+"/{$}", h.servePage)
	mux.HandleFunc(Prefix+"/redeem", h.redeem)
	mux.HandleFunc("GET "+Prefix+"/qits-node-tunnel", h.helper)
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

// entry is the bare prefix: the script for curl, the page for a browser.
func (h *handler) entry(w http.ResponseWriter, r *http.Request) {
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

func (h *handler) servePage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Length", strconv.Itoa(len(h.page)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(h.page)
	}
}

func (h *handler) helper(w http.ResponseWriter, r *http.Request) {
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

// RedeemAnswer is the redeem's 201: peerId, tunnelIp and edge exactly as
// network-access answered them (the GET /peers/{id}/tunnel shape), then what
// comes next.
type RedeemAnswer struct {
	Kind     string          `json:"kind"`
	PeerID   string          `json:"peerId"`
	TunnelIP string          `json:"tunnelIp"`
	Edge     json.RawMessage `json:"edge"`
	Next     tokens.Next     `json:"next"`
}

func cors(w http.ResponseWriter) {
	// The page runs in an opaque origin (qits-public's sandbox), so its fetch
	// carries Origin: null; no credentials are involved.
	w.Header().Set("Access-Control-Allow-Origin", "*")
}

func (h *handler) redeem(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodOptions:
		cors(w)
		w.Header().Set("Access-Control-Allow-Methods", "POST")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		w.Header().Set("Access-Control-Max-Age", "600")
		w.WriteHeader(http.StatusNoContent)
		return
	case http.MethodPost:
	default:
		w.Header().Set("Allow", "POST, OPTIONS")
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method-not-allowed"})
		return
	}
	cors(w)

	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxRedeemBytes))
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		h.refuse(r.Context(), "the body is larger than 4 KiB")
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "too-large", "detail": "the body is larger than 4 KiB"})
		return
	}
	var req tokens.RedeemRequest
	if err == nil {
		if mt, _, perr := mime.ParseMediaType(r.Header.Get("Content-Type")); perr != nil || mt != "application/json" {
			err = errors.New("not application/json")
		}
	}
	if err == nil {
		err = json.Unmarshal(raw, &req)
	}
	if err != nil {
		const detail = "the body is not JSON {token, publicKey, name[, client]} (Content-Type: application/json)"
		h.refuse(r.Context(), detail)
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad-request", "detail": detail})
		return
	}

	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), redeemTimeout)
	defer cancel()
	out, err := h.d.Redeem(ctx, req)
	var bad *tokens.BadRequest
	var refused *tokens.Refused
	var again *tokens.TryAgain
	switch {
	case err == nil:
		writeJSON(w, http.StatusCreated, RedeemAnswer{Kind: out.Kind, PeerID: out.Tunnel.PeerID,
			TunnelIP: out.Tunnel.TunnelIP, Edge: out.Tunnel.Edge, Next: out.Next})
	case errors.As(err, &bad):
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad-request", "detail": bad.Detail})
	case errors.As(err, &refused):
		// One answer for unknown, used, expired and revoked.
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "token-refused"})
	case errors.Is(err, tokens.ErrNameTaken):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "name-taken"})
	case errors.As(err, &again):
		w.Header().Set("Retry-After", "5")
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "try-again"})
	default:
		h.log().ErrorContext(r.Context(), "a redeem failed", "error", err)
		w.Header().Set("Retry-After", "5")
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "try-again"})
	}
}

// refuse audits a redeem refused before it reached the domain.
func (h *handler) refuse(ctx context.Context, detail string) {
	if h.d.Audit == nil {
		return
	}
	h.d.Audit(ctx, audit.Entry{Actor: tokens.PublicActor, Operation: audit.Redeem, Outcome: audit.Refused,
		Reason: audit.ReasonBadRequest, Detail: detail})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
