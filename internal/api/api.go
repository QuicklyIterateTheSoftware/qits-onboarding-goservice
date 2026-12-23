// Package api is qits-onboarding's private API under /onboarding/api, its
// health probes and its OpenAPI document under /onboarding/q.
package api

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"qits.wohlben.eu/qits-integrations-golib/apidocs"
	"qits.wohlben.eu/qits-integrations-golib/auth"
	"qits.wohlben.eu/qits-integrations-golib/health"
	"qits.wohlben.eu/qits-integrations-golib/httpx"
	"qits.wohlben.eu/qits-integrations-golib/ids"
	"qits.wohlben.eu/qits-onboarding-goservice/docs"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/audit"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/store"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/tokens"
)

// Roles. qits:system is admitted everywhere (the golib auth rule).
var (
	WriteRoles = []string{auth.RoleAdmin, auth.RoleSystem}
	ReadRoles  = []string{auth.RoleAdmin, auth.RoleAgent, auth.RoleSystem}
)

// List bounds.
const (
	DefaultLimit = 100
	MaxLimit     = 1000
)

// Deps are what the API needs.
type Deps struct {
	Auth   *auth.Validator
	Tokens *tokens.Service
	Audit  *audit.Recorder
	Probes *health.Registry
	Log    *slog.Logger
}

// Mux is the part of *http.ServeMux Register needs (contracts.Mux is one).
type Mux interface {
	Handle(pattern string, handler http.Handler)
	HandleFunc(pattern string, handler func(http.ResponseWriter, *http.Request))
}

// New is the service's handler: every route, behind httpx's middleware.
func New(d Deps) http.Handler {
	mux := http.NewServeMux()
	Register(mux, d)
	return httpx.Middleware(mux)
}

// Register registers every route on mux.
func Register(mux Mux, d Deps) {
	q := http.NewServeMux()
	if d.Probes != nil {
		d.Probes.Register(q)
	}
	q.Handle("GET /q/openapi", apidocs.Handler(docs.OpenAPI))
	q.HandleFunc("GET /q/health/started", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, health.Response{Status: health.Up, Checks: []health.CheckResult{}})
	})
	mux.Handle("/onboarding/q/", http.StripPrefix("/onboarding", q))

	h := &handlers{d: d}
	gate := func(roles []string, fn http.HandlerFunc) http.Handler {
		var out http.Handler = fn
		if d.Auth != nil {
			out = d.Auth.Middleware(roles...)(out)
		}
		return out
	}
	mux.Handle("POST /onboarding/api/tokens", gate(WriteRoles, h.mint))
	mux.Handle("GET /onboarding/api/tokens", gate(ReadRoles, h.list))
	mux.Handle("DELETE /onboarding/api/tokens/{id}", gate(WriteRoles, h.revoke))
	mux.Handle("GET /onboarding/api/audit", gate(ReadRoles, h.audit))
}

type handlers struct{ d Deps }

// TokenView is a token as lists show it: never the token, never its hash.
type TokenView struct {
	ID            string     `json:"id"`
	Kind          string     `json:"kind"`
	Label         string     `json:"label"`
	State         string     `json:"state"`
	OwnerUserID   *string    `json:"ownerUserId"`
	TargetID      *string    `json:"targetId"`
	MintedBy      string     `json:"mintedBy"`
	MintedAt      time.Time  `json:"mintedAt"`
	ExpiresAt     time.Time  `json:"expiresAt"`
	RedeemedAt    *time.Time `json:"redeemedAt"`
	PeerID        *string    `json:"peerId"`
	PeerName      *string    `json:"peerName"`
	AdoptedUserID *string    `json:"adoptedUserId"`
	RevokedAt     *time.Time `json:"revokedAt"`
}

func viewOf(t store.ObToken, now time.Time) TokenView {
	return TokenView{
		ID: t.ID, Kind: t.Kind, Label: t.Label, State: tokens.StateOf(t, now),
		OwnerUserID: t.OwnerUserID, TargetID: t.TargetID, MintedBy: t.MintedBy,
		MintedAt: t.MintedAt.UTC(), ExpiresAt: t.ExpiresAt.UTC(), RedeemedAt: utc(t.RedeemedAt),
		PeerID: t.PeerID, PeerName: t.PeerName, AdoptedUserID: t.AdoptedUserID, RevokedAt: utc(t.RevokedAt),
	}
}

// MintAnswer is the mint's answer, the one place the token appears.
type MintAnswer struct {
	ID        string    `json:"id"`
	Kind      string    `json:"kind"`
	Label     string    `json:"label"`
	State     string    `json:"state"`
	ExpiresAt time.Time `json:"expiresAt"`
	Token     string    `json:"token"`
	PageURL   string    `json:"pageUrl"`
	RedeemURL string    `json:"redeemUrl"`
	Line      string    `json:"line"`
}

// AuditView is one ob_audit row.
type AuditView struct {
	ID        string    `json:"id"`
	At        time.Time `json:"at"`
	Actor     string    `json:"actor"`
	Roles     []string  `json:"roles"`
	Operation string    `json:"operation"`
	TokenID   *string   `json:"tokenId"`
	TokenHint *string   `json:"tokenHint"`
	Kind      *string   `json:"kind"`
	Outcome   string    `json:"outcome"`
	Reason    *string   `json:"reason"`
	PeerID    *string   `json:"peerId"`
	Detail    *string   `json:"detail"`
}

func (h *handlers) mint(w http.ResponseWriter, r *http.Request) {
	caller := tokens.CallerOf(auth.ClaimsFrom(r.Context()))
	var req tokens.MintRequest
	raw, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if err == nil {
		err = json.Unmarshal(raw, &req)
	}
	if err != nil {
		h.d.Audit.Record(r.Context(), audit.Entry{Actor: caller.Subject, Roles: caller.Roles, Operation: audit.Mint,
			Outcome: audit.Refused, Reason: audit.ReasonBadRequest, Detail: "the body is not a mint request"})
		writeError(w, http.StatusBadRequest, audit.ReasonBadRequest, "the body is not a mint request: {kind, label, ttl?, targetId?, ownerUserId?}")
		return
	}
	m, err := h.d.Tokens.Mint(r.Context(), caller, req)
	var bad *tokens.BadRequest
	switch {
	case errors.As(err, &bad):
		writeError(w, http.StatusBadRequest, audit.ReasonBadRequest, bad.Detail)
		return
	case errors.Is(err, tokens.ErrUpstream):
		writeError(w, http.StatusBadGateway, audit.ReasonUpstream, "qits-system could not say whether the target exists")
		return
	case err != nil:
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, MintAnswer{
		ID: m.Token.ID, Kind: m.Token.Kind, Label: m.Token.Label, State: m.State, ExpiresAt: m.Token.ExpiresAt.UTC(),
		Token: m.Secret, PageURL: m.PageURL, RedeemURL: m.RedeemURL, Line: m.Line,
	})
}

func (h *handlers) list(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := tokens.ListFilter{State: strings.ToUpper(strings.TrimSpace(q.Get("state"))), Kind: strings.ToUpper(strings.TrimSpace(q.Get("kind")))}
	if f.State != "" && !tokens.IsState(f.State) {
		writeError(w, http.StatusBadRequest, audit.ReasonBadRequest, "state must be one of ACTIVE, REDEEMED, EXPIRED, REVOKED")
		return
	}
	if f.Kind != "" && !tokens.IsKind(f.Kind) {
		writeError(w, http.StatusBadRequest, audit.ReasonBadRequest, "kind must be one of PERSON, DEVICE, WORKSTATION, TARGET")
		return
	}
	limit, ok := parseLimit(w, q.Get("limit"))
	if !ok {
		return
	}
	f.Limit = limit
	rows, now, err := h.d.Tokens.List(r.Context(), f)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	out := make([]TokenView, 0, len(rows))
	for _, t := range rows {
		out = append(out, viewOf(t, now))
	}
	writeJSON(w, http.StatusOK, struct {
		Tokens []TokenView `json:"tokens"`
	}{out})
}

func (h *handlers) revoke(w http.ResponseWriter, r *http.Request) {
	caller := tokens.CallerOf(auth.ClaimsFrom(r.Context()))
	row, now, err := h.d.Tokens.Revoke(r.Context(), caller, r.PathValue("id"))
	var na *tokens.NotActive
	switch {
	case errors.Is(err, tokens.ErrNotFound):
		writeError(w, http.StatusNotFound, "not-found", "no token with this id")
		return
	case errors.As(err, &na):
		writeError(w, http.StatusConflict, "not-active", "only an ACTIVE token can be revoked; this one is "+na.State)
		return
	case err != nil:
		h.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, viewOf(row, now))
}

func (h *handlers) audit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	tokenID := strings.TrimSpace(q.Get("tokenId"))
	if tokenID != "" {
		id, err := ids.Parse(tokenID)
		if err != nil {
			writeError(w, http.StatusBadRequest, audit.ReasonBadRequest, "tokenId is not a UUID")
			return
		}
		tokenID = id.String()
	}
	limit, ok := parseLimit(w, q.Get("limit"))
	if !ok {
		return
	}
	rows, err := h.d.Audit.List(r.Context(), tokenID, limit)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	out := make([]AuditView, 0, len(rows))
	for _, a := range rows {
		roles := a.Roles
		if roles == nil {
			roles = []string{}
		}
		out = append(out, AuditView{ID: a.ID, At: a.At.UTC(), Actor: a.Actor, Roles: roles, Operation: a.Operation,
			TokenID: a.TokenID, TokenHint: a.TokenHint, Kind: a.Kind, Outcome: a.Outcome, Reason: a.Reason,
			PeerID: a.PeerID, Detail: a.Detail})
	}
	writeJSON(w, http.StatusOK, struct {
		Entries []AuditView `json:"entries"`
	}{out})
}

func parseLimit(w http.ResponseWriter, raw string) (int, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return DefaultLimit, true
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > MaxLimit {
		writeError(w, http.StatusBadRequest, audit.ReasonBadRequest, "limit must be a number from 1 to 1000")
		return 0, false
	}
	return n, true
}

func (h *handlers) fail(w http.ResponseWriter, r *http.Request, err error) {
	log := h.d.Log
	if log == nil {
		log = slog.Default()
	}
	level := slog.LevelError
	if httpx.CallerGone(r, err) {
		level = slog.LevelDebug // the caller left; nothing is wrong here (qits-4800)
	}
	log.Log(r.Context(), level, "an onboarding request failed", "path", r.URL.Path, "error", err)
	writeError(w, http.StatusInternalServerError, "internal", "the request failed; the service log says why")
}

func utc(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC()
	return &u
}

func writeError(w http.ResponseWriter, status int, code, detail string) {
	writeJSON(w, status, map[string]string{"error": code, "detail": detail})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
