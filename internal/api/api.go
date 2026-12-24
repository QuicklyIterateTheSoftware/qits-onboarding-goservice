// Package api is qits-onboarding's private API under /onboarding/api, its
// health probes and its OpenAPI document under /onboarding/q.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"qits.wohlben.eu/qits-integrations-golib/apicall"
	"qits.wohlben.eu/qits-integrations-golib/apidocs"
	"qits.wohlben.eu/qits-integrations-golib/auth"
	"qits.wohlben.eu/qits-integrations-golib/health"
	"qits.wohlben.eu/qits-integrations-golib/httpx"
	"qits.wohlben.eu/qits-integrations-golib/ids"
	"qits.wohlben.eu/qits-onboarding-goservice/docs"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/apigen"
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
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(health.Response{Status: health.Up, Checks: []health.CheckResult{}})
	})
	mux.Handle("/onboarding/q/", http.StripPrefix("/onboarding", q))

	h := &handlers{d: d}
	gate := func(op apicall.Operation, next http.Handler) http.Handler {
		answers := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			if op == apigen.OpMintToken {
				// What comes after that many bytes is not read, and no error by itself.
				r.Body = struct {
					io.Reader
					io.Closer
				}{io.LimitReader(r.Body, maxMintBytes), r.Body}
			}
			next.ServeHTTP(w, r)
		})
		if d.Auth == nil {
			return answers
		}
		return apicall.Roles(d.Auth.Middleware, map[apicall.Operation][]string{
			apigen.OpMintToken:   WriteRoles,
			apigen.OpListTokens:  ReadRoles,
			apigen.OpRevokeToken: WriteRoles,
			apigen.OpListAudit:   ReadRoles,
		})(op, answers)
	}
	wire := apicall.Options{LooseParameters: true}
	apigen.RegisterOnboardingTokens(mux, h, gate, h.failed, wire)
	apigen.RegisterOnboardingAudit(mux, h, gate, h.failed, wire)
}

type handlers struct{ d Deps }

// viewOf is a token as lists show it: never the token, never its hash.
func viewOf(t store.ObToken, now time.Time) apigen.OnboardingToken {
	return apigen.OnboardingToken{
		ID: t.ID, Kind: tokens.KindOf(t), Label: t.Label, State: tokens.StateOf(t, now),
		OwnerUserID: t.OwnerUserID, TargetID: t.TargetID, MintedBy: t.MintedBy,
		MintedAt: t.MintedAt.UTC(), ExpiresAt: t.ExpiresAt.UTC(), RedeemedAt: utc(t.RedeemedAt),
		PeerID: t.PeerID, PeerName: t.PeerName, AdoptedUserID: t.AdoptedUserID, RevokedAt: utc(t.RevokedAt),
	}
}

func badRequest(detail string) apigen.Error {
	return apigen.Error{Detail: detail, Error: audit.ReasonBadRequest}
}

// maxMintBytes is how much of a mint's body is read.
const maxMintBytes = 64 << 10

// mintRequest reads a mint's body. The document leaves kind open: one that is
// a text but no kind breaks a rule of the mint, which says so itself, as it
// does for none.
func mintRequest(call apigen.MintTokenCall) (tokens.MintRequest, error) {
	body, err := call.Body(maxMintBytes)
	if err != nil {
		return tokens.MintRequest{}, err
	}
	var kind string
	if body.Kind != nil {
		if err := json.Unmarshal(body.Kind, &kind); err != nil {
			return tokens.MintRequest{}, err
		}
	}
	req := tokens.MintRequest{Label: body.Label, TTL: body.TTL, TargetID: body.TargetID, OwnerUserID: body.OwnerUserID}
	req.Kind, _ = apigen.ParseKind(kind)
	return req, nil
}

func (h *handlers) MintToken(ctx context.Context, call apigen.MintTokenCall) (none apigen.MintTokenAnswer, _ error) {
	caller := tokens.CallerOf(auth.ClaimsFrom(ctx))
	req, err := mintRequest(call)
	if err != nil {
		h.d.Audit.Record(ctx, audit.Entry{Actor: caller.Subject, Roles: caller.Roles, Operation: apigen.AuditEntryOperationMint,
			Outcome: apigen.AuditEntryOutcomeRefused, Reason: audit.ReasonBadRequest, Detail: "the body is not a mint request"})
		return apigen.MintToken400(badRequest("the body is not a mint request: {kind, label, ttl?, targetId?, ownerUserId?}")), nil
	}
	m, err := h.d.Tokens.Mint(ctx, caller, req)
	var bad *tokens.BadRequest
	switch {
	case errors.As(err, &bad):
		return apigen.MintToken400(badRequest(bad.Detail)), nil
	case errors.Is(err, tokens.ErrUpstream):
		return apigen.MintToken502(apigen.Error{Detail: "qits-system could not say whether the target exists", Error: audit.ReasonUpstream}), nil
	case err != nil:
		return none, err
	}
	return apigen.MintToken201(apigen.MintedToken{
		ID: m.Token.ID, Kind: m.Kind, Label: m.Token.Label, State: m.State, ExpiresAt: m.Token.ExpiresAt.UTC(),
		Token: m.Secret, PageURL: m.PageURL, RedeemURL: m.RedeemURL, Line: m.Line,
	}), nil
}

func (h *handlers) ListTokens(ctx context.Context, call apigen.ListTokensCall) (none apigen.ListTokensAnswer, _ error) {
	var f tokens.ListFilter
	var err error
	f.State, err = call.State()
	if f.State, err = apicall.AnyCase(apigen.ParseState, f.State, err); err != nil {
		return apigen.ListTokens400(badRequest("state must be one of ACTIVE, REDEEMED, EXPIRED, REVOKED")), nil
	}
	f.Kind, err = call.Kind()
	if f.Kind, err = apicall.AnyCase(apigen.ParseKind, f.Kind, err); err != nil {
		return apigen.ListTokens400(badRequest("kind must be one of PERSON, DEVICE, WORKSTATION, TARGET")), nil
	}
	var ok bool
	if f.Limit, ok = limitOf(call.Limit()); !ok {
		return apigen.ListTokens400(badRequest(limitRule)), nil
	}
	rows, now, err := h.d.Tokens.List(ctx, f)
	if err != nil {
		return none, err
	}
	out := make([]apigen.OnboardingToken, 0, len(rows))
	for _, t := range rows {
		out = append(out, viewOf(t, now))
	}
	return apigen.ListTokens200(apigen.OnboardingTokenList{Tokens: out}), nil
}

func (h *handlers) RevokeToken(ctx context.Context, call apigen.RevokeTokenCall) (none apigen.RevokeTokenAnswer, _ error) {
	caller := tokens.CallerOf(auth.ClaimsFrom(ctx))
	row, now, err := h.d.Tokens.Revoke(ctx, caller, call.ID())
	var na *tokens.NotActive
	switch {
	case errors.Is(err, tokens.ErrNotFound):
		return apigen.RevokeToken404(apigen.Error{Detail: "no token with this id", Error: "not-found"}), nil
	case errors.As(err, &na):
		return apigen.RevokeToken409(apigen.Error{Detail: "only an ACTIVE token can be revoked; this one is " + na.State.String(), Error: "not-active"}), nil
	case err != nil:
		return none, err
	}
	return apigen.RevokeToken200(viewOf(row, now)), nil
}

func (h *handlers) ListAudit(ctx context.Context, call apigen.ListAuditCall) (none apigen.ListAuditAnswer, _ error) {
	tokenID := strings.TrimSpace(call.TokenID())
	if tokenID != "" {
		id, err := ids.Parse(tokenID)
		if err != nil {
			return apigen.ListAudit400(badRequest("tokenId is not a UUID")), nil
		}
		tokenID = id.String()
	}
	limit, ok := limitOf(call.Limit())
	if !ok {
		return apigen.ListAudit400(badRequest(limitRule)), nil
	}
	rows, err := h.d.Audit.List(ctx, tokenID, limit)
	if err != nil {
		return none, err
	}
	out := make([]apigen.AuditEntry, 0, len(rows))
	for _, a := range rows {
		roles := a.Roles
		if roles == nil {
			roles = []string{}
		}
		// The columns' CHECKs allow the document's words only.
		operation, err := apigen.ParseAuditEntryOperation(a.Operation)
		if err != nil {
			return none, err
		}
		outcome, err := apigen.ParseAuditEntryOutcome(a.Outcome)
		if err != nil {
			return none, err
		}
		out = append(out, apigen.AuditEntry{ID: a.ID, At: a.At.UTC(), Actor: a.Actor, Roles: roles, Operation: operation,
			TokenID: a.TokenID, TokenHint: a.TokenHint, Kind: a.Kind, Outcome: outcome, Reason: a.Reason,
			PeerID: a.PeerID, Detail: a.Detail})
	}
	return apigen.ListAudit200(apigen.AuditEntryList{Entries: out}), nil
}

const limitRule = "limit must be a number from 1 to 1000"

// limitOf is the limit a call gives, DefaultLimit for none.
func limitOf(limit *int32, err error) (int, bool) {
	switch {
	case err != nil:
		return 0, false
	case limit == nil:
		return DefaultLimit, true
	}
	return int(*limit), *limit >= 1 && *limit <= MaxLimit
}

// failed is the 500 of a call that ended in err, which only the log names.
func (h *handlers) failed(r *http.Request, err error) any {
	log := h.d.Log
	if log == nil {
		log = slog.Default()
	}
	level := slog.LevelError
	if httpx.CallerGone(r, err) {
		level = slog.LevelDebug // the caller left; nothing is wrong here (qits-4800)
	}
	log.Log(r.Context(), level, "an onboarding request failed", "path", r.URL.Path, "error", err)
	return apigen.Error{Detail: "the request failed; the service log says why", Error: "internal"}
}

func utc(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC()
	return &u
}
