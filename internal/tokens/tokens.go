// Package tokens is qits-onboarding's domain: one-time onboarding tokens,
// minted for a PERSON, a DEVICE, a WORKSTATION or a TARGET, listed and revoked.
//
// A token is qits_onb_<k>_<key>~<secret> (qits-5197): <k> the kind letter (p,
// d, w, t), <key> a download key (qits-integrations-golib downloadkey, 135
// characters) that ends with the token, <secret> base64url(32 random bytes),
// unpadded: 190 characters. A token of the old shape, qits_onb_<k>_<secret>
// (54 characters), is minted no more and redeemed until it expires. Only its
// sha256 is stored, with the key's id; the string is answered once, by the
// mint, and never logged. A token's state is derived from its row, never
// stored.
package tokens

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"qits.wohlben.eu/qits-integrations-golib/auth"
	"qits.wohlben.eu/qits-integrations-golib/downloadkey"
	"qits.wohlben.eu/qits-integrations-golib/ids"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/apigen"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/audit"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/clients"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/config"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/downloadkeys"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/store"
)

// Prefix starts every token.
const Prefix = "qits_onb_"

// letters are the kind letters the one-line script dispatches on.
var letters = map[apigen.Kind]string{apigen.KindPerson: "p", apigen.KindDevice: "d", apigen.KindWorkstation: "w", apigen.KindTarget: "t"}

// Letter is kind's letter, "" for no kind.
func Letter(kind apigen.Kind) string { return letters[kind] }

// KindOf is t's kind. The column's CHECK allows those of the document only; the
// zero Kind, for any other, is in no answer.
func KindOf(t store.ObToken) apigen.Kind {
	kind, _ := apigen.ParseKind(t.Kind)
	return kind
}

// StateOf is t's state at now.
func StateOf(t store.ObToken, now time.Time) apigen.State {
	switch {
	case t.RevokedAt != nil:
		return apigen.StateRevoked
	case t.RedeemedAt != nil:
		return apigen.StateRedeemed
	case !now.Before(t.ExpiresAt):
		return apigen.StateExpired
	}
	return apigen.StateActive
}

// Hash is the sha256 of the whole token string, as ob_token.token_hash holds it.
func Hash(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

// KeySeparator ends a token's download key; the secret follows it.
const KeySeparator = "~"

// New is a fresh token of kind that expires at expiry: its secret's 32 bytes,
// then its key id's 16, read from random, the key signed with key. keyID is the
// key id as an ended line names it (downloadkey.IDText).
func New(kind apigen.Kind, random io.Reader, key *downloadkeys.Key, expiry time.Time) (token, keyID string, err error) {
	letter := Letter(kind)
	if letter == "" {
		return "", "", fmt.Errorf("no kind %q", kind)
	}
	if key == nil {
		return "", "", errors.New("no signing key for the token's download key")
	}
	var secret [32]byte
	if _, err := io.ReadFull(random, secret[:]); err != nil {
		return "", "", fmt.Errorf("no random bytes for a token: %w", err)
	}
	var id [16]byte
	if _, err := io.ReadFull(random, id[:]); err != nil {
		return "", "", fmt.Errorf("no random bytes for a key id: %w", err)
	}
	dk := key.Issue(id, expiry)
	return Prefix + letter + "_" + dk + KeySeparator + base64.RawURLEncoding.EncodeToString(secret[:]), downloadkey.IDText(id), nil
}

// KeyOf is the download key the token carries: everything between
// qits_onb_<k>_ and the ~. "" for a token of the old shape, or a string that is
// no token.
func KeyOf(token string) string {
	if len(token) < len(Prefix)+2 || !strings.HasPrefix(token, Prefix) {
		return ""
	}
	key, ok := downloadkey.FromToken(token, token[:len(Prefix)+2])
	if !ok {
		return ""
	}
	return key
}

// BadRequest is a mint that breaks a rule; Detail says which.
type BadRequest struct{ Detail string }

func (e *BadRequest) Error() string { return e.Detail }

// ErrUpstream wraps a peer that could not answer.
var ErrUpstream = errors.New("upstream")

// ErrNotFound is a token id the service does not know.
var ErrNotFound = errors.New("no such token")

// NotActive is a revoke of a token that is no longer ACTIVE.
type NotActive struct{ State apigen.State }

func (e *NotActive) Error() string { return "the token is " + e.State.String() }

// MintRequest is what a mint asks for. The zero Kind is one the document lacks.
type MintRequest struct {
	Kind        apigen.Kind
	Label       string
	TTL         string
	TargetID    string
	OwnerUserID string
}

// Minted is the mint's answer: the only place the token string appears.
type Minted struct {
	Token     store.ObToken
	Kind      apigen.Kind
	State     apigen.State
	Secret    string
	PageURL   string
	RedeemURL string
	Line      string
}

// TargetChecker reads a qits-system target.
type TargetChecker interface {
	Target(ctx context.Context, id string) (*clients.Target, error)
}

// Service mints, lists, revokes and redeems tokens.
type Service struct {
	Queries *store.Queries
	Audit   *audit.Recorder
	Targets TargetChecker
	Config  config.Config
	// Pool opens the redeem's transaction; Tunnels and Registers are the
	// network-access and qits-idp doors it calls.
	Pool      TxBeginner
	Tunnels   Tunnels
	Registers RegisterTokens
	// Random is where token bytes come from; crypto/rand when nil.
	Random io.Reader
	// Key signs every token's download key; a mint without it fails.
	Key *downloadkeys.Key
	// EndKey tells the entries a token's key ended, at once on a revoke
	// (publicclaim.Issuer.End); nil tells nobody.
	EndKey func(id string, until time.Time)
	// Now is the clock; time.Now when nil.
	Now func() time.Time
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Service) random() io.Reader {
	if s.Random != nil {
		return s.Random
	}
	return rand.Reader
}

// Caller is who calls, from the bearer's claims.
type Caller struct {
	Subject string
	Roles   []string
	Admin   bool
	// ServiceOnly is a plain service client (qits:system, no person, no
	// agent) that is not also an admin: it has no user of its own.
	ServiceOnly bool
}

// CallerOf reads the caller from claims.
func CallerOf(c *auth.Claims) Caller {
	if c == nil {
		return Caller{Subject: "anonymous", ServiceOnly: true}
	}
	admin := c.HasRole(auth.RoleAdmin)
	service := c.HasRole(auth.RoleSystem) && c.ContextKind == "" && c.CredentialType == "" && len(c.Act) == 0
	return Caller{Subject: c.Subject, Roles: append([]string(nil), c.Groups...), Admin: admin, ServiceOnly: service && !admin}
}

// Mint mints a token for req, by caller. Every call is audited, a refused
// one too. A broken rule is a *BadRequest; qits-system out of reach wraps
// ErrUpstream.
func (s *Service) Mint(ctx context.Context, caller Caller, req MintRequest) (*Minted, error) {
	entry := audit.Entry{Actor: caller.Subject, Roles: caller.Roles, Operation: apigen.AuditEntryOperationMint, Kind: req.Kind}
	m, err := s.mint(ctx, caller, req)
	switch {
	case err == nil:
		entry.Outcome, entry.TokenID, entry.TokenHint = apigen.AuditEntryOutcomeOk, m.Token.ID, audit.HintOfHash(m.Token.TokenHash)
	case errors.As(err, new(*BadRequest)):
		entry.Outcome, entry.Reason, entry.Detail = apigen.AuditEntryOutcomeRefused, audit.ReasonBadRequest, err.Error()
	case errors.Is(err, ErrUpstream):
		entry.Outcome, entry.Reason, entry.Detail = apigen.AuditEntryOutcomeFailed, audit.ReasonUpstream, err.Error()
	default:
		entry.Outcome, entry.Detail = apigen.AuditEntryOutcomeFailed, err.Error()
	}
	s.Audit.Record(ctx, entry)
	return m, err
}

func (s *Service) mint(ctx context.Context, caller Caller, req MintRequest) (*Minted, error) {
	if req.Kind.IsZero() {
		return nil, &BadRequest{"kind must be one of PERSON, DEVICE, WORKSTATION, TARGET"}
	}
	label := strings.TrimSpace(req.Label)
	if n := utf8.RuneCountInString(label); n < 1 || n > 64 {
		return nil, &BadRequest{"label must be 1 to 64 characters"}
	}
	ttl := s.Config.DefaultTTL
	if req.TTL != "" {
		d, err := time.ParseDuration(req.TTL)
		if err != nil {
			return nil, &BadRequest{fmt.Sprintf("ttl %q is not a duration such as 24h", req.TTL)}
		}
		ttl = d
	}
	if ttl < config.MinTTL || ttl > s.Config.MaxTTL {
		return nil, &BadRequest{fmt.Sprintf("ttl must be between %s and %s", fmtDuration(config.MinTTL), fmtDuration(s.Config.MaxTTL))}
	}
	if req.Kind != apigen.KindTarget && req.TargetID != "" {
		return nil, &BadRequest{"targetId is only for a TARGET token"}
	}

	var owner, target *string
	switch req.Kind {
	case apigen.KindPerson:
		if req.OwnerUserID != "" {
			return nil, &BadRequest{"a PERSON token takes no ownerUserId: its sponsor is the caller"}
		}
		if caller.ServiceOnly || caller.Subject == "" {
			return nil, &BadRequest{"a PERSON token needs a person to sponsor it, and a service client is none"}
		}
		owner = &caller.Subject
	case apigen.KindDevice, apigen.KindWorkstation:
		switch {
		case req.OwnerUserID != "" && !caller.Admin && !caller.ServiceOnly:
			return nil, &BadRequest{"only an admin or the platform may mint for another user"}
		case req.OwnerUserID != "":
			o := strings.TrimSpace(req.OwnerUserID)
			owner = &o
		case caller.ServiceOnly:
			return nil, &BadRequest{"a service client must name the ownerUserId of a " + req.Kind.String() + " token"}
		default:
			owner = &caller.Subject
		}
	case apigen.KindTarget:
		if req.OwnerUserID != "" {
			return nil, &BadRequest{"a TARGET token takes no ownerUserId"}
		}
		if req.TargetID == "" {
			return nil, &BadRequest{"a TARGET token needs a targetId"}
		}
		id, err := ids.Parse(req.TargetID)
		if err != nil {
			return nil, &BadRequest{"targetId is not a UUID"}
		}
		t, err := s.Targets.Target(ctx, id.String())
		if errors.Is(err, clients.ErrNoSuchTarget) {
			return nil, &BadRequest{"qits-system knows no target " + id.String()}
		}
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrUpstream, err)
		}
		tid := id.String()
		if t.ID != "" {
			tid = t.ID
		}
		target = &tid
	}

	now := s.now()
	secret, keyID, err := New(req.Kind, s.random(), s.Key, now.Add(ttl))
	if err != nil {
		return nil, err
	}
	row, err := s.Queries.InsertToken(ctx, store.InsertTokenParams{
		ID:          ids.New().String(),
		Kind:        req.Kind.String(),
		TokenHash:   Hash(secret),
		Label:       label,
		OwnerUserID: owner,
		TargetID:    target,
		MintedBy:    caller.Subject,
		MintedAt:    now,
		ExpiresAt:   now.Add(ttl),
		KeyID:       &keyID,
	})
	if err != nil {
		return nil, fmt.Errorf("the token could not be stored: %w", err)
	}
	base := s.Config.PublicBase
	return &Minted{
		Token:     row,
		Kind:      req.Kind,
		State:     StateOf(row, now),
		Secret:    secret,
		PageURL:   PageURL(base, secret),
		RedeemURL: base + "/redeem",
		Line:      Line(base, req.Kind, secret),
	}, nil
}

// PageURL is the page that redeems token: <base>/?k=<key>#t=<token>. The
// key, in the query, gets the page past the public entry; the token, in the
// fragment, never reaches a server. A token of the old shape has no key:
// <base>/#t=<token>.
func PageURL(base, token string) string {
	if key := KeyOf(token); key != "" {
		return base + "/?k=" + key + "#t=" + token
	}
	return base + "/#t=" + token
}

// Line is the ready-made command a mint answers: for a TARGET the root line
// that carries the token in the environment, for the others the plain one
// that asks for it. The script's download sends the token's key (Qits-Key);
// the line still ends in `| sh`, where qits-landing puts the token's
// environment for the others. A token of the old shape sends no key.
func Line(base string, kind apigen.Kind, token string) string {
	key := KeyOf(token)
	if key == "" {
		if kind == apigen.KindTarget {
			return "curl -fsSL " + base + " | sudo env QITS_ONBOARDING_TOKEN=" + token + " sh"
		}
		return "curl -fsSL " + base + " | sh"
	}
	fetch := "curl -fsSL -H 'Qits-Key: " + key + "' " + base
	if kind == apigen.KindTarget {
		return fetch + " | sudo env QITS_ONBOARDING_TOKEN='" + token + "' sh"
	}
	return fetch + " | sh"
}

// ListFilter narrows List; empty fields do not filter.
type ListFilter struct {
	State apigen.State
	Kind  apigen.Kind
	Limit int
}

// List reads the tokens, newest first, each with its state.
func (s *Service) List(ctx context.Context, f ListFilter) ([]store.ObToken, time.Time, error) {
	now := s.now()
	rows, err := s.Queries.ListTokens(ctx, store.ListTokensParams{
		Kind: optional(f.Kind.String()), State: optional(f.State.String()), Now: now, MaxRows: int32(f.Limit),
	})
	return rows, now, err
}

// Revoke revokes the token id, by caller: only an ACTIVE one, else
// *NotActive. ErrNotFound for an id the service does not know. Audited.
func (s *Service) Revoke(ctx context.Context, caller Caller, id string) (store.ObToken, time.Time, error) {
	entry := audit.Entry{Actor: caller.Subject, Roles: caller.Roles, Operation: apigen.AuditEntryOperationRevoke}
	now := s.now()
	row, err := s.revoke(ctx, caller, id, now)
	if row.ID != "" {
		entry.TokenID, entry.Kind, entry.TokenHint = row.ID, KindOf(row), audit.HintOfHash(row.TokenHash)
	}
	var na *NotActive
	switch {
	case err == nil:
		entry.Outcome = apigen.AuditEntryOutcomeOk
	case errors.Is(err, ErrNotFound):
		entry.Outcome, entry.Reason = apigen.AuditEntryOutcomeRefused, audit.ReasonUnknown
	case errors.As(err, &na):
		entry.Outcome, entry.Reason = apigen.AuditEntryOutcomeRefused, reasonOf(na.State)
	default:
		entry.Outcome, entry.Detail = apigen.AuditEntryOutcomeFailed, err.Error()
	}
	s.Audit.Record(ctx, entry)
	if err == nil && row.KeyID != nil && s.EndKey != nil {
		// A revoked token's key ends at once.
		s.EndKey(*row.KeyID, row.ExpiresAt)
	}
	return row, now, err
}

func (s *Service) revoke(ctx context.Context, caller Caller, id string, now time.Time) (store.ObToken, error) {
	parsed, err := ids.Parse(id)
	if err != nil {
		return store.ObToken{}, ErrNotFound
	}
	by := caller.Subject
	row, err := s.Queries.RevokeActiveToken(ctx, store.RevokeActiveTokenParams{Now: now, RevokedBy: &by, ID: parsed.String()})
	if err == nil {
		return row, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return store.ObToken{}, err
	}
	row, err = s.Queries.GetToken(ctx, parsed.String())
	if errors.Is(err, pgx.ErrNoRows) {
		return store.ObToken{}, ErrNotFound
	}
	if err != nil {
		return store.ObToken{}, err
	}
	return row, &NotActive{State: StateOf(row, now)}
}

func reasonOf(state apigen.State) string {
	switch state {
	case apigen.StateRedeemed:
		return audit.ReasonUsed
	case apigen.StateExpired:
		return audit.ReasonExpired
	case apigen.StateRevoked:
		return audit.ReasonRevoked
	}
	return ""
}

func fmtDuration(d time.Duration) string {
	if d%time.Hour == 0 {
		return fmt.Sprintf("%dh", d/time.Hour)
	}
	return d.String()
}

func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
