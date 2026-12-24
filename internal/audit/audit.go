// Package audit is qits-onboarding's whole record: one ob_audit row and one
// log line for every mint, revoke, redeem and adoption. A token string never
// reaches either; a token the service does not know is named by its hint.
package audit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"time"

	"qits.wohlben.eu/qits-integrations-golib/ids"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/apigen"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/store"
)

// Reasons.
const (
	ReasonUnknown    = "unknown"
	ReasonUsed       = "used"
	ReasonExpired    = "expired"
	ReasonRevoked    = "revoked"
	ReasonBadRequest = "bad-request"
	ReasonNameTaken  = "name-taken"
	ReasonNoEdge     = "no-edge"
	ReasonUpstream   = "upstream"
	// An ADOPT that can never succeed (internal/adopt): the peer is no
	// longer an active enrolled device, or qits-idp knows no such register
	// token. ReasonNameTaken there is the new user holding the peer's name.
	ReasonPeerGone          = "peer-gone"
	ReasonRegisterTokenGone = "register-token-gone"
)

// Entry is one audited call.
type Entry struct {
	Actor     string
	Roles     []string
	Operation apigen.AuditEntryOperation
	TokenID   string      // "" when the token is unknown
	TokenHint string      // first 12 hex of sha256(token)
	Kind      apigen.Kind // zero when the call names none
	Outcome   apigen.AuditEntryOutcome
	Reason    string
	PeerID    string
	Detail    string
}

// Hint is the first 12 hex characters of sha256(token): a token named in the
// record without being in it.
func Hint(token string) string {
	sum := sha256.Sum256([]byte(token))
	return HintOfHash(sum[:])
}

// HintOfHash is Hint of a stored sha256.
func HintOfHash(hash []byte) string {
	h := hex.EncodeToString(hash)
	if len(h) > 12 {
		h = h[:12]
	}
	return h
}

// Recorder writes the record.
type Recorder struct {
	Queries *store.Queries
	Log     *slog.Logger
	Now     func() time.Time
}

// Record writes e as a row and a log line. A row that cannot be written is a
// WARN and changes nothing for the caller.
func (r *Recorder) Record(ctx context.Context, e Entry) {
	log := r.Log
	if log == nil {
		log = slog.Default()
	}
	now := time.Now
	if r.Now != nil {
		now = r.Now
	}
	roles := e.Roles
	if roles == nil {
		roles = []string{}
	}
	attrs := []any{"operation", e.Operation.String(), "outcome", e.Outcome.String(), "actor", e.Actor,
		"token_id", e.TokenID, "kind", e.Kind.String()}
	if e.Reason != "" {
		attrs = append(attrs, "reason", e.Reason)
	}
	if e.TokenHint != "" {
		attrs = append(attrs, "token_hint", e.TokenHint)
	}
	if e.Detail != "" {
		attrs = append(attrs, "detail", e.Detail)
	}
	if e.Outcome == apigen.AuditEntryOutcomeOk {
		log.InfoContext(ctx, "onboarding "+e.Operation.String(), attrs...)
	} else {
		log.WarnContext(ctx, "onboarding "+e.Operation.String()+" "+e.Outcome.String(), attrs...)
	}
	if r.Queries == nil {
		return
	}
	err := r.Queries.InsertAudit(ctx, store.InsertAuditParams{
		ID:        ids.New().String(),
		At:        now().UTC(),
		Actor:     e.Actor,
		Roles:     roles,
		Operation: e.Operation.String(),
		TokenID:   opt(e.TokenID),
		TokenHint: opt(e.TokenHint),
		Kind:      opt(e.Kind.String()),
		Outcome:   e.Outcome.String(),
		Reason:    opt(e.Reason),
		PeerID:    opt(e.PeerID),
		Detail:    opt(e.Detail),
	})
	if err != nil {
		log.WarnContext(ctx, "the audit row could not be written", append(attrs, "error", err)...)
	}
}

// List reads the record, newest first, of one token when tokenID is set.
func (r *Recorder) List(ctx context.Context, tokenID string, limit int) ([]store.ObAudit, error) {
	return r.Queries.ListAudit(ctx, store.ListAuditParams{TokenID: opt(tokenID), MaxRows: int32(limit)})
}

func opt(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
