// Package adopt is the PERSON hand-over (qits-4240): a PERSON token's peer is
// enrolled for its sponsor at the redeem, and once the person has registered
// with qits-idp using the register token minted with it, this loop makes the
// new user the peer's owner in qits-network-access.
//
// One loop runs every Interval (60 s). A pass works only while it holds the
// session advisory lock LockKey, so of several replicas one works at a time
// and the others skip the pass. A pass reads the redeemed PERSON rows not
// adopted, not revoked and redeemed within Window (30 days), and for each:
//
//  1. qits-idp GET /idp/api/register-tokens/{register_token_id}; no
//     createdUserId yet: skip the row, the next pass asks again.
//  2. qits-network-access POST /network-access/api/enrollments/{peer_id}/owner
//     {ownerUserId: createdUserId}.
//  3. 200: adopted_user_id and adopted_at are set and ADOPT OK audited.
//
// A row that can never be handed over is closed, adopted_at set with no
// adopted_user_id, and audited ADOPT FAILED once: peer-gone (409
// not-enrolled: the peer was revoked), name-taken (409 taken: the new user
// already holds an active peer of that name; a person must rename one, and
// the peer stays the sponsor's) or register-token-gone (qits-idp's 404).
// Anything else (a peer out of reach, a 5xx) is a WARN log line and the row
// is tried again on the next pass, with no audit row.
package adopt

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"qits.wohlben.eu/qits-onboarding-goservice/internal/apigen"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/audit"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/clients"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/store"
)

// LockKey is the pg_try_advisory_lock key a pass holds: "qitsadop" read as
// a big-endian int64. No other lock of this database uses it.
const LockKey int64 = 0x7169747361646f70

// Defaults.
const (
	DefaultInterval = 60 * time.Second
	DefaultWindow   = 30 * 24 * time.Hour
	// DefaultActor is the audit's actor when the service has no client id.
	DefaultActor = "adopt"
	// batch bounds the rows of one pass.
	batch = 100
	// callTimeout bounds one row's calls.
	callTimeout = 30 * time.Second
)

// RegisterTokens reads qits-idp's register tokens (*clients.Idp).
type RegisterTokens interface {
	RegisterToken(ctx context.Context, id string) (*clients.RegisterTokenState, error)
}

// Owners hands peers over in qits-network-access (*clients.NetworkAccess).
type Owners interface {
	HandOver(ctx context.Context, peerID, owner string) error
}

// Locker hands out a connection to hold the session advisory lock on
// (*db.Pool is one).
type Locker interface {
	Acquire(ctx context.Context) (*pgxpool.Conn, error)
}

// Recorder writes the audit (*audit.Recorder).
type Recorder interface {
	Record(ctx context.Context, e audit.Entry)
}

// Adopter is the hand-over loop.
type Adopter struct {
	Pool      Locker
	Queries   *store.Queries
	Registers RegisterTokens
	Owners    Owners
	Audit     Recorder
	Log       *slog.Logger
	// Actor is the audit's actor: the service's client id, else DefaultActor.
	Actor string
	// Interval between passes (DefaultInterval when zero); Window is how far
	// back a redeem is still followed (DefaultWindow when zero).
	Interval time.Duration
	Window   time.Duration
	Now      func() time.Time
}

// Run passes now and then every Interval until ctx ends.
func (a *Adopter) Run(ctx context.Context) {
	interval := a.Interval
	if interval <= 0 {
		interval = DefaultInterval
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if _, err := a.Pass(ctx); err != nil && ctx.Err() == nil {
			a.log().WarnContext(ctx, "the PERSON hand-over pass failed; trying again on the next", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Pass is one pass: false, with no call made, when another replica holds the
// lock. An error is a pass that could not start or read its rows; a row that
// fails is logged and left for the next pass.
func (a *Adopter) Pass(ctx context.Context) (bool, error) {
	conn, err := a.Pool.Acquire(ctx)
	if err != nil {
		return false, fmt.Errorf("no connection for the advisory lock: %w", err)
	}
	defer conn.Release()
	var locked bool
	if err := conn.QueryRow(ctx, "SELECT pg_try_advisory_lock($1)", LockKey).Scan(&locked); err != nil {
		return false, fmt.Errorf("the advisory lock could not be tried: %w", err)
	}
	if !locked {
		return false, nil
	}
	defer func() {
		// The lock is the session's: release it before the connection goes
		// back to the pool, or close the connection when that fails.
		uctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if _, err := conn.Exec(uctx, "SELECT pg_advisory_unlock($1)", LockKey); err != nil {
			a.log().WarnContext(ctx, "the advisory lock could not be released; dropping the connection", "error", err)
			_ = conn.Conn().Close(uctx)
		}
	}()

	window := a.Window
	if window <= 0 {
		window = DefaultWindow
	}
	rows, err := a.Queries.ListAdoptable(ctx, store.ListAdoptableParams{Since: a.now().Add(-window), MaxRows: batch})
	if err != nil {
		return true, fmt.Errorf("the PERSON tokens to hand over could not be read: %w", err)
	}
	for _, row := range rows {
		if ctx.Err() != nil {
			return true, nil
		}
		a.adopt(ctx, row)
	}
	return true, nil
}

// adopt follows one row through.
func (a *Adopter) adopt(ctx context.Context, row store.ObToken) {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	log := a.log().With("token_id", row.ID, "peer_id", deref(row.PeerID))
	rt, err := a.Registers.RegisterToken(ctx, *row.RegisterTokenID)
	switch {
	case errors.Is(err, clients.ErrNoSuchRegisterToken):
		a.close(ctx, row, audit.ReasonRegisterTokenGone, err.Error())
		return
	case err != nil:
		log.WarnContext(ctx, "the register token of a PERSON token could not be read; trying again on the next pass", "error", err)
		return
	case rt.CreatedUserID == nil:
		return // nobody has registered with it yet
	}
	user := *rt.CreatedUserID
	err = a.Owners.HandOver(ctx, *row.PeerID, user)
	switch {
	case err == nil:
		if _, err := a.Queries.MarkAdopted(ctx, store.MarkAdoptedParams{Now: a.now(), AdoptedUserID: &user, ID: row.ID}); err != nil {
			// The hand-over holds; the next pass hands it over again, which
			// network-access answers the same.
			log.WarnContext(ctx, "the hand-over could not be recorded; trying again on the next pass", "error", err)
			return
		}
		a.Audit.Record(ctx, audit.Entry{Actor: a.actor(), Operation: apigen.AuditEntryOperationAdopt, TokenID: row.ID, Kind: apigen.KindPerson,
			Outcome: apigen.AuditEntryOutcomeOk, PeerID: *row.PeerID, Detail: "owner " + user})
	case errors.Is(err, clients.ErrNotEnrolled):
		a.close(ctx, row, audit.ReasonPeerGone, err.Error())
	case errors.Is(err, clients.ErrTaken):
		log.WarnContext(ctx, "the new user already holds an active peer of this name: a person must rename one; the peer stays the sponsor's",
			"user_id", user, "peer_name", deref(row.PeerName), "error", err)
		a.close(ctx, row, audit.ReasonNameTaken, "user "+user+": "+err.Error())
	default:
		log.WarnContext(ctx, "the peer could not be handed over; trying again on the next pass", "user_id", user, "error", err)
	}
}

// close ends a row that can never be handed over: adopted_at with no user,
// and one ADOPT FAILED.
func (a *Adopter) close(ctx context.Context, row store.ObToken, reason, detail string) {
	if _, err := a.Queries.MarkAdopted(ctx, store.MarkAdoptedParams{Now: a.now(), ID: row.ID}); err != nil {
		a.log().WarnContext(ctx, "the failed hand-over could not be recorded; trying again on the next pass",
			"token_id", row.ID, "reason", reason, "error", err)
		return
	}
	a.Audit.Record(ctx, audit.Entry{Actor: a.actor(), Operation: apigen.AuditEntryOperationAdopt, TokenID: row.ID, Kind: apigen.KindPerson,
		Outcome: apigen.AuditEntryOutcomeFailed, Reason: reason, PeerID: deref(row.PeerID), Detail: detail})
}

func (a *Adopter) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

func (a *Adopter) actor() string {
	if a.Actor != "" {
		return a.Actor
	}
	return DefaultActor
}

func (a *Adopter) log() *slog.Logger {
	if a.Log != nil {
		return a.Log
	}
	return slog.Default()
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
