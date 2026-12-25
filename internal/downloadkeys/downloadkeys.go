// Package downloadkeys makes qits-onboarding an issuer of download keys
// (qits-5197, qits-integrations-golib downloadkey and publicclaim
// Options.Issuer): the key a request to the public host carries on a path that
// is not declared `access: open`, which the entry checks before any service is
// asked. Every token minted carries one: qits_onb_<k>_<key>~<secret>.
//
//   - Load: the service's one Ed25519 signing key, generated once and stored in
//     ob_signing_key, so it survives a restart and a rollback. Two tasks that
//     start at once both insert-if-absent in one transaction and read back the
//     stored one, so they sign with the same key.
//   - Ended: the backlog the entry gets on every session before the public key:
//     the key of every revoked token, and of every token redeemed at least
//     Grace ago, whose expiry is still ahead.
//   - Ender: ends the key of a redeemed token Grace after the redeem (desk
//     ruling 2026-12-25: the script and `qits onboarding` download after the
//     redeem, and retry a half-finished join). A revoke ends its key at once
//     (tokens.Service.EndKey).
//
// The private key never goes into a log line, an answer, a golden master or a
// pact: Key prints as a placeholder and holds it unexported.
package downloadkeys

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"

	"qits.wohlben.eu/qits-integrations-golib/downloadkey"
	"qits.wohlben.eu/qits-integrations-golib/publicclaim"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/store"
)

// Grace is how long a redeemed token's key keeps working after the redeem.
const Grace = 15 * time.Minute

// TickInterval is how often the Ender looks for redeems that passed Grace.
const TickInterval = 30 * time.Second

// Key is the service's signing key. It prints as a placeholder, in fmt and in
// slog, so it cannot reach a log line by accident.
type Key struct{ priv ed25519.PrivateKey }

// NewKey is the key of seed (ed25519.SeedSize bytes).
func NewKey(seed []byte) (*Key, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("a signing key seed is %d bytes, not %d", len(seed), ed25519.SeedSize)
	}
	return &Key{priv: ed25519.NewKeyFromSeed(seed)}, nil
}

// Public is the public half, what the entries verify with.
func (k *Key) Public() ed25519.PublicKey { return k.priv.Public().(ed25519.PublicKey) }

// Issue signs a download key for id, valid until expiry.
func (k *Key) Issue(id [16]byte, expiry time.Time) string {
	return downloadkey.Issue(k.priv, id, expiry)
}

// String keeps the key out of every %v.
func (k Key) String() string { return "downloadkeys.Key(" + downloadkey.KID(k.Public()) + ")" }

// GoString keeps the key out of every %#v.
func (k Key) GoString() string { return k.String() }

// LogValue keeps the key out of every log line.
func (k Key) LogValue() slog.Value { return slog.StringValue(k.String()) }

// MarshalJSON keeps the key out of every JSON.
func (k Key) MarshalJSON() ([]byte, error) { return []byte(`"` + k.String() + `"`), nil }

// TxBeginner opens a transaction (*db.Pool is one).
type TxBeginner interface {
	Begin(ctx context.Context) (pgx.Tx, error)
}

// Load reads the stored signing key, storing a fresh one from random (crypto/rand
// when nil) first when there is none, in one transaction: of two tasks that
// start at once one inserts, the other's insert does nothing, and both read the
// stored key.
func Load(ctx context.Context, pool TxBeginner, random io.Reader, now time.Time) (*Key, error) {
	if random == nil {
		random = rand.Reader
	}
	seed := make([]byte, ed25519.SeedSize)
	if _, err := io.ReadFull(random, seed); err != nil {
		return nil, fmt.Errorf("no random bytes for the signing key: %w", err)
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("the signing key: %w", err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	q := store.New(tx)
	if err := q.InsertSigningKeyIfAbsent(ctx, store.InsertSigningKeyIfAbsentParams{Seed: seed, CreatedAt: now.UTC()}); err != nil {
		return nil, fmt.Errorf("the signing key could not be stored: %w", err)
	}
	stored, err := q.GetSigningKey(ctx)
	if err != nil {
		return nil, fmt.Errorf("the signing key could not be read: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("the signing key could not be stored: %w", err)
	}
	return NewKey(stored)
}

// Ended is the ended backlog at now: the key of every revoked token, and of
// every token redeemed at least Grace before now, until its expiry, for those
// whose expiry is still ahead.
func Ended(ctx context.Context, q *store.Queries, now time.Time) ([]publicclaim.Ended, error) {
	rows, err := q.ListEndedKeys(ctx, store.ListEndedKeysParams{Now: now.UTC(), RedeemedBefore: now.UTC().Add(-Grace)})
	if err != nil {
		return nil, err
	}
	out := make([]publicclaim.Ended, len(rows))
	for n, r := range rows {
		out[n] = publicclaim.Ended{ID: r.KeyID, Until: r.ExpiresAt}
	}
	return out, nil
}

// Ender ends the key of each redeemed token once Grace has passed since the
// redeem. Each tick ends the keys of the tokens redeemed in (previous tick -
// Grace, now - Grace]; the first tick's window starts Grace before Run started,
// so whatever was redeemed before that is in every session's backlog already.
// A tick that fails keeps its window for the next. Every task runs one: an id
// ended twice is ended once at the entry.
type Ender struct {
	Queries *store.Queries
	// End tells the entries (publicclaim.Issuer.End).
	End func(id string, until time.Time)
	Log *slog.Logger
	// Now is the clock; time.Now when nil.
	Now func() time.Time
	// Interval is TickInterval when zero.
	Interval time.Duration

	since time.Time
}

func (e *Ender) now() time.Time {
	if e.Now != nil {
		return e.Now().UTC()
	}
	return time.Now().UTC()
}

// Start sets the first window's start: the redeems from now on are this
// Ender's. Run calls it when it was not called.
func (e *Ender) Start() { e.since = e.now() }

// Run ticks until ctx ends.
func (e *Ender) Run(ctx context.Context) {
	if e.since.IsZero() {
		e.Start()
	}
	interval := e.Interval
	if interval <= 0 {
		interval = TickInterval
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := e.Tick(ctx); err != nil && ctx.Err() == nil {
				e.log().Warn("the keys of redeemed tokens could not be read; the next tick tries again", "error", err)
			}
		}
	}
}

// Tick ends the keys of the tokens redeemed in (since - Grace, now - Grace].
func (e *Ender) Tick(ctx context.Context) error {
	if e.since.IsZero() {
		e.Start()
	}
	now := e.now()
	if !now.After(e.since) {
		return nil
	}
	if e.Queries == nil || e.End == nil {
		return errors.New("the ender is not wired")
	}
	rows, err := e.Queries.ListKeysRedeemedBetween(ctx, store.ListKeysRedeemedBetweenParams{
		Now: now, After: e.since.Add(-Grace), Upto: now.Add(-Grace)})
	if err != nil {
		return err
	}
	for _, r := range rows {
		e.End(r.KeyID, r.ExpiresAt)
	}
	e.since = now
	return nil
}

func (e *Ender) log() *slog.Logger {
	if e.Log != nil {
		return e.Log
	}
	return slog.Default()
}
