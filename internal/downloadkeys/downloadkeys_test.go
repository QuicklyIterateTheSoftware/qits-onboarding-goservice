package downloadkeys_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"qits.wohlben.eu/qits-integrations-golib/ids"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/downloadkeys"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/store"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/testkit"
)

func TestMain(m *testing.M) { testkit.Main(m) }

// Two tasks that start at once on an empty database sign with the same key:
// one stores its fresh key, every other reads that one. A restart reads it
// again, whatever its own random bytes.
func TestTheSigningKeyIsMadeOnceAndReadByEveryone(t *testing.T) {
	pool := testkit.OpenDB(t)
	ctx := context.Background()
	const tasks = 8
	keys := make([]ed25519.PublicKey, tasks)
	errs := make([]error, tasks)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for n := range tasks {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			k, err := downloadkeys.Load(ctx, pool, rand.Reader, time.Now())
			errs[n] = err
			if err == nil {
				keys[n] = k.Public()
			}
		}()
	}
	close(start)
	wg.Wait()
	for n := range tasks {
		if errs[n] != nil {
			t.Fatalf("task %d: %v", n, errs[n])
		}
		if !keys[n].Equal(keys[0]) {
			t.Errorf("task %d signs with another key than task 0", n)
		}
	}
	var rows int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM ob_signing_key").Scan(&rows); err != nil || rows != 1 {
		t.Fatalf("%d stored keys (%v), want 1", rows, err)
	}
	again, err := downloadkeys.Load(ctx, pool, bytes.NewReader(bytes.Repeat([]byte{9}, 32)), time.Now())
	if err != nil || !again.Public().Equal(keys[0]) {
		t.Errorf("a restart signs with another key (%v)", err)
	}
}

// keyed seeds a token carrying the key id id, expiring at expiry.
func keyed(t *testing.T, q *store.Queries, id string, expiry time.Time) string {
	t.Helper()
	tokenID := ids.New().String()
	if _, err := q.InsertToken(context.Background(), store.InsertTokenParams{ID: tokenID, Kind: "DEVICE", TokenHash: []byte(tokenID),
		Label: id, MintedBy: "x", MintedAt: expiry.Add(-48 * time.Hour), ExpiresAt: expiry, KeyID: &id}); err != nil {
		t.Fatal(err)
	}
	return tokenID
}

// keyID is a key id as text: 22 base64url characters of 16 bytes.
func keyID(b byte) string { return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{b}, 16)) }

func TestTheBacklogIsEveryRevokedAndLongRedeemedKeyStillAhead(t *testing.T) {
	pool := testkit.OpenDB(t)
	q := store.New(pool)
	ctx := context.Background()
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	ahead, ahead2 := now.Add(10*time.Hour), now.Add(20*time.Hour)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}

	revoked := keyed(t, q, keyID(1), ahead)
	exec("UPDATE ob_token SET revoked_at = $1 WHERE id = $2", now.Add(-time.Minute), revoked)
	longRedeemed := keyed(t, q, keyID(2), ahead2)
	exec("UPDATE ob_token SET redeemed_at = $1 WHERE id = $2", now.Add(-20*time.Minute), longRedeemed)
	justRedeemed := keyed(t, q, keyID(3), ahead)
	exec("UPDATE ob_token SET redeemed_at = $1 WHERE id = $2", now.Add(-5*time.Minute), justRedeemed)
	keyed(t, q, keyID(4), ahead) // active
	expired := keyed(t, q, keyID(5), now.Add(-time.Second))
	exec("UPDATE ob_token SET revoked_at = $1 WHERE id = $2", now.Add(-time.Hour), expired)
	exactly := keyed(t, q, keyID(6), ahead)
	exec("UPDATE ob_token SET redeemed_at = $1 WHERE id = $2", now.Add(-downloadkeys.Grace), exactly)
	// An old-shape token has no key to end.
	exec(`INSERT INTO ob_token (id, kind, token_hash, label, minted_by, minted_at, expires_at, revoked_at)
	      VALUES ($1, 'DEVICE', 'old', 'old', 'x', $2, $3, $2)`, ids.New().String(), now.Add(-time.Hour), ahead)

	got, err := downloadkeys.Ended(ctx, q, now)
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, e := range got {
		lines = append(lines, fmt.Sprintf("%s until %s", e.ID, e.Until.UTC().Format(time.RFC3339)))
	}
	sort.Strings(lines)
	want := []string{
		keyID(1) + " until " + ahead.Format(time.RFC3339),
		keyID(2) + " until " + ahead2.Format(time.RFC3339),
		keyID(6) + " until " + ahead.Format(time.RFC3339),
	}
	sort.Strings(want)
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Errorf("the backlog:\n%s\nwant (revoked; redeemed 20 min and exactly 15 min ago; not the one redeemed 5 min ago, the active, the expired, the old):\n%s",
			strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
}

// clock is a clock the test moves.
type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time            { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *clock) Move(d time.Duration)      { c.mu.Lock(); c.now = c.now.Add(d); c.mu.Unlock() }
func (c *clock) Set(t time.Time)           { c.mu.Lock(); c.now = t; c.mu.Unlock() }
func (e *ends) End(id string, _ time.Time) { e.mu.Lock(); e.ids = append(e.ids, id); e.mu.Unlock() }

type ends struct {
	mu  sync.Mutex
	ids []string
}

func (e *ends) take() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := e.ids
	e.ids = nil
	return out
}

// A redeemed token's key ends 15 minutes after the redeem, on the first tick
// past it, once; a key redeemed before the ender started is the backlog's.
func TestTheEnderEndsARedeemedKeyFifteenMinutesLater(t *testing.T) {
	pool := testkit.OpenDB(t)
	q := store.New(pool)
	ctx := context.Background()
	t0 := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	c := &clock{now: t0}
	e := &ends{}
	ender := &downloadkeys.Ender{Queries: q, End: e.End, Now: c.Now}
	ender.Start()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	before := keyed(t, q, keyID(1), t0.Add(24*time.Hour))
	exec("UPDATE ob_token SET redeemed_at = $1 WHERE id = $2", t0.Add(-20*time.Minute), before)
	redeemed := keyed(t, q, keyID(2), t0.Add(24*time.Hour))
	exec("UPDATE ob_token SET redeemed_at = $1 WHERE id = $2", t0.Add(time.Minute), redeemed)
	shortLived := keyed(t, q, keyID(3), t0.Add(10*time.Minute))
	exec("UPDATE ob_token SET redeemed_at = $1 WHERE id = $2", t0.Add(time.Minute), shortLived)

	tick := func(to time.Duration) []string {
		t.Helper()
		c.Set(t0.Add(to))
		if err := ender.Tick(ctx); err != nil {
			t.Fatal(err)
		}
		return e.take()
	}
	if got := tick(30 * time.Second); len(got) != 0 {
		t.Errorf("ended at once: %v", got)
	}
	if got := tick(15*time.Minute + 30*time.Second); len(got) != 0 {
		t.Errorf("ended before 15 minutes had passed: %v", got)
	}
	// 15 min after the redeem: only that key; the one that expired meanwhile
	// needs no end, the one redeemed before the start is in the backlog.
	if got := tick(16*time.Minute + 30*time.Second); len(got) != 1 || got[0] != keyID(2) {
		t.Errorf("at 15 min after the redeem the ender ended %v, want [%s]", got, keyID(2))
	}
	if got := tick(17 * time.Minute); len(got) != 0 {
		t.Errorf("ended again: %v", got)
	}
	// The backlog of a session opened now has it, and the one before the start.
	backlog, err := downloadkeys.Ended(ctx, q, c.Now())
	if err != nil {
		t.Fatal(err)
	}
	var in []string
	for _, b := range backlog {
		in = append(in, b.ID)
	}
	sort.Strings(in)
	if strings.Join(in, ",") != keyID(1)+","+keyID(2) {
		t.Errorf("the backlog after the ticks: %v", in)
	}
}

// A tick that fails keeps its window: the next one ends what it missed.
func TestAFailedTickIsMadeUpByTheNext(t *testing.T) {
	pool := testkit.OpenDB(t)
	q := store.New(pool)
	ctx := context.Background()
	t0 := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	c := &clock{now: t0}
	e := &ends{}
	ender := &downloadkeys.Ender{Queries: q, End: e.End, Now: c.Now}
	ender.Start()
	id := keyed(t, q, keyID(7), t0.Add(24*time.Hour))
	if _, err := pool.Exec(ctx, "UPDATE ob_token SET redeemed_at = $1 WHERE id = $2", t0.Add(time.Second), id); err != nil {
		t.Fatal(err)
	}
	c.Set(t0.Add(16 * time.Minute))
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := ender.Tick(cancelled); err == nil {
		t.Fatal("a tick on a cancelled context succeeded")
	}
	c.Set(t0.Add(17 * time.Minute))
	if err := ender.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	if got := e.take(); len(got) != 1 || got[0] != keyID(7) {
		t.Errorf("the tick after a failed one ended %v", got)
	}
}

// encodings are the ways a key's bytes could be written down.
func encodings(b []byte) []string {
	return []string{hex.EncodeToString(b), strings.ToUpper(hex.EncodeToString(b)),
		base64.StdEncoding.EncodeToString(b), base64.RawStdEncoding.EncodeToString(b),
		base64.URLEncoding.EncodeToString(b), base64.RawURLEncoding.EncodeToString(b)}
}

// secretsOf are the test database's private key material in every encoding.
func secretsOf(seed []byte) []string {
	return append(encodings(seed), encodings(ed25519.NewKeyFromSeed(seed))...)
}

// The key prints as a placeholder, in fmt, JSON and slog.
func TestTheKeyNeverPrintsItself(t *testing.T) {
	k, err := downloadkeys.NewKey(testkit.SigningSeed)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{"key": k})
	var logs bytes.Buffer
	slog.New(slog.NewJSONHandler(&logs, nil)).Info("x", "key", k)
	slog.New(slog.NewTextHandler(&logs, nil)).Info("x", "key", k)
	out := fmt.Sprintf("%v %+v %#v %s", k, k, k, k) + string(raw) + logs.String() + fmt.Sprintf("%v %+v", *k, *k)
	for _, s := range secretsOf(testkit.SigningSeed) {
		if strings.Contains(out, s) {
			t.Fatalf("the key printed itself")
		}
	}
}

// The signing key of the test database, whose tokens the golden masters and
// pacts record, is in none of them.
func TestTheSigningKeyIsInNoGoldenMasterNorPact(t *testing.T) {
	secrets := secretsOf(testkit.SigningSeed)
	files := 0
	for _, dir := range []string{"../../golden-masters", "../../pacts"} {
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			files++
			for _, s := range secrets {
				if bytes.Contains(raw, []byte(s)) {
					t.Errorf("%s holds the test database's signing key", path)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if files == 0 {
		t.Fatal("no golden master and no pact read")
	}
}
