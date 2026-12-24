package adopt_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"qits.wohlben.eu/qits-integrations-golib/ids"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/adopt"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/apigen"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/audit"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/store"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/testkit"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/tokens"
)

func TestMain(m *testing.M) { testkit.Main(m) }

const pubKey = "AAAABgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAc="

var admin = tokens.Caller{Subject: "admin-user", Roles: []string{"qits:admin"}, Admin: true}

// person mints a PERSON token as the admin and redeems it on the public
// side: the token row, as the redeem left it.
func person(t *testing.T, env *testkit.Env) store.ObToken {
	t.Helper()
	ctx := context.Background()
	m, err := env.Tokens.Mint(ctx, admin, tokens.MintRequest{Kind: apigen.KindPerson, Label: "a new colleague"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.Tokens.Redeem(ctx, apigen.RedeemRequest{Token: m.Secret, PublicKey: pubKey, Name: "laptop"}); err != nil {
		t.Fatalf("redeem: %v", err)
	}
	return row(t, env, m.Token.ID)
}

// seed is a redeemed PERSON row, redeemedAt ago, with a register token the
// fake qits-idp knows.
func seed(t *testing.T, env *testkit.Env, ago time.Duration) store.ObToken {
	t.Helper()
	now := time.Now().UTC()
	owner := "admin-user"
	r := env.Seed(t, store.InsertTokenParams{ID: ids.New().String(), Kind: apigen.KindPerson.String(), TokenHash: []byte(ids.New().String()),
		Label: "seeded", OwnerUserID: &owner, MintedBy: owner, MintedAt: now.Add(-ago - time.Hour), ExpiresAt: now.Add(-ago + time.Hour)})
	register := ids.New().String()
	env.Idp.AddRegisterToken(register)
	env.Exec(t, `UPDATE ob_token SET redeemed_at = $1, peer_id = $2, peer_name = 'laptop', register_token_id = $3 WHERE id = $4`,
		now.Add(-ago), ids.New().String(), register, r.ID)
	return row(t, env, r.ID)
}

func row(t *testing.T, env *testkit.Env, id string) store.ObToken {
	t.Helper()
	r, err := env.Queries.GetToken(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func pass(t *testing.T, a *adopt.Adopter) {
	t.Helper()
	worked, err := a.Pass(context.Background())
	if err != nil || !worked {
		t.Fatalf("pass: worked %v, %v", worked, err)
	}
}

func adoptions(t *testing.T, env *testkit.Env) []store.ObAudit {
	t.Helper()
	rows, err := env.Queries.ListAudit(context.Background(), store.ListAuditParams{MaxRows: 1000})
	if err != nil {
		t.Fatal(err)
	}
	var out []store.ObAudit
	for _, r := range rows {
		if r.Operation == apigen.AuditEntryOperationAdopt.String() {
			out = append(out, r)
		}
	}
	return out
}

func handOvers(env *testkit.Env) []testkit.NACall {
	var out []testkit.NACall
	for _, c := range env.NetworkAccess.Calls() {
		if c.Op == "owner" {
			out = append(out, c)
		}
	}
	return out
}

func str(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func TestARegisteredPersonGetsThePeer(t *testing.T) {
	env := testkit.Start(t)
	a := env.Adopter()
	tok := person(t, env)
	if tok.RegisterTokenID == nil || tok.PeerID == nil {
		t.Fatalf("the redeem left %+v", tok)
	}

	// Not registered yet: asked, and left for the next pass.
	pass(t, a)
	if len(handOvers(env)) != 0 || row(t, env, tok.ID).AdoptedAt != nil || len(adoptions(t, env)) != 0 {
		t.Fatalf("a PERSON who has not registered yet was handed the peer")
	}

	env.Idp.Register(*tok.RegisterTokenID, "new-user")
	pass(t, a)
	h := handOvers(env)
	if len(h) != 1 || h[0].Path != "/network-access/api/enrollments/"+*tok.PeerID+"/owner" ||
		h[0].Body["ownerUserId"] != "new-user" || h[0].Authorization != "Bearer "+testkit.ServiceBearer {
		t.Fatalf("hand-overs %+v", h)
	}
	if reads := env.Idp.RegisterTokenReads(); len(reads) != 2 || reads[1] != "Bearer "+testkit.ServiceBearer {
		t.Errorf("register token reads %v", reads)
	}
	r := row(t, env, tok.ID)
	if str(r.AdoptedUserID) != "new-user" || r.AdoptedAt == nil {
		t.Errorf("the row %+v", r)
	}
	if got := adoptions(t, env); len(got) != 1 || got[0].Outcome != apigen.AuditEntryOutcomeOk.String() || got[0].Actor != testkit.AdoptActor ||
		str(got[0].TokenID) != tok.ID || str(got[0].PeerID) != *tok.PeerID || str(got[0].Kind) != apigen.KindPerson.String() {
		t.Errorf("the audit %+v", got)
	}

	// Done: the next pass asks nobody.
	pass(t, a)
	if len(env.Idp.RegisterTokenReads()) != 2 || len(handOvers(env)) != 1 {
		t.Errorf("an adopted row was worked again")
	}
}

func TestNobodyRegisteredIsAskedAgainEveryPass(t *testing.T) {
	env := testkit.Start(t)
	a := env.Adopter()
	tok := seed(t, env, time.Hour)
	for range 3 {
		pass(t, a)
	}
	if len(env.Idp.RegisterTokenReads()) != 3 || len(handOvers(env)) != 0 {
		t.Errorf("reads %d, hand-overs %d", len(env.Idp.RegisterTokenReads()), len(handOvers(env)))
	}
	if r := row(t, env, tok.ID); r.AdoptedAt != nil || len(adoptions(t, env)) != 0 {
		t.Errorf("an unregistered row was closed: %+v", r)
	}
}

// closed asserts the row is closed with one ADOPT FAILED for reason, and
// that the next pass leaves it alone.
func closed(t *testing.T, env *testkit.Env, a *adopt.Adopter, tok store.ObToken, reason string) {
	t.Helper()
	r := row(t, env, tok.ID)
	if r.AdoptedAt == nil || r.AdoptedUserID != nil {
		t.Errorf("the row %+v", r)
	}
	got := adoptions(t, env)
	if len(got) != 1 || got[0].Outcome != apigen.AuditEntryOutcomeFailed.String() || str(got[0].Reason) != reason || str(got[0].TokenID) != tok.ID {
		t.Fatalf("the audit %+v", got)
	}
	reads, calls := len(env.Idp.RegisterTokenReads()), len(handOvers(env))
	pass(t, a)
	if len(env.Idp.RegisterTokenReads()) != reads || len(handOvers(env)) != calls || len(adoptions(t, env)) != 1 {
		t.Errorf("a closed row was worked again")
	}
}

func TestAPeerThatIsGoneIsAuditedOnceAndLeft(t *testing.T) {
	env := testkit.Start(t)
	a := env.Adopter()
	tok := seed(t, env, time.Hour)
	env.Idp.Register(*tok.RegisterTokenID, "new-user")
	env.NetworkAccess.OwnerMode(testkit.NANotEnrolled)
	pass(t, a)
	if len(handOvers(env)) != 1 {
		t.Fatalf("hand-overs %+v", handOvers(env))
	}
	closed(t, env, a, tok, audit.ReasonPeerGone)
}

func TestANameTheNewUserHoldsIsAuditedOnceAndLeftForAPerson(t *testing.T) {
	env := testkit.Start(t)
	a := env.Adopter()
	tok := seed(t, env, time.Hour)
	env.Idp.Register(*tok.RegisterTokenID, "new-user")
	env.NetworkAccess.OwnerMode(testkit.NATaken)
	pass(t, a)
	closed(t, env, a, tok, audit.ReasonNameTaken)
	if logs := env.Logs(); !strings.Contains(logs, "must rename") || !strings.Contains(logs, `"level":"WARN"`) {
		t.Errorf("no WARN asking a person to rename: %s", logs)
	}
}

func TestARegisterTokenQitsIdpForgotClosesTheRow(t *testing.T) {
	env := testkit.Start(t)
	a := env.Adopter()
	tok := seed(t, env, time.Hour)
	env.Exec(t, `UPDATE ob_token SET register_token_id = $1 WHERE id = $2`, ids.New().String(), tok.ID)
	pass(t, a)
	if len(handOvers(env)) != 0 {
		t.Errorf("hand-overs %+v", handOvers(env))
	}
	closed(t, env, a, tok, audit.ReasonRegisterTokenGone)
}

func TestATransientFailureIsTriedAgainWithNoAudit(t *testing.T) {
	env := testkit.Start(t)
	a := env.Adopter()
	tok := seed(t, env, time.Hour)
	env.Idp.Register(*tok.RegisterTokenID, "new-user")

	env.Idp.RegisterTokenReadsDown(true)
	pass(t, a)
	env.Idp.RegisterTokenReadsDown(false)
	env.NetworkAccess.OwnerMode(testkit.NADown)
	pass(t, a)
	if r := row(t, env, tok.ID); r.AdoptedAt != nil || len(adoptions(t, env)) != 0 {
		t.Fatalf("a transient failure closed the row or wrote the audit: %+v %+v", r, adoptions(t, env))
	}
	if n := strings.Count(env.Logs(), "trying again on the next pass"); n != 2 {
		t.Errorf("%d WARN lines for two failed passes: %s", n, env.Logs())
	}

	env.NetworkAccess.OwnerMode(testkit.NAOK)
	pass(t, a)
	if r := row(t, env, tok.ID); str(r.AdoptedUserID) != "new-user" {
		t.Errorf("the retry did not hand over: %+v", r)
	}
	if got := adoptions(t, env); len(got) != 1 || got[0].Outcome != apigen.AuditEntryOutcomeOk.String() {
		t.Errorf("the audit %+v", got)
	}
}

func TestOneReplicaWorksAtATime(t *testing.T) {
	env := testkit.Start(t)
	ctx := context.Background()
	tok := seed(t, env, time.Hour)
	env.Idp.Register(*tok.RegisterTokenID, "new-user")

	// Another replica's pass holds the lock: this one skips, asking nobody.
	conn, err := env.Pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, "SELECT pg_advisory_lock($1)", adopt.LockKey); err != nil {
		t.Fatal(err)
	}
	if worked, err := env.Adopter().Pass(ctx); worked || err != nil {
		t.Fatalf("a pass beside the held lock: worked %v, %v", worked, err)
	}
	if len(env.Idp.RegisterTokenReads()) != 0 {
		t.Fatalf("a skipped pass asked qits-idp")
	}
	if _, err := conn.Exec(ctx, "SELECT pg_advisory_unlock($1)", adopt.LockKey); err != nil {
		t.Fatal(err)
	}
	conn.Release()

	// Two loops at once: while the first is in its hand-over, the second skips.
	release := env.NetworkAccess.HoldOwners()
	defer release()
	first, second := env.Adopter(), env.Adopter()
	done := make(chan bool)
	go func() {
		worked, _ := first.Pass(ctx)
		done <- worked
	}()
	deadline := time.Now().Add(10 * time.Second)
	for len(handOvers(env)) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the first pass never reached the hand-over")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if worked, err := second.Pass(ctx); worked || err != nil {
		t.Errorf("the second loop worked beside the first: %v, %v", worked, err)
	}
	release()
	if !<-done {
		t.Error("the first loop did not work")
	}
	if len(handOvers(env)) != 1 || len(adoptions(t, env)) != 1 {
		t.Errorf("hand-overs %d, adoptions %d", len(handOvers(env)), len(adoptions(t, env)))
	}

	// The lock is released after the pass: the next one works.
	if worked, err := second.Pass(ctx); !worked || err != nil {
		t.Errorf("a pass after the lock was released: %v, %v", worked, err)
	}
}

func TestOnlyTheLastThirtyDaysAreFollowed(t *testing.T) {
	env := testkit.Start(t)
	a := env.Adopter()
	recent := seed(t, env, 29*24*time.Hour)
	old := seed(t, env, 31*24*time.Hour)
	revoked := seed(t, env, time.Hour)
	env.Exec(t, `UPDATE ob_token SET revoked_at = now(), revoked_by = 'admin-user' WHERE id = $1`, revoked.ID)
	for _, r := range []store.ObToken{recent, old, revoked} {
		env.Idp.Register(*r.RegisterTokenID, "user-of-"+r.ID)
	}
	pass(t, a)
	h := handOvers(env)
	if len(h) != 1 || h[0].Body["ownerUserId"] != "user-of-"+recent.ID {
		t.Fatalf("hand-overs %+v", h)
	}
	if len(env.Idp.RegisterTokenReads()) != 1 {
		t.Errorf("reads %v: an old or revoked row was asked about", env.Idp.RegisterTokenReads())
	}
	if row(t, env, old.ID).AdoptedAt != nil || row(t, env, revoked.ID).AdoptedAt != nil {
		t.Errorf("an old or revoked row was closed")
	}
}

func TestTheLoopRunsUntilItsContextEnds(t *testing.T) {
	env := testkit.Start(t)
	tok := seed(t, env, time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() { defer close(stopped); env.Adopter().Run(ctx) }()

	env.Idp.Register(*tok.RegisterTokenID, "new-user")
	deadline := time.Now().Add(10 * time.Second)
	for row(t, env, tok.ID).AdoptedAt == nil {
		if time.Now().After(deadline) {
			t.Fatal("the loop never handed the peer over")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("the loop did not stop with its context")
	}
}
