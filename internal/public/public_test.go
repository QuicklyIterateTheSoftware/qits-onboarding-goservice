package public_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"qits.wohlben.eu/qits-onboarding-goservice/internal/apigen"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/store"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/testkit"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/tokens"
)

func TestMain(m *testing.M) { testkit.Main(m) }

const (
	targetID = "0193b6e2-2222-7000-8000-000000000001"
	// pubKey and otherKey are WireGuard public keys (32 bytes, base64).
	pubKey   = "AAAABgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAc="
	otherKey = "AAAABwAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAc="
)

var admin = tokens.Caller{Subject: "admin-user", Roles: []string{"qits:admin"}, Admin: true}

// mint mints a token of kind as the admin and answers the token string and its id.
func mint(t *testing.T, env *testkit.Env, req tokens.MintRequest) (string, string) {
	t.Helper()
	if req.Label == "" {
		req.Label = "a test token"
	}
	m, err := env.Tokens.Mint(context.Background(), admin, req)
	if err != nil {
		t.Fatalf("mint %+v: %v", req, err)
	}
	return m.Secret, m.Token.ID
}

type answer struct {
	status int
	header http.Header
	raw    []byte
}

func (a answer) json(t *testing.T) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(a.raw, &out); err != nil {
		t.Fatalf("not JSON (%d): %s", a.status, a.raw)
	}
	return out
}

func send(t *testing.T, method, url string, body []byte, header map[string]string) answer {
	t.Helper()
	req, err := http.NewRequest(method, url, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range header {
		req.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	return answer{status: res.StatusCode, header: res.Header, raw: raw}
}

func redeem(t *testing.T, env *testkit.Env, body any) answer {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return send(t, http.MethodPost, env.PublicURL+"/onboarding/redeem", raw,
		map[string]string{"Content-Type": "application/json", "Origin": "null"})
}

func row(t *testing.T, env *testkit.Env, id string) store.ObToken {
	t.Helper()
	r, err := env.Queries.GetToken(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func auditOf(t *testing.T, env *testkit.Env) []store.ObAudit {
	t.Helper()
	rows, err := env.Queries.ListAudit(context.Background(), store.ListAuditParams{MaxRows: 1000})
	if err != nil {
		t.Fatal(err)
	}
	var out []store.ObAudit
	for _, r := range rows {
		if r.Operation == "REDEEM" {
			out = append(out, r)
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

func enrollments(env *testkit.Env, op string) []testkit.NACall {
	var out []testkit.NACall
	for _, c := range env.NetworkAccess.Calls() {
		if c.Op == op {
			out = append(out, c)
		}
	}
	return out
}

func noTokenIn(t *testing.T, env *testkit.Env, secrets ...string) {
	t.Helper()
	logs := env.Logs()
	for _, s := range secrets {
		if strings.Contains(logs, s) {
			t.Errorf("the log holds a token")
		}
		for _, a := range auditOf(t, env) {
			if strings.Contains(fmt.Sprintf("%+v", a), s) {
				t.Errorf("an audit row holds a token: %+v", a)
			}
		}
	}
}

func TestADeviceTokenBuysATunnel(t *testing.T) {
	env := testkit.Start(t)
	secret, id := mint(t, env, tokens.MintRequest{Kind: apigen.KindDevice, OwnerUserID: "alice"})

	a := redeem(t, env, map[string]string{"token": secret, "publicKey": pubKey, "name": "pixel-8"})
	if a.status != http.StatusCreated {
		t.Fatalf("redeem: %d %s", a.status, a.raw)
	}
	if got := a.header.Get("Access-Control-Allow-Origin"); got != "*" {
		t.Errorf("Access-Control-Allow-Origin %q", got)
	}
	if got := a.header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control %q", got)
	}
	var out struct {
		Kind     string          `json:"kind"`
		PeerID   string          `json:"peerId"`
		TunnelIP string          `json:"tunnelIp"`
		Edge     json.RawMessage `json:"edge"`
		Next     map[string]string
	}
	if err := json.Unmarshal(a.raw, &out); err != nil {
		t.Fatal(err)
	}
	wantEdge, _ := json.Marshal(testkit.Edge)
	if out.Kind != "DEVICE" || out.PeerID == "" || out.TunnelIP != "100.96.0.10" || string(out.Edge) != string(wantEdge) {
		t.Errorf("answer %s", a.raw)
	}
	if len(out.Next) != 1 || out.Next["idp"] != "https://idp.qits.example.test/idp" {
		t.Errorf("next %v", out.Next)
	}

	calls := enrollments(env, "enroll")
	if len(calls) != 1 {
		t.Fatalf("enrollments %+v", calls)
	}
	c := calls[0]
	if c.Authorization != "Bearer "+testkit.ServiceBearer || c.Body["ownerUserId"] != "alice" || c.Body["name"] != "pixel-8" ||
		c.Body["publicKey"] != pubKey || c.Body["management"] != "MANUAL" {
		t.Errorf("the enrollment %+v", c)
	}

	r := row(t, env, id)
	if r.RedeemedAt == nil || str(r.PeerID) != out.PeerID || str(r.PeerName) != "pixel-8" || r.RegisterTokenID != nil {
		t.Errorf("the row %+v", r)
	}
	rows := auditOf(t, env)
	if len(rows) != 1 || rows[0].Outcome != "OK" || rows[0].Actor != "public" || str(rows[0].TokenID) != id ||
		str(rows[0].PeerID) != out.PeerID || str(rows[0].Kind) != "DEVICE" || str(rows[0].TokenHint) == "" {
		t.Errorf("the audit %+v", rows)
	}

	// A second redeem: one answer, and the audit shows both.
	again := redeem(t, env, map[string]string{"token": secret, "publicKey": otherKey, "name": "pixel-9"})
	if again.status != http.StatusForbidden || strings.TrimSpace(string(again.raw)) != `{"error":"token-refused"}` {
		t.Errorf("second redeem: %d %s", again.status, again.raw)
	}
	rows = auditOf(t, env)
	if len(rows) != 2 || rows[0].Outcome != "REFUSED" || str(rows[0].Reason) != "used" || str(rows[0].TokenID) != id {
		t.Errorf("the audit after the second %+v", rows)
	}
	if len(enrollments(env, "enroll")) != 1 {
		t.Errorf("the second redeem reached network-access")
	}
	noTokenIn(t, env, secret)
}

func TestTheClientDecidesTheManagementOfADevicePeer(t *testing.T) {
	for _, c := range []struct {
		name   string
		kind   apigen.Kind
		client *string
		want   string
	}{
		{"qits-app on a DEVICE token is CLIENT", apigen.KindDevice, ptr("qits-app"), "CLIENT"},
		{"qits-cli on a DEVICE token is CLIENT", apigen.KindDevice, ptr("qits-cli"), "CLIENT"},
		{"no client is MANUAL", apigen.KindDevice, nil, "MANUAL"},
		{"an unknown client is MANUAL", apigen.KindDevice, ptr("curl"), "MANUAL"},
		{"qits-app on a PERSON token is ignored", apigen.KindPerson, ptr("qits-app"), "MANUAL"},
		{"qits-app on a WORKSTATION token is ignored", apigen.KindWorkstation, ptr("qits-app"), "MANUAL"},
		{"qits-cli on a WORKSTATION token is CLIENT", apigen.KindWorkstation, ptr("qits-cli"), "CLIENT"},
		{"no client on a WORKSTATION token is MANUAL", apigen.KindWorkstation, nil, "MANUAL"},
	} {
		t.Run(c.name, func(t *testing.T) {
			env := testkit.Start(t)
			req := tokens.MintRequest{Kind: c.kind, OwnerUserID: "alice"}
			if c.kind == apigen.KindPerson {
				req.OwnerUserID = ""
			}
			secret, _ := mint(t, env, req)
			body := map[string]string{"token": secret, "publicKey": pubKey, "name": "pixel-8"}
			if c.client != nil {
				body["client"] = *c.client
			}
			if a := redeem(t, env, body); a.status != http.StatusCreated {
				t.Fatalf("redeem: %d %s", a.status, a.raw)
			}
			calls := enrollments(env, "enroll")
			if len(calls) != 1 || calls[0].Body["management"] != c.want {
				t.Fatalf("the enrollment %+v, want management %s", calls, c.want)
			}
			rows := auditOf(t, env)
			wantDetail := ""
			if c.want == "CLIENT" {
				wantDetail = "client=" + *c.client
			}
			if len(rows) != 1 || rows[0].Outcome != "OK" || str(rows[0].Detail) != wantDetail {
				t.Errorf("the audit %+v", rows)
			}
		})
	}
}

func ptr(s string) *string { return &s }

func TestAPersonTokenGetsARegisterToken(t *testing.T) {
	env := testkit.Start(t)
	secret, id := mint(t, env, tokens.MintRequest{Kind: apigen.KindPerson})

	a := redeem(t, env, map[string]string{"token": secret, "publicKey": pubKey, "name": "laptop"})
	if a.status != http.StatusCreated {
		t.Fatalf("redeem: %d %s", a.status, a.raw)
	}
	out := a.json(t)
	next, _ := out["next"].(map[string]any)
	if out["kind"] != "PERSON" || next["registerToken"] != testkit.RegisterToken ||
		next["register"] != "https://idp.qits.example.test/idp/register?token="+testkit.RegisterToken {
		t.Errorf("answer %s", a.raw)
	}
	if c := enrollments(env, "enroll"); len(c) != 1 || c[0].Body["ownerUserId"] != "admin-user" {
		t.Errorf("a PERSON peer is the sponsor's until the hand-over: %+v", c)
	}
	if m := env.Idp.RegisterTokenMints(); len(m) != 1 || m[0] != "Bearer "+testkit.ServiceBearer {
		t.Errorf("register token mints %v", m)
	}
	if r := row(t, env, id); r.RegisterTokenID == nil || r.RedeemedAt == nil {
		t.Errorf("the row %+v", r)
	}
	noTokenIn(t, env, secret, testkit.RegisterToken)
}

func TestATargetTokenJoinsItsNode(t *testing.T) {
	env := testkit.Start(t)
	env.System.Add(targetID, "lab")
	secret, id := mint(t, env, tokens.MintRequest{Kind: apigen.KindTarget, TargetID: targetID})

	a := redeem(t, env, map[string]string{"token": secret, "publicKey": pubKey})
	if a.status != http.StatusCreated {
		t.Fatalf("redeem: %d %s", a.status, a.raw)
	}
	out := a.json(t)
	if next, _ := out["next"].(map[string]any); out["kind"] != "TARGET" || next["targetId"] != targetID || len(next) != 1 {
		t.Errorf("answer %s", a.raw)
	}
	c := enrollments(env, "join")
	if len(c) != 1 || c[0].Path != "/network-access/api/nodes/"+targetID+"/join" || c[0].Body["name"] != "node" ||
		c[0].Body["publicKey"] != pubKey || c[0].Authorization != "Bearer "+testkit.ServiceBearer {
		t.Errorf("the join %+v", c)
	}
	if len(enrollments(env, "enroll")) != 0 {
		t.Errorf("a TARGET token enrolled a device")
	}
	if r := row(t, env, id); str(r.PeerName) != "node" {
		t.Errorf("the row %+v", r)
	}
}

func TestEveryRefusedTokenGetsTheOneAnswer(t *testing.T) {
	env := testkit.Start(t)
	used, usedID := mint(t, env, tokens.MintRequest{Kind: apigen.KindDevice, OwnerUserID: "alice"})
	if a := redeem(t, env, map[string]string{"token": used, "publicKey": pubKey, "name": "one"}); a.status != http.StatusCreated {
		t.Fatalf("first redeem %d %s", a.status, a.raw)
	}
	expired, expiredID := mint(t, env, tokens.MintRequest{Kind: apigen.KindDevice, OwnerUserID: "alice"})
	env.Exec(t, "UPDATE ob_token SET expires_at = now() - interval '1 minute' WHERE id = $1", expiredID)
	revoked, revokedID := mint(t, env, tokens.MintRequest{Kind: apigen.KindWorkstation, OwnerUserID: "alice"})
	if _, _, err := env.Tokens.Revoke(context.Background(), admin, revokedID); err != nil {
		t.Fatal(err)
	}
	unknown := "qits_onb_d_" + strings.Repeat("A", 43)
	before := len(enrollments(env, "enroll"))

	for _, c := range []struct {
		name, token, reason, tokenID string
	}{
		{"unknown", unknown, "unknown", ""},
		{"not of the token form", "qits_onb_x_nope", "unknown", ""},
		{"used", used, "used", usedID},
		{"expired", expired, "expired", expiredID},
		{"revoked", revoked, "revoked", revokedID},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := redeem(t, env, map[string]string{"token": c.token, "publicKey": pubKey, "name": "two"})
			if a.status != http.StatusForbidden || strings.TrimSpace(string(a.raw)) != `{"error":"token-refused"}` {
				t.Errorf("%d %s", a.status, a.raw)
			}
			rows := auditOf(t, env)
			if rows[0].Outcome != "REFUSED" || str(rows[0].Reason) != c.reason || str(rows[0].TokenID) != c.tokenID || str(rows[0].TokenHint) == "" {
				t.Errorf("the audit %+v", rows[0])
			}
		})
	}
	if len(enrollments(env, "enroll")) != before {
		t.Errorf("a refused token reached network-access")
	}
	if r := row(t, env, expiredID); r.RedeemedAt != nil {
		t.Errorf("the expired token changed")
	}
	noTokenIn(t, env, used, expired, revoked, unknown)
}

func TestABadRequestConsumesNothing(t *testing.T) {
	env := testkit.Start(t)
	secret, id := mint(t, env, tokens.MintRequest{Kind: apigen.KindDevice, OwnerUserID: "alice"})
	jsonCT := map[string]string{"Content-Type": "application/json"}
	body := func(v any) []byte { b, _ := json.Marshal(v); return b }

	for _, c := range []struct {
		name   string
		body   []byte
		header map[string]string
		status int
	}{
		{"not JSON", []byte("token=" + secret), jsonCT, 400},
		{"not application/json", body(map[string]string{"token": secret, "publicKey": pubKey, "name": "a"}), map[string]string{"Content-Type": "text/plain"}, 400},
		{"no token", body(map[string]string{"publicKey": pubKey, "name": "a"}), jsonCT, 400},
		{"no key", body(map[string]string{"token": secret, "name": "a"}), jsonCT, 400},
		{"a bad key", body(map[string]string{"token": secret, "publicKey": "c2hvcnQ=", "name": "a"}), jsonCT, 400},
		{"a bad name", body(map[string]string{"token": secret, "publicKey": pubKey, "name": "Not_A_Label"}), jsonCT, 400},
		{"no name for a device", body(map[string]string{"token": secret, "publicKey": pubKey}), jsonCT, 400},
		{"more than 4 KiB", body(map[string]string{"token": secret, "publicKey": pubKey, "name": "a", "pad": strings.Repeat("x", 5000)}), jsonCT, 413},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := send(t, http.MethodPost, env.PublicURL+"/onboarding/redeem", c.body, c.header)
			if a.status != c.status {
				t.Fatalf("%d %s", a.status, a.raw)
			}
			if strings.Contains(string(a.raw), secret) {
				t.Errorf("the answer echoes the token: %s", a.raw)
			}
			out := a.json(t)
			if c.status == 400 && (out["error"] != "bad-request" || out["detail"] == "") {
				t.Errorf("%s", a.raw)
			}
			rows := auditOf(t, env)
			if rows[0].Outcome != "REFUSED" || str(rows[0].Reason) != "bad-request" {
				t.Errorf("the audit %+v", rows[0])
			}
		})
	}
	if r := row(t, env, id); r.RedeemedAt != nil || len(env.NetworkAccess.Calls()) != 0 {
		t.Errorf("a bad request consumed the token or reached network-access")
	}
	noTokenIn(t, env, secret)
}

func TestOtherMethodsOnTheRedeemAre405(t *testing.T) {
	env := testkit.Start(t)
	for _, m := range []string{http.MethodGet, http.MethodPut, http.MethodDelete, http.MethodPatch} {
		if a := send(t, m, env.PublicURL+"/onboarding/redeem", nil, nil); a.status != http.StatusMethodNotAllowed || a.header.Get("Allow") != "POST, OPTIONS" {
			t.Errorf("%s: %d %v", m, a.status, a.header)
		}
	}
}

func TestATakenNameIs409AndKeepsTheToken(t *testing.T) {
	env := testkit.Start(t)
	secret, id := mint(t, env, tokens.MintRequest{Kind: apigen.KindDevice, OwnerUserID: "alice"})
	env.NetworkAccess.Mode(testkit.NATaken)
	a := redeem(t, env, map[string]string{"token": secret, "publicKey": pubKey, "name": "pixel-8"})
	if a.status != http.StatusConflict || strings.TrimSpace(string(a.raw)) != `{"error":"name-taken"}` {
		t.Fatalf("%d %s", a.status, a.raw)
	}
	if rows := auditOf(t, env); rows[0].Outcome != "REFUSED" || str(rows[0].Reason) != "name-taken" {
		t.Errorf("the audit %+v", rows[0])
	}
	if r := row(t, env, id); r.RedeemedAt != nil {
		t.Errorf("a taken name consumed the token")
	}
	env.NetworkAccess.Mode(testkit.NAOK)
	if a := redeem(t, env, map[string]string{"token": secret, "publicKey": pubKey, "name": "pixel-9"}); a.status != http.StatusCreated {
		t.Errorf("the retry with another name: %d %s", a.status, a.raw)
	}
}

func TestATakenKeyOnAJoinIs409(t *testing.T) {
	env := testkit.Start(t)
	env.System.Add(targetID, "lab")
	secret, _ := mint(t, env, tokens.MintRequest{Kind: apigen.KindTarget, TargetID: targetID})
	env.NetworkAccess.Mode(testkit.NATaken)
	if a := redeem(t, env, map[string]string{"token": secret, "publicKey": pubKey}); a.status != http.StatusConflict {
		t.Errorf("%d %s", a.status, a.raw)
	}
}

func TestNoEdgeOrNoPeerIs503AndKeepsTheToken(t *testing.T) {
	for _, c := range []struct {
		name, mode, reason string
		kind               apigen.Kind
	}{
		{"no edge on an enrollment", testkit.NANoEdge, "no-edge", apigen.KindDevice},
		{"no edge on a join", testkit.NANoEdge, "no-edge", apigen.KindTarget},
		{"network-access failing", testkit.NADown, "upstream", apigen.KindWorkstation},
	} {
		t.Run(c.name, func(t *testing.T) {
			env := testkit.Start(t)
			req := tokens.MintRequest{Kind: c.kind, OwnerUserID: "alice"}
			if c.kind == apigen.KindTarget {
				env.System.Add(targetID, "lab")
				req = tokens.MintRequest{Kind: c.kind, TargetID: targetID}
			}
			secret, id := mint(t, env, req)
			env.NetworkAccess.Mode(c.mode)
			a := redeem(t, env, map[string]string{"token": secret, "publicKey": pubKey, "name": "box"})
			if a.status != http.StatusServiceUnavailable || a.header.Get("Retry-After") != "5" ||
				strings.TrimSpace(string(a.raw)) != `{"error":"try-again"}` {
				t.Fatalf("%d %v %s", a.status, a.header, a.raw)
			}
			if rows := auditOf(t, env); rows[0].Outcome != "FAILED" || str(rows[0].Reason) != c.reason {
				t.Errorf("the audit %+v", rows[0])
			}
			if r := row(t, env, id); r.RedeemedAt != nil {
				t.Errorf("the token was consumed")
			}
		})
	}
}

func TestAFailureAfterTheEnrollmentRevokesThePeer(t *testing.T) {
	t.Run("qits-idp cannot mint the register token", func(t *testing.T) {
		env := testkit.Start(t)
		secret, id := mint(t, env, tokens.MintRequest{Kind: apigen.KindPerson})
		env.Idp.RegisterTokenDown(true)
		a := redeem(t, env, map[string]string{"token": secret, "publicKey": pubKey, "name": "laptop"})
		if a.status != http.StatusServiceUnavailable {
			t.Fatalf("%d %s", a.status, a.raw)
		}
		e := enrollments(env, "enroll")
		if len(e) != 1 {
			t.Fatalf("enrollments %+v", e)
		}
		revoked := env.NetworkAccess.Revoked()
		if len(revoked) != 1 {
			t.Fatalf("revoked %v", revoked)
		}
		if r := row(t, env, id); r.RedeemedAt != nil || r.PeerID != nil {
			t.Errorf("the token was consumed: %+v", r)
		}
		rows := auditOf(t, env)
		if rows[0].Outcome != "FAILED" || str(rows[0].Reason) != "upstream" || !strings.Contains(str(rows[0].Detail), revoked[0]+" was revoked") {
			t.Errorf("the audit %+v", rows[0])
		}
		// The token is still good.
		env.Idp.RegisterTokenDown(false)
		if a := redeem(t, env, map[string]string{"token": secret, "publicKey": pubKey, "name": "laptop"}); a.status != http.StatusCreated {
			t.Errorf("the retry: %d %s", a.status, a.raw)
		}
	})
	t.Run("the token cannot be marked redeemed", func(t *testing.T) {
		env := testkit.Start(t)
		secret, id := mint(t, env, tokens.MintRequest{Kind: apigen.KindDevice, OwnerUserID: "alice"})
		env.Exec(t, `CREATE FUNCTION refuse_redeem() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN RAISE EXCEPTION 'the disk is full'; END $$`)
		env.Exec(t, `CREATE TRIGGER refuse_redeem BEFORE UPDATE ON ob_token FOR EACH ROW EXECUTE FUNCTION refuse_redeem()`)
		a := redeem(t, env, map[string]string{"token": secret, "publicKey": pubKey, "name": "pixel-8"})
		if a.status != http.StatusServiceUnavailable {
			t.Fatalf("%d %s", a.status, a.raw)
		}
		if len(env.NetworkAccess.Revoked()) != 1 {
			t.Errorf("the peer was not revoked: %+v", env.NetworkAccess.Calls())
		}
		if r := row(t, env, id); r.RedeemedAt != nil {
			t.Errorf("the token was consumed")
		}
	})
}

func TestParallelRedeemsHaveOneWinner(t *testing.T) {
	env := testkit.Start(t)
	secret, _ := mint(t, env, tokens.MintRequest{Kind: apigen.KindDevice, OwnerUserID: "alice"})
	release := env.NetworkAccess.Hold()
	defer release()

	const n = 8
	keys := make([]string, n)
	for i := range keys {
		var k [32]byte
		k[0], k[31] = byte(i+1), 7
		keys[i] = base64.StdEncoding.EncodeToString(k[:])
	}
	statuses := make([]int, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			statuses[i] = redeem(t, env, map[string]string{"token": secret, "publicKey": keys[i], "name": fmt.Sprintf("box-%d", i)}).status
		}(i)
	}
	// Let every redeem reach the row lock, then let network-access answer.
	deadline := time.Now().Add(5 * time.Second)
	for len(enrollments(env, "enroll")) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	release()
	wg.Wait()

	won, refused := 0, 0
	for _, s := range statuses {
		switch s {
		case http.StatusCreated:
			won++
		case http.StatusForbidden:
			refused++
		}
	}
	if won != 1 || refused != n-1 {
		t.Errorf("statuses %v", statuses)
	}
	if e := enrollments(env, "enroll"); len(e) != 1 {
		t.Errorf("%d enrollments", len(e))
	}
}

func TestTheRedeemAnswersCORS(t *testing.T) {
	env := testkit.Start(t)
	a := send(t, http.MethodOptions, env.PublicURL+"/onboarding/redeem", nil, map[string]string{
		"Origin": "null", "Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "content-type"})
	if a.status != http.StatusNoContent {
		t.Fatalf("%d", a.status)
	}
	for k, want := range map[string]string{
		"Access-Control-Allow-Origin": "*", "Access-Control-Allow-Methods": "POST",
		"Access-Control-Allow-Headers": "Content-Type, Qits-Key", "Access-Control-Max-Age": "600", "Cache-Control": "no-store",
	} {
		if got := a.header.Get(k); got != want {
			t.Errorf("%s %q, want %q", k, got, want)
		}
	}
	if a.header.Get("Access-Control-Allow-Credentials") != "" {
		t.Errorf("credentials allowed")
	}
	// A refusal carries it too, so the page can read it.
	if r := redeem(t, env, map[string]string{"token": "x", "publicKey": pubKey, "name": "a"}); r.header.Get("Access-Control-Allow-Origin") != "*" {
		t.Errorf("a refusal without Access-Control-Allow-Origin")
	}
}

func TestTheEntryIsTheScriptForCurlAndThePageForABrowser(t *testing.T) {
	env := testkit.Start(t)
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	get := func(accept string) *http.Response {
		req, _ := http.NewRequest(http.MethodGet, env.PublicURL+"/onboarding", nil)
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		res, err := noRedirect.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	browser := get("text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	browser.Body.Close()
	if browser.StatusCode != http.StatusPermanentRedirect || browser.Header.Get("Location") != "/onboarding/" {
		t.Errorf("a browser: %d %v", browser.StatusCode, browser.Header)
	}
	for _, accept := range []string{"*/*", ""} {
		res := get(accept)
		raw, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != http.StatusOK || res.Header.Get("Content-Type") != "text/x-shellscript; charset=utf-8" ||
			res.Header.Get("Cache-Control") != "no-store" || !strings.HasPrefix(string(raw), "#!/bin/sh\n") ||
			!strings.Contains(string(raw), "BASE='"+testkit.PublicBase+"'") || strings.Contains(string(raw), "{{") {
			t.Errorf("curl (Accept %q): %d %v %.80s", accept, res.StatusCode, res.Header, raw)
		}
	}

	page := send(t, http.MethodGet, env.PublicURL+"/onboarding/", nil, nil)
	if page.status != http.StatusOK || page.header.Get("Content-Type") != "text/html; charset=utf-8" ||
		page.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("the page: %d %v", page.status, page.header)
	}
	for _, want := range []string{
		"https://public.qits.example.test/artifacts/public/apk/qits-landing-kotlinapp/latest",
		"https://public.qits.example.test/artifacts/public/cli/qits/latest",
		"Copyright (c) 2009 Kazuhiko Arase", "Licensed under the MIT license",
	} {
		if !strings.Contains(string(page.raw), want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	if strings.Contains(string(page.raw), "{{") {
		t.Errorf("the page has an unrendered placeholder")
	}
}

func TestEverythingElseIsNotFound(t *testing.T) {
	env := testkit.Start(t)
	for _, c := range []struct{ method, path string }{
		{http.MethodGet, "/onboarding/api/tokens"},
		{http.MethodPost, "/onboarding/api/tokens"},
		{http.MethodGet, "/onboarding/api/audit"},
		{http.MethodDelete, "/onboarding/api/tokens/0193b6e2-7a00-7000-8000-00000000b001"},
		{http.MethodGet, "/onboarding/q/health/ready"},
		{http.MethodGet, "/onboarding/q/openapi"},
		{http.MethodGet, "/onboarding/index.html"},
		{http.MethodGet, "/onboarding/redeem/more"},
		{http.MethodGet, "/onboarding/qits-node-tunnel/more"},
		{http.MethodPost, "/onboarding/qits-node-tunnel"},
		{http.MethodPost, "/onboarding"},
		{http.MethodPost, "/onboarding/"},
		{http.MethodGet, "/other"},
	} {
		a := send(t, c.method, env.PublicURL+c.path, nil, nil)
		if a.status != http.StatusNotFound || a.header.Get("Cache-Control") != "no-store" {
			t.Errorf("public %s %s: %d %v", c.method, c.path, a.status, a.header)
		}
	}
	// And the private side serves none of the public routes.
	for _, c := range []struct{ method, path string }{
		{http.MethodGet, "/onboarding"},
		{http.MethodGet, "/onboarding/"},
		{http.MethodPost, "/onboarding/redeem"},
		{http.MethodGet, "/onboarding/qits-node-tunnel"},
	} {
		if a := send(t, c.method, env.URL+c.path, nil, nil); a.status != http.StatusNotFound {
			t.Errorf("private %s %s: %d", c.method, c.path, a.status)
		}
	}
}

func TestTheNodeHelperIsServedFromMemory(t *testing.T) {
	env := testkit.Start(t)
	a := send(t, http.MethodGet, env.PublicURL+"/onboarding/qits-node-tunnel", nil, nil)
	if a.status != http.StatusServiceUnavailable || a.header.Get("Retry-After") != "30" {
		t.Errorf("before the first fetch: %d %v", a.status, a.header)
	}
	env.Helper.Set([]byte("\x7fELF a helper"))
	a = send(t, http.MethodGet, env.PublicURL+"/onboarding/qits-node-tunnel", nil, nil)
	if a.status != http.StatusOK || string(a.raw) != "\x7fELF a helper" || a.header.Get("Content-Type") != "application/octet-stream" ||
		a.header.Get("Cache-Control") != "no-store" {
		t.Errorf("after: %d %v %q", a.status, a.header, a.raw)
	}
	if len(env.NetworkAccess.Calls()) != 0 {
		t.Errorf("a public request reached network-access")
	}
}

// qits-5197: a token of the new shape, qits_onb_<k>_<key>~<secret>, redeems, and
// so does one of the old shape, qits_onb_<k>_<secret>, minted before it, until
// it expires. The redeem ends no key at once: the ender does, 15 minutes later.
func TestBothTokenShapesRedeem(t *testing.T) {
	env := testkit.Start(t)
	keyed, keyedID := mint(t, env, tokens.MintRequest{Kind: apigen.KindDevice, OwnerUserID: "alice"})
	if tokens.KeyOf(keyed) == "" || len(keyed) != 190 {
		t.Fatalf("the mint's token is not of the new shape")
	}
	const old = "qits_onb_w_" + "MDEyMzQ1Njc4OTo7PD0-P0BBQkNERUZHSElKS0xNTk8"
	now := time.Now().UTC()
	oldRow := env.Seed(t, store.InsertTokenParams{ID: "0193b6e2-2222-7000-8000-0000000000a1", Kind: "WORKSTATION",
		TokenHash: tokens.Hash(old), Label: "old", OwnerUserID: ptr("alice"), MintedBy: "admin-user",
		MintedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour)})

	for _, c := range []struct{ name, token, id, peer string }{
		{"new", keyed, keyedID, "phone"}, {"old", old, oldRow.ID, "laptop"},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := redeem(t, env, map[string]any{"token": c.token, "publicKey": pubKeyFor(c.peer), "name": c.peer})
			if a.status != http.StatusCreated {
				t.Fatalf("answered %d: %s", a.status, a.raw)
			}
			if r := row(t, env, c.id); r.RedeemedAt == nil {
				t.Error("the token is not marked redeemed")
			}
			// Spent: a second redeem is refused.
			if a := redeem(t, env, map[string]any{"token": c.token, "publicKey": otherKey, "name": c.peer + "-2"}); a.status != http.StatusForbidden {
				t.Errorf("a second redeem answered %d", a.status)
			}
		})
	}
	if r := row(t, env, keyedID); r.KeyID == nil {
		t.Error("the new token's key id is not stored")
	}
	if r := row(t, env, oldRow.ID); r.KeyID != nil {
		t.Error("the old token has a key id")
	}
	if ended := env.Ends.All(); len(ended) != 0 {
		t.Errorf("a redeem ended a key at once: %+v", ended)
	}
	// A token of the new shape whose secret is changed is unknown, the key alone
	// buys nothing.
	forged := keyed[:len(keyed)-1] + map[bool]string{true: "A", false: "B"}[keyed[len(keyed)-1] != 'A']
	if a := redeem(t, env, map[string]any{"token": forged, "publicKey": otherKey, "name": "forged"}); a.status != http.StatusForbidden {
		t.Errorf("a token with the right key and a wrong secret answered %d", a.status)
	}
}

// pubKeyFor is a WireGuard public key per name, so two redeems do not collide.
func pubKeyFor(name string) string {
	b := make([]byte, 32)
	copy(b, name)
	return base64.StdEncoding.EncodeToString(b)
}
