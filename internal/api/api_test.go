package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"qits.wohlben.eu/qits-integrations-golib/downloadkey"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/apigen"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/downloadkeys"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/store"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/testkit"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/tokens"
)

func TestMain(m *testing.M) { testkit.Main(m) }

const targetID = "0193b6e2-1111-7000-8000-000000000001"

// tokenForm is a token as minted since qits-5197: the kind letter, the download
// key (135 characters), ~ and the secret.
var tokenForm = regexp.MustCompile(`^qits_onb_[pdwt]_qk1\.[A-Za-z0-9_-]{11}\.[A-Za-z0-9_-]{32}\.[A-Za-z0-9_-]{86}~[A-Za-z0-9_-]{43}$`)

type mintAnswer = apigen.MintedToken

type harness struct {
	*testkit.Env
	admin, system, agent, person string
}

func start(t *testing.T) *harness {
	env := testkit.Start(t)
	return &harness{
		Env:    env,
		admin:  env.Idp.Mint(t, "admin-user", "qits:admin"),
		system: env.Idp.Mint(t, "qits-system-client", "qits:system"),
		agent:  env.Idp.Mint(t, "an-agent", "qits:agent"),
		person: env.Idp.Mint(t, "plain-user", "qits:user"),
	}
}

func (h *harness) mint(t *testing.T, bearer string, body map[string]any) (int, mintAnswer, map[string]string) {
	t.Helper()
	status, raw := h.Do(t, bearer, http.MethodPost, "/onboarding/api/tokens", body)
	var ok mintAnswer
	var bad map[string]string
	if status == http.StatusCreated {
		if err := json.Unmarshal(raw, &ok); err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
	} else {
		_ = json.Unmarshal(raw, &bad)
	}
	return status, ok, bad
}

func (h *harness) list(t *testing.T, bearer, query string) []apigen.OnboardingToken {
	t.Helper()
	status, raw := h.Do(t, bearer, http.MethodGet, "/onboarding/api/tokens"+query, nil)
	if status != http.StatusOK {
		t.Fatalf("list%s answered %d: %s", query, status, raw)
	}
	var out struct{ Tokens []apigen.OnboardingToken }
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out.Tokens
}

func (h *harness) audit(t *testing.T, query string) []apigen.AuditEntry {
	t.Helper()
	status, raw := h.Do(t, h.admin, http.MethodGet, "/onboarding/api/audit"+query, nil)
	if status != http.StatusOK {
		t.Fatalf("audit answered %d: %s", status, raw)
	}
	var out struct{ Entries []apigen.AuditEntry }
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out.Entries
}

func TestAnAdminMintsEveryKind(t *testing.T) {
	h := start(t)
	h.System.Add(targetID, "lab")
	cases := []struct {
		kind, letter, owner string
		extra               map[string]any
	}{
		{"PERSON", "p", "admin-user", nil},
		{"DEVICE", "d", "admin-user", nil},
		{"WORKSTATION", "w", "admin-user", nil},
		{"TARGET", "t", "", map[string]any{"targetId": targetID}},
	}
	for _, c := range cases {
		t.Run(c.kind, func(t *testing.T) {
			body := map[string]any{"kind": c.kind, "label": "my " + c.kind}
			for k, v := range c.extra {
				body[k] = v
			}
			before := time.Now()
			status, m, bad := h.mint(t, h.admin, body)
			if status != http.StatusCreated {
				t.Fatalf("answered %d %v", status, bad)
			}
			if !tokenForm.MatchString(m.Token) || len(m.Token) != 190 || !strings.HasPrefix(m.Token, "qits_onb_"+c.letter+"_") {
				t.Errorf("token %q is not of the form", m.Token)
			}
			key := tokens.KeyOf(m.Token)
			checkKey(t, h, m, key)
			if m.Kind.String() != c.kind || m.State.String() != "ACTIVE" || m.Label != "my "+c.kind {
				t.Errorf("answer %+v", m)
			}
			if d := m.ExpiresAt.Sub(before); d < 23*time.Hour || d > 25*time.Hour {
				t.Errorf("the default lifetime is %s", d)
			}
			if m.PageURL != testkit.PublicBase+"/?k="+key+"#t="+m.Token || m.RedeemURL != testkit.PublicBase+"/redeem" {
				t.Errorf("urls %q %q", m.PageURL, m.RedeemURL)
			}
			wantLine := "curl -fsSL -H 'Qits-Key: " + key + "' " + testkit.PublicBase + " | sh"
			if c.kind == "TARGET" {
				wantLine = "curl -fsSL -H 'Qits-Key: " + key + "' " + testkit.PublicBase + " | sudo env QITS_ONBOARDING_TOKEN='" + m.Token + "' sh"
			}
			if m.Line != wantLine {
				t.Errorf("line %q, want %q", m.Line, wantLine)
			}
			var listed *apigen.OnboardingToken
			for _, v := range h.list(t, h.admin, "") {
				if v.ID == m.ID {
					listed = &v
				}
			}
			if listed == nil {
				t.Fatal("the minted token is not listed")
			}
			if (listed.OwnerUserID == nil) != (c.owner == "") || (listed.OwnerUserID != nil && *listed.OwnerUserID != c.owner) {
				t.Errorf("owner %v, want %q", listed.OwnerUserID, c.owner)
			}
			if c.kind == "TARGET" && (listed.TargetID == nil || *listed.TargetID != targetID) {
				t.Errorf("target %v", listed.TargetID)
			}
			if listed.MintedBy != "admin-user" {
				t.Errorf("minted by %q", listed.MintedBy)
			}
		})
	}
}

func TestOnlyTheHashIsStored(t *testing.T) {
	h := start(t)
	_, m, _ := h.mint(t, h.admin, map[string]any{"kind": "DEVICE", "label": "phone"})
	var n int
	if err := h.Pool.QueryRow(t.Context(), "SELECT count(*) FROM ob_token WHERE token_hash = sha256($1::bytea)", []byte(m.Token)).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("%d rows hold the sha256 of the token", n)
	}
}

func TestTheTTLIsBounded(t *testing.T) {
	h := start(t)
	for _, ttl := range []string{"59m", "169h", "soon", "-1h"} {
		status, _, bad := h.mint(t, h.admin, map[string]any{"kind": "DEVICE", "label": "x", "ttl": ttl})
		if status != http.StatusBadRequest || bad["error"] != "bad-request" || bad["detail"] == "" {
			t.Errorf("ttl %s answered %d %v", ttl, status, bad)
		}
	}
	for _, ttl := range []string{"1h", "168h"} {
		status, m, bad := h.mint(t, h.admin, map[string]any{"kind": "DEVICE", "label": "x", "ttl": ttl})
		d, _ := time.ParseDuration(ttl)
		if status != http.StatusCreated || time.Until(m.ExpiresAt) > d || time.Until(m.ExpiresAt) < d-time.Minute {
			t.Errorf("ttl %s answered %d %v, expires %s", ttl, status, bad, m.ExpiresAt)
		}
	}
}

func TestTheOwnerRules(t *testing.T) {
	h := start(t)
	h.System.Add(targetID, "lab")
	cases := []struct {
		name   string
		bearer string
		body   map[string]any
		status int
		owner  string
	}{
		{"a person token refuses an owner", h.admin, map[string]any{"kind": "PERSON", "label": "x", "ownerUserId": "u2"}, 400, ""},
		{"a service client sponsors no person", h.system, map[string]any{"kind": "PERSON", "label": "x"}, 400, ""},
		{"an admin mints a device for someone else", h.admin, map[string]any{"kind": "DEVICE", "label": "x", "ownerUserId": "u2"}, 201, "u2"},
		{"a service client must name the owner", h.system, map[string]any{"kind": "WORKSTATION", "label": "x"}, 400, ""},
		{"a service client names the owner: the recovery path", h.system, map[string]any{"kind": "DEVICE", "label": "recovery", "ownerUserId": "u3"}, 201, "u3"},
		{"a target token refuses an owner", h.admin, map[string]any{"kind": "TARGET", "label": "x", "targetId": targetID, "ownerUserId": "u2"}, 400, ""},
		{"a target token needs a target", h.admin, map[string]any{"kind": "TARGET", "label": "x"}, 400, ""},
		{"a target id is a uuid", h.admin, map[string]any{"kind": "TARGET", "label": "x", "targetId": "lab"}, 400, ""},
		{"a device takes no target", h.admin, map[string]any{"kind": "DEVICE", "label": "x", "targetId": targetID}, 400, ""},
		{"no kind", h.admin, map[string]any{"kind": "TOASTER", "label": "x"}, 400, ""},
		{"no label", h.admin, map[string]any{"kind": "DEVICE", "label": " "}, 400, ""},
		{"a label too long", h.admin, map[string]any{"kind": "DEVICE", "label": strings.Repeat("a", 65)}, 400, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			status, m, bad := h.mint(t, c.bearer, c.body)
			if status != c.status {
				t.Fatalf("answered %d %v", status, bad)
			}
			if status == 400 && (bad["error"] != "bad-request" || bad["detail"] == "") {
				t.Errorf("refusal %v", bad)
			}
			if c.owner != "" {
				for _, v := range h.list(t, h.admin, "") {
					if v.ID == m.ID && (v.OwnerUserID == nil || *v.OwnerUserID != c.owner) {
						t.Errorf("owner %v, want %s", v.OwnerUserID, c.owner)
					}
				}
			}
		})
	}
}

func TestATargetQitsSystemDoesNotKnowIsABadRequest(t *testing.T) {
	h := start(t)
	status, _, bad := h.mint(t, h.admin, map[string]any{"kind": "TARGET", "label": "x", "targetId": targetID})
	if status != http.StatusBadRequest || bad["error"] != "bad-request" || !strings.Contains(bad["detail"], targetID) {
		t.Fatalf("answered %d %v", status, bad)
	}
	calls := h.System.Calls()
	if len(calls) != 1 || calls[0] != "Bearer onboarding-client-token" {
		t.Errorf("qits-system was asked %v: the service's own bearer, once", calls)
	}
	if got := h.list(t, h.admin, ""); len(got) != 0 {
		t.Errorf("a refused mint stored %v", got)
	}
	entries := h.audit(t, "")
	if len(entries) != 1 || entries[0].Outcome.String() != "REFUSED" || deref(entries[0].Reason) != "bad-request" || entries[0].TokenID != nil {
		t.Errorf("audit %+v", entries)
	}
}

func TestQitsSystemOutOfReachIsAnUpstreamFailure(t *testing.T) {
	h := start(t)
	h.System.Down(true)
	status, _, bad := h.mint(t, h.admin, map[string]any{"kind": "TARGET", "label": "x", "targetId": targetID})
	if status != http.StatusBadGateway || bad["error"] != "upstream" {
		t.Fatalf("answered %d %v", status, bad)
	}
	entries := h.audit(t, "")
	if len(entries) != 1 || entries[0].Outcome.String() != "FAILED" || deref(entries[0].Reason) != "upstream" {
		t.Errorf("audit %+v", entries)
	}
}

func TestTheRoles(t *testing.T) {
	h := start(t)
	body := map[string]any{"kind": "DEVICE", "label": "x"}
	if status, _, _ := h.mint(t, h.agent, body); status != http.StatusForbidden {
		t.Errorf("an agent minted: %d", status)
	}
	if status, _, _ := h.mint(t, h.person, body); status != http.StatusForbidden {
		t.Errorf("a user minted: %d", status)
	}
	if status, _, _ := h.mint(t, "", body); status != http.StatusUnauthorized {
		t.Errorf("nobody minted: %d", status)
	}
	if status, _ := h.Do(t, h.agent, http.MethodGet, "/onboarding/api/tokens", nil); status != http.StatusOK {
		t.Errorf("an agent cannot list: %d", status)
	}
	if status, _ := h.Do(t, h.agent, http.MethodGet, "/onboarding/api/audit", nil); status != http.StatusOK {
		t.Errorf("an agent cannot read the audit: %d", status)
	}
	if status, _ := h.Do(t, h.agent, http.MethodDelete, "/onboarding/api/tokens/"+targetID, nil); status != http.StatusForbidden {
		t.Errorf("an agent revoked: %d", status)
	}
	if status, _ := h.Do(t, h.person, http.MethodGet, "/onboarding/api/tokens", nil); status != http.StatusForbidden {
		t.Errorf("a user listed: %d", status)
	}
}

func TestTheListFilters(t *testing.T) {
	h := start(t)
	now := time.Now().UTC()
	seed := func(id, kind string, minted time.Time, expires time.Time) {
		h.Seed(t, store.InsertTokenParams{ID: id, Kind: kind, TokenHash: []byte(id), Label: kind, MintedBy: "admin-user",
			MintedAt: minted, ExpiresAt: expires})
	}
	seed("0193b6e2-0000-7000-8000-000000000001", "DEVICE", now.Add(-5*time.Hour), now.Add(time.Hour))      // active
	seed("0193b6e2-0000-7000-8000-000000000002", "DEVICE", now.Add(-4*time.Hour), now.Add(-time.Hour))     // expired
	seed("0193b6e2-0000-7000-8000-000000000003", "WORKSTATION", now.Add(-3*time.Hour), now.Add(time.Hour)) // revoked
	seed("0193b6e2-0000-7000-8000-000000000004", "PERSON", now.Add(-2*time.Hour), now.Add(time.Hour))      // redeemed
	seed("0193b6e2-0000-7000-8000-000000000005", "TARGET", now.Add(-1*time.Hour), now.Add(time.Hour))      // active
	h.Exec(t, "UPDATE ob_token SET revoked_at = now(), revoked_by = 'x' WHERE id = '0193b6e2-0000-7000-8000-000000000003'")
	h.Exec(t, "UPDATE ob_token SET redeemed_at = now() WHERE id = '0193b6e2-0000-7000-8000-000000000004'")

	ids := func(views []apigen.OnboardingToken) string {
		var out []string
		for _, v := range views {
			out = append(out, v.ID[len(v.ID)-1:]+":"+v.State.String())
		}
		return strings.Join(out, ",")
	}
	for query, want := range map[string]string{
		"":                          "5:ACTIVE,4:REDEEMED,3:REVOKED,2:EXPIRED,1:ACTIVE",
		"?state=ACTIVE":             "5:ACTIVE,1:ACTIVE",
		"?state=expired":            "2:EXPIRED",
		"?state=REVOKED":            "3:REVOKED",
		"?state=REDEEMED":           "4:REDEEMED",
		"?kind=DEVICE":              "2:EXPIRED,1:ACTIVE",
		"?kind=DEVICE&state=ACTIVE": "1:ACTIVE",
		"?limit=2":                  "5:ACTIVE,4:REDEEMED",
	} {
		if got := ids(h.list(t, h.admin, query)); got != want {
			t.Errorf("list%s = %s, want %s", query, got, want)
		}
	}
	for _, query := range []string{"?state=GONE", "?kind=TOASTER", "?limit=0", "?limit=1001", "?limit=x"} {
		if status, raw := h.Do(t, h.admin, http.MethodGet, "/onboarding/api/tokens"+query, nil); status != http.StatusBadRequest {
			t.Errorf("list%s answered %d: %s", query, status, raw)
		}
	}
}

func TestRevokeOnlyAnActiveToken(t *testing.T) {
	h := start(t)
	_, m, _ := h.mint(t, h.admin, map[string]any{"kind": "DEVICE", "label": "phone"})

	status, raw := h.Do(t, h.system, http.MethodDelete, "/onboarding/api/tokens/"+m.ID, nil)
	if status != http.StatusOK {
		t.Fatalf("revoke answered %d: %s", status, raw)
	}
	var v apigen.OnboardingToken
	_ = json.Unmarshal(raw, &v)
	if v.ID != m.ID || v.State.String() != "REVOKED" || v.RevokedAt == nil {
		t.Errorf("revoked %+v", v)
	}
	// The revoked token's download key ends at once, until the token's expiry.
	p, err := downloadkey.Parse(tokens.KeyOf(m.Token))
	if err != nil {
		t.Fatal(err)
	}
	wantEnd := testkit.Ended{ID: downloadkey.IDText(p.ID), Until: m.ExpiresAt}
	if got := h.Ends.All(); len(got) != 1 || got[0].ID != wantEnd.ID || !got[0].Until.Equal(wantEnd.Until) {
		t.Errorf("the revoke ended %+v, want %+v", got, wantEnd)
	}
	status, raw = h.Do(t, h.admin, http.MethodDelete, "/onboarding/api/tokens/"+m.ID, nil)
	var bad map[string]string
	_ = json.Unmarshal(raw, &bad)
	if status != http.StatusConflict || bad["error"] != "not-active" {
		t.Errorf("a second revoke answered %d %s", status, raw)
	}
	if got := h.Ends.All(); len(got) != 1 {
		t.Errorf("a refused revoke ended a key: %+v", got)
	}

	now := time.Now().UTC()
	expired := h.Seed(t, store.InsertTokenParams{ID: "0193b6e2-0000-7000-8000-0000000000e1", Kind: "DEVICE", TokenHash: []byte("e"),
		Label: "old", MintedBy: "x", MintedAt: now.Add(-2 * time.Hour), ExpiresAt: now.Add(-time.Hour)})
	if status, raw := h.Do(t, h.admin, http.MethodDelete, "/onboarding/api/tokens/"+expired.ID, nil); status != http.StatusConflict {
		t.Errorf("revoking an expired token answered %d %s", status, raw)
	}
	for _, id := range []string{"0193b6e2-0000-7000-8000-0000000000ff", "not-a-uuid"} {
		if status, raw := h.Do(t, h.admin, http.MethodDelete, "/onboarding/api/tokens/"+id, nil); status != http.StatusNotFound {
			t.Errorf("revoking %s answered %d %s", id, status, raw)
		}
	}

	entries := h.audit(t, "?tokenId="+m.ID)
	if len(entries) != 3 {
		t.Fatalf("the token's audit holds %d rows: %+v", len(entries), entries)
	}
	want := []struct{ op, outcome, reason, actor string }{
		{"REVOKE", "REFUSED", "revoked", "admin-user"},
		{"REVOKE", "OK", "", "qits-system-client"},
		{"MINT", "OK", "", "admin-user"},
	}
	for i, w := range want {
		e := entries[i]
		if e.Operation.String() != w.op || e.Outcome.String() != w.outcome || deref(e.Reason) != w.reason || e.Actor != w.actor ||
			deref(e.Kind) != "DEVICE" || deref(e.TokenID) != m.ID || len(deref(e.TokenHint)) != 12 {
			t.Errorf("audit row %d is %+v, want %+v", i, e, w)
		}
	}
	all := h.audit(t, "")
	if len(all) != 6 {
		t.Errorf("the audit holds %d rows, want 6 (mint, 2 revokes, expired, 2 unknown)", len(all))
	}
	if got := h.audit(t, "?limit=1"); len(got) != 1 || got[0].ID != all[0].ID {
		t.Errorf("limit 1 gave %+v", got)
	}
	if status, _ := h.Do(t, h.admin, http.MethodGet, "/onboarding/api/audit?tokenId=x", nil); status != http.StatusBadRequest {
		t.Errorf("a malformed tokenId answered %d", status)
	}
}

func TestTheTokenIsNeverLoggedNorAnsweredAgain(t *testing.T) {
	h := start(t)
	h.System.Add(targetID, "lab")
	var secrets []string
	for _, body := range []map[string]any{
		{"kind": "DEVICE", "label": "phone"},
		{"kind": "TARGET", "label": "lab", "targetId": targetID},
		{"kind": "PERSON", "label": "a friend"},
	} {
		_, m, _ := h.mint(t, h.admin, body)
		secrets = append(secrets, m.Token, strings.SplitN(m.Token, "_", 4)[3])
		h.Do(t, h.admin, http.MethodDelete, "/onboarding/api/tokens/"+m.ID, nil)
	}
	_, list := h.Do(t, h.admin, http.MethodGet, "/onboarding/api/tokens", nil)
	_, entries := h.Do(t, h.admin, http.MethodGet, "/onboarding/api/audit", nil)
	var table strings.Builder
	rows, err := h.Pool.Query(t.Context(), "SELECT row_to_json(a)::text FROM ob_audit a UNION ALL SELECT row_to_json(t)::text FROM ob_token t")
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var s string
		_ = rows.Scan(&s)
		table.WriteString(s)
	}
	rows.Close()
	logs := h.Logs()
	if !strings.Contains(logs, "onboarding MINT") || !strings.Contains(logs, "onboarding REVOKE") {
		t.Fatalf("no audit line logged: %s", logs)
	}
	for _, s := range secrets {
		for where, text := range map[string]string{"the log": logs, "the list": string(list), "the audit": string(entries), "the tables": table.String()} {
			if strings.Contains(text, s) {
				t.Errorf("%s holds the token", where)
			}
		}
	}
	if strings.Contains(string(list), "hash") || strings.Contains(string(list), "token\"") {
		t.Errorf("the list names a token or a hash: %s", list)
	}
}

func TestHealthAndOpenAPI(t *testing.T) {
	h := start(t)
	for _, p := range []string{"/onboarding/q/health/ready", "/onboarding/q/health/live", "/onboarding/q/openapi"} {
		if status, raw := h.Do(t, "", http.MethodGet, p, nil); status != http.StatusOK {
			t.Errorf("%s answered %d %s", p, status, raw)
		}
	}
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// checkKey holds the minted token's download key to the format: it verifies
// with the public half of the key the database stores, expires with the token,
// and its key id is stored with the token.
func checkKey(t *testing.T, h *harness, m mintAnswer, key string) {
	t.Helper()
	if key == "" || !strings.HasPrefix(m.Token, "qits_onb_"+tokens.Letter(m.Kind)+"_"+key+"~") {
		t.Fatalf("the token carries no download key")
	}
	p, err := downloadkey.Parse(key)
	if err != nil {
		t.Fatalf("the key does not parse: %v", err)
	}
	seed, err := h.Queries.GetSigningKey(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	stored, err := downloadkeys.NewKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	if !p.Verify(stored.Public()) {
		t.Error("the key does not verify with the stored public key")
	}
	if !p.Expiry.Equal(m.ExpiresAt.Truncate(time.Second)) {
		t.Errorf("the key expires %s, the token %s", p.Expiry, m.ExpiresAt)
	}
	if !p.Live(m.ExpiresAt.Add(-time.Second)) || p.Live(m.ExpiresAt.Add(time.Second)) {
		t.Errorf("the key lives past or not up to the token's expiry")
	}
	row, err := h.Queries.GetToken(context.Background(), m.ID)
	if err != nil {
		t.Fatal(err)
	}
	if row.KeyID == nil || *row.KeyID != downloadkey.IDText(p.ID) {
		t.Errorf("the token's key id is not stored with it")
	}
}
