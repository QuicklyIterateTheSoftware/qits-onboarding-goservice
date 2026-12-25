package tokens_test

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"qits.wohlben.eu/qits-integrations-golib/downloadkey"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/apigen"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/downloadkeys"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/tokens"
)

const (
	base = "https://public.qits.example.test/onboarding"
	// old is a token of the shape minted before qits-5197: no key.
	old = "qits_onb_d_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
)

func key(t *testing.T) *downloadkeys.Key {
	t.Helper()
	k, err := downloadkeys.NewKey(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func counter() *bytes.Reader {
	b := make([]byte, 48)
	for i := range b {
		b[i] = byte(i)
	}
	return bytes.NewReader(b)
}

func TestANewTokenCarriesItsKeyBeforeTheSecret(t *testing.T) {
	k := key(t)
	expiry := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	tok, id, err := tokens.New(apigen.KindTarget, counter(), k, expiry)
	if err != nil {
		t.Fatal(err)
	}
	if len(tok) != 190 || !strings.HasPrefix(tok, "qits_onb_t_qk1.") {
		t.Fatalf("the token is %d characters, %q...", len(tok), tok[:15])
	}
	// The secret is today's: the first 32 bytes; the key id the next 16.
	if !strings.HasSuffix(tok, "~AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8") {
		t.Error("the secret is not the 32 bytes after the ~")
	}
	dk := tokens.KeyOf(tok)
	p, err := downloadkey.Parse(dk)
	if err != nil {
		t.Fatalf("the key does not parse: %v", err)
	}
	if !p.Verify(k.Public()) || !p.Expiry.Equal(expiry) || downloadkey.IDText(p.ID) != id {
		t.Errorf("the key %+v does not verify, expire at %s or carry the id %s", p, expiry, id)
	}
	if tok != "qits_onb_t_"+dk+"~AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8" {
		t.Error("the key is not everything between qits_onb_t_ and the ~")
	}
	if _, _, err := tokens.New(apigen.KindDevice, counter(), nil, expiry); err == nil {
		t.Error("a token was minted without a signing key")
	}
}

func TestBothShapesAreTokensAndOnlyTheNewOneHasAKey(t *testing.T) {
	tok, _, err := tokens.New(apigen.KindDevice, counter(), key(t), time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	var none apigen.Kind
	for _, c := range []struct {
		name, token string
		kind        apigen.Kind
		keyed       bool
	}{
		{"new", tok, apigen.KindDevice, true},
		{"old", old, apigen.KindDevice, false},
		{"new without its secret", tok[:len(tok)-43], none, false},
		{"new with a short key", strings.Replace(tok, "qk1.", "qk1", 1), none, false},
		{"new with a secret too long", tok + "A", none, false},
		{"old too short", old[:53], none, false},
		{"no kind", strings.Replace(tok, "_d_", "_x_", 1), none, false},
		{"empty", "", none, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := tokens.KindOfToken(c.token); got != c.kind {
				t.Errorf("kind %q, want %q", got, c.kind)
			}
			if got := tokens.KeyOf(c.token) != ""; got != c.keyed && !c.kind.IsZero() {
				t.Errorf("keyed %v, want %v", got, c.keyed)
			}
		})
	}
	if tokens.KeyOf(old) != "" {
		t.Error("an old-shape token has a key")
	}
}

func TestTheLinesOfAnOldTokenDoNotChange(t *testing.T) {
	if got := tokens.PageURL(base, old); got != base+"/#t="+old {
		t.Errorf("page %q", got)
	}
	if got := tokens.Line(base, apigen.KindDevice, old); got != "curl -fsSL "+base+" | sh" {
		t.Errorf("line %q", got)
	}
	target := strings.Replace(old, "_d_", "_t_", 1)
	if got := tokens.Line(base, apigen.KindTarget, target); got != "curl -fsSL "+base+" | sudo env QITS_ONBOARDING_TOKEN="+target+" sh" {
		t.Errorf("line %q", got)
	}
}

func TestTheLinesOfANewTokenSendItsKey(t *testing.T) {
	for _, kind := range []apigen.Kind{apigen.KindPerson, apigen.KindDevice, apigen.KindWorkstation, apigen.KindTarget} {
		tok, _, err := tokens.New(kind, counter(), key(t), time.Now().Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		dk := tokens.KeyOf(tok)
		if got := tokens.PageURL(base, tok); got != base+"/?k="+dk+"#t="+tok {
			t.Errorf("%s page is not <base>/?k=<key>#t=<token>", kind)
		}
		want := "curl -fsSL -H 'Qits-Key: " + dk + "' " + base + " | sh"
		if kind == apigen.KindTarget {
			want = "curl -fsSL -H 'Qits-Key: " + dk + "' " + base + " | sudo env QITS_ONBOARDING_TOKEN='" + tok + "' sh"
		}
		got := tokens.Line(base, kind, tok)
		if got != want {
			t.Errorf("%s line is not %q", kind, strings.ReplaceAll(strings.ReplaceAll(want, tok, "<token>"), dk, "<key>"))
		}
		// qits-landing puts the token's environment before the last sh.
		if !strings.HasSuffix(got, " sh") || (kind != apigen.KindTarget && !strings.HasSuffix(got, " | sh")) {
			t.Errorf("%s line does not end in | sh", kind)
		}
	}
}
