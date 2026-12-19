package public_test

import (
	"context"
	"regexp"
	"strings"
	"testing"
	"time"

	"qits.wohlben.eu/qits-onboarding-goservice/internal/clients"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/public"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/testkit"
)

var links = public.Links{Base: "https://public.qits.example.test/onboarding",
	CLI:    "https://public.qits.example.test/artifacts/public/cli/qits/latest",
	APK:    "https://public.qits.example.test/artifacts/public/apk/qits-landing-kotlinapp/latest",
	System: "https://system.qits.example.test/system", TargetsPage: "https://landing.qits.example.test/system/targets"}

// pageScript is the page's own script: the last inline <script>, after the
// config and the vendored QR encoder.
func pageScript(t *testing.T) (page, script string) {
	t.Helper()
	page, err := public.Page(links)
	if err != nil {
		t.Fatal(err)
	}
	i := strings.LastIndex(page, "<script>")
	j := strings.LastIndex(page, "</script>")
	if i < 0 || j < i {
		t.Fatal("the page has no script")
	}
	return page, page[i:j]
}

// TestThePageNeverSendsThePrivateKey holds the page to its promise: the one
// request it makes is the redeem, its body is built from the token, the
// public key and the name alone, and nothing is stored or sent elsewhere.
func TestThePageNeverSendsThePrivateKey(t *testing.T) {
	page, script := pageScript(t)

	// Nothing on the whole page, the vendored encoder included, reaches the
	// network or storage but the one fetch.
	if n := strings.Count(page, "fetch("); n != 1 {
		t.Fatalf("the page calls fetch %d times, want once", n)
	}
	for _, banned := range []string{"XMLHttpRequest", "sendBeacon", "WebSocket", "EventSource", "localStorage",
		"sessionStorage", "indexedDB", "document.cookie", "postMessage", "window.open", "importScripts",
		"new Image", ".submit(", "action=", "<img", "<iframe", "<link", "src=\"http", "Worker("} {
		if strings.Contains(page, banned) {
			t.Errorf("the page uses %q", banned)
		}
	}

	// The fetch goes to the redeem, and its body is exactly {token, publicKey, name}.
	call := regexp.MustCompile(`(?s)var body = (JSON\.stringify\(\{[^}]*\}\));\s*return fetch\("redeem", \{(.*?)\}\)`).FindStringSubmatch(script)
	if call == nil {
		t.Fatal("the redeem's fetch is not where the test expects it; keep the body built right before it")
	}
	if call[1] != "JSON.stringify({ token: token, publicKey: keys.publicKey, name: name })" {
		t.Errorf("the redeem body is %s", call[1])
	}
	opts := call[2]
	if !strings.Contains(opts, "body: body") || !strings.Contains(opts, `credentials: "omit"`) {
		t.Errorf("the fetch options are %s", opts)
	}
	if strings.Contains(call[0], "privateKey") || strings.Contains(call[0], "keys,") || strings.Contains(call[0], "keys)") {
		t.Errorf("the redeem request can carry the private key: %s", call[0])
	}

	// The private key goes into the rendered config and nowhere else: made
	// from WebCrypto's pair (pair.privateKey, exported once), kept as
	// keys.privateKey and shown.privateKey, and passed to render.
	for _, use := range regexp.MustCompile(`[A-Za-z_.]*privateKey[A-Za-z_]*`).FindAllString(script, -1) {
		switch use {
		case "privateKey", "keys.privateKey", "shown.privateKey", "pair.privateKey":
		default:
			t.Errorf("the private key is used as %q", use)
		}
	}
}

func TestThePageIsSelfContained(t *testing.T) {
	page, _ := pageScript(t)
	for _, external := range []string{"<script src", "@import", "url(http", "https://fonts", "cdn"} {
		if strings.Contains(page, external) {
			t.Errorf("the page loads %q", external)
		}
	}
	if !strings.Contains(page, `{"apk":"`+links.APK+`","base":"`+links.Base+`","cli":"`+links.CLI+`"}`) {
		t.Errorf("the page's config is not the links")
	}
}

func TestTheHelperIsFetchedAtBootAndKeptCurrent(t *testing.T) {
	na := testkit.NewNetworkAccess(t)
	client := clients.NewNetworkAccess(na.URL, staticBearer(testkit.ServiceBearer))
	h := &public.Helper{Fetch: client.NodeTunnel, Every: 50 * time.Millisecond, Retry: 10 * time.Millisecond, BootWait: time.Hour}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go h.Run(ctx)

	// network-access has none yet: readiness waits, nothing is served.
	time.Sleep(50 * time.Millisecond)
	if h.Ready(ctx) == nil || h.Bytes() != nil {
		t.Fatal("ready with no helper")
	}
	na.SetHelper([]byte("helper v1"))
	waitFor(t, func() bool { return string(h.Bytes()) == "helper v1" })
	if err := h.Ready(ctx); err != nil {
		t.Errorf("not ready after the fetch: %v", err)
	}
	na.SetHelper([]byte("helper v2"))
	waitFor(t, func() bool { return string(h.Bytes()) == "helper v2" })
	// A failed refresh keeps the last good helper.
	na.SetHelper(nil)
	time.Sleep(120 * time.Millisecond)
	if string(h.Bytes()) != "helper v2" {
		t.Errorf("a failed refresh dropped the helper: %q", h.Bytes())
	}
	for _, c := range na.Calls() {
		if c.Op != "helper" || c.Authorization != "Bearer "+testkit.ServiceBearer {
			t.Errorf("a call %+v", c)
		}
	}
}

func TestReadinessWaitsForTheHelperOnlySoLong(t *testing.T) {
	na := testkit.NewNetworkAccess(t)
	client := clients.NewNetworkAccess(na.URL, staticBearer(testkit.ServiceBearer))
	h := &public.Helper{Fetch: client.NodeTunnel, Retry: 10 * time.Millisecond, BootWait: 100 * time.Millisecond}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go h.Run(ctx)
	waitFor(t, func() bool { return h.Ready(ctx) == nil })
	if h.Bytes() != nil {
		t.Errorf("a helper from nowhere")
	}
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

type staticBearer string

func (s staticBearer) Token(context.Context) (string, error) { return string(s), nil }
