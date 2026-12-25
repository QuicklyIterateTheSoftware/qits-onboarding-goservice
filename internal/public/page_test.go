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
	call := regexp.MustCompile(`(?s)var body = (JSON\.stringify\(\{[^}]*\}\));\s*return fetch\(withKey\("redeem", key\), \{(.*?)\}\)`).FindStringSubmatch(script)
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

// The config can be saved: a button builds a Blob from the text on screen and
// clicks a download link, all in the page; nothing else carries the config.
func TestThePageOffersTheConfigAsADownloadWithoutSendingIt(t *testing.T) {
	page, script := pageScript(t)
	for _, want := range []string{`id="download-button"`, "Download qits.conf", `a.download = "qits.conf"`,
		"URL.createObjectURL(blob)", "URL.revokeObjectURL(url)", `new Blob([$("config").value]`} {
		if !strings.Contains(page, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	if strings.Contains(page, "no downloads") {
		t.Error("the page still says it allows no downloads")
	}
	// The one fetch is the redeem; the download handler makes no request.
	if n := strings.Count(script, "fetch("); n != 1 || !strings.Contains(script, `fetch(withKey("redeem", key)`) {
		t.Errorf("the page's fetches: %d, want the one to redeem", n)
	}
	h := regexp.MustCompile(`(?s)\$\("download-button"\)\.addEventListener.*?\n  \}\);`).FindString(script)
	if h == "" {
		t.Fatal("the download handler is not where the test expects it")
	}
	for _, banned := range []string{"fetch(", "XMLHttpRequest", "sendBeacon", "keys."} {
		if strings.Contains(h, banned) {
			t.Errorf("the download handler uses %q", banned)
		}
	}
	// A phone browser appends .txt to a text/plain download; the WireGuard app wants .conf.
	if !strings.Contains(page, `type: "application/octet-stream"`) || strings.Contains(page, `type: "text/plain"`) {
		t.Errorf("the config download must be application/octet-stream, so phones keep the .conf name")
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

// qits-5197: the page derives the download key from the token, sends it on the
// redeem (Qits-Key, and ?k= for the preflight, which carries no header), puts
// it on the APK and CLI links, and takes ?k= out of the address bar with #t=.
func TestThePageCarriesTheTokensKey(t *testing.T) {
	_, script := pageScript(t)
	for _, want := range []string{
		// the key is everything between qits_onb_<k>_ and the ~
		`function keyOf(token) {`,
		`/^qits_onb_[pdwt]_(qk1\.[A-Za-z0-9_-]{11}\.[A-Za-z0-9_-]{32}\.[A-Za-z0-9_-]{86})~[A-Za-z0-9_-]+$/`,
		// the redeem
		`if (key) { headers["Qits-Key"] = key; }`,
		`fetch(withKey("redeem", key), {`,
		`method: "POST", headers: headers, body: body,`,
		// the links
		`var apk = withKey(cfg.apk, key), cli = withKey(cfg.cli, key);`,
		`$("apk-link").href = apk;`, `$("cli-link").href = cli;`,
		`showLinks(keyOf($("token").value.trim()));`,
		// the address bar: k and the fragment go
		`!/^k(=|$)/.test(p)`,
		`history.replaceState(null, "", location.pathname + (query ? "?" + query : ""));`,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("the page's script lacks %q", want)
		}
	}
	// The address shown is the plain one, never with the key.
	for _, banned := range []string{`textContent = apk`, `textContent = cli`} {
		if strings.Contains(script, banned) {
			t.Errorf("the page shows the key in an address: %q", banned)
		}
	}
}
