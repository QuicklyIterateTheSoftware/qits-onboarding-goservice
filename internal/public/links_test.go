package public_test

import (
	"strings"
	"testing"

	"qits.wohlben.eu/qits-onboarding-goservice/internal/apigen"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/config"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/public"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/tokens"
)

// The public ingress is at port 8443 until it takes 443 (qits-5347): the port
// stays in everything that is handed out.
func TestTheLinksKeepAPort(t *testing.T) {
	t.Setenv("QITS_DOMAIN", "example.test")
	t.Setenv("QITS_PUBLIC_ENDPOINT_HOST", "qits.public.example.test")
	t.Setenv("QITS_PUBLIC_ENDPOINT_PORT", "8443")
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	const origin = "https://qits.public.example.test:8443"
	links := public.LinksOf(cfg)
	script, err := public.Script(links)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"BASE='" + origin + "/onboarding'",
		"CLI_URL='" + origin + "/artifacts/public/cli/qits/latest'"} {
		if !strings.Contains(script, want) {
			t.Errorf("the script lacks %s", want)
		}
	}
	page, err := public.Page(links)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"base":"` + origin + `/onboarding"`,
		`"cli":"` + origin + `/artifacts/public/cli/qits/latest"`,
		`"apk":"` + origin + `/artifacts/public/apk/qits-landing-kotlinapp/latest"`} {
		if !strings.Contains(page, want) {
			t.Errorf("the page lacks %s", want)
		}
	}
	token := "qits_onb_d_" + strings.Repeat("a", 43)
	if got := tokens.PageURL(cfg.PublicBase, token); got != origin+"/onboarding/#t="+token {
		t.Errorf("page url %q", got)
	}
	if got := tokens.Line(cfg.PublicBase, apigen.KindDevice, token); got != "curl -fsSL "+origin+"/onboarding | sh" {
		t.Errorf("line %q", got)
	}
}
