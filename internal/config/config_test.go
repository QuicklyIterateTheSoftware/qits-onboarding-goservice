package config

import (
	"testing"
	"time"
)

func TestDefaultsFollowTheDomain(t *testing.T) {
	t.Setenv("QITS_DOMAIN", "example.test")
	t.Setenv("QITS_PUBLIC_ENDPOINT_HOST", "")
	t.Setenv("QITS_PUBLIC_ENDPOINT_PORT", "")
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.PublicBase != "https://public.qits.example.test/onboarding" {
		t.Errorf("public base %q", c.PublicBase)
	}
	if c.SystemURL != "https://system.qits.example.test/system" {
		t.Errorf("system url %q", c.SystemURL)
	}
	if c.NetworkAccessURL != "https://network-access.qits.example.test/network-access" || c.IdpURL != "https://idp.qits.example.test/idp" {
		t.Errorf("peer urls %q %q", c.NetworkAccessURL, c.IdpURL)
	}
	if c.DefaultTTL != 24*time.Hour || c.MaxTTL != 168*time.Hour || !c.PublicClaim {
		t.Errorf("defaults %+v", c)
	}
}

func TestThePublicLinksFollowTheDeployersEndpoint(t *testing.T) {
	const fallback = "https://public.qits.example.test"
	for _, tc := range []struct{ name, host, port, origin string }{
		{"port 8443", "qits.public.example.test", "8443", "https://qits.public.example.test:8443"},
		{"port 443 is left out", "qits.public.example.test", "443", "https://qits.public.example.test"},
		{"no port", "qits.public.example.test", "", fallback},
		{"no host", "", "8443", fallback},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("QITS_DOMAIN", "example.test")
			t.Setenv("QITS_PUBLIC_ENDPOINT_HOST", tc.host)
			t.Setenv("QITS_PUBLIC_ENDPOINT_PORT", tc.port)
			c, err := Load()
			if err != nil {
				t.Fatal(err)
			}
			for got, path := range map[string]string{
				c.PublicBase: "/onboarding",
				c.CLIURL:     "/artifacts/public/cli/qits/latest",
				c.APKURL:     "/artifacts/public/apk/qits-landing-kotlinapp/latest",
			} {
				if got != tc.origin+path {
					t.Errorf("%q, not %q", got, tc.origin+path)
				}
			}
			// The private addresses stay on the domain.
			if c.SignInURL != "https://idp.qits.example.test/idp" {
				t.Errorf("sign-in %q", c.SignInURL)
			}

			t.Setenv("QITS_ONBOARDING_PUBLIC_BASE", "https://elsewhere.test:9443/onb/")
			if c, err = Load(); err != nil || c.PublicBase != "https://elsewhere.test:9443/onb" {
				t.Errorf("override: %q %v", c.PublicBase, err)
			}
		})
	}
}

func TestOverrides(t *testing.T) {
	t.Setenv("QITS_DOMAIN", "example.test")
	t.Setenv("QITS_ONBOARDING_PUBLIC_BASE", "https://elsewhere.test/onb/")
	t.Setenv("QITS_ONBOARDING_DEFAULT_TTL", "2h")
	t.Setenv("QITS_ONBOARDING_MAX_TTL", "12h")
	t.Setenv("QITS_PUBLIC_CLAIM_ENABLED", "false")
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.PublicBase != "https://elsewhere.test/onb" || c.DefaultTTL != 2*time.Hour || c.MaxTTL != 12*time.Hour || c.PublicClaim {
		t.Errorf("overrides %+v", c)
	}
}

func TestRefusesAnUnusableTTL(t *testing.T) {
	t.Setenv("QITS_DOMAIN", "example.test")
	t.Setenv("QITS_ONBOARDING_DEFAULT_TTL", "200h")
	if _, err := Load(); err == nil {
		t.Error("a default above the maximum loaded")
	}
}

func TestRefusesNoDomainAndNoAddresses(t *testing.T) {
	t.Setenv("QITS_DOMAIN", "")
	if _, err := Load(); err == nil {
		t.Error("no public base loaded")
	}
}
