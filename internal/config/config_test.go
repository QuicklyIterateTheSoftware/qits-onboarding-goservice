package config

import (
	"testing"
	"time"
)

func TestDefaultsFollowTheDomain(t *testing.T) {
	t.Setenv("QITS_DOMAIN", "example.test")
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
