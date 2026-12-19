// Package config loads qits-onboarding's runtime configuration from the
// environment. Every value has a default, so the deployer sets none of them.
package config

import (
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// IngressConfig controls direct TLS, the credential gate and CORS
// (`ingress: direct` in deployments.yml).
type IngressConfig struct {
	TLS  bool
	Gate bool
	CORS bool
}

// Config is the complete runtime configuration.
type Config struct {
	AppName         string
	Domain          string
	Addr            string
	TLSAddr         string
	DBRetryDeadline time.Duration
	Ingress         IngressConfig
	// PublicClaim switches the claim of /onboarding on qits-public; the claim
	// itself comes with qits-4239.
	PublicClaim bool
	// PublicBase is the public page and one-line script, written into every
	// mint answer: <base>/#t=<token>, <base>/redeem, curl -fsSL <base> | sh.
	PublicBase string
	// DefaultTTL is a mint's lifetime when it names none; MaxTTL the longest
	// it may name. MinTTL is fixed.
	DefaultTTL time.Duration
	MaxTTL     time.Duration
	// The peers this service calls, each with its path prefix.
	NetworkAccessURL string
	IdpURL           string
	SystemURL        string
}

// MinTTL is the shortest lifetime a mint may name.
const MinTTL = time.Hour

// Defaults is the configuration for domain with no variable set. With no
// domain the addresses are left empty.
func Defaults(domain string) Config {
	c := Config{
		AppName:         "qits-onboarding",
		Domain:          domain,
		Addr:            ":8080",
		TLSAddr:         ":443",
		DBRetryDeadline: 14 * time.Second,
		Ingress:         IngressConfig{TLS: true, Gate: true, CORS: true},
		PublicClaim:     true,
		DefaultTTL:      24 * time.Hour,
		MaxTTL:          168 * time.Hour,
	}
	if domain != "" {
		c.PublicBase = "https://public.qits." + domain + "/onboarding"
		c.NetworkAccessURL = "https://network-access.qits." + domain + "/network-access"
		c.IdpURL = "https://idp.qits." + domain + "/idp"
		c.SystemURL = "https://system.qits." + domain + "/system"
	}
	return c
}

// Load reads the configuration from the process environment.
func Load() (Config, error) {
	c := Defaults(strings.TrimSpace(os.Getenv("QITS_DOMAIN")))
	c.AppName = envString("QITS_APP_NAME", c.AppName)
	c.Addr = envString("QITS_HTTP_ADDR", c.Addr)
	c.TLSAddr = envString("QITS_HTTPS_ADDR", envString("QITS_TLS_ADDR", c.TLSAddr))
	c.Ingress.TLS = envBool("QITS_INGRESS_TLS_ENABLED", c.Ingress.TLS)
	c.Ingress.Gate = envBool("QITS_INGRESS_AUTH_ENABLED", c.Ingress.Gate)
	c.Ingress.CORS = envBool("QITS_INGRESS_CORS_ENABLED", c.Ingress.CORS)
	c.PublicClaim = envBool("QITS_PUBLIC_CLAIM_ENABLED", c.PublicClaim)
	c.PublicBase = strings.TrimRight(envString("QITS_ONBOARDING_PUBLIC_BASE", c.PublicBase), "/")
	c.NetworkAccessURL = strings.TrimRight(envString("QITS_NETWORK_ACCESS_URL", c.NetworkAccessURL), "/")
	c.IdpURL = strings.TrimRight(envString("QITS_IDP_URL", c.IdpURL), "/")
	c.SystemURL = strings.TrimRight(envString("QITS_SYSTEM_URL", c.SystemURL), "/")

	var err error
	if c.DBRetryDeadline, err = envDuration("QITS_DB_RETRY_DEADLINE", c.DBRetryDeadline); err != nil {
		return Config{}, err
	}
	if c.DefaultTTL, err = envDuration("QITS_ONBOARDING_DEFAULT_TTL", c.DefaultTTL); err != nil {
		return Config{}, err
	}
	if c.MaxTTL, err = envDuration("QITS_ONBOARDING_MAX_TTL", c.MaxTTL); err != nil {
		return Config{}, err
	}
	return c, c.Validate()
}

// Validate refuses a configuration the service cannot mint with.
func (c Config) Validate() error {
	if c.MaxTTL < MinTTL {
		return fmt.Errorf("QITS_ONBOARDING_MAX_TTL=%s is below the minimum lifetime %s", c.MaxTTL, MinTTL)
	}
	if c.DefaultTTL < MinTTL || c.DefaultTTL > c.MaxTTL {
		return fmt.Errorf("QITS_ONBOARDING_DEFAULT_TTL=%s is not between %s and QITS_ONBOARDING_MAX_TTL=%s", c.DefaultTTL, MinTTL, c.MaxTTL)
	}
	for name, v := range map[string]string{
		"QITS_ONBOARDING_PUBLIC_BASE": c.PublicBase,
		"QITS_SYSTEM_URL":             c.SystemURL,
	} {
		if v == "" {
			return fmt.Errorf("%s is not set and there is no QITS_DOMAIN to derive it from", name)
		}
		if u, err := url.Parse(v); err != nil || u.Scheme == "" || u.Host == "" {
			return fmt.Errorf("%s=%q is not an absolute URL", name, v)
		}
	}
	return nil
}

func envString(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func envBool(key string, def bool) bool {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return def
	}
	return b
}

func envDuration(key string, def time.Duration) (time.Duration, error) {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("%s=%q: %w", key, v, err)
	}
	return d, nil
}
