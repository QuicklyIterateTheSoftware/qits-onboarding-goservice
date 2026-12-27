// Package config loads qits-onboarding's runtime configuration from the
// environment. Every value has a default, so the deployer sets none of them.
package config

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"qits.wohlben.eu/qits-integrations-golib/publicclaim"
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
	// PublicClaim switches the claim of /onboarding at both public entries.
	PublicClaim bool
	// PublicBase is the public page and one-line script, written into every
	// mint answer: <base>/#t=<token>, <base>/redeem, curl -fsSL <base> | sh.
	// Like CLIURL and APKURL it is on the public ingress when the deployer
	// names it, else on qits-public.
	PublicBase string
	// DefaultTTL is a mint's lifetime when it names none; MaxTTL the longest
	// it may name. MinTTL is fixed.
	DefaultTTL time.Duration
	MaxTTL     time.Duration
	// The peers this service calls, each with its path prefix.
	NetworkAccessURL string
	IdpURL           string
	SystemURL        string
	// The addresses the public side hands out: the sign-in (next.idp, and the
	// base of next.register), the qits CLI and the Android app on the public
	// host, the system service a node reaches over its new tunnel and the page
	// a target's line comes from. All but the CLI and the app are derived from
	// the domain.
	SignInURL      string
	CLIURL         string
	APKURL         string
	SystemPageURL  string
	TargetsPageURL string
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
		c.publicLinks("https://public.qits." + domain)
		c.NetworkAccessURL = "https://network-access.qits." + domain + "/network-access"
		c.IdpURL = "https://idp.qits." + domain + "/idp"
		c.SystemURL = "https://system.qits." + domain + "/system"
		c.SignInURL = "https://idp.qits." + domain + "/idp"
		c.SystemPageURL = "https://system.qits." + domain + "/system"
		c.TargetsPageURL = "https://landing.qits." + domain + "/system/targets"
	}
	return c
}

// publicLinks sets the addresses on the public host at origin.
func (c *Config) publicLinks(origin string) {
	c.PublicBase = origin + "/onboarding"
	c.CLIURL = origin + "/artifacts/public/cli/qits/latest"
	c.APKURL = origin + "/artifacts/public/apk/qits-landing-kotlinapp/latest"
}

// endpointOrigin is the service's public host on the public ingress, as the
// deployer names it, or "" without both variables. Port 443 is left out, as
// clients do, so the links stay the same when the ingress moves there.
func endpointOrigin() string {
	host := strings.TrimSpace(os.Getenv(publicclaim.EnvEndpointHost))
	port := strings.TrimSpace(os.Getenv(publicclaim.EnvEndpointPort))
	switch {
	case host == "" || port == "":
		return ""
	case port == publicclaim.DefaultPort:
		return "https://" + host
	}
	return "https://" + net.JoinHostPort(host, port)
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
	if origin := endpointOrigin(); origin != "" {
		c.publicLinks(origin)
	}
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
