// Package ingress puts the platform edge's CORS rules, browser session gate
// and credential normalizer in front of qits-onboarding (`ingress: direct`).
package ingress

import (
	"net/http"

	"qits.wohlben.eu/qits-integrations-golib/auth"
	"qits.wohlben.eu/qits-integrations-golib/cors"
)

// HealthPaths are the deployer's probes; only these are open without a credential.
var HealthPaths = []string{
	"/onboarding/q/health",
	"/onboarding/q/health/live",
	"/onboarding/q/health/ready",
	"/onboarding/q/health/started",
}

// SessionPaths are the pages a browser may reach with a qits-session cookie.
var SessionPaths = []string{
	"/onboarding/q/openapi",
}

// Options configure Wrap.
type Options struct {
	Session *auth.SessionGate
	Gate    *auth.Normalizer
	CORS    bool
	Domain  string
}

// Wrap puts CORS, the session gate and the normalizer in front of h.
func Wrap(h http.Handler, o Options) http.Handler {
	out := h
	if o.Gate != nil {
		o.Gate.HealthPaths = append([]string{}, HealthPaths...)
		out = o.Gate.Middleware(out)
	}
	if o.Session != nil {
		if len(o.Session.Paths) == 0 {
			o.Session.Paths = append([]string{}, SessionPaths...)
		}
		out = o.Session.Middleware(out)
	}
	if o.CORS {
		out = cors.Middleware(o.Domain)(out)
	}
	return out
}
