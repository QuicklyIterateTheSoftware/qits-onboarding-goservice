// Package contracts_test is qits-onboarding's contracts suite: the OpenAPI
// check, the golden masters its consumers (the qits CLI, qits-landing,
// qits-system) build their pacts from, the published consumer pacts it
// verifies, its own pacts and the call guard.
package contracts_test

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/pact-foundation/pact-go/v2/models"
	"github.com/pact-foundation/pact-go/v2/provider"

	certificatesgoldenmasters "qits.wohlben.eu/qits-certificates-golden-masters"
	idpgoldenmasters "qits.wohlben.eu/qits-idp-golden-masters"
	"qits.wohlben.eu/qits-integrations-golib/auth"
	"qits.wohlben.eu/qits-integrations-golib/contracts"
	"qits.wohlben.eu/qits-integrations-golib/tlscert"
	systemgoldenmasters "qits.wohlben.eu/qits-system-golden-masters"

	"qits.wohlben.eu/qits-onboarding-goservice/internal/api"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/clients"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/config"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/public"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/testkit"
)

const consumerName = "qits-onboarding-goservice"

// systemCallSite is the call to qits-system's targets API.
const systemCallSite = "internal/clients.System.Target"

func TestMain(m *testing.M) {
	contracts.RoleFindingsFail = true
	testkit.Main(m)
}

// mintedAt is the clock of the tokens the contracts mint: a token carries its
// download key, signed over its expiry, so a fixed clock (and the harness's
// fixed signing key) make the token the same every run. The masters freeze the
// instants anyway.
var mintedAt = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func start(t *testing.T) (*testkit.Env, *providerStates, func(*http.Request)) {
	env := testkit.Start(t)
	env.Tokens.Now = func() time.Time { return mintedAt }
	bearer := env.Idp.Mint(t, operator, "qits:admin", "qits:system")
	prepare := func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+bearer) }
	return env, &providerStates{t: t, env: env}, prepare
}

// specPaths registers a route under the path the document gives it: only Go
// writes {$} for a path that ends there. As a subtree it stands for every
// method, or it would conflict with the subtree of the health probes.
type specPaths struct{ contracts.Mux }

func (m specPaths) Handle(pattern string, handler http.Handler) {
	if path, ends := strings.CutSuffix(pattern, "{$}"); ends {
		pattern = path[strings.Index(path, "/"):]
	}
	m.Mux.Handle(pattern, handler)
}

// HandleFunc leaves out the page's 404 to the other methods, no operation: its
// path is the one Handle registers.
func (m specPaths) HandleFunc(pattern string, handler func(http.ResponseWriter, *http.Request)) {
	if !strings.HasSuffix(pattern, "{$}") {
		m.Mux.HandleFunc(pattern, handler)
	}
}

// TestOpenAPI holds docs/openapi.yml to the routes.
func TestOpenAPI(t *testing.T) {
	contracts.CheckOpenAPI(t, contracts.OpenAPIOptions{
		Register: func(mux contracts.Mux) {
			api.Register(mux, api.Deps{})
			if err := public.Register(specPaths{mux}, public.Deps{Links: public.LinksOf(config.Defaults(testkit.Domain))}); err != nil {
				t.Fatal(err)
			}
		},
	})
}

// TestGoldenMasters replays golden-masters/index.json against the service.
func TestGoldenMasters(t *testing.T) {
	env, s, prepare := start(t)
	contracts.CheckGoldenMasters(t, contracts.GoldenOptions{
		// Both sides: the private API and the public redeem.
		BaseURL: env.ContractURL,
		Prepare: prepare,
		Setup:   s.setUp,
	})
}

// setUp empties the service and brings it into one state of the golden masters.
func (s *providerStates) setUp(t *testing.T, state string) map[string]any {
	setup, ok := s.handlers()[state]
	if !ok {
		t.Fatalf("no provider state %q", state)
	}
	s.t = t
	s.env.Reset(t)
	return setup()
}

// TestRoles holds the roles docs/openapi.yml names to the running service, the
// public side included.
func TestRoles(t *testing.T) {
	env, s, _ := start(t)
	contracts.CheckRoles(t, contracts.RolesOptions{
		Golden: contracts.GoldenOptions{BaseURL: env.ContractURL, Setup: s.setUp},
		Authorization: func(t *testing.T, roles ...string) string {
			return "Bearer " + env.Idp.Mint(t, "caller", roles...)
		},
	})
}

// TestConsumerPacts verifies the pacts the deployed consumers published for
// contracts.provider, and fails when there is none. On a platform that never
// had one, the release leaves this test out (qits-4846).
func TestConsumerPacts(t *testing.T) {
	const name = consumerName
	dir := os.Getenv(contracts.DeployedPactsDirEnv)
	if dir == "" {
		dir = contracts.FetchDeployedPacts(t, name)
	}
	files, err := contracts.FindPacts(name, nil, dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatalf("no deployed consumer has a pact for %s, so nothing is verified", name)
	}
	env, s, prepare := start(t)
	handlers := models.StateHandlers{}
	for state, setup := range s.handlers() {
		setup := setup
		handlers[state] = func(setUp bool, ps models.ProviderState) (models.ProviderStateResponse, error) {
			if !setUp {
				return nil, nil
			}
			s.t = t
			s.params = stateParams(ps.Parameters)
			env.Reset(t)
			return models.ProviderStateResponse(setup()), nil
		}
	}
	contracts.Verify(t, contracts.Options{
		Provider:         name,
		DeployedPactsDir: dir,
		Required:         true,
		Request: provider.VerifyRequest{
			ProviderBaseURL: env.ContractURL,
			StateHandlers:   handlers,
			RequestFilter: func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Header.Get("Authorization") == "" {
						prepare(r)
					}
					next.ServeHTTP(w, r)
				})
			},
		},
	})
}

type bearer string

func (b bearer) Token(context.Context) (string, error) { return string(b), nil }

// ownPacts are this service's calls: qits-system's target read (the TARGET
// mint's check), qits-network-access's enrollment, node join, revoke and node
// helper and qits-idp's register token (the redeem, networkaccess_pact_test.go),
// and the idp and certificates calls of the golib kits.
func ownPacts(t *testing.T) []contracts.ConsumerPact {
	t.Helper()
	system := contracts.MustReadGoldenMasters(t, systemgoldenmasters.FS, "qits-system-goservice")
	systemPact := system.Pact(t, consumerName, nil,
		contracts.GoldenRow{
			Trigger:     contracts.OnOperation("mintToken"),
			State:       "a declared target",
			OperationID: "getTarget",
			Client:      systemCallSite,
			Consumes:    []string{"id"},
			Call: func(ctx context.Context, base string, op contracts.Operation) error {
				c := clients.NewSystem(base+"/system", bearer("a-contract-test-bearer"))
				target, err := c.Target(ctx, op.Params["targetId"])
				if err == nil && target.ID != op.Params["targetId"] {
					err = fmt.Errorf("the target reads %+v", target)
				}
				return err
			},
		},
	)
	return contracts.Merge(t,
		contracts.IdpPact(t, idpgoldenmasters.FS, contracts.IdpCalls{
			Discover:          auth.PactDiscover,
			JWKS:              auth.PactJWKS,
			Mint:              auth.PactMint,
			Grant:             auth.PactGrant,
			IntrospectToken:   auth.PactIntrospectToken,
			IntrospectSession: auth.PactIntrospectSession,
		}),
		contracts.CertificatesPact(t, certificatesgoldenmasters.FS, contracts.CertificatesCalls{
			Fetch: tlscert.PactFetch,
		}),
		systemPact,
		networkAccessPact(),
		idpRegisterTokensPact(t),
	)
}

func TestOwnPacts(t *testing.T) {
	for _, p := range ownPacts(t) {
		p.Run(t)
	}
}

func TestEveryCallHasAPact(t *testing.T) {
	contracts.Guard(t, contracts.GuardOptions{Pacts: ownPacts(t)})
}

// stateParams are the parameters a pact gives a provider state. The verifier hands
// a pact-js consumer's {name, params} state over with them nested under "params".
func stateParams(p map[string]any) map[string]any {
	if nested, ok := p["params"].(map[string]any); ok {
		return nested
	}
	return p
}
