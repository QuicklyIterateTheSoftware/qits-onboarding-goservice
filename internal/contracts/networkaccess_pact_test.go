package contracts_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/pact-foundation/pact-go/v2/consumer"
	"github.com/pact-foundation/pact-go/v2/matchers"

	idpgoldenmasters "qits.wohlben.eu/qits-idp-golden-masters"
	"qits.wohlben.eu/qits-integrations-golib/contracts"

	"qits.wohlben.eu/qits-onboarding-goservice/internal/clients"
)

// qits-network-access-service publishes its golden masters as maven and npm
// packages only (its release.yml: packages [maven, npm]), not as a Go module,
// so this pact is written by hand as qits-gateway-service writes its own:
// the provider states, their params and the answers copied from its golden
// masters on main (golden-masters/index.json, the states qits-4229 added),
// every leaf matched by type or by the regex of its kind.
const (
	networkAccess = "qits-network-access-service"

	// The states, as qits-network-access names them (ProviderStates.java).
	aDeviceToEnroll    = "a device to enroll behind an announced private edge"
	anEnrolledDevice   = "an enrolled device peer behind an announced private edge"
	noEdgeReported     = "no private edge has reported itself"
	aTargetToJoin      = "a target to join behind an announced private edge"
	aDevicePeer        = "a device peer behind an announced private edge"
	anAnnouncedEdge    = "an announced private edge"
	enrollKey          = "AAAABgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAc="
	joinKey            = "AAAABQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAc="
	firstID            = "00000000-0000-4000-8000-000000000001"
	helperStandIn      = "qits-node-tunnel stand-in for the suite\n"
	enrolledPeer       = "00000000-0000-4000-8000-000000000002"
	newOwner           = "8d2e3f4a-5b6c-4d7e-9f80-a1b2c3d4e5f6"
	networkAccessSites = "internal/clients.NetworkAccess."

	uuidRegex = `^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`
	ipv4      = `^\d{1,3}(\.\d{1,3}){3}$`
	cidr      = `^\d{1,3}(\.\d{1,3}){3}/\d{1,2}$`
	wgKey     = `^[A-Za-z0-9+/]{43}=$`
)

var (
	naBearer = matchers.Term("Bearer a-contract-test-bearer", `^Bearer .+$`)
	jsonType = matchers.Term("application/json", "application/json.*")
	redeem   = contracts.OnOperation("redeemToken")
	handOver = contracts.OnSchedule("the PERSON hand-over, every 60 s (internal/adopt)")
)

func naClient(base string) *clients.NetworkAccess {
	return clients.NewNetworkAccess(base+"/network-access", bearer("a-contract-test-bearer"))
}

// tunnelBody is TunnelDto as the golden masters record it.
func tunnelBody() map[string]any {
	return map[string]any{
		"peerId":   matchers.Term("00000000-0000-4000-8000-000000000002", uuidRegex),
		"tunnelIp": matchers.Term("100.96.0.10", ipv4),
		"edge": matchers.Like(map[string]any{
			"publicKey":     matchers.Term("AAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAc=", wgKey),
			"publicAddress": matchers.Like("46.224.171.33"),
			"listenPort":    matchers.Like(47812),
			"dnsAddress":    matchers.Term("100.96.0.1", ipv4),
			"tunnelCidr":    matchers.Term("100.96.0.0/24", cidr),
			"mtu":           matchers.Like(1380),
			"domain":        matchers.Like("wohlben.eu"),
		}),
	}
}

func enrollRequest(b *consumer.V4RequestBuilder) { enrollRequestAs(b, "MANUAL") }

func enrollRequestAs(b *consumer.V4RequestBuilder, management string) {
	b.Header("Authorization", naBearer)
	b.Header("Content-Type", matchers.S("application/json"))
	b.JSONBody(map[string]any{
		"ownerUserId": matchers.Like("7c1d2e3f-4a5b-4c6d-8e7f-9a0b1c2d3e4f"),
		"name":        matchers.Like("phone"),
		"publicKey":   matchers.Term(enrollKey, wgKey),
		"management":  management,
	})
}

func enroll(ctx context.Context, base string) (*clients.Tunnel, error) {
	return naClient(base).Enroll(ctx, "7c1d2e3f-4a5b-4c6d-8e7f-9a0b1c2d3e4f", "phone", enrollKey, "MANUAL")
}

func wantErr(err, want error) error {
	if !errors.Is(err, want) {
		return fmt.Errorf("want %v, got %v", want, err)
	}
	return nil
}

// handOverExchange is POST /enrollments/{peerId}/owner {ownerUserId}
// answering status with body.
func handOverExchange(peerID string, status int, body map[string]any) func(*consumer.V4UnconfiguredInteraction) *consumer.V4InteractionWithResponse {
	return func(i *consumer.V4UnconfiguredInteraction) *consumer.V4InteractionWithResponse {
		path := matchers.FromProviderState("/network-access/api/enrollments/${peerId}/owner", "/network-access/api/enrollments/"+peerID+"/owner")
		return i.WithRequestPathMatcher("POST", path, func(b *consumer.V4RequestBuilder) {
			b.Header("Authorization", naBearer)
			b.Header("Content-Type", matchers.S("application/json"))
			b.JSONBody(map[string]any{"ownerUserId": matchers.Like(newOwner)})
		}).WillRespondWith(status, func(b *consumer.V4ResponseBuilder) {
			b.Header("Content-Type", jsonType)
			b.JSONBody(body)
		})
	}
}

// networkAccessPact is everything this service asks qits-network-access:
// the redeem's enrollment (and its two refusals), the node join, the revoke
// of a peer whose redeem failed, the PERSON hand-over (and its peer-gone
// refusal) and the node helper it serves to the public.
func networkAccessPact() contracts.ConsumerPact {
	refusal := func(status int, code string) func(*consumer.V4UnconfiguredInteraction) *consumer.V4InteractionWithResponse {
		return func(i *consumer.V4UnconfiguredInteraction) *consumer.V4InteractionWithResponse {
			return i.WithRequest("POST", "/network-access/api/enrollments", enrollRequest).
				WillRespondWith(status, func(b *consumer.V4ResponseBuilder) {
					b.Header("Content-Type", jsonType)
					b.JSONBody(map[string]any{"message": matchers.Like("refused"), "error": code})
				})
		}
	}
	return contracts.ConsumerPact{Consumer: consumerName, Provider: networkAccess, Rows: []contracts.Row{
		{
			Trigger: redeem, State: aDeviceToEnroll, OperationID: "enrollPeer",
			Params: map[string]any{"ownerUserId": firstID, "publicKey": enrollKey},
			Client: networkAccessSites + "Enroll",
			Exchange: func(i *consumer.V4UnconfiguredInteraction) *consumer.V4InteractionWithResponse {
				return i.WithRequest("POST", "/network-access/api/enrollments", enrollRequest).
					WillRespondWith(201, func(b *consumer.V4ResponseBuilder) {
						b.Header("Content-Type", jsonType)
						b.JSONBody(tunnelBody())
					})
			},
			Call: func(ctx context.Context, base string) error {
				t, err := enroll(ctx, base)
				if err == nil && (t.PeerID == "" || len(t.Edge) == 0) {
					err = fmt.Errorf("no tunnel read: %+v", t)
				}
				return err
			},
		},
		{
			Trigger: redeem, State: aDeviceToEnroll, OperationID: "enrollPeer", Variant: "(managed CLIENT, the qits app)",
			Params: map[string]any{"ownerUserId": firstID, "publicKey": enrollKey},
			Client: networkAccessSites + "Enroll",
			Exchange: func(i *consumer.V4UnconfiguredInteraction) *consumer.V4InteractionWithResponse {
				return i.WithRequest("POST", "/network-access/api/enrollments", func(b *consumer.V4RequestBuilder) { enrollRequestAs(b, "CLIENT") }).
					WillRespondWith(201, func(b *consumer.V4ResponseBuilder) {
						b.Header("Content-Type", jsonType)
						b.JSONBody(tunnelBody())
					})
			},
			Call: func(ctx context.Context, base string) error {
				t, err := naClient(base).Enroll(ctx, "7c1d2e3f-4a5b-4c6d-8e7f-9a0b1c2d3e4f", "phone", enrollKey, "CLIENT")
				if err == nil && (t.PeerID == "" || len(t.Edge) == 0) {
					err = fmt.Errorf("no tunnel read: %+v", t)
				}
				return err
			},
		},
		{
			Trigger: redeem, State: anEnrolledDevice, OperationID: "enrollPeer", Variant: "(the key is taken)",
			Params: map[string]any{"ownerUserId": firstID, "peerId": "00000000-0000-4000-8000-000000000002", "publicKey": enrollKey},
			Client: networkAccessSites + "Enroll", Exchange: refusal(409, "taken"),
			Call: func(ctx context.Context, base string) error {
				_, err := enroll(ctx, base)
				return wantErr(err, clients.ErrTaken)
			},
		},
		{
			Trigger: redeem, State: noEdgeReported, OperationID: "enrollPeer", Variant: "(no edge yet)",
			Params: map[string]any{"ownerUserId": firstID, "publicKey": enrollKey},
			Client: networkAccessSites + "Enroll", Exchange: refusal(503, "no-edge"),
			Call: func(ctx context.Context, base string) error {
				_, err := enroll(ctx, base)
				return wantErr(err, clients.ErrNoEdge)
			},
		},
		{
			Trigger: redeem, State: aTargetToJoin, OperationID: "joinNode",
			Params: map[string]any{"targetId": firstID},
			Client: networkAccessSites + "Join",
			Exchange: func(i *consumer.V4UnconfiguredInteraction) *consumer.V4InteractionWithResponse {
				path := matchers.FromProviderState("/network-access/api/nodes/${targetId}/join", "/network-access/api/nodes/"+firstID+"/join")
				return i.WithRequestPathMatcher("POST", path, func(b *consumer.V4RequestBuilder) {
					b.Header("Authorization", naBearer)
					b.Header("Content-Type", matchers.S("application/json"))
					b.JSONBody(map[string]any{"name": matchers.Like("node-b"), "publicKey": matchers.Term(joinKey, wgKey)})
				}).WillRespondWith(200, func(b *consumer.V4ResponseBuilder) {
					b.Header("Content-Type", jsonType)
					b.JSONBody(tunnelBody())
				})
			},
			Call: func(ctx context.Context, base string) error {
				t, err := naClient(base).Join(ctx, firstID, "node-b", joinKey)
				if err == nil && t.PeerID == "" {
					err = fmt.Errorf("no tunnel read: %+v", t)
				}
				return err
			},
		},
		{
			Trigger: redeem, State: aDevicePeer, OperationID: "revokePeer", Variant: "(the redeem failed after the enrollment)",
			Params: map[string]any{"peerId": firstID},
			Client: networkAccessSites + "Revoke",
			Exchange: func(i *consumer.V4UnconfiguredInteraction) *consumer.V4InteractionWithResponse {
				path := matchers.FromProviderState("/network-access/api/peers/${peerId}/revoke", "/network-access/api/peers/"+firstID+"/revoke")
				return i.WithRequestPathMatcher("POST", path, func(b *consumer.V4RequestBuilder) {
					b.Header("Authorization", naBearer)
				}).WillRespondWith(200)
			},
			Call: func(ctx context.Context, base string) error {
				return naClient(base).Revoke(ctx, firstID)
			},
		},
		{
			// The answer is the peer; the hand-over reads only the status.
			Trigger: handOver, State: anEnrolledDevice, OperationID: "handOverPeer",
			Params: map[string]any{"ownerUserId": firstID, "peerId": enrolledPeer, "publicKey": enrollKey},
			Client: networkAccessSites + "HandOver",
			Exchange: handOverExchange(enrolledPeer, 200, map[string]any{
				"id":          matchers.Term(enrolledPeer, uuidRegex),
				"ownerUserId": matchers.Like(newOwner),
			}),
			Call: func(ctx context.Context, base string) error {
				return naClient(base).HandOver(ctx, enrolledPeer, newOwner)
			},
		},
		{
			// A plain device peer is no peer this service enrolled: what a
			// revoked one answers too.
			Trigger: handOver, State: aDevicePeer, OperationID: "handOverPeer", Variant: "(the peer is gone)",
			Params: map[string]any{"peerId": firstID},
			Client: networkAccessSites + "HandOver",
			Exchange: handOverExchange(firstID, 409, map[string]any{
				"message": matchers.Like("only an active device qits-onboarding enrolled can be handed over"),
				"error":   "not-enrolled",
			}),
			Call: func(ctx context.Context, base string) error {
				return wantErr(naClient(base).HandOver(ctx, firstID, newOwner), clients.ErrNotEnrolled)
			},
		},
		{
			Trigger: contracts.OnSchedule("qits-node-tunnel refresh, at boot and hourly"), State: anAnnouncedEdge,
			OperationID: "getNodeTunnel",
			Params:      map[string]any{"publicKey": "AAAAAgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAc="},
			Client:      networkAccessSites + "NodeTunnel",
			Exchange: func(i *consumer.V4UnconfiguredInteraction) *consumer.V4InteractionWithResponse {
				return i.WithRequest("GET", "/network-access/api/nodes/qits-node-tunnel", func(b *consumer.V4RequestBuilder) {
					b.Header("Authorization", naBearer)
				}).WillRespondWith(200, func(b *consumer.V4ResponseBuilder) {
					// The provider suite's stand-in for the binary, as its golden master records it.
					b.Body("application/octet-stream", []byte(helperStandIn))
				})
			},
			Call: func(ctx context.Context, base string) error {
				b, err := naClient(base).NodeTunnel(ctx)
				if err == nil && len(b) == 0 {
					err = errors.New("no helper read")
				}
				return err
			},
		},
	}}
}

// idpRegisterTokensPact is the PERSON redeem's register token and the
// hand-over's read of it, built from qits-idp's golden masters (the states
// qits-4230 added for this service).
func idpRegisterTokensPact(t *testing.T) contracts.ConsumerPact {
	gm := contracts.MustReadGoldenMasters(t, idpgoldenmasters.FS, "qits-idp-service")
	read := func(state, variant string, consumes []string, check func(*clients.RegisterTokenState, error) error) contracts.GoldenRow {
		return contracts.GoldenRow{
			Trigger: handOver, State: state, OperationID: "getRegisterToken", Variant: variant,
			Client:         "internal/clients.Idp.RegisterToken",
			RequestHeaders: map[string]string{"Authorization": "{authorization}"},
			Consumes:       consumes,
			Call: func(ctx context.Context, base string, op contracts.Operation) error {
				token := strings.TrimPrefix(op.Params["authorization"], "Bearer ")
				return check(clients.NewIdp(base+"/idp", bearer(token)).RegisterToken(ctx, op.Params["id"]))
			},
		}
	}
	// The client tells qits-idp's own 404 by its error code: bound exactly.
	forgotten := read("no register token with the given id", "(qits-idp forgot it)",
		[]string{"error"}, func(_ *clients.RegisterTokenState, err error) error {
			return wantErr(err, clients.ErrNoSuchRegisterToken)
		})
	forgotten.Exact = []string{"error"}
	return gm.Pact(t, consumerName, nil, read("a register token qits-onboarding minted", "(nobody registered yet)",
		[]string{"id", "createdUserId"}, func(s *clients.RegisterTokenState, err error) error {
			if err == nil && (s.ID == "" || s.CreatedUserID != nil) {
				err = fmt.Errorf("an unspent register token reads %+v", s)
			}
			return err
		}),
		read("a register token a person registered with", "(a person registered)",
			[]string{"id", "createdUserId"}, func(s *clients.RegisterTokenState, err error) error {
				if err == nil && (s.ID == "" || s.CreatedUserID == nil) {
					err = fmt.Errorf("a spent register token reads %+v", s)
				}
				return err
			}),
		forgotten,
		read("a service client that is not qits-onboarding, calling with its bearer", "(the wrong client)",
			nil, func(_ *clients.RegisterTokenState, err error) error {
				if err == nil || errors.Is(err, clients.ErrNoSuchRegisterToken) {
					return fmt.Errorf("a 403 reads as %v", err)
				}
				return nil
			}),
		contracts.GoldenRow{
			Trigger: redeem, State: "qits-onboarding's service client", OperationID: "mintRegisterToken",
			Client:         "internal/clients.Idp.MintRegisterToken",
			RequestHeaders: map[string]string{"Authorization": "{authorization}"},
			Consumes:       []string{"id", "token"},
			Call: func(ctx context.Context, base string, op contracts.Operation) error {
				token := op.Params["authorization"]
				if len(token) > len("Bearer ") {
					token = token[len("Bearer "):]
				}
				rt, err := clients.NewIdp(base+"/idp", bearer(token)).MintRegisterToken(ctx)
				if err == nil && (rt.ID == "" || rt.Token == "") {
					err = fmt.Errorf("no register token read: %+v", rt)
				}
				return err
			},
		})
}
