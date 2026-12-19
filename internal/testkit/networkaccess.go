package testkit

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"qits.wohlben.eu/qits-integrations-golib/ids"
)

// Modes of the fake network-access's enrollment and join.
const (
	NAOK     = ""        // 201 (enrollment) or 200 (join) with a tunnel
	NATaken  = "taken"   // 409 {"error":"taken"}; a join answers 409 with no code
	NANoEdge = "no-edge" // 503 {"error":"no-edge"}; a join answers 409 naming the missing edge
	NADown   = "down"    // 500
	// NANotEnrolled is a hand-over's 409 {"error":"not-enrolled"}; a
	// hand-over takes NAOK, NATaken and NADown too (OwnerMode).
	NANotEnrolled = "not-enrolled"
)

// Edge is the edge every tunnel of the fake names, as network-access's golden
// masters record it, with the gateway's routed network.
var Edge = map[string]any{
	"publicKey": "AAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAc=", "publicAddress": "46.224.171.33",
	"listenPort": 47812, "dnsAddress": "100.96.0.1", "tunnelCidr": "100.96.0.0/24", "mtu": 1380,
	"domain": "wohlben.eu", "routedCidrs": []string{"10.231.0.0/20"},
}

// NACall is one call the fake network-access took.
type NACall struct {
	Op            string // enroll, join, owner, revoke, helper
	Path          string
	Authorization string
	Body          map[string]string
}

// NetworkAccess is a fake network-access: enrollments, hand-overs, node
// joins, peer revokes and the node helper.
type NetworkAccess struct {
	URL string // with the /network-access prefix

	mu        sync.Mutex
	mode      string
	ownerMode string
	ownerGate chan struct{}
	gate      chan struct{}
	calls     []NACall
	revoked   []string
	helper    []byte
	n         int
}

// NewNetworkAccess starts a fake network-access for t.
func NewNetworkAccess(t testing.TB) *NetworkAccess {
	n := &NetworkAccess{}
	mux := http.NewServeMux()
	tunnel := func(w http.ResponseWriter, r *http.Request, op string, okStatus int) {
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		n.mu.Lock()
		n.calls = append(n.calls, NACall{Op: op, Path: r.URL.Path, Authorization: r.Header.Get("Authorization"), Body: body})
		mode, gate := n.mode, n.gate
		n.n++
		seq := n.n
		n.mu.Unlock()
		if gate != nil {
			<-gate
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case mode == NATaken && op == "enroll":
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"message":"an active peer already holds this publicKey","error":"taken"}`))
		case mode == NATaken:
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"message":"an active peer already holds this publicKey"}`))
		case mode == NANoEdge && op == "enroll":
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"message":"no edge has reported itself","error":"no-edge"}`))
		case mode == NANoEdge:
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"message":"no edge has reported itself"}`))
		case mode == NADown:
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"message":"down"}`))
		default:
			w.WriteHeader(okStatus)
			_ = json.NewEncoder(w).Encode(map[string]any{"peerId": ids.New().String(),
				"tunnelIp": fmt.Sprintf("100.96.0.%d", 9+seq), "edge": Edge})
		}
	}
	mux.HandleFunc("POST /network-access/api/enrollments", func(w http.ResponseWriter, r *http.Request) {
		tunnel(w, r, "enroll", http.StatusCreated)
	})
	mux.HandleFunc("POST /network-access/api/nodes/{targetId}/join", func(w http.ResponseWriter, r *http.Request) {
		tunnel(w, r, "join", http.StatusOK)
	})
	mux.HandleFunc("POST /network-access/api/enrollments/{peerId}/owner", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		n.mu.Lock()
		n.calls = append(n.calls, NACall{Op: "owner", Path: r.URL.Path, Authorization: r.Header.Get("Authorization"), Body: body})
		mode, gate := n.ownerMode, n.ownerGate
		n.mu.Unlock()
		if gate != nil {
			<-gate
		}
		w.Header().Set("Content-Type", "application/json")
		switch mode {
		case NANotEnrolled:
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"message":"only an active device qits-onboarding enrolled can be handed over","error":"not-enrolled"}`))
		case NATaken:
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"message":"the new owner already has an active peer of that name","error":"taken"}`))
		case NADown:
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"message":"down"}`))
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"id": r.PathValue("peerId"), "kind": "DEVICE",
				"ownerUserId": body["ownerUserId"], "status": "ACTIVE"})
		}
	})
	mux.HandleFunc("POST /network-access/api/peers/{peerId}/revoke", func(w http.ResponseWriter, r *http.Request) {
		n.mu.Lock()
		n.calls = append(n.calls, NACall{Op: "revoke", Path: r.URL.Path, Authorization: r.Header.Get("Authorization")})
		n.revoked = append(n.revoked, r.PathValue("peerId"))
		n.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"id":%q,"status":"REVOKED"}`, r.PathValue("peerId"))
	})
	mux.HandleFunc("GET /network-access/api/nodes/qits-node-tunnel", func(w http.ResponseWriter, r *http.Request) {
		n.mu.Lock()
		n.calls = append(n.calls, NACall{Op: "helper", Path: r.URL.Path, Authorization: r.Header.Get("Authorization")})
		b := n.helper
		n.mu.Unlock()
		if b == nil {
			http.Error(w, `{"message":"this image carries no qits-node-tunnel"}`, http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(b)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	n.URL = srv.URL + "/network-access"
	return n
}

// Mode sets how enrollments and joins answer (NAOK, NATaken, NANoEdge, NADown).
func (n *NetworkAccess) Mode(mode string) { n.mu.Lock(); n.mode = mode; n.mu.Unlock() }

// Hold makes enrollments and joins wait until the returned func is called.
func (n *NetworkAccess) Hold() (release func()) {
	gate := make(chan struct{})
	n.mu.Lock()
	n.gate = gate
	n.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			n.mu.Lock()
			n.gate = nil
			n.mu.Unlock()
			close(gate)
		})
	}
}

// OwnerMode sets how hand-overs answer (NAOK, NANotEnrolled, NATaken, NADown).
func (n *NetworkAccess) OwnerMode(mode string) { n.mu.Lock(); n.ownerMode = mode; n.mu.Unlock() }

// HoldOwners makes hand-overs wait until the returned func is called.
func (n *NetworkAccess) HoldOwners() (release func()) {
	gate := make(chan struct{})
	n.mu.Lock()
	n.ownerGate = gate
	n.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			n.mu.Lock()
			n.ownerGate = nil
			n.mu.Unlock()
			close(gate)
		})
	}
}

// SetHelper makes the node helper b; nil answers 404.
func (n *NetworkAccess) SetHelper(b []byte) { n.mu.Lock(); n.helper = b; n.mu.Unlock() }

// Calls are the calls so far.
func (n *NetworkAccess) Calls() []NACall {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]NACall(nil), n.calls...)
}

// Revoked are the peers revoked so far.
func (n *NetworkAccess) Revoked() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]string(nil), n.revoked...)
}

// Reset forgets the calls and the mode.
func (n *NetworkAccess) Reset() {
	n.mu.Lock()
	n.mode, n.ownerMode, n.calls, n.revoked, n.helper, n.n = NAOK, NAOK, nil, nil, nil, 0
	n.mu.Unlock()
}
