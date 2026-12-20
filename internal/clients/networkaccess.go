package clients

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"qits.wohlben.eu/qits-integrations-golib/httpx"
)

// The refusals of network-access a redeem tells apart. Each carries
// network-access's own message.
var (
	// ErrTaken is a 409 {"error":"taken"} of an enrollment, or a join's 409
	// that is not the missing edge: the name or the key is in use, or the
	// pool is full.
	ErrTaken = errors.New("network-access: the name or the key is taken")
	// ErrNoEdge is an enrollment's 503 {"error":"no-edge"}, or a join's 409
	// naming the missing edge: no edge has reported itself yet.
	ErrNoEdge = errors.New("network-access: no edge has reported itself")
	// ErrRefused is a 400 or 403: network-access refused the request itself.
	ErrRefused = errors.New("network-access refused the request")
	// ErrNotEnrolled is a hand-over's 409 {"error":"not-enrolled"}: the peer
	// is no ACTIVE device this service enrolled (revoked, or unknown).
	ErrNotEnrolled = errors.New("network-access: the peer is no active enrolled device")
)

// noEdgeMessage is the message of network-access's refusal when no edge has
// reported itself (PeersResource.NO_EDGE), which a join answers as a 409
// with no code.
const noEdgeMessage = "no edge has reported itself"

// Tunnel is network-access's TunnelDto: the tunnel parameters of one peer.
// Edge is kept as network-access answered it, byte for byte, so the redeem
// passes it on unchanged.
type Tunnel struct {
	PeerID   string          `json:"peerId"`
	TunnelIP string          `json:"tunnelIp"`
	Edge     json.RawMessage `json:"edge"`
}

// NetworkAccess is the client of network-access's enrollment, hand-over,
// node join, peer revoke and node helper doors.
type NetworkAccess struct {
	// BaseURL is network-access with its path prefix:
	// https://network-access.qits.<domain>/network-access.
	BaseURL string
	HTTP    *http.Client
	// Helper reads the node helper, a larger answer than the JSON calls.
	Helper *http.Client
}

// NewNetworkAccess is a client of base whose calls carry tokens' bearer.
func NewNetworkAccess(base string, tokens httpx.TokenSource) *NetworkAccess {
	base = strings.TrimRight(base, "/")
	t := &httpx.Transport{Tokens: tokens}
	if u, err := url.Parse(base); err == nil && u.Scheme != "" && u.Host != "" {
		t.AllowedHosts = []string{u.Scheme + "://" + u.Host}
	}
	return &NetworkAccess{
		BaseURL: base,
		HTTP:    &http.Client{Transport: t, Timeout: 10 * time.Second},
		Helper:  &http.Client{Transport: t, Timeout: 2 * time.Minute},
	}
}

// refusal is network-access's error body.
type refusal struct {
	Message string `json:"message"`
	Error   string `json:"error"`
}

// Enroll registers an ACTIVE DEVICE peer for owner: POST /api/enrollments.
// management is the peer's management: MANUAL (the person keeps its
// config) or CLIENT (a qits client refreshes its own). ErrTaken, ErrNoEdge or ErrRefused (wrapped, with network-access's message)
// for its refusals; any other failure is an error naming it.
func (n *NetworkAccess) Enroll(ctx context.Context, owner, name, publicKey, management string) (*Tunnel, error) {
	payload, _ := json.Marshal(map[string]string{"ownerUserId": owner, "name": name, "publicKey": publicKey, "management": management})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.BaseURL+"/api/enrollments", bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("network-access could not be asked to enroll: %w", err)
	}
	status, raw, err := n.sendJSON(req)
	if err != nil {
		return nil, err
	}
	if status != http.StatusCreated && status != http.StatusOK {
		return nil, classify("the enrollment", status, raw)
	}
	return parseTunnel("the enrollment", raw)
}

// Join joins the target as a node: POST /api/nodes/{targetId}/join. The
// service's qits:system bearer skips the registration check. Errors as Enroll.
func (n *NetworkAccess) Join(ctx context.Context, targetID, name, publicKey string) (*Tunnel, error) {
	payload, _ := json.Marshal(map[string]string{"name": name, "publicKey": publicKey})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.BaseURL+"/api/nodes/"+url.PathEscape(targetID)+"/join", bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("network-access could not be asked to join the node: %w", err)
	}
	status, raw, err := n.sendJSON(req)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK && status != http.StatusCreated {
		return nil, classify("the node join", status, raw)
	}
	return parseTunnel("the node join", raw)
}

// Revoke revokes the peer: POST /api/peers/{peerId}/revoke.
func (n *NetworkAccess) Revoke(ctx context.Context, peerID string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.BaseURL+"/api/peers/"+url.PathEscape(peerID)+"/revoke", nil)
	if err != nil {
		return fmt.Errorf("network-access could not be asked to revoke the peer: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	res, err := n.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("network-access could not be asked to revoke the peer: %w", err)
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 1<<20))
	if res.StatusCode/100 != 2 {
		return fmt.Errorf("network-access answered %d to the peer's revoke", res.StatusCode)
	}
	return nil
}

// HandOver makes owner the owner of the peer this service enrolled:
// POST /api/enrollments/{peerId}/owner {ownerUserId}. ErrNotEnrolled for a
// peer that is gone, ErrTaken (409 {"error":"taken"}) when the new owner
// already holds an active peer of that name, ErrRefused for a 400 or 403;
// any other failure is an error naming it. Each carries network-access's
// message.
func (n *NetworkAccess) HandOver(ctx context.Context, peerID, owner string) error {
	payload, _ := json.Marshal(map[string]string{"ownerUserId": owner})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.BaseURL+"/api/enrollments/"+url.PathEscape(peerID)+"/owner", bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("network-access could not be asked to hand the peer over: %w", err)
	}
	status, raw, err := n.sendJSON(req)
	if err != nil {
		return err
	}
	if status == http.StatusOK {
		return nil
	}
	var r refusal
	_ = json.Unmarshal(raw, &r)
	if status == http.StatusConflict && r.Error == "not-enrolled" {
		return fmt.Errorf("%w: %s", ErrNotEnrolled, strings.TrimSpace(r.Message))
	}
	if status == http.StatusConflict && r.Error != "taken" {
		// A 409 this service does not know: no reason to give up on the row.
		return fmt.Errorf("network-access answered 409 %q to the hand-over: %s", r.Error, strings.TrimSpace(r.Message))
	}
	return classify("the hand-over", status, raw)
}

// MaxHelperBytes bounds the node helper read into memory.
const MaxHelperBytes = 64 << 20

// NodeTunnel reads the static node helper: GET /api/nodes/qits-node-tunnel.
func (n *NetworkAccess) NodeTunnel(ctx context.Context) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, n.BaseURL+"/api/nodes/qits-node-tunnel", nil)
	if err != nil {
		return nil, fmt.Errorf("network-access could not be asked for qits-node-tunnel: %w", err)
	}
	req.Header.Set("Accept", "application/octet-stream")
	client := n.Helper
	if client == nil {
		client = n.HTTP
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("network-access could not be asked for qits-node-tunnel: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 1<<20))
		return nil, fmt.Errorf("network-access answered %d when asked for qits-node-tunnel", res.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, MaxHelperBytes+1))
	if err != nil {
		return nil, fmt.Errorf("qits-node-tunnel could not be read from network-access: %w", err)
	}
	if len(raw) > MaxHelperBytes {
		return nil, fmt.Errorf("qits-node-tunnel is larger than %d bytes", MaxHelperBytes)
	}
	if len(raw) == 0 {
		return nil, errors.New("network-access answered an empty qits-node-tunnel")
	}
	return raw, nil
}

// sendJSON sends req with a JSON body and reads the answer.
func (n *NetworkAccess) sendJSON(req *http.Request) (int, []byte, error) {
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	res, err := n.HTTP.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("network-access could not be asked: %w", err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return 0, nil, fmt.Errorf("network-access's answer could not be read: %w", err)
	}
	return res.StatusCode, raw, nil
}

// classify turns a refusal into ErrTaken, ErrNoEdge, ErrRefused or a plain
// error, each with network-access's message.
func classify(what string, status int, raw []byte) error {
	var r refusal
	_ = json.Unmarshal(raw, &r)
	msg := strings.TrimSpace(r.Message)
	if msg == "" {
		msg = fmt.Sprintf("status %d", status)
	}
	switch {
	case r.Error == "no-edge" || (status == http.StatusConflict && strings.Contains(msg, noEdgeMessage)):
		return fmt.Errorf("%w: %s", ErrNoEdge, msg)
	case status == http.StatusConflict:
		return fmt.Errorf("%w: %s", ErrTaken, msg)
	case status == http.StatusBadRequest || status == http.StatusForbidden:
		return fmt.Errorf("%w (%d): %s", ErrRefused, status, msg)
	}
	return fmt.Errorf("network-access answered %d to %s: %s", status, what, msg)
}

func parseTunnel(what string, raw []byte) (*Tunnel, error) {
	var t Tunnel
	if err := json.Unmarshal(raw, &t); err != nil {
		return nil, fmt.Errorf("network-access's answer to %s is not a tunnel: %w", what, err)
	}
	if t.PeerID == "" || t.TunnelIP == "" || len(t.Edge) == 0 || string(t.Edge) == "null" {
		return nil, fmt.Errorf("network-access's answer to %s names no peer, address or edge", what)
	}
	return &t, nil
}
