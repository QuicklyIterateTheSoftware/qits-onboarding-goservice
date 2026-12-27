package main

// The claim of /onboarding at both public entries (qits-5347): the real
// publicclaim against a fake qits-public and a fake public ingress.

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/yamux"
	"gopkg.in/yaml.v3"
	"qits.wohlben.eu/qits-integrations-golib/auth"
	"qits.wohlben.eu/qits-integrations-golib/publicclaim"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/config"
)

const entryName = "entry.example.test"

// fakeEntry grants every claim and keeps what the service said.
type fakeEntry struct {
	addr  string
	roots *x509.CertPool

	mu      sync.Mutex
	session *yamux.Session
	lines   []publicclaim.Message
}

func newFakeEntry(t *testing.T, alpn string) *fakeEntry {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{entryName},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{alpn},
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeEntry{addr: ln.Addr().String(), roots: x509.NewCertPool()}
	f.roots.AddCert(cert)
	t.Cleanup(func() {
		_ = ln.Close()
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.session != nil {
			_ = f.session.Close()
		}
	})
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go f.handle(conn)
		}
	}()
	return f
}

func (f *fakeEntry) handle(conn net.Conn) {
	cfg := yamux.DefaultConfig()
	cfg.LogOutput = io.Discard
	ys, err := yamux.Server(conn, cfg)
	if err != nil {
		return
	}
	control, err := ys.AcceptStream()
	if err != nil {
		return
	}
	s := bufio.NewScanner(control)
	for s.Scan() {
		var m publicclaim.Message
		if json.Unmarshal(s.Bytes(), &m) != nil {
			return
		}
		f.mu.Lock()
		f.session = ys
		f.lines = append(f.lines, m)
		f.mu.Unlock()
		if m.Op == "claim" {
			_, _ = control.Write([]byte(`{"op":"claimed"}` + "\n"))
		}
	}
}

// line is the first line of that op, if any.
func (f *fakeEntry) line(op string) (publicclaim.Message, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, m := range f.lines {
		if m.Op == op {
			return m, true
		}
	}
	return publicclaim.Message{}, false
}

// get is one public request through the session, answering the status.
func (f *fakeEntry) get(path string) (int, error) {
	f.mu.Lock()
	ys := f.session
	f.mu.Unlock()
	stream, err := ys.OpenStream()
	if err != nil {
		return 0, err
	}
	defer stream.Close()
	req, err := http.NewRequest(http.MethodGet, "http://service"+path, nil)
	if err != nil {
		return 0, err
	}
	if err := req.Write(stream); err != nil {
		return 0, err
	}
	res, err := http.ReadResponse(bufio.NewReader(stream), req)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	return res.StatusCode, nil
}

// entries points both registrations at fakes. The ingress one stays
// ServeIngress, so it reads the deployer's variables as in production.
func entries(t *testing.T) (public, ingress *fakeEntry) {
	t.Helper()
	public, ingress = newFakeEntry(t, publicclaim.ALPN), newFakeEntry(t, publicclaim.IngressALPN)
	at := func(f *fakeEntry, serve func(context.Context, publicclaim.Options) error) func(context.Context, publicclaim.Options) error {
		return func(ctx context.Context, o publicclaim.Options) error {
			o.Address, o.ServerName, o.Roots = f.addr, entryName, f.roots
			o.ReleaseGrace = 10 * time.Millisecond
			return serve(ctx, o)
		}
	}
	oldPublic, oldIngress := serveQitsPublic, servePublicIngress
	serveQitsPublic, servePublicIngress = at(public, oldPublic), at(ingress, oldIngress)
	t.Cleanup(func() { serveQitsPublic, servePublicIngress = oldPublic, oldIngress })

	t.Setenv("QITS_DOMAIN", "example.test")
	// Not a platform host, so the workload never asks for a bearer: the
	// fakes take a client without a certificate.
	t.Setenv("QITS_WORKLOAD_CERTIFICATE_URL", "https://elsewhere.invalid/")
	t.Setenv(publicclaim.EnvEndpointHost, "qits.public.example.test")
	t.Setenv(publicclaim.EnvEndpointPort, "8443")
	return public, ingress
}

// claim starts the claim as run does; stop ends it.
func claim(t *testing.T, on bool, h http.Handler, issuer *publicclaim.Issuer) (<-chan struct{}, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := startPublicClaim(ctx, config.Config{PublicClaim: on}, &auth.ClientCredentials{}, h, issuer,
		slog.New(slog.DiscardHandler))
	t.Cleanup(func() {
		cancel()
		awaitPublicClaim(done, 10*time.Second, slog.Default())
	})
	return done, cancel
}

func testIssuer(t *testing.T) *publicclaim.Issuer {
	t.Helper()
	key, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &publicclaim.Issuer{PublicKeys: []ed25519.PublicKey{key}}
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("no " + what)
		}
	}
}

func said(f *fakeEntry, op string) func() bool {
	return func() bool { _, ok := f.line(op); return ok }
}

func closed(done <-chan struct{}) bool {
	select {
	case <-done:
		return true
	default:
		return false
	}
}

func TestBothEntriesAreClaimedAndTheClaimEndsWhenBothDrained(t *testing.T) {
	public, ingress := entries(t)
	running, finish := make(chan struct{}), make(chan struct{})
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/onboarding/slow" {
			close(running)
			<-finish
		}
		w.WriteHeader(http.StatusTeapot)
	})
	done, stop := claim(t, true, h, testIssuer(t))
	for _, f := range []*fakeEntry{public, ingress} {
		eventually(t, "claim", said(f, "issuer-keys"))
		m, _ := f.line("claim")
		if !reflect.DeepEqual(m.Prefixes, []string{"/onboarding"}) {
			t.Errorf("claimed %v", m.Prefixes)
		}
		if status, err := f.get("/onboarding/"); err != nil || status != http.StatusTeapot {
			t.Errorf("answered %d %v", status, err)
		}
	}

	// A request still runs at the ingress: the other releases, but the claim
	// has not ended.
	slow := make(chan int, 1)
	go func() { status, _ := ingress.get("/onboarding/slow"); slow <- status }()
	<-running
	stop()
	eventually(t, "release at qits-public", said(public, "release"))
	eventually(t, "release at the ingress", said(ingress, "release"))
	time.Sleep(100 * time.Millisecond)
	if closed(done) {
		t.Fatal("ended while a request ran at the ingress")
	}
	close(finish)
	if status := <-slow; status != http.StatusTeapot {
		t.Errorf("the running request got %d", status)
	}
	eventually(t, "end of the claim", func() bool { return closed(done) })
}

func TestTheKeysAndAnEndedKeyReachBothEntries(t *testing.T) {
	public, ingress := entries(t)
	issuer := testIssuer(t)
	claim(t, true, http.NotFoundHandler(), issuer)
	want := []string{base64.RawURLEncoding.EncodeToString(issuer.PublicKeys[0])}
	for _, f := range []*fakeEntry{public, ingress} {
		eventually(t, "issuer keys", said(f, "issuer-keys"))
		if m, _ := f.line("issuer-keys"); !reflect.DeepEqual(m.Keys, want) {
			t.Errorf("keys %v, not %v", m.Keys, want)
		}
	}
	id := base64.RawURLEncoding.EncodeToString(make([]byte, 16))
	issuer.End(id, time.Now().Add(time.Hour))
	for _, f := range []*fakeEntry{public, ingress} {
		eventually(t, "ended key", said(f, "ended"))
		if m, _ := f.line("ended"); len(m.Ended) != 1 || m.Ended[0].ID != id {
			t.Errorf("ended %v", m.Ended)
		}
	}
}

func TestOneEntryDoesNotHoldUpTheOther(t *testing.T) {
	for _, tc := range []struct {
		name, variable, value string
		ingressClaims         bool
	}{
		{"no ingress named", publicclaim.EnvEndpointHost, "", false},
		{"an unusable port", publicclaim.EnvEndpointPort, "x", false},
		{"no domain", "QITS_DOMAIN", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			public, ingress := entries(t)
			t.Setenv(tc.variable, tc.value)
			if tc.variable == publicclaim.EnvEndpointHost {
				t.Setenv(publicclaim.EnvEndpointPort, "")
			}
			done, stop := claim(t, true, http.NotFoundHandler(), testIssuer(t))
			claims, silent := public, ingress
			if tc.ingressClaims {
				claims, silent = ingress, public
			}
			eventually(t, "claim", said(claims, "claim"))
			time.Sleep(100 * time.Millisecond)
			if said(silent, "claim")() {
				t.Error("claimed at the other entry")
			}
			if closed(done) {
				t.Fatal("ended while one entry is claimed")
			}
			stop()
			eventually(t, "end of the claim", func() bool { return closed(done) })
		})
	}
}

func TestTheSwitchTurnsOffBoth(t *testing.T) {
	entries(t)
	if done, _ := claim(t, false, http.NotFoundHandler(), testIssuer(t)); done != nil {
		t.Error("claimed with the switch off")
	}
}

// Both files open the same, until public.yml goes (qits-5347).
func TestEndpointsYmlDeclaresWhatPublicYmlDoes(t *testing.T) {
	type entry struct {
		Prefix string `yaml:"prefix"`
		HTTPS  string `yaml:"https"`
		Access string `yaml:"access"`
	}
	var public, endpoints struct {
		Version   int     `yaml:"version"`
		Issuer    bool    `yaml:"issuer"`
		Claims    []entry `yaml:"claims"`
		Endpoints []entry `yaml:"endpoints"`
	}
	for file, into := range map[string]any{"public.yml": &public, "endpoints.yml": &endpoints} {
		raw, err := os.ReadFile(".config/qits/" + file)
		if err != nil {
			t.Fatal(err)
		}
		dec := yaml.NewDecoder(strings.NewReader(string(raw)))
		dec.KnownFields(true)
		if err := dec.Decode(into); err != nil {
			t.Fatalf("%s: %v", file, err)
		}
	}
	var claimed, declared []string
	for _, c := range public.Claims {
		claimed = append(claimed, c.Prefix+" "+c.Access)
	}
	for _, e := range endpoints.Endpoints {
		declared = append(declared, e.HTTPS+" "+e.Access)
	}
	if !reflect.DeepEqual(declared, claimed) || endpoints.Issuer != public.Issuer || endpoints.Version != public.Version {
		t.Errorf("endpoints.yml %v issuer %v, public.yml %v issuer %v", declared, endpoints.Issuer, claimed, public.Issuer)
	}
}
