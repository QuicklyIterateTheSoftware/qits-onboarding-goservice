// Package testkit is the test harness: a migrated database on an embedded
// Postgres (pgtest), a fake qits-idp, a fake qits-system and the whole API on
// an httptest server, with the service's log captured.
package testkit

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"qits.wohlben.eu/qits-integrations-golib/auth"
	"qits.wohlben.eu/qits-integrations-golib/db"
	"qits.wohlben.eu/qits-integrations-golib/health"
	"qits.wohlben.eu/qits-integrations-golib/pgtest"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/api"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/audit"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/clients"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/config"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/store"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/tokens"
	"qits.wohlben.eu/qits-onboarding-goservice/migrations"
)

// PublicBase is the public base the harness mints with.
const PublicBase = "https://public.qits.example.test/onboarding"

var dbSeq atomic.Int64

// Main runs a test package with its embedded Postgres.
func Main(m *testing.M) { os.Exit(pgtest.Run(m)) }

// OpenDB is a fresh, migrated database.
func OpenDB(t *testing.T) *db.Pool {
	t.Helper()
	ctx := context.Background()
	admin := pgtest.DSN(t)
	name := fmt.Sprintf("onboarding_test_%d_%d", os.Getpid(), dbSeq.Add(1))
	conn, err := pgx.Connect(ctx, admin)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	if _, err := conn.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		_ = conn.Close(ctx)
		t.Fatalf("create %s: %v", name, err)
	}
	_ = conn.Close(ctx)
	u, err := url.Parse(admin)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	cfg, err := pgxpool.ParseConfig(u.String())
	if err != nil {
		t.Fatal(err)
	}
	pool, err := db.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if _, err := db.Migrate(ctx, pool, migrations.FS, db.MigrateOptions{}); err != nil {
		t.Fatalf("migrate %s: %v", name, err)
	}
	return pool
}

// Idp is a fake qits-idp signing RS256 tokens.
type Idp struct {
	URL string
	key *rsa.PrivateKey
}

// NewIdp starts a fake qits-idp for t.
func NewIdp(t testing.TB) *Idp {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	idp := &Idp{key: key}
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	idp.URL = srv.URL + "/idp"
	mux.HandleFunc("GET /idp/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": idp.URL, "jwks_uri": idp.URL + "/jwks"})
	})
	mux.HandleFunc("GET /idp/jwks", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "kid": "k1", "use": "sig",
			"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
		}}})
	})
	return idp
}

// Mint signs a bearer for sub holding roles; extra claims are added as given.
func (i *Idp) Mint(t testing.TB, sub string, roles ...string) string {
	return i.MintWith(t, sub, nil, roles...)
}

// MintWith is Mint with extra claims (credential_type, context_kind).
func (i *Idp) MintWith(t testing.TB, sub string, extra map[string]any, roles ...string) string {
	t.Helper()
	c := jwt.MapClaims{"iss": i.URL, "aud": auth.Audience, "sub": sub,
		"exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(), "groups": roles}
	for k, v := range extra {
		c[k] = v
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, c)
	tok.Header["kid"] = "k1"
	s, err := tok.SignedString(i.key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// System is a fake qits-system answering GET /system/api/targets/{id}.
type System struct {
	URL string // with the /system prefix

	mu      sync.Mutex
	targets map[string]string
	down    bool
	calls   []string
}

// NewSystem starts a fake qits-system for t.
func NewSystem(t testing.TB) *System {
	s := &System{targets: map[string]string{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /system/api/targets/{id}", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.calls = append(s.calls, r.Header.Get("Authorization"))
		name, ok := s.targets[r.PathValue("id")]
		down := s.down
		s.mu.Unlock()
		switch {
		case down:
			http.Error(w, "down", http.StatusServiceUnavailable)
		case !ok:
			http.Error(w, `{"code":"NOT_FOUND","message":"no such target"}`, http.StatusNotFound)
		default:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"id": r.PathValue("id"), "name": name})
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	s.URL = srv.URL + "/system"
	return s
}

// Add makes qits-system know the target id.
func (s *System) Add(id, name string) { s.mu.Lock(); s.targets[id] = name; s.mu.Unlock() }

// Down makes qits-system answer 503.
func (s *System) Down(down bool) { s.mu.Lock(); s.down = down; s.mu.Unlock() }

// Calls are the Authorization headers of the calls so far.
func (s *System) Calls() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.calls...)
}

// Reset forgets the targets and the calls.
func (s *System) Reset() {
	s.mu.Lock()
	s.targets, s.calls, s.down = map[string]string{}, nil, false
	s.mu.Unlock()
}

// Counter is a deterministic token source: byte n of the stream is n mod 256,
// restarted by Reset, so golden masters hold the same token every run.
type Counter struct {
	mu sync.Mutex
	n  int
}

func (c *Counter) Read(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := range p {
		p[i] = byte(c.n)
		c.n++
	}
	return len(p), nil
}

// Reset starts the stream over.
func (c *Counter) Reset() { c.mu.Lock(); c.n = 0; c.mu.Unlock() }

// Env is the running service.
type Env struct {
	Pool    *db.Pool
	Queries *store.Queries
	Tokens  *tokens.Service
	Idp     *Idp
	System  *System
	Random  *Counter
	URL     string
	Config  config.Config

	logMu sync.Mutex
	logs  bytes.Buffer
}

// Start boots the service on a fresh database.
func Start(t *testing.T) *Env {
	t.Helper()
	pool := OpenDB(t)
	cfg := config.Defaults("")
	cfg.PublicBase = PublicBase
	env := &Env{Pool: pool, Queries: store.New(pool), Idp: NewIdp(t), System: NewSystem(t), Random: &Counter{}}
	cfg.SystemURL = env.System.URL
	env.Config = cfg
	log := slog.New(slog.NewJSONHandler(lockedWriter{env}, &slog.HandlerOptions{Level: slog.LevelDebug}))
	recorder := &audit.Recorder{Queries: env.Queries, Log: log}
	system := clients.NewSystem(cfg.SystemURL, staticToken("onboarding-client-token"))
	env.Tokens = &tokens.Service{Queries: env.Queries, Audit: recorder, Targets: system, Config: cfg, Random: env.Random}
	var probes health.Registry
	probes.AddReadiness("database", pool.Ping)
	h := api.New(api.Deps{Auth: &auth.Validator{IdpURL: env.Idp.URL}, Tokens: env.Tokens, Audit: recorder, Probes: &probes, Log: log})
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	env.URL = srv.URL
	return env
}

type lockedWriter struct{ e *Env }

func (w lockedWriter) Write(p []byte) (int, error) {
	w.e.logMu.Lock()
	defer w.e.logMu.Unlock()
	return w.e.logs.Write(p)
}

// Logs is everything the service logged so far.
func (e *Env) Logs() string {
	e.logMu.Lock()
	defer e.logMu.Unlock()
	return e.logs.String()
}

// Reset empties the tables, the fake qits-system and the token stream.
func (e *Env) Reset(t *testing.T) {
	t.Helper()
	if _, err := e.Pool.Exec(context.Background(), "TRUNCATE TABLE ob_audit, ob_token"); err != nil {
		t.Fatal(err)
	}
	e.System.Reset()
	e.Random.Reset()
}

// Do sends method path with body (marshalled to JSON unless nil) as bearer
// and returns the status and the raw answer.
func (e *Env) Do(t testing.TB, bearer, method, path string, body any) (int, []byte) {
	t.Helper()
	var r io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, e.URL+path, r)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	return res.StatusCode, raw
}

// Seed inserts a token row directly, for states the API cannot reach yet.
func (e *Env) Seed(t testing.TB, p store.InsertTokenParams) store.ObToken {
	t.Helper()
	row, err := e.Queries.InsertToken(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	return row
}

// Exec runs sql on the database.
func (e *Env) Exec(t testing.TB, sql string, args ...any) {
	t.Helper()
	if _, err := e.Pool.Exec(context.Background(), sql, args...); err != nil {
		t.Fatal(err)
	}
}

type staticToken string

func (s staticToken) Token(context.Context) (string, error) { return string(s), nil }

// Contains reports whether haystack contains needle, for readable asserts.
func Contains(haystack, needle string) bool { return strings.Contains(haystack, needle) }
