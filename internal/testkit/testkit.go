// Package testkit is the test harness: a migrated database on an embedded
// Postgres (pgtest), a fake qits-idp, a fake qits-system, a fake
// network-access, and the private API and the public side each on an
// httptest server, with the service's log captured.
package testkit

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"qits.wohlben.eu/qits-integrations-golib/auth"
	"qits.wohlben.eu/qits-integrations-golib/db"
	"qits.wohlben.eu/qits-integrations-golib/health"
	"qits.wohlben.eu/qits-integrations-golib/ids"
	"qits.wohlben.eu/qits-integrations-golib/pgtest"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/adopt"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/api"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/audit"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/clients"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/config"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/downloadkeys"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/public"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/store"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/tokens"
	"qits.wohlben.eu/qits-onboarding-goservice/migrations"
)

// PublicBase is the public base the harness mints with.
const PublicBase = "https://public.qits.example.test/onboarding"

// Main runs a test package with its embedded Postgres.
func Main(m *testing.M) { os.Exit(pgtest.Run(m)) }

// OpenDB is a fresh, migrated database. The pool closes and the database is
// dropped when t ends.
func OpenDB(t *testing.T) *db.Pool {
	t.Helper()
	ctx := context.Background()
	cfg, err := pgxpool.ParseConfig(pgtest.Database(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	pool, err := db.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if _, err := db.Migrate(ctx, pool, migrations.FS, db.MigrateOptions{}); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return pool
}

// Idp is a fake qits-idp signing RS256 tokens and minting register tokens.
type Idp struct {
	URL string
	key *rsa.PrivateKey

	mu        sync.Mutex
	down      bool
	registers []string // the Authorization of each register token mint
	// minted are the register tokens minted or added, by id: the user who
	// registered with each, "" while nobody has.
	minted    map[string]string
	readsDown bool
	reads     []string // the Authorization of each register token read
}

// RegisterToken is the register token the fake qits-idp mints, every time.
const RegisterToken = "opaque-register-token"

// RegisterTokenDown makes the register token mint answer 503.
func (i *Idp) RegisterTokenDown(down bool) { i.mu.Lock(); i.down = down; i.mu.Unlock() }

// RegisterTokenMints are the Authorization headers of the mints so far.
func (i *Idp) RegisterTokenMints() []string {
	i.mu.Lock()
	defer i.mu.Unlock()
	return append([]string(nil), i.registers...)
}

// AddRegisterToken makes the fake know the register token id, unconsumed.
func (i *Idp) AddRegisterToken(id string) { i.mu.Lock(); i.minted[id] = ""; i.mu.Unlock() }

// Register makes user the one who registered with the register token id.
func (i *Idp) Register(id, user string) { i.mu.Lock(); i.minted[id] = user; i.mu.Unlock() }

// RegisterTokenReadsDown makes the register token read answer 503.
func (i *Idp) RegisterTokenReadsDown(down bool) { i.mu.Lock(); i.readsDown = down; i.mu.Unlock() }

// RegisterTokenReads are the Authorization headers of the reads so far.
func (i *Idp) RegisterTokenReads() []string {
	i.mu.Lock()
	defer i.mu.Unlock()
	return append([]string(nil), i.reads...)
}

func (i *Idp) reset() {
	i.mu.Lock()
	i.down, i.registers, i.minted, i.readsDown, i.reads = false, nil, map[string]string{}, false, nil
	i.mu.Unlock()
}

// NewIdp starts a fake qits-idp for t.
func NewIdp(t testing.TB) *Idp {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	idp := &Idp{key: key, minted: map[string]string{}}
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
	mux.HandleFunc("POST /idp/api/register-tokens", func(w http.ResponseWriter, r *http.Request) {
		idp.mu.Lock()
		idp.registers = append(idp.registers, r.Header.Get("Authorization"))
		down := idp.down
		idp.mu.Unlock()
		if down {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		id := ids.New().String()
		idp.AddRegisterToken(id)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]string{"id": id, "token": RegisterToken, "createdAt": time.Now().UTC().Format(time.RFC3339)})
	})
	// The read as qits-idp's golden masters record it (qits-4230).
	mux.HandleFunc("GET /idp/api/register-tokens/{id}", func(w http.ResponseWriter, r *http.Request) {
		idp.mu.Lock()
		idp.reads = append(idp.reads, r.Header.Get("Authorization"))
		user, ok := idp.minted[r.PathValue("id")]
		down := idp.readsDown
		idp.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case down:
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"unavailable"}`))
		case !ok:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not_found","error_description":"no such register token"}`))
		default:
			out := map[string]any{"id": r.PathValue("id"), "createdAt": "2026-01-01T00:00:00Z", "consumedAt": nil, "createdUserId": nil}
			if user != "" {
				out["consumedAt"], out["createdUserId"] = "2026-01-01T00:00:01Z", user
			}
			_ = json.NewEncoder(w).Encode(out)
		}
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
	Pool          *db.Pool
	Queries       *store.Queries
	Tokens        *tokens.Service
	Idp           *Idp
	System        *System
	NetworkAccess *NetworkAccess
	Helper        *StaticHelper
	Random        *Counter
	// Key is the database's signing key, made from SigningSeed; Ends records
	// every key the service ended at once (a revoke).
	Key  *downloadkeys.Key
	Ends *Ends
	// URL is the private API, PublicURL the public side (what qits-public
	// reaches), ContractURL both, as the golden masters replay them.
	URL         string
	PublicURL   string
	ContractURL string
	Config      config.Config

	logMu    sync.Mutex
	logs     bytes.Buffer
	log      *slog.Logger
	recorder *audit.Recorder
}

// SigningSeed is the seed of the harness database's signing key: fixed, so
// that the tokens, and the golden masters that record them, are the same every
// run. It must never show in a golden master or a pact (a test holds that).
var SigningSeed = func() []byte {
	sum := sha256.Sum256([]byte("qits-onboarding testkit signing key"))
	return sum[:]
}()

// Ends records the keys ended, as publicclaim.Issuer.End is told them.
type Ends struct {
	mu   sync.Mutex
	ends []Ended
}

// Ended is one key ended: its id and until when.
type Ended struct {
	ID    string
	Until time.Time
}

// End records id until until.
func (e *Ends) End(id string, until time.Time) {
	e.mu.Lock()
	e.ends = append(e.ends, Ended{ID: id, Until: until})
	e.mu.Unlock()
}

// All are the keys ended so far.
func (e *Ends) All() []Ended {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]Ended(nil), e.ends...)
}

// Reset forgets them.
func (e *Ends) Reset() { e.mu.Lock(); e.ends = nil; e.mu.Unlock() }

// Start boots the service on a fresh database.
func Start(t *testing.T) *Env {
	t.Helper()
	pool := OpenDB(t)
	cfg := config.Defaults(Domain)
	key, err := downloadkeys.Load(context.Background(), pool, bytes.NewReader(SigningSeed), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	env := &Env{Pool: pool, Queries: store.New(pool), Idp: NewIdp(t), System: NewSystem(t),
		NetworkAccess: NewNetworkAccess(t), Helper: &StaticHelper{}, Random: &Counter{}, Key: key, Ends: &Ends{}}
	cfg.SystemURL = env.System.URL
	cfg.IdpURL = env.Idp.URL
	cfg.NetworkAccessURL = env.NetworkAccess.URL
	env.Config = cfg
	log := slog.New(slog.NewJSONHandler(lockedWriter{env}, &slog.HandlerOptions{Level: slog.LevelDebug}))
	recorder := &audit.Recorder{Queries: env.Queries, Log: log}
	env.log, env.recorder = log, recorder
	bearer := staticToken(ServiceBearer)
	env.Tokens = &tokens.Service{Queries: env.Queries, Audit: recorder, Config: cfg, Random: env.Random,
		Key: key, EndKey: env.Ends.End,
		Targets:   clients.NewSystem(cfg.SystemURL, bearer),
		Pool:      pool,
		Tunnels:   clients.NewNetworkAccess(cfg.NetworkAccessURL, bearer),
		Registers: clients.NewIdp(cfg.IdpURL, bearer),
	}
	var probes health.Registry
	probes.AddReadiness("database", pool.Ping)
	private := api.New(api.Deps{Auth: &auth.Validator{IdpURL: env.Idp.URL}, Tokens: env.Tokens, Audit: recorder, Probes: &probes, Log: log})
	pub, err := public.Handler(public.Deps{
		Links:  public.LinksOf(cfg),
		Redeem: env.Tokens.Redeem, Helper: env.Helper, Audit: recorder.Record, Log: log,
	})
	if err != nil {
		t.Fatal(err)
	}
	both := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/onboarding/api/") || strings.HasPrefix(r.URL.Path, "/onboarding/q/") {
			private.ServeHTTP(w, r)
			return
		}
		pub.ServeHTTP(w, r)
	})
	for _, s := range []struct {
		h   http.Handler
		url *string
	}{{private, &env.URL}, {pub, &env.PublicURL}, {both, &env.ContractURL}} {
		srv := httptest.NewServer(s.h)
		t.Cleanup(srv.Close)
		*s.url = srv.URL
	}
	return env
}

// AdoptActor is the audit's actor of the harness's hand-over.
const AdoptActor = "dev-qits-onboarding"

// Adopter is a fresh PERSON hand-over loop on the harness's database and
// fakes, its calls carrying ServiceBearer; Interval is short, for Run.
func (e *Env) Adopter() *adopt.Adopter {
	bearer := staticToken(ServiceBearer)
	return &adopt.Adopter{
		Pool:      e.Pool,
		Queries:   e.Queries,
		Registers: clients.NewIdp(e.Config.IdpURL, bearer),
		Owners:    clients.NewNetworkAccess(e.Config.NetworkAccessURL, bearer),
		Audit:     e.recorder,
		Log:       e.log,
		Actor:     AdoptActor,
		Interval:  20 * time.Millisecond,
	}
}

// Domain is the harness's QITS_DOMAIN; PublicBase follows from it.
const Domain = "example.test"

// ServiceBearer is the bearer the service's own clients send in the harness.
const ServiceBearer = "onboarding-client-token"

// StaticHelper is the node helper's holder: what Set put there.
type StaticHelper struct {
	mu sync.Mutex
	b  []byte
}

// Set makes the helper b; nil is no helper yet.
func (h *StaticHelper) Set(b []byte) { h.mu.Lock(); h.b = b; h.mu.Unlock() }

// Bytes is the helper.
func (h *StaticHelper) Bytes() []byte { h.mu.Lock(); defer h.mu.Unlock(); return h.b }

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
	e.NetworkAccess.Reset()
	e.Idp.reset()
	e.Helper.Set(nil)
	e.Random.Reset()
	e.Ends.Reset()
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
