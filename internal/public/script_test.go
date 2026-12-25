package public_test

// The one-line script's shell test: the rendered script runs, from stdin as
// `curl ... | sh` runs it, under every POSIX shell on the machine, against an
// httptest stand-in for qits-onboarding (the node helper), qits-artifacts
// (the CLI and its latest.json) and qits-system (its health and the runner's
// install script). The helper and the CLI are stand-in shell scripts that
// write down what they were run with, and whether the token reached them in
// the environment, never the token itself.

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"qits.wohlben.eu/qits-onboarding-goservice/internal/apigen"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/downloadkeys"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/public"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/testkit"
	"qits.wohlben.eu/qits-onboarding-goservice/internal/tokens"
)

const (
	tokenT        = "qits_onb_t_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
	tokenW        = "qits_onb_w_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
	tokenP        = "qits_onb_p_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
	registration  = "REGISTRATION-TOKEN-DO-NOT-PRINT"
	targetsPage   = "https://landing.example.test/system/targets"
	fakeHelperSrc = `#!/bin/sh
echo "helper $*" >> "$STUB_LOG"
[ -n "${QITS_ONBOARDING_TOKEN:-}" ] && echo "helper token-in-env" >> "$STUB_LOG"
[ -n "${QITS_ONBOARDING_KEY:-}" ] && echo "helper key=$QITS_ONBOARDING_KEY" >> "$STUB_LOG"
exit "${STUB_REDEEM_EXIT:-0}"
`
	fakeCLISrc = `#!/bin/sh
[ "$1" = "--help" ] && exit 0
echo "cli $*" >> "$STUB_LOG"
[ -n "${QITS_ONBOARDING_TOKEN:-}" ] && echo "cli token-in-env" >> "$STUB_LOG"
[ -n "${QITS_ONBOARDING_KEY:-}" ] && echo "cli key=$QITS_ONBOARDING_KEY" >> "$STUB_LOG"
echo "cli base=${QITS_ONBOARDING_PUBLIC_BASE:-}" >> "$STUB_LOG"
exit "${STUB_REDEEM_EXIT:-0}"
`
	installSrc = `#!/bin/sh
echo "install runner=${QITS_SYSTEM_RUNNER_ID:-}" >> "$STUB_LOG"
`
)

// stand-in serves the script's peers.
type standIn struct {
	url       string
	cliSHA    string
	installed []string
	// ready answers the health check instead of the 200, when set.
	ready http.HandlerFunc
	// logTo, when set, is a file each request is written to as
	// "GET <path> key=<the Qits-Key header>", in the stubs' log.
	logTo string
	mu    sync.Mutex
}

// seen writes r down in logTo, when set.
func (s *standIn) seen(r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.logTo == "" {
		return
	}
	f, err := os.OpenFile(s.logTo, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "%s %s key=%s\n", r.Method, r.URL.Path, r.Header.Get("Qits-Key"))
}

func newStandIn(t *testing.T, wrongSHA bool) *standIn {
	s := &standIn{}
	sum := sha256.Sum256([]byte(fakeCLISrc))
	s.cliSHA = hex.EncodeToString(sum[:])
	mux := http.NewServeMux()
	mux.HandleFunc("GET /onboarding/qits-node-tunnel", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(fakeHelperSrc))
	})
	mux.HandleFunc("GET /artifacts/public/cli/qits/latest", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(fakeCLISrc))
	})
	mux.HandleFunc("GET /artifacts/public/cli/qits/latest.json", func(w http.ResponseWriter, _ *http.Request) {
		sha := s.cliSHA
		if wrongSHA {
			sha = strings.Repeat("0", 64)
		}
		fmt.Fprintf(w, `{"name":"qits","artifact":"qits-platform-access-cli","version":"2026.1219.1","sha256":"%s","sizeBytes":%d,"url":"x"}`, sha, len(fakeCLISrc))
	})
	mux.HandleFunc("GET /system/q/health/ready", func(w http.ResponseWriter, r *http.Request) {
		if s.ready != nil {
			s.ready(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"status":"UP"}`))
	})
	mux.HandleFunc("GET /system/api/targets/install.sh", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+registration {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(installSrc))
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.seen(r)
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	s.url = srv.URL
	return s
}

// shells are the POSIX shells on this machine the script runs under.
func shells(t *testing.T) []string {
	t.Helper()
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("no curl on this machine")
	}
	var out []string
	for _, sh := range []string{"sh", "dash", "bash"} {
		if p, err := exec.LookPath(sh); err == nil {
			out = append(out, p)
		}
	}
	if p, err := exec.LookPath("busybox"); err == nil {
		out = append(out, p+" sh")
	}
	if len(out) == 0 {
		t.Skip("no POSIX shell on this machine")
	}
	return out
}

type run struct {
	dir, home, bin, log string
	script              string
	env                 []string
}

// prepare renders the script against s and makes a home, a stub log and a
// directory of fake commands (id -u, systemctl, hostname -s, uname -s: the
// script asks them nothing else).
func prepare(t *testing.T, s *standIn, uid, os_ string) *run {
	t.Helper()
	script, err := public.Script(public.Links{Base: s.url + "/onboarding", CLI: s.url + "/artifacts/public/cli/qits/latest",
		APK: s.url + "/apk", System: s.url + "/system", TargetsPage: targetsPage})
	if err != nil {
		t.Fatal(err)
	}
	r := &run{dir: t.TempDir(), script: script}
	r.home, r.bin, r.log = filepath.Join(r.dir, "home"), filepath.Join(r.dir, "fakebin"), filepath.Join(r.dir, "stub.log")
	for _, d := range []string{r.home, r.bin, filepath.Join(r.dir, "sbin")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	fakes := map[string]string{
		"id":        "#!/bin/sh\necho " + uid + "\n",
		"systemctl": "#!/bin/sh\nexit 0\n",
		"hostname":  "#!/bin/sh\necho Test-Host\n",
		"uname":     "#!/bin/sh\necho " + os_ + "\n",
	}
	for name, src := range fakes {
		if err := os.WriteFile(filepath.Join(r.bin, name), []byte(src), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	r.env = []string{
		"PATH=" + r.bin + ":" + os.Getenv("PATH"),
		"HOME=" + r.home,
		"STUB_LOG=" + r.log,
		"QITS_NODE_TUNNEL_BIN=" + filepath.Join(r.dir, "sbin", "qits-node-tunnel"),
	}
	return r
}

func (r *run) exec(t *testing.T, shell string, extra ...string) (string, error) {
	t.Helper()
	fields := strings.Fields(shell)
	cmd := exec.Command(fields[0], fields[1:]...)
	cmd.Stdin = strings.NewReader(r.script)
	cmd.Env = append(append([]string{}, r.env...), extra...)
	cmd.Dir = r.dir
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (r *run) stubLog(t *testing.T) string {
	raw, _ := os.ReadFile(r.log)
	return string(raw)
}

func noSecretIn(t *testing.T, out string) {
	t.Helper()
	for _, s := range []string{tokenT, tokenW, tokenP, registration, "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
		keyedToken(t, apigen.KindTarget), keyedToken(t, apigen.KindWorkstation), keyedToken(t, apigen.KindPerson)} {
		if strings.Contains(out, s) {
			t.Errorf("the output holds a secret:\n%s", out)
		}
	}
}

func TestTheScriptJoinsANodeAndInstallsItsRunner(t *testing.T) {
	for _, shell := range shells(t) {
		t.Run(shell, func(t *testing.T) {
			s := newStandIn(t, false)
			r := prepare(t, s, "0", "Linux")
			out, err := r.exec(t, shell, "QITS_ONBOARDING_TOKEN="+tokenT, "QITS_SYSTEM_RUNNER_URL=https://system.example",
				"QITS_SYSTEM_RUNNER_ID=runner-1", "QITS_SYSTEM_RUNNER_REGISTRATION_TOKEN="+registration, "QITS_SYSTEM_RUNNER_SLOTS=2")
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			log := r.stubLog(t)
			want := "helper redeem --url " + s.url + "/onboarding --name test-host\nhelper token-in-env\ninstall runner=runner-1\n"
			if log != want {
				t.Errorf("the stubs ran:\n%s\nwant:\n%s", log, want)
			}
			if fi, err := os.Stat(filepath.Join(r.dir, "sbin", "qits-node-tunnel")); err != nil || fi.Mode().Perm() != 0o755 {
				t.Errorf("the helper is not installed 0755: %v %v", fi, err)
			}
			noSecretIn(t, out+log)
		})
	}
}

// qits-4391: the first request can start before the tunnel carries traffic and never be answered.
func TestAHealthRequestThatIsNeverAnsweredDoesNotStopTheInstall(t *testing.T) {
	for _, shell := range shells(t) {
		t.Run(shell, func(t *testing.T) {
			t.Parallel()
			s := newStandIn(t, false)
			var asked atomic.Int32
			s.ready = func(_ http.ResponseWriter, r *http.Request) {
				if asked.Add(1) == 1 {
					<-r.Context().Done() // accepted, and silent until curl gives up
				}
			}
			r := prepare(t, s, "0", "Linux")
			start := time.Now()
			out, err := r.exec(t, shell, "QITS_ONBOARDING_TOKEN="+tokenT, "QITS_SYSTEM_RUNNER_ID=runner-1",
				"QITS_SYSTEM_RUNNER_REGISTRATION_TOKEN="+registration)
			if err != nil || !strings.Contains(r.stubLog(t), "install runner=runner-1") {
				t.Fatalf("%v\n%s", err, out)
			}
			if took := time.Since(start); asked.Load() != 2 || took > 30*time.Second {
				t.Errorf("asked %d times in %s", asked.Load(), took)
			}
		})
	}
}

// The 60 s are real time: a fake clock that moves 25 s at each look ends the wait on its third.
func TestTheWaitForQitsSystemEndsAfterSixtySecondsOfRealTime(t *testing.T) {
	for _, shell := range shells(t) {
		t.Run(shell, func(t *testing.T) {
			s := newStandIn(t, false)
			var asked atomic.Int32
			s.ready = func(w http.ResponseWriter, _ *http.Request) {
				asked.Add(1)
				http.Error(w, "down", http.StatusServiceUnavailable)
			}
			r := prepare(t, s, "0", "Linux")
			clock := filepath.Join(r.dir, "clock")
			for name, src := range map[string]string{
				"date":  "#!/bin/sh\nn=$(cat " + clock + " 2>/dev/null || echo 1000)\necho $((n + 25)) > " + clock + "\necho \"$n\"\n",
				"sleep": "#!/bin/sh\nexit 0\n",
			} {
				if err := os.WriteFile(filepath.Join(r.bin, name), []byte(src), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			out, err := r.exec(t, shell, "QITS_ONBOARDING_TOKEN="+tokenT)
			if err == nil || !strings.Contains(out, "does not answer after 60 s") || asked.Load() != 3 {
				t.Errorf("%v, asked %d times\n%s", err, asked.Load(), out)
			}
		})
	}
}

func TestTheScriptRefusesANodeLineWithoutRoot(t *testing.T) {
	for _, shell := range shells(t) {
		t.Run(shell, func(t *testing.T) {
			r := prepare(t, newStandIn(t, false), "1000", "Linux")
			out, err := r.exec(t, shell, "QITS_ONBOARDING_TOKEN="+tokenT)
			if err == nil || !strings.Contains(out, "runs as root") || !strings.Contains(out, targetsPage) {
				t.Errorf("%v\n%s", err, out)
			}
			if r.stubLog(t) != "" {
				t.Errorf("something ran: %s", r.stubLog(t))
			}
			noSecretIn(t, out)
		})
	}
}

func TestTheScriptSaysSoWhenTheNodeRedeemFails(t *testing.T) {
	r := prepare(t, newStandIn(t, false), "0", "Linux")
	out, err := r.exec(t, shells(t)[0], "QITS_ONBOARDING_TOKEN="+tokenT, "STUB_REDEEM_EXIT=3")
	if err == nil || !strings.Contains(out, "paste a fresh line from "+targetsPage) || strings.Contains(r.stubLog(t), "install") {
		t.Errorf("%v\n%s", err, out)
	}
	noSecretIn(t, out)
}

func TestTheScriptInstallsTheCLIAndRedeemsAWorkstation(t *testing.T) {
	for _, shell := range shells(t) {
		for _, c := range []struct{ token, kind string }{{tokenW, "w"}, {tokenP, "p"}} {
			t.Run(shell+" "+c.kind, func(t *testing.T) {
				s := newStandIn(t, false)
				r := prepare(t, s, "1000", "Linux")
				out, err := r.exec(t, shell, "QITS_ONBOARDING_TOKEN="+c.token)
				if err != nil {
					t.Fatalf("%v\n%s", err, out)
				}
				want := "cli onboarding --name test-host\ncli token-in-env\ncli base=" + s.url + "/onboarding\n"
				if log := r.stubLog(t); log != want {
					t.Errorf("the stubs ran:\n%s\nwant:\n%s", log, want)
				}
				bin := filepath.Join(r.home, ".local", "bin", "qits")
				if fi, err := os.Stat(bin); err != nil || fi.Mode().Perm()&0o100 == 0 {
					t.Errorf("qits is not installed: %v %v", fi, err)
				}
				for _, w := range []string{"is not on PATH", "Sign in: qits login", "qits network-access status"} {
					if !strings.Contains(out, w) {
						t.Errorf("the output lacks %q:\n%s", w, out)
					}
				}
				if strings.Contains(out, "wg-quick") {
					t.Errorf("the output still tells of wg-quick:\n%s", out)
				}
				if (c.kind == "p") != strings.Contains(out, "Register your account") {
					t.Errorf("the register step for %s:\n%s", c.kind, out)
				}
				noSecretIn(t, out)
			})
		}
	}
}

func TestTheScriptPassesAHandLoadedCompanionImageOn(t *testing.T) {
	s := newStandIn(t, false)
	r := prepare(t, s, "1000", "Linux")
	image := "registry.qits.example.test/qits/qits-network-access:2026.1220.1"
	out, err := r.exec(t, shells(t)[0], "QITS_ONBOARDING_TOKEN="+tokenW, "QITS_COMPANION_IMAGE="+image)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if log := r.stubLog(t); !strings.HasPrefix(log, "cli onboarding --name test-host --companion-image "+image+"\n") {
		t.Errorf("the CLI ran:\n%s", log)
	}
}

func TestTheScriptSaysDockerIsRequired(t *testing.T) {
	s := newStandIn(t, false)
	r := prepare(t, s, "1000", "Linux")
	// The CLI's own exit code for Docker missing or not running.
	out, err := r.exec(t, shells(t)[0], "QITS_ONBOARDING_TOKEN="+tokenW, "STUB_REDEEM_EXIT=3")
	if err == nil || !strings.Contains(out, "Docker is missing or not running") || !strings.Contains(out, "the token was not used") {
		t.Errorf("%v\n%s", err, out)
	}
	if _, look := exec.LookPath("docker"); look != nil && !strings.Contains(out, "Docker is required") {
		t.Errorf("no docker on PATH, yet no hint:\n%s", out)
	}
	noSecretIn(t, out)
}

func TestTheScriptSaysSoWhenTheJoinFails(t *testing.T) {
	r := prepare(t, newStandIn(t, false), "1000", "Linux")
	out, err := r.exec(t, shells(t)[0], "QITS_ONBOARDING_TOKEN="+tokenW, "STUB_REDEEM_EXIT=1")
	if err == nil || !strings.Contains(out, "joining failed") || !strings.Contains(out, "ask for a fresh one") {
		t.Errorf("%v\n%s", err, out)
	}
	noSecretIn(t, out)
}

func TestTheScriptRefusesACLIWhoseSHA256DiffersFromLatestJSON(t *testing.T) {
	for _, shell := range shells(t) {
		t.Run(shell, func(t *testing.T) {
			r := prepare(t, newStandIn(t, true), "1000", "Linux")
			out, err := r.exec(t, shell, "QITS_ONBOARDING_TOKEN="+tokenW)
			if err == nil || !strings.Contains(out, "does not match its sha256") {
				t.Errorf("%v\n%s", err, out)
			}
			if _, err := os.Stat(filepath.Join(r.home, ".local", "bin", "qits")); err == nil {
				t.Errorf("the refused CLI was installed")
			}
			entries, _ := os.ReadDir(filepath.Join(r.home, ".local", "bin"))
			if len(entries) != 0 {
				t.Errorf("the download was left behind: %v", entries)
			}
			if r.stubLog(t) != "" {
				t.Errorf("the refused CLI ran")
			}
			noSecretIn(t, out)
		})
	}
}

func TestTheScriptSendsOtherSystemsToThePage(t *testing.T) {
	s := newStandIn(t, false)
	r := prepare(t, s, "1000", "Darwin")
	out, err := r.exec(t, shells(t)[0], "QITS_ONBOARDING_TOKEN="+tokenW)
	if err == nil || !strings.Contains(out, "no qits CLI for Darwin") || !strings.Contains(out, s.url+"/onboarding/") {
		t.Errorf("%v\n%s", err, out)
	}
}

func TestTheScriptRefusesWhatIsNoToken(t *testing.T) {
	const notAToken = "hunter2-not-a-token"
	for _, bad := range []string{notAToken, "qits_onb_x_" + strings.Repeat("A", 43), "qits_onb_w_short", "qits_onb_w_" + strings.Repeat("$", 43)} {
		r := prepare(t, newStandIn(t, false), "1000", "Linux")
		out, err := r.exec(t, shells(t)[0], "QITS_ONBOARDING_TOKEN="+bad)
		if err == nil || !strings.Contains(out, "not an onboarding token") || strings.Contains(out, bad) {
			t.Errorf("%q: %v\n%s", bad, err, out)
		}
		if r.stubLog(t) != "" {
			t.Errorf("%q: something ran", bad)
		}
	}
}

func TestTheScriptRefusesToAskWithoutATerminal(t *testing.T) {
	r := prepare(t, newStandIn(t, false), "1000", "Linux")
	out, err := r.exec(t, shells(t)[0], "QITS_ONBOARDING_TTY="+filepath.Join(r.dir, "no-such-tty"))
	if err == nil || !strings.Contains(out, "no QITS_ONBOARDING_TOKEN and no terminal") {
		t.Errorf("%v\n%s", err, out)
	}
}

// TestTheScriptAsksForTheTokenOnATerminal runs the script under script(1),
// so it has a pseudo-terminal, types the token once the prompt is up, and
// checks it was not echoed.
func TestTheScriptAsksForTheTokenOnATerminal(t *testing.T) {
	scriptCmd, err := exec.LookPath("script")
	if err != nil {
		t.Skip("no script(1) to give the script a pseudo-terminal")
	}
	for _, shell := range shells(t) {
		for _, typed := range []string{tokenW, keyedToken(t, apigen.KindWorkstation)} {
			t.Run(shell+" "+map[bool]string{true: "keyed", false: "old"}[tokens.KeyOf(typed) != ""], func(t *testing.T) {
				r := prepare(t, newStandIn(t, false), "1000", "Linux")
				path := filepath.Join(r.dir, "onboarding.sh")
				if err := os.WriteFile(path, []byte(r.script), 0o644); err != nil {
					t.Fatal(err)
				}
				// `curl | sh`: the script on stdin, so the token must come from the terminal.
				cmd := exec.Command(scriptCmd, "-qec", shell+" < "+path, "/dev/null")
				cmd.Env = r.env
				cmd.Dir = r.dir
				stdin, err := cmd.StdinPipe()
				if err != nil {
					t.Fatal(err)
				}
				stdout, err := cmd.StdoutPipe()
				if err != nil {
					t.Fatal(err)
				}
				cmd.Stderr = cmd.Stdout
				if err := cmd.Start(); err != nil {
					t.Fatal(err)
				}
				var out strings.Builder
				prompted := make(chan struct{})
				done := make(chan struct{})
				go func() {
					defer close(done)
					rd := bufio.NewReader(stdout)
					buf := make([]byte, 256)
					seen := false
					for {
						n, err := rd.Read(buf)
						out.Write(buf[:n])
						if !seen && strings.Contains(out.String(), "Onboarding token") {
							seen = true
							close(prompted)
						}
						if err != nil {
							return
						}
					}
				}()
				select {
				case <-prompted:
				case <-time.After(10 * time.Second):
					_ = cmd.Process.Kill()
					<-done
					t.Fatalf("no prompt:\n%s", out.String())
				}
				time.Sleep(200 * time.Millisecond) // let the read start after the prompt
				_, _ = stdin.Write([]byte(typed + "\n"))
				waitErr := make(chan error, 1)
				go func() { waitErr <- cmd.Wait() }()
				select {
				case err = <-waitErr:
				case <-time.After(30 * time.Second):
					_ = cmd.Process.Kill()
					err = <-waitErr
				}
				<-done
				if err != nil {
					t.Fatalf("%v\n%s", err, out.String())
				}
				if log := r.stubLog(t); !strings.Contains(log, "cli token-in-env") {
					t.Errorf("the typed token did not reach the CLI: %s\n%s", log, out.String())
				}
				// The key is derived from the typed token, once it is known.
				if key := tokens.KeyOf(typed); key != "" && !strings.Contains(r.stubLog(t), "cli key="+key+"\n") {
					t.Errorf("the typed token's key did not reach the CLI: %s", r.stubLog(t))
				}
				// The token is shown as typed, once, by the terminal's echo; the script never prints it.
				if n := strings.Count(out.String(), typed); n != 1 {
					t.Errorf("the typed token shows %d times, want once (its echo):\n%s", n, out.String())
				}
				noSecretIn(t, strings.Replace(out.String(), typed, "<typed>", 1))
			})
		}
	}
}

// keyedToken is a token of kind in the shape minted since qits-5197,
// qits_onb_<k>_<key>~<secret>, signed with the harness's key: the secret is
// the old test tokens' 32 bytes.
func keyedToken(t *testing.T, kind apigen.Kind) string {
	t.Helper()
	k, err := downloadkeys.NewKey(testkit.SigningSeed)
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 48)
	for i := range b {
		b[i] = byte(i)
	}
	tok, _, err := tokens.New(kind, bytes.NewReader(b), k, time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// qits-5197: with a token of the new shape the script sends its key as
// Qits-Key on every request to the public host, downloads everything before
// the redeem, and hands the key on to the programs it runs. qits-system, over
// the tunnel, is no public host and gets no key.
func TestTheScriptSendsTheTokensKeyAndDownloadsBeforeTheRedeem(t *testing.T) {
	for _, shell := range shells(t) {
		t.Run(shell+" node", func(t *testing.T) {
			tok := keyedToken(t, apigen.KindTarget)
			key := tokens.KeyOf(tok)
			s := newStandIn(t, false)
			r := prepare(t, s, "0", "Linux")
			s.logTo = r.log
			out, err := r.exec(t, shell, "QITS_ONBOARDING_TOKEN="+tok, "QITS_SYSTEM_RUNNER_ID=runner-1",
				"QITS_SYSTEM_RUNNER_REGISTRATION_TOKEN="+registration)
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			want := "GET /onboarding/qits-node-tunnel key=" + key + "\n" +
				"helper redeem --url " + s.url + "/onboarding --name test-host\nhelper token-in-env\nhelper key=" + key + "\n" +
				"GET /system/q/health/ready key=\n" +
				"GET /system/api/targets/install.sh key=\n" +
				"install runner=runner-1\n"
			if log := r.stubLog(t); log != want {
				t.Errorf("the requests and stubs:\n%s\nwant:\n%s", log, want)
			}
			noSecretIn(t, out)
			if strings.Contains(out, key) {
				t.Errorf("the script printed the key:\n%s", out)
			}
		})
		t.Run(shell+" workstation", func(t *testing.T) {
			tok := keyedToken(t, apigen.KindWorkstation)
			key := tokens.KeyOf(tok)
			s := newStandIn(t, false)
			r := prepare(t, s, "1000", "Linux")
			s.logTo = r.log
			out, err := r.exec(t, shell, "QITS_ONBOARDING_TOKEN="+tok)
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			want := "GET /artifacts/public/cli/qits/latest.json key=" + key + "\n" +
				"GET /artifacts/public/cli/qits/latest key=" + key + "\n" +
				"cli onboarding --name test-host\ncli token-in-env\ncli key=" + key + "\ncli base=" + s.url + "/onboarding\n"
			if log := r.stubLog(t); log != want {
				t.Errorf("the requests and stubs:\n%s\nwant:\n%s", log, want)
			}
			noSecretIn(t, out)
			if strings.Contains(out, key) {
				t.Errorf("the script printed the key:\n%s", out)
			}
		})
	}
}

// An old-shape token sends no key and hands none on.
func TestTheScriptSendsNoKeyForAnOldToken(t *testing.T) {
	s := newStandIn(t, false)
	r := prepare(t, s, "1000", "Linux")
	s.logTo = r.log
	out, err := r.exec(t, shells(t)[0], "QITS_ONBOARDING_TOKEN="+tokenW)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	want := "GET /artifacts/public/cli/qits/latest.json key=\nGET /artifacts/public/cli/qits/latest key=\n" +
		"cli onboarding --name test-host\ncli token-in-env\ncli base=" + s.url + "/onboarding\n"
	if log := r.stubLog(t); log != want {
		t.Errorf("the requests and stubs:\n%s\nwant:\n%s", log, want)
	}
}

// A keyed token that is cut short or carries a stray character is refused,
// naming no part of it.
func TestTheScriptRefusesABrokenKeyedToken(t *testing.T) {
	tok := keyedToken(t, apigen.KindWorkstation)
	for _, bad := range []string{tok[:189], tok + "A", strings.Replace(tok, "~", "~$", 1)[:190], strings.Replace(tok, ".", "/", 1)} {
		r := prepare(t, newStandIn(t, false), "1000", "Linux")
		out, err := r.exec(t, shells(t)[0], "QITS_ONBOARDING_TOKEN="+bad)
		if err == nil || !strings.Contains(out, "not an onboarding token") || strings.Contains(out, bad) {
			t.Errorf("%v\n%s", err, out)
		}
		if r.stubLog(t) != "" {
			t.Error("something ran")
		}
	}
}
