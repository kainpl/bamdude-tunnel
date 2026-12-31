package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cloudflare/cloudflared/connection"
	"github.com/google/uuid"
	"github.com/rs/zerolog"
)

var (
	testSecret = []byte("\xfb\xff\xbf these are 32 secret bytes..")
	testTunnel = uuid.MustParse("6f8a1c0e-5a3b-4a51-9a51-000000000001")
)

// key builds a tunnel key as Cloudflare does; without names the fields to leave out.
func key(without ...string) string {
	fields := map[string]any{"a": "account", "s": testSecret, "t": testTunnel}
	for _, name := range without {
		delete(fields, name)
	}
	raw, _ := json.Marshal(fields)
	return base64.StdEncoding.EncodeToString(raw)
}

type result struct {
	exit           int
	stdout, stderr string
	started        int
	token          connection.TunnelToken
	rows           []map[string]any
}

// end is the last row: what BamDude is left with.
func (r result) end() map[string]any {
	if len(r.rows) == 0 {
		return nil
	}
	return r.rows[len(r.rows)-1]
}

// output is a pipe's end: goroutines may still be writing when it is read.
type output struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (o *output) Write(p []byte) (int, error) { o.mu.Lock(); defer o.mu.Unlock(); return o.b.Write(p) }
func (o *output) String() string              { o.mu.Lock(); defer o.mu.Unlock(); return o.b.String() }

// untilStopped is a tunnel that works until it is told to stop.
func untilStopped(ctx context.Context, _ *zerolog.Logger) error { <-ctx.Done(); return ctx.Err() }

func runWith(t *testing.T, args []string, stdin io.Reader, start func(context.Context, *zerolog.Logger) error) result {
	t.Helper()
	var r result
	var stdout, stderr output
	var started atomic.Int32 // a tunnel that hangs is left behind, with nothing to say it has started
	r.exit = realMain(t.Context(), args, stdin, &stdout, &stderr,
		func(ctx context.Context, token connection.TunnelToken, _, _ string, _ *reporter, log *zerolog.Logger) error {
			r.token = token
			started.Add(1)
			return start(ctx, log)
		})
	r.started = int(started.Load())
	r.stdout, r.stderr, r.rows = stdout.String(), stderr.String(), reported(t, stdout.String())
	return r
}

var goodArgs = []string{"--origin", "http://127.0.0.1:8000"}

var refusedBeforeTheStart = []struct {
	name, stdin, code string
	args              []string
}{
	{"an unknown flag", key() + "\n", "usage", append([]string{"--url", "http://192.168.0.1"}, goodArgs...)},
	{"a stray word", key() + "\n", "usage", append(goodArgs, "run")},
	{"an unknown protocol", key() + "\n", "usage", append([]string{"--protocol", "h2mux"}, goodArgs...)},
	{"a foreign address", key() + "\n", "bad_origin", []string{"--origin", "http://192.168.0.1:80"}},
	{"no address", key() + "\n", "bad_origin", nil},
	{"no key", "", "no_token", goodArgs},
	{"an empty line", "\n", "no_token", goodArgs},
	{"not base64", "no key at all\n", "bad_token", goodArgs},
	{"not JSON", base64.StdEncoding.EncodeToString([]byte("secret")) + "\n", "bad_token", goodArgs},
	{"no account", key("a") + "\n", "bad_token", goodArgs},
	{"no secret", key("s") + "\n", "bad_token", goodArgs},
	{"no tunnel", key("t") + "\n", "bad_token", goodArgs},
	{"a line without an end", strings.Repeat("A", 5000), "bad_token", goodArgs},
}

func TestExitCodes(t *testing.T) {
	for _, c := range refusedBeforeTheStart {
		r := runWith(t, c.args, strings.NewReader(c.stdin), untilStopped)
		if r.exit != exitUsage || r.end()["event"] != "failed" || r.end()["code"] != c.code || r.started != 0 {
			t.Errorf("%s: exit %d, started %d, %v", c.name, r.exit, r.started, r.end())
		}
	}
}

func TestVersion(t *testing.T) {
	r := runWith(t, []string{"--version"}, strings.NewReader(""), untilStopped)
	if r.exit != 0 || r.started != 0 || r.end()["version"] != version || r.end()["cloudflared"] != cloudflaredVersion {
		t.Errorf("exit %d: %q", r.exit, r.stdout)
	}
}

func TestTheTokenIsReadWithAnyLineEnding(t *testing.T) {
	for _, ending := range []string{"\n", "\r\n", ""} {
		r := runWith(t, goodArgs, strings.NewReader(key()+ending), untilStopped)
		if r.exit != 0 || r.token.TunnelID != testTunnel || !bytes.Equal(r.token.TunnelSecret, testSecret) || r.token.AccountTag != "account" {
			t.Errorf("%q: exit %d, %v", ending, r.exit, r.end())
		}
	}
}

func TestTheLongestKey(t *testing.T) {
	raw, _ := base64.StdEncoding.DecodeString(key())
	long := func(n int) string { // JSON may end with spaces
		return base64.StdEncoding.EncodeToString(append(raw, bytes.Repeat([]byte(" "), n/4*3-len(raw))...))
	}
	if r := runWith(t, goodArgs, strings.NewReader(long(4096)+"\n"), untilStopped); r.exit != 0 {
		t.Errorf("4096 bytes: %v", r.end())
	}
	if r := runWith(t, goodArgs, strings.NewReader(long(4100)+"\n"), untilStopped); r.end()["code"] != "bad_token" {
		t.Errorf("4100 bytes: %v", r.end())
	}
}

func TestTheKeyIsNotAwaitedForEver(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		in, out := io.Pipe()
		defer out.Close()
		begun := time.Now()
		r := runWith(t, goodArgs, in, untilStopped)
		if r.end()["code"] != "no_token" || r.started != 0 || time.Since(begun) != 10*time.Second {
			t.Errorf("after %v: %v", time.Since(begun), r.end())
		}
	})
}

func TestClosedStdinStops(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		in, out := io.Pipe()
		go func() {
			fmt.Fprintf(out, "%s\n", key())
			time.Sleep(time.Hour)
			fmt.Fprint(out, "anything else is read and dropped\n")
			time.Sleep(time.Hour)
			out.Close()
		}()
		begun := time.Now()
		r := runWith(t, goodArgs, in, untilStopped)
		if r.exit != 0 || r.end()["event"] != "stopped" || time.Since(begun) != 2*time.Hour {
			t.Errorf("exit %d after %v: %v", r.exit, time.Since(begun), r.rows)
		}
	})
}

// BamDude may be dead already, so nobody else would end a tunnel that does not end by itself.
func TestATunnelThatHangsIsLeft(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		defer close(release)
		begun := time.Now()
		r := runWith(t, goodArgs, strings.NewReader(key()+"\n"), func(context.Context, *zerolog.Logger) error { <-release; return nil })
		if r.exit != 0 || r.end()["event"] != "stopped" || time.Since(begun) != 5*time.Second {
			t.Errorf("exit %d after %v: %v", r.exit, time.Since(begun), r.end())
		}
	})
}

// hold is a stdin that stays open for as long as the test runs.
func hold(t *testing.T) io.Reader {
	in, out := io.Pipe()
	t.Cleanup(func() { out.Close() })
	go fmt.Fprintf(out, "%s\n", key())
	return in
}

func TestAStoppedDaemonIsAFailure(t *testing.T) {
	r := runWith(t, goodArgs, hold(t), func(context.Context, *zerolog.Logger) error { return nil })
	if r.exit != 1 || r.end()["event"] != "failed" || r.end()["code"] != "failed" || r.end()["message"] == "" {
		t.Errorf("exit %d: %v", r.exit, r.end())
	}
}

func TestOutcome(t *testing.T) {
	answer := connection.ServerRegisterTunnelError{Cause: errors.New("Unauthorized: Tunnel not found"), Permanent: true}
	refused := refusal{answer}
	for _, c := range []struct {
		name  string
		err   error
		asked bool
		code  string
		exit  int
	}{
		{"Cloudflare refuses the key", refused, false, "refused", 3},
		{"the same, wrapped", fmt.Errorf("line 0: %w", refused), false, "refused", 3},
		{"one answer, not a minute of them", answer, false, "failed", 1},
		{"anything else", errors.New("no network"), false, "failed", 1},
		{"all lines ended", nil, false, "failed", 1},
		{"stopped", refused, true, "", 0},
		{"stopped without an error", nil, true, "", 0},
	} {
		if code, exit := outcome(c.err, c.asked); code != c.code || exit != c.exit {
			t.Errorf("%s: %q %d", c.name, code, exit)
		}
	}
}

// cloudflared calls all of these permanent.
func TestWhichAnswersRefuseTheKey(t *testing.T) {
	for _, c := range []struct {
		cause   error
		refuses bool
	}{
		{errors.New("Unauthorized: Tunnel not found"), true},
		{errors.New("Unauthorized: Invalid tunnel secret"), true},
		{errors.New("internal error, try later"), false},
		{connection.ErrRateLimitExceeded, false},
		{context.DeadlineExceeded, false},
	} {
		if got := refusedKey(connection.ServerRegisterTunnelError{Cause: c.cause, Permanent: true}); got != c.refuses {
			t.Errorf("%v: %v", c.cause, got)
		}
	}
	if refusedKey(errors.New("Unauthorized")) || refusedKey(nil) {
		t.Error("only an answer to a registration is about the key")
	}
}

func TestTheTokenIsNeverPrinted(t *testing.T) {
	spellings := []string{
		key(), base64.StdEncoding.EncodeToString(testSecret), base64.RawStdEncoding.EncodeToString(testSecret),
		base64.RawURLEncoding.EncodeToString(testSecret), hex.EncodeToString(testSecret),
	}
	check := func(name string, r result, secrets ...string) {
		t.Helper()
		for _, s := range secrets {
			if strings.Contains(r.stdout+r.stderr, s) {
				t.Errorf("%s: the key is in the output:\n%s%s", name, r.stdout, r.stderr)
			}
		}
	}
	for _, c := range refusedBeforeTheStart {
		if line := strings.TrimSpace(c.stdin); line != "" {
			check(c.name, runWith(t, c.args, strings.NewReader(c.stdin), untilStopped), line, spellings[1])
		}
	}
	everything := strings.Join(spellings, " and ")
	r := runWith(t, goodArgs, hold(t), func(_ context.Context, log *zerolog.Logger) error {
		log.Error().Err(errors.New(everything)).Msg(everything)
		return errors.New("told: " + everything)
	})
	check("the tunnel tells it", r, spellings...)
	if !strings.Contains(r.stderr, `"level":"error"`) || !strings.HasPrefix(fmt.Sprint(r.end()["message"]), "told: ") {
		t.Errorf("the rest of the text is gone too: %s%s", r.stdout, r.stderr)
	}
}

func TestNoDebugLevel(t *testing.T) {
	t.Setenv("TUNNEL_LOGLEVEL", "debug")
	t.Setenv("TUNNEL_TRANSPORT_LOGLEVEL", "debug")
	r := runWith(t, goodArgs, hold(t), func(_ context.Context, log *zerolog.Logger) error {
		log.Debug().Msg("Authorization: Bearer x")
		log.Info().Msg("told")
		return nil
	})
	if strings.Contains(r.stderr, "Bearer") || !strings.Contains(r.stderr, "told") {
		t.Errorf("%s", r.stderr)
	}
}

// writes keeps what every single Write brought. Goroutines share the log, and only one Write is whole.
type writes []string

func (w *writes) Write(p []byte) (int, error) { *w = append(*w, string(p)); return len(p), nil }

func TestALineWithTheKeyIsWrittenWhole(t *testing.T) {
	token, err := parseToken(key())
	if err != nil {
		t.Fatal(err)
	}
	var got writes
	n, err := hidden{&got, hiding(key(), token)}.Write([]byte("a " + key() + " b " + key() + " c\n"))
	if len(got) != 1 || got[0] != "a [key] b [key] c\n" || err != nil || n != len("a  b  c\n")+2*len(key()) {
		t.Errorf("%d bytes in %d writes: %q, %v", n, len(got), got, err)
	}
}
