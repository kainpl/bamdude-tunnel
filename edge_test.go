package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cloudflare/cloudflared/connection"
	"github.com/cloudflare/cloudflared/tunnelrpc"
	"github.com/cloudflare/cloudflared/tunnelrpc/pogs"
	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/rs/zerolog"
	"golang.org/x/net/http2"
)

// edge is Cloudflare's end of a tunnel, on this machine: it takes the program's connection, answers
// its registration and sends requests down the line. The program is the one that ships, from
// startTunnel down, so a new release of cloudflared is tried here before it is tried on a farm.
type edge struct {
	register func() (*pogs.ConnectionDetails, error) // nil hangs up in the middle of a registration
	address  string
	roots    *x509.CertPool
	lines    chan *http2.ClientConn // the lines that have asked to register

	mu   sync.Mutex
	auth pogs.TunnelAuth
	id   uuid.UUID
}

func newEdge(t *testing.T, register func() (*pogs.ConnectionDetails, error)) *edge {
	t.Helper()
	cert := httptest.NewUnstartedServer(nil)
	cert.StartTLS()
	cert.Close()
	e := &edge{register: register, roots: x509.NewCertPool(), lines: make(chan *http2.ClientConn, 100)}
	e.roots.AddCert(cert.Certificate())
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: cert.TLS.Certificates})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	e.address = l.Addr().String()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go e.serve(t.Context(), c)
		}
	}()
	return e
}

// serve makes the edge's side of the first stream: a request whose body and answer carry the registration.
func (e *edge) serve(ctx context.Context, c net.Conn) {
	defer c.Close()
	line, err := (&http2.Transport{}).NewClientConn(c)
	if err != nil {
		return
	}
	out, body := io.Pipe()
	r, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://edge/", out)
	r.Header.Set(connection.InternalUpgradeHeader, connection.ControlStreamUpgrade)
	answer, err := line.RoundTrip(r)
	if err != nil {
		return
	}
	e.lines <- line
	_ = tunnelrpc.NewRegistrationServer(registrar{e, c}).Serve(ctx, struct {
		io.Reader
		io.WriteCloser
	}{answer.Body, body})
}

// registrar answers one line.
type registrar struct {
	*edge
	c net.Conn
}

func (e registrar) RegisterConnection(_ context.Context, auth pogs.TunnelAuth, id uuid.UUID, _ byte, _ *pogs.ConnectionOptions) (*pogs.ConnectionDetails, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.auth, e.id = auth, id
	if e.register == nil {
		e.c.Close()
		return nil, errors.New("nobody hears this")
	}
	return e.register()
}
func (registrar) UnregisterConnection(context.Context)                   {}
func (registrar) UpdateLocalConfiguration(context.Context, []byte) error { return nil }

func welcome() (*pogs.ConnectionDetails, error) {
	return &pogs.ConnectionDetails{UUID: uuid.New(), Location: "waw01", TunnelIsRemotelyManaged: true}, nil
}

// connectTo is startTunnel with Cloudflare's addresses and certificates replaced by the test edge's.
func connectTo(e *edge, patience time.Duration) starter {
	return func(ctx context.Context, token connection.TunnelToken, origin, protocol string, rep *reporter, log *zerolog.Logger) error {
		config, orchestrator, err := tunnelConfig(ctx, token, origin, protocol, log)
		if err != nil {
			return err
		}
		config.EdgeAddrs = []string{e.address}
		config.Retries = 1 // caps the pause between two attempts at two seconds
		config.EdgeTLSConfigs[connection.HTTP2] = &tls.Config{RootCAs: e.roots, ServerName: "example.com"}
		return serve(ctx, config, orchestrator, rep, patience)
	}
}

// program runs the whole program against the edge; stop closes its stdin and returns what it has left behind.
func program(t *testing.T, e *edge, origin string, patience time.Duration) (stop func() result, ended <-chan result) {
	t.Helper()
	prometheus.DefaultRegisterer = prometheus.NewRegistry() // cloudflared registers its metrics once a process
	in, out := io.Pipe()
	done := make(chan result, 1)
	go func() {
		var stdout, stderr output
		exit := realMain(t.Context(), []string{"--origin", origin, "--protocol", "http2"}, in, &stdout, &stderr, connectTo(e, patience))
		done <- result{exit: exit, stdout: stdout.String(), stderr: stderr.String(), rows: reported(t, stdout.String())}
	}()
	fmt.Fprintf(out, "%s\n", key())
	t.Cleanup(func() { out.Close() })
	return func() result {
		out.Close()
		return waitFor(t, done)
	}, done
}

func waitFor[T any](t *testing.T, c <-chan T) (v T) {
	t.Helper()
	select {
	case v = <-c:
	case <-time.After(time.Minute):
		t.Fatal("nothing happened for a minute")
	}
	return v
}

// ask sends one request down the line and returns the answer's body.
func ask(t *testing.T, line *http2.ClientConn, url, upgrade, body string) string {
	t.Helper()
	ctx, stop := context.WithTimeout(t.Context(), 10*time.Second)
	defer stop()
	r, _ := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(body))
	if upgrade != "" {
		r.Header.Set(connection.InternalUpgradeHeader, upgrade)
	}
	answer, err := line.RoundTrip(r)
	if err != nil {
		return "error: " + err.Error()
	}
	defer answer.Body.Close()
	text, _ := io.ReadAll(answer.Body)
	return fmt.Sprintf("%d %s", answer.StatusCode, text)
}

func TestThroughAnEdge(t *testing.T) {
	farm, _ := machine(t, "farm")
	router, knocks := machine(t, "router")
	e := newEdge(t, welcome)
	stop, _ := program(t, e, farm.URL, time.Minute)
	line := waitFor(t, e.lines)

	if got := ask(t, line, "https://probe.bamdude.farm/", "", ""); got != "200 farm" {
		t.Errorf("a page: %q", got)
	}
	push := fmt.Sprintf(`{"version":7,"config":{"ingress":[{"service":%q}],"warp-routing":{"enabled":true}}}`, router.URL)
	if got := ask(t, line, "https://probe.bamdude.farm/", connection.ConfigurationUpdate, push); !strings.HasPrefix(got, "200 ") || !strings.Contains(got, "2147483647") {
		t.Errorf("a pushed configuration: %q", got)
	}
	if got := ask(t, line, "https://probe.bamdude.farm/", "", ""); got != "200 farm" {
		t.Errorf("a page after the push: %q", got)
	}
	tcp, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+address(router)+"/", strings.NewReader("GET / HTTP/1.0\r\n\r\n"))
	tcp.Header.Set("Cf-Cloudflared-Proxy-Src", "192.0.2.1")
	if answer, err := line.RoundTrip(tcp); err == nil {
		text, _ := io.ReadAll(answer.Body)
		if answer.StatusCode == http.StatusOK || strings.Contains(string(text), "router") {
			t.Errorf("a private route: %d %q", answer.StatusCode, text)
		}
	}
	if knocks() != 0 {
		t.Error("the router was reached")
	}

	r := stop()
	if r.exit != 0 || len(r.rows) < 3 {
		t.Fatalf("exit %d: %v\n%s", r.exit, r.rows, r.stderr)
	}
	if up := r.rows[1]; r.rows[0]["event"] != "starting" || up["event"] != "line" || up["up"] != true || up["location"] != "waw01" || up["protocol"] != "http2" || up["ready"] != 1.0 {
		t.Errorf("%v", r.rows)
	}
	if r.end()["event"] != "stopped" {
		t.Errorf("%v", r.end())
	}
	if e.auth.AccountTag != "account" || !bytes.Equal(e.auth.TunnelSecret, testSecret) || e.id != testTunnel {
		t.Errorf("the key came as %+v %s", e.auth, e.id)
	}
	for line := range strings.Lines(r.stderr) {
		if !strings.HasPrefix(line, "{") {
			t.Errorf("not a JSON line: %q", line)
		}
	}
}

func TestARefusedKeyEndsTheProgram(t *testing.T) {
	e := newEdge(t, func() (*pogs.ConnectionDetails, error) { return nil, errors.New("Unauthorized: Tunnel not found") })
	// cloudflared logs one refusal several times; the patience has to outlive that, as a minute does.
	_, ended := program(t, e, "http://127.0.0.1:1", 300*time.Millisecond)
	if r := waitFor(t, ended); r.exit != 3 || r.end()["code"] != "refused" || r.end()["message"] != "Unauthorized: Tunnel not found" {
		t.Errorf("exit %d: %v\n%s", r.exit, r.end(), r.stderr)
	}
	if len(e.lines) < 2 {
		t.Errorf("the key was given up after %d refusal", len(e.lines))
	}
}

// Somebody deletes the tunnel in the account while it works. cloudflared pauses for up to twenty seconds, at
// random, before it tries a lost line again, so one refusal has to do here.
func TestATunnelDeletedWhileRunning(t *testing.T) {
	answers := 0
	e := newEdge(t, func() (*pogs.ConnectionDetails, error) {
		if answers++; answers == 1 {
			return welcome()
		}
		return nil, errors.New("Unauthorized: Tunnel not found")
	})
	farm, _ := machine(t, "farm")
	_, ended := program(t, e, farm.URL, time.Nanosecond)
	line := waitFor(t, e.lines)
	if got := ask(t, line, "https://probe.bamdude.farm/", "", ""); got != "200 farm" {
		t.Errorf("a page: %q", got)
	}
	line.Close()
	r := waitFor(t, ended)
	if r.exit != 3 || r.end()["code"] != "refused" || len(r.rows) != 4 || r.rows[1]["up"] != true || r.rows[2]["up"] != false || r.rows[2]["ready"] != 0.0 {
		t.Errorf("exit %d: %v\n%s", r.exit, r.rows, r.stderr)
	}
}

// A key made a moment ago is refused at first.
func TestANewKeyIsGivenTime(t *testing.T) {
	refusals := 0
	e := newEdge(t, func() (*pogs.ConnectionDetails, error) {
		if refusals++; refusals < 3 {
			return nil, errors.New("Unauthorized: Tunnel not found")
		}
		return welcome()
	})
	farm, _ := machine(t, "farm")
	stop, _ := program(t, e, farm.URL, time.Minute)
	for range 3 {
		waitFor(t, e.lines)
	}
	time.Sleep(200 * time.Millisecond) // the third registration is answered after the line is known here
	if r := stop(); r.exit != 0 || r.rows[1]["up"] != true {
		t.Errorf("exit %d: %v\n%s", r.exit, r.rows, r.stderr)
	}
}

func TestABrokenLineIsNotARefusedKey(t *testing.T) {
	e := newEdge(t, nil)
	stop, ended := program(t, e, "http://127.0.0.1:1", time.Millisecond)
	select {
	case r := <-ended:
		if r.exit != 1 || r.end()["code"] != "failed" {
			t.Errorf("exit %d: %v\n%s", r.exit, r.end(), r.stderr)
		}
	case <-time.After(4 * time.Second): // or it goes on trying, which is as good
		if r := stop(); r.exit != 0 {
			t.Errorf("exit %d: %v\n%s", r.exit, r.end(), r.stderr)
		}
	}
}
