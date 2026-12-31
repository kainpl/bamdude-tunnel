package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	stdlog "log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cloudflare/cloudflared/connection"
	"github.com/cloudflare/cloudflared/tunnelrpc"
	"github.com/cloudflare/cloudflared/tunnelrpc/pogs"
	rpcquic "github.com/cloudflare/cloudflared/tunnelrpc/quic"
	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/quic-go/quic-go"
	"github.com/rs/zerolog"
	"golang.org/x/net/http2"
)

// edge is Cloudflare's end of a tunnel, on this machine: it takes the program's connections, answers
// their registration and sends requests down the lines. The program is the one that ships, from
// startTunnel down, so a new release of cloudflared is tried here before it is tried on a farm.
type edge struct {
	protocol connection.Protocol
	register func() (*pogs.ConnectionDetails, error) // nil hangs up in the middle of a registration
	address  string
	roots    *x509.CertPool // nil leaves the program with the certificates it trusts by itself
	lines    chan line2edge // the lines that have asked to register

	mu   sync.Mutex
	auth pogs.TunnelAuth
	id   uuid.UUID
}

// line2edge is one of the program's connections, seen from Cloudflare's end.
type line2edge interface {
	get(t *testing.T, url string, header ...string) string
	push(t *testing.T, service string) string
	tcp(t *testing.T, address string) string
	giveUp(t *testing.T, url string) // asks, and goes away while the answer is under way
	hangUp()
}

var bothProtocols = []connection.Protocol{connection.QUIC, connection.HTTP2}

func overBoth(t *testing.T, test func(t *testing.T, p connection.Protocol)) {
	for _, p := range bothProtocols {
		t.Run(p.String(), func(t *testing.T) { test(t, p) })
	}
}

func newEdge(t *testing.T, protocol connection.Protocol, register func() (*pogs.ConnectionDetails, error)) *edge {
	t.Helper()
	cert := httptest.NewUnstartedServer(nil)
	cert.StartTLS()
	cert.Close()
	e := &edge{protocol: protocol, register: register, roots: x509.NewCertPool(), lines: make(chan line2edge, 100)}
	e.roots.AddCert(cert.Certificate())
	config := &tls.Config{Certificates: cert.TLS.Certificates, NextProtos: protocol.TLSSettings().NextProtos}
	if protocol == connection.QUIC {
		here := "127.0.0.1:0"
		if runtime.GOOS == "darwin" {
			// cloudflared opens an IPv4 socket there only for an address of four bytes. Those from DNS are; one
			// given as text, as here, has sixteen (connection/quic.go, createUDPConnForConnIndex).
			here = "[::1]:0"
		}
		l, err := quic.ListenAddr(here, config, &quic.Config{EnableDatagrams: true, MaxIncomingStreams: 1 << 20})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		e.address = l.Addr().String()
		go accept(func() (*quic.Conn, error) { return l.Accept(t.Context()) }, func(c *quic.Conn) { e.serveQUIC(t.Context(), c) })
		return e
	}
	l, err := tls.Listen("tcp", "127.0.0.1:0", config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	e.address = l.Addr().String()
	go accept(l.Accept, func(c net.Conn) { e.serveHTTP2(t.Context(), c) })
	return e
}

func accept[C any](next func() (C, error), serve func(C)) {
	for {
		c, err := next()
		if err != nil {
			return
		}
		go serve(c)
	}
}

// serveQUIC: the program opens the first stream itself and registers on it.
func (e *edge) serveQUIC(ctx context.Context, c *quic.Conn) {
	if s, err := c.AcceptStream(ctx); err == nil {
		_ = tunnelrpc.NewRegistrationServer(registrar{e, quicLine{c}}).Serve(ctx, s)
	}
}

// serveHTTP2: the edge makes the first stream, a request whose body and answer carry the registration.
func (e *edge) serveHTTP2(ctx context.Context, c net.Conn) {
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
	_ = tunnelrpc.NewRegistrationServer(registrar{e, http2Line{line, c}}).Serve(ctx, struct {
		io.Reader
		io.WriteCloser
	}{answer.Body, body})
}

// registrar answers one line.
type registrar struct {
	*edge
	line line2edge
}

func (e registrar) RegisterConnection(_ context.Context, auth pogs.TunnelAuth, id uuid.UUID, _ byte, _ *pogs.ConnectionOptions) (*pogs.ConnectionDetails, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.auth, e.id = auth, id
	e.lines <- e.line
	if e.register == nil {
		e.line.hangUp()
		return nil, errors.New("nobody hears this")
	}
	return e.register()
}
func (registrar) UnregisterConnection(context.Context)                   {}
func (registrar) UpdateLocalConfiguration(context.Context, []byte) error { return nil }

func welcome() (*pogs.ConnectionDetails, error) {
	return &pogs.ConnectionDetails{UUID: uuid.New(), Location: "waw01", TunnelIsRemotelyManaged: true}, nil
}

func unauthorized() (*pogs.ConnectionDetails, error) {
	return nil, errors.New("Unauthorized: Tunnel not found")
}

type http2Line struct {
	*http2.ClientConn
	c net.Conn
}

func (l http2Line) hangUp() { l.c.Close() }

// send returns the answer's status, body and headers.
func (l http2Line) send(t *testing.T, r *http.Request) string {
	t.Helper()
	ctx, stop := context.WithTimeout(t.Context(), 10*time.Second)
	defer stop()
	answer, err := l.RoundTrip(r.WithContext(ctx))
	if err != nil {
		return "error: " + err.Error()
	}
	defer answer.Body.Close()
	text, _ := io.ReadAll(answer.Body)
	return fmt.Sprintf("%d %s %v", answer.StatusCode, text, answer.Header)
}

func (l http2Line) get(t *testing.T, url string, header ...string) string {
	t.Helper()
	r, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return "error: " + err.Error()
	}
	for i := 0; i < len(header); i += 2 {
		r.Header.Set(header[i], header[i+1])
	}
	return l.send(t, r)
}

func (l http2Line) push(t *testing.T, service string) string {
	t.Helper()
	r, _ := http.NewRequest(http.MethodPost, "https://probe.bamdude.farm/", strings.NewReader(
		fmt.Sprintf(`{"version":7,"config":{"ingress":[{"service":%q}],"warp-routing":{"enabled":true}}}`, service)))
	r.Header.Set(connection.InternalUpgradeHeader, connection.ConfigurationUpdate)
	return l.send(t, r)
}

func (l http2Line) tcp(t *testing.T, address string) string {
	t.Helper()
	r, _ := http.NewRequest(http.MethodGet, "https://"+address+"/", strings.NewReader("GET / HTTP/1.0\r\n\r\n"))
	r.Header.Set("Cf-Cloudflared-Proxy-Src", "192.0.2.1")
	return l.send(t, r)
}

func (l http2Line) giveUp(t *testing.T, url string) {
	t.Helper()
	ctx, leave := context.WithCancel(t.Context())
	defer leave()
	r, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if _, err := l.RoundTrip(r); err != nil {
		t.Error(err)
	}
}

type quicLine struct{ *quic.Conn }

func (l quicLine) hangUp() { _ = l.CloseWithError(0, "") }

func (l quicLine) request(t *testing.T, url string, kind pogs.ConnectionType, header ...string) *rpcquic.RequestClientStream {
	t.Helper()
	s, err := l.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	_ = s.SetReadDeadline(time.Now().Add(10 * time.Second))
	about := []pogs.Metadata{{Key: "HttpMethod", Val: http.MethodGet}, {Key: "HttpHost", Val: "probe.bamdude.farm"}}
	for i := 0; i < len(header); i += 2 {
		about = append(about, pogs.Metadata{Key: "HttpHeader:" + header[i], Val: header[i+1]})
	}
	c := &rpcquic.RequestClientStream{ReadWriteCloser: s}
	if err := c.WriteConnectRequestData(url, kind, about...); err != nil {
		t.Fatal(err)
	}
	return c
}

func (l quicLine) answer(t *testing.T, url string, kind pogs.ConnectionType, header ...string) string {
	t.Helper()
	c := l.request(t, url, kind, header...)
	r, err := c.ReadConnectResponseData()
	switch {
	case err != nil:
		return "error: " + err.Error()
	case r.Error != "":
		return "error: " + r.Error
	}
	text, _ := io.ReadAll(c)
	return fmt.Sprintf("200 %s %v", text, r.Metadata)
}

func (l quicLine) get(t *testing.T, url string, header ...string) string {
	t.Helper()
	return l.answer(t, url, pogs.ConnectionTypeHTTP, header...)
}

func (l quicLine) tcp(t *testing.T, address string) string {
	t.Helper()
	return l.answer(t, address, pogs.ConnectionTypeTCP)
}

func (l quicLine) call(t *testing.T) *rpcquic.CloudflaredClient {
	t.Helper()
	s, err := l.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	c, err := rpcquic.NewCloudflaredClient(t.Context(), s, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (l quicLine) push(t *testing.T, service string) string {
	t.Helper()
	r, err := l.call(t).UpdateConfiguration(t.Context(), 7, fmt.Appendf(nil, `{"ingress":[{"service":%q}],"warp-routing":{"enabled":true}}`, service))
	if err != nil {
		return "error: " + err.Error()
	}
	return fmt.Sprintf("200 %d %v", r.LastAppliedVersion, r.Err)
}

func (l quicLine) giveUp(t *testing.T, url string) {
	t.Helper()
	c := l.request(t, url, pogs.ConnectionTypeHTTP)
	if _, err := c.ReadConnectResponseData(); err != nil {
		t.Error(err)
	}
	s := c.ReadWriteCloser.(*quic.Stream)
	s.CancelRead(0)
	s.CancelWrite(0)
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
		if e.roots != nil {
			config.EdgeTLSConfigs[e.protocol].RootCAs = e.roots
			config.EdgeTLSConfigs[e.protocol].ServerName = "example.com"
		}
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
		exit := realMain(t.Context(), []string{"--origin", origin, "--protocol", e.protocol.String()}, in, &stdout, &stderr, connectTo(e, patience))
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

func TestThroughAnEdge(t *testing.T) {
	overBoth(t, func(t *testing.T, p connection.Protocol) {
		farm, _ := machine(t, "farm")
		router, knocks := machine(t, "router")
		e := newEdge(t, p, welcome)
		stop, _ := program(t, e, farm.URL, time.Minute)
		line := waitFor(t, e.lines)

		if got := line.get(t, "https://probe.bamdude.farm/"); !strings.HasPrefix(got, "200 farm ") {
			t.Errorf("a page: %q", got)
		}
		if got := line.push(t, router.URL); !strings.HasPrefix(got, "200 ") || !strings.Contains(got, "2147483647") {
			t.Errorf("a pushed configuration: %q", got)
		}
		if got := line.get(t, "https://"+address(router)+"/"); !strings.HasPrefix(got, "200 farm ") {
			t.Errorf("a page after the push: %q", got)
		}
		if got := line.tcp(t, address(router)); strings.Contains(got, "router") {
			t.Errorf("a private route: %q", got)
		}
		if q, ok := line.(quicLine); ok {
			device, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer device.Close()
			a := device.LocalAddr().(*net.UDPAddr)
			if r, err := q.call(t).RegisterUdpSession(t.Context(), uuid.New(), a.IP, uint16(a.Port), time.Second, ""); err == nil && r.Err == nil {
				t.Errorf("a UDP session was opened to %s", a)
			}
		}
		if knocks() != 0 {
			t.Error("the router was reached")
		}

		r := stop()
		if r.exit != 0 || len(r.rows) < 3 {
			t.Fatalf("exit %d: %v\n%s", r.exit, r.rows, r.stderr)
		}
		if up := r.rows[1]; r.rows[0]["event"] != "starting" || up["event"] != "line" || up["up"] != true || up["location"] != "waw01" || up["protocol"] != p.String() || up["ready"] != 1.0 {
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
	})
}

// BamDude has to put its sign-in tokens into some addresses: a socket, a camera, a download by a slicer.
func TestASignInTokenIsNeverLogged(t *testing.T) {
	const secret = "SIGNINTOKEN"
	overBoth(t, func(t *testing.T, p connection.Protocol) {
		farm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.(http.Flusher).Flush()
			<-r.Context().Done() // a camera: the answer never ends by itself
		}))
		e := newEdge(t, p, welcome)
		stop, _ := program(t, e, farm.URL, time.Minute)
		line := waitFor(t, e.lines)

		line.giveUp(t, "https://probe.bamdude.farm/api/v1/printers/1/camera/stream?token="+secret)
		time.Sleep(200 * time.Millisecond) // the farm's side has to notice before the farm goes away
		farm.CloseClientConnections()
		farm.Close()
		for _, url := range []string{"/api/v1/ws?token=" + secret, "/dl/" + secret + "/a.3mf", `/a"b?c="d&token=` + secret, "/%zz?token=" + secret} {
			if got := line.get(t, "https://probe.bamdude.farm"+url); strings.HasPrefix(got, "200 ") {
				t.Errorf("a farm that is off answers: %q", got)
			}
		}
		r := stop()
		if strings.Contains(r.stdout+r.stderr, secret) {
			t.Errorf("a token in the output:\n%s", r.stderr)
		}
		if want := `"dest":"[address]"`; p == connection.QUIC && strings.Count(r.stderr, want) < 4 {
			t.Errorf("the failed requests are not in the log, so this proves nothing:\n%s", r.stderr)
		}
	})
}

// Cloudflare may trace a request; the answer then tells it the computer's name.
func TestTheComputersNameStaysHere(t *testing.T) {
	name, err := os.Hostname()
	if err != nil {
		t.Skip(err)
	}
	farm, _ := machine(t, "farm")
	e := newEdge(t, connection.HTTP2, welcome)
	stop, _ := program(t, e, farm.URL, time.Minute)
	got := waitFor(t, e.lines).get(t, "https://probe.bamdude.farm/", "cf-trace-id", "14cb070dde8e51fc5ae8514e69ba42ca:b38f1bf5eae406f3:0:1")
	if !strings.HasPrefix(got, "200 farm ") || (strings.Contains(got, "Tracing") || strings.Contains(got, name)) {
		t.Errorf("%s: %q", name, got)
	}
	stop()
}

// Whoever stands between the farm and Cloudflare has a certificate, but not Cloudflare's.
func TestOnlyCloudflareIsTrusted(t *testing.T) {
	overBoth(t, func(t *testing.T, p connection.Protocol) {
		e := newEdge(t, p, welcome)
		e.roots = nil
		stop, _ := program(t, e, "http://127.0.0.1:1", time.Minute)
		time.Sleep(1500 * time.Millisecond)
		if stop(); len(e.lines) != 0 {
			t.Error("the key was given to somebody else")
		}
	})
}

// Nothing outside decides what the program can do: cloudflared reads a DNS record for that, and with
// one of the features it holds it would ask an API about a dead key for ever.
func TestNoFeatureIsSwitchedOnFromOutside(t *testing.T) {
	asked := net.DefaultResolver
	defer func() { net.DefaultResolver = asked }()
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		t.Error("a name was looked up")
		return nil, errors.New("no")
	}}
	prometheus.DefaultRegisterer = prometheus.NewRegistry()
	token, _ := parseToken(key())
	log := zerolog.Nop()
	config, _, err := tunnelConfig(t.Context(), token, "http://127.0.0.1:8000", "auto", &log)
	if err != nil {
		t.Fatal(err)
	}
	if config.ShouldBootstrap() || len(config.ClientConfig.ConnectionFeaturesSnapshot().FeaturesList) != 0 {
		t.Errorf("%+v", config.ClientConfig.ConnectionFeaturesSnapshot())
	}
	if config.ICMPRouterServer != nil {
		t.Error("the tunnel can ping the network")
	}
	if stdlog.Writer() != io.Discard {
		t.Error("Go's own log is open; GODEBUG=http2debug=2 makes it print every header")
	}
}

func TestARefusedKeyEndsTheProgram(t *testing.T) {
	overBoth(t, func(t *testing.T, p connection.Protocol) {
		e := newEdge(t, p, unauthorized)
		// cloudflared logs one refusal several times; the patience has to outlive that, as a minute does.
		_, ended := program(t, e, "http://127.0.0.1:1", 300*time.Millisecond)
		if r := waitFor(t, ended); r.exit != 3 || r.end()["code"] != "refused" || r.end()["message"] != "Unauthorized: Tunnel not found" {
			t.Errorf("exit %d: %v\n%s", r.exit, r.end(), r.stderr)
		}
		if len(e.lines) < 2 {
			t.Errorf("the key was given up after %d refusal", len(e.lines))
		}
	})
}

// Any other answer may be gone tomorrow. A new key is not asked for because of it.
func TestAnotherAnswerIsNotARefusedKey(t *testing.T) {
	overBoth(t, func(t *testing.T, p connection.Protocol) {
		e := newEdge(t, p, func() (*pogs.ConnectionDetails, error) { return nil, errors.New("internal error, try later") })
		_, ended := program(t, e, "http://127.0.0.1:1", time.Nanosecond)
		if r := waitFor(t, ended); r.exit != 1 || r.end()["code"] != "failed" || !strings.Contains(r.end()["message"].(string), "internal error, try later") {
			t.Errorf("exit %d: %v\n%s", r.exit, r.end(), r.stderr)
		}
	})
}

// Somebody deletes the tunnel in the account while it works. cloudflared pauses for up to twenty seconds, at
// random, before it tries a lost line again, so one refusal has to do here.
func TestATunnelDeletedWhileRunning(t *testing.T) {
	answers := 0
	e := newEdge(t, connection.QUIC, func() (*pogs.ConnectionDetails, error) {
		if answers++; answers == 1 {
			return welcome()
		}
		return unauthorized()
	})
	farm, _ := machine(t, "farm")
	_, ended := program(t, e, farm.URL, time.Nanosecond)
	line := waitFor(t, e.lines)
	if got := line.get(t, "https://probe.bamdude.farm/"); !strings.HasPrefix(got, "200 farm ") {
		t.Errorf("a page: %q", got)
	}
	line.hangUp()
	r := waitFor(t, ended)
	if r.exit != 3 || r.end()["code"] != "refused" || len(r.rows) != 4 || r.rows[1]["up"] != true || r.rows[2]["up"] != false || r.rows[2]["ready"] != 0.0 {
		t.Errorf("exit %d: %v\n%s", r.exit, r.rows, r.stderr)
	}
}

// A key made a moment ago is refused at first.
func TestANewKeyIsGivenTime(t *testing.T) {
	refusals := 0
	e := newEdge(t, connection.QUIC, func() (*pogs.ConnectionDetails, error) {
		if refusals++; refusals < 3 {
			return unauthorized()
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
	overBoth(t, func(t *testing.T, p connection.Protocol) {
		e := newEdge(t, p, nil)
		stop, ended := program(t, e, "http://127.0.0.1:1", time.Nanosecond)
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
		if len(e.lines) == 0 {
			t.Error("the program never came")
		}
	})
}
