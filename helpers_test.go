package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloudflare/cloudflared/config"
	"github.com/cloudflare/cloudflared/connection"
	"github.com/cloudflare/cloudflared/ingress"
	"github.com/cloudflare/cloudflared/orchestration"
	"github.com/cloudflare/cloudflared/tracing"
	"github.com/rs/zerolog"
)

// Everything the Cloudflare account can send to the farm, sent by us. Each attack runs against
// cloudflared as it is, where it must succeed, and against our program, where it must not.

type tunnel struct {
	o *orchestration.Orchestrator
	d *ingress.OriginDialerService
}

// stock is cloudflared as it is.
func stock(t *testing.T, farm string) tunnel {
	log := zerolog.Nop()
	open := ingress.NewWarpRoutingConfig(&config.WarpRoutingConfig{})
	d := ingress.NewOriginDialer(ingress.OriginConfig{DefaultDialer: ingress.NewDialer(open)}, &log)
	o, err := orchestration.NewOrchestrator(t.Context(), &orchestration.Config{Ingress: &ingress.Ingress{}, WarpRouting: open, OriginDialerService: d}, nil, nil, &log)
	if err != nil {
		t.Fatal(err)
	}
	if r := o.UpdateConfig(0, fmt.Appendf(nil, `{"ingress":[{"service":%q}]}`, farm)); r.Err != nil {
		t.Fatal(r.Err)
	}
	return tunnel{o, d}
}

// ours is the program's own lock.
func ours(t *testing.T, farm string) tunnel {
	log := zerolog.Nop()
	o, d, err := lockedOrchestrator(t.Context(), farm, nil, &log)
	if err != nil {
		t.Fatal(err)
	}
	return tunnel{o, d}
}

type page struct{ *httptest.ResponseRecorder }

func (p page) WriteRespHeaders(status int, h http.Header) error {
	for k, v := range h {
		p.Header()[k] = v
	}
	p.WriteHeader(status)
	return nil
}
func (page) AddTrailer(string, string)                    {}
func (page) Hijack() (net.Conn, *bufio.ReadWriter, error) { return nil, nil, fmt.Errorf("no") }

func (x tunnel) get(t *testing.T, address string) string {
	t.Helper()
	p, err := x.o.GetOriginProxy()
	if err != nil {
		t.Fatal(err)
	}
	log, w := zerolog.Nop(), page{httptest.NewRecorder()}
	r, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, address, nil)
	if err := p.ProxyHTTP(w, tracing.NewTracedHTTPRequest(r, 0, &log), false); err != nil {
		return "error: " + err.Error()
	}
	return w.Body.String()
}

type stream struct {
	io.Reader
	strings.Builder
}

func (*stream) AckConnection(string) error { return nil }

// open keeps the caller's side open after the request; an early end would close the stream before the answer.
type open struct{ context.Context }

func (o open) Read([]byte) (int, error) { <-o.Done(); return 0, io.EOF }

// tcp is a private route: the request names the address, the program dials it.
func (x tunnel) tcp(t *testing.T, address string) string {
	t.Helper()
	p, err := x.o.GetOriginProxy()
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
	defer stop()
	s := &stream{Reader: io.MultiReader(strings.NewReader("GET / HTTP/1.0\r\n\r\n"), open{ctx})}
	if err := p.ProxyTCP(ctx, s, &connection.TCPRequest{Dest: address}); err != nil {
		return "error: " + err.Error()
	}
	return s.String()
}

// machine is a device in the farm's network; it counts who has knocked.
func machine(t *testing.T, name string) (*httptest.Server, func() int64) {
	var n atomic.Int64
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, name) }))
	s.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		if st == http.StateNew {
			n.Add(1)
		}
	}
	s.Start()
	t.Cleanup(s.Close)
	return s, n.Load
}

func address(s *httptest.Server) string { return strings.TrimPrefix(s.URL, "http://") }
