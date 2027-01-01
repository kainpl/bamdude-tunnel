package main

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	stdlog "log"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cloudflare/cloudflared/bootstrap"
	"github.com/cloudflare/cloudflared/client"
	"github.com/cloudflare/cloudflared/connection"
	"github.com/cloudflare/cloudflared/edgediscovery/allregions"
	"github.com/cloudflare/cloudflared/features"
	"github.com/cloudflare/cloudflared/ingress/origins"
	"github.com/cloudflare/cloudflared/orchestration"
	cfsignal "github.com/cloudflare/cloudflared/signal"
	"github.com/cloudflare/cloudflared/supervisor"
	"github.com/cloudflare/cloudflared/tlsconfig"
	"github.com/cloudflare/cloudflared/tunnelrpc/pogs"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/rs/zerolog"
)

// keyPatience is for how long Cloudflare may go on refusing the key before the program ends.
// A key made a moment ago is not known everywhere yet, so the first refusals mean little.
const keyPatience = time.Minute

func startTunnel(ctx context.Context, token connection.TunnelToken, origin, protocol string, rep *reporter, log *zerolog.Logger) error {
	config, orchestrator, err := tunnelConfig(ctx, token, origin, protocol, log)
	if err != nil {
		return err
	}
	return serve(ctx, config, orchestrator, rep, keyPatience)
}

func tunnelConfig(ctx context.Context, token connection.TunnelToken, origin, protocol string, log *zerolog.Logger) (*supervisor.TunnelConfig, *orchestration.Orchestrator, error) {
	// cloudflared says everything through log. What is left is Go's own debugging of HTTP/2, which GODEBUG
	// turns on and which prints headers, sign-in tokens included.
	stdlog.SetOutput(io.Discard)
	// Cloudflare can mark a request to be traced. The trace goes back with the answer and names the computer.
	if err := os.Setenv("OTEL_TRACES_SAMPLER", "always_off"); err != nil {
		return nil, nil, err
	}
	credentials := token.Credentials()
	clientConfig, err := client.NewConfig(cloudflaredVersion, runtime.GOOS+"_"+runtime.GOARCH, noFeatures{})
	if err != nil {
		return nil, nil, err
	}
	tags := []pogs.Tag{{Name: "ID", Value: clientConfig.ConnectorID.String()}}
	orchestrator, dialer, err := lockedOrchestrator(ctx, origin, tags, log)
	if err != nil {
		return nil, nil, err
	}
	protocols, err := connection.NewProtocolSelector(protocol, log)
	if err != nil {
		return nil, nil, err
	}
	edgeTLS := map[connection.Protocol]*tls.Config{}
	for _, p := range connection.ProtocolList {
		s := p.TLSSettings()
		c, err := tlsconfig.CreateTunnelConfig("", s.ServerName)
		if err != nil {
			return nil, nil, err
		}
		c.NextProtos = s.NextProtos
		edgeTLS[p] = c
	}
	// Never asked, the dialer has no reserved services; the supervisor only wants one to exist.
	dns := origins.NewStaticDNSResolverService([]netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:0")}, origins.NewDNSDialer(), log, origins.NewMetrics(prometheus.DefaultRegisterer))

	return &supervisor.TunnelConfig{
		ClientConfig: clientConfig, GracePeriod: stopTimeout, EdgeIPVersion: allregions.Auto, HAConnections: 4,
		Tags: tags, Log: log, Observer: connection.NewObserver(log), ReportedVersion: cloudflaredVersion,
		Region: credentials.Endpoint, Retries: 5, BootstrapBackoffRetries: 5, MaxEdgeAddrRetries: 8, TunnelAPIURL: bootstrap.GlobalBaseURL,
		NamedTunnel: &connection.TunnelProperties{Credentials: credentials}, ProtocolSelector: protocols, EdgeTLSConfigs: edgeTLS,
		RPCTimeout: 5 * time.Second, NoPrechecks: true, OriginDNSService: dns, OriginDialerService: dialer, // ICMPRouterServer stays nil: no ping into the network
		QUICConnectionLevelFlowControlLimit: 30 << 20, QUICStreamLevelFlowControlLimit: 6 << 20,
	}, orchestrator, nil
}

// noFeatures answers cloudflared's question which of its new features to try. Its own answer comes from a DNS
// record of Cloudflare's and can change from one day to the next; this one changes with a release of ours.
type noFeatures struct{}

func (noFeatures) Snapshot() features.FeatureSnapshot {
	return features.FeatureSnapshot{PostQuantum: features.PostQuantumPrefer, DatagramVersion: features.DatagramV2}
}

// serve runs the tunnel until ctx ends or Cloudflare has refused the key for longer than patience.
func serve(ctx context.Context, config *supervisor.TunnelConfig, orchestrator *orchestration.Orchestrator, rep *reporter, patience time.Duration) error {
	ctx, end := context.WithCancelCause(ctx)
	defer end(nil)
	watch := &keyWatch{rep: rep, patience: patience, end: end}
	config.Observer.RegisterSink(rep)
	config.Observer.RegisterSink(watch)
	watching.Store(watch)
	defer watching.CompareAndSwap(watch, nil)

	// The end of ctx is both signals at once: an open page holds its socket for ever, so there is nothing to wait for.
	err := supervisor.StartTunnelDaemon(ctx, config, orchestrator, cfsignal.New(make(chan struct{})), ctx.Done(), nil)
	if cause := context.Cause(ctx); isRefusal(cause) {
		return cause
	}
	return err
}

// keyWatch ends a tunnel whose key Cloudflare refuses. cloudflared would go on asking for ever, and
// BamDude could not tell a deleted tunnel from a broken network.
//
// cloudflared tells the reason of a failed registration to its log only. watching gets the error
// itself on its way there, so no text has to be read.
type keyWatch struct {
	rep      *reporter
	patience time.Duration
	end      context.CancelCauseFunc

	mu    sync.Mutex
	since time.Time // the first refusal since a line was last up
}

var watching atomic.Pointer[keyWatch]

// refusal is keyWatch's verdict, and nobody else's: one answer of Cloudflare's is not one yet.
type refusal struct{ error }

func isRefusal(err error) bool {
	_, yes := errors.AsType[refusal](err)
	return yes
}

// refusedKey is true for the one answer of Cloudflare's a new key helps with. cloudflared goes by the same
// word when it decides to go on asking (supervisor/connection_exit.go). It marks more answers as permanent:
// a connection broken while registering, a timeout, too many connections, an error on the other side.
func refusedKey(err error) bool {
	answer, ok := errors.AsType[connection.ServerRegisterTunnelError](err)
	return ok && strings.Contains(answer.Error(), "Unauthorized")
}

func init() {
	zerolog.ErrorMarshalFunc = func(err error) any {
		if watch := watching.Load(); watch != nil {
			watch.logged(err)
		}
		return err
	}
}

func (w *keyWatch) logged(err error) {
	if !refusedKey(err) {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	switch now := time.Now(); {
	case w.rep.ready() > 0: // the same key holds another line, so it is good
		w.since = time.Time{}
	case w.since.IsZero():
		w.since = now
	case now.Sub(w.since) >= w.patience:
		w.end(refusal{err})
	}
}

// OnTunnelEvent is cloudflared's connection.EventSink.
func (w *keyWatch) OnTunnelEvent(e connection.Event) {
	if e.EventType == connection.Connected {
		w.mu.Lock()
		w.since = time.Time{}
		w.mu.Unlock()
	}
}
