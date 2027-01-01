// Command bamdude-tunnel is a Cloudflare Tunnel client that can reach one address: BamDude's, on this machine.
//
// cloudflared lets the Cloudflare account decide where a tunnel leads, in two ways: a pushed
// configuration replaces the address, and a private route makes the program dial whatever address
// a request names. Here both are decided on this machine, and nothing sent from the account changes it.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/url"
	"strconv"
	"syscall"

	"github.com/cloudflare/cloudflared/ingress"
	"github.com/cloudflare/cloudflared/orchestration"
	"github.com/cloudflare/cloudflared/tunnelrpc/pogs"
	"github.com/rs/zerolog"
)

var (
	errPrivateNetwork = errors.New("this tunnel leads to BamDude only")
	errOrigin         = errors.New("the origin must be http://127.0.0.1:<port>")
)

// closedDialer refuses every connection a private route asks for, before a packet leaves.
func closedDialer() *ingress.Dialer {
	return &ingress.Dialer{Dialer: net.Dialer{
		Control: func(string, string, syscall.RawConn) error { return errPrivateNetwork },
	}}
}

// parseOrigin takes one spelling only. The address is built anew from the port and has to come out
// as it went in, so no text is left that cloudflared could read differently than this function did.
func parseOrigin(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", errOrigin
	}
	port, err := strconv.ParseUint(u.Port(), 10, 16)
	if err != nil || port == 0 {
		return "", errOrigin
	}
	if origin := "http://127.0.0.1:" + strconv.FormatUint(port, 10); origin == raw {
		return origin, nil
	}
	return "", errOrigin
}

// lockedOrchestrator holds the one configuration this program ever has.
func lockedOrchestrator(ctx context.Context, origin string, tags []pogs.Tag, log *zerolog.Logger) (*orchestration.Orchestrator, *ingress.OriginDialerService, error) {
	origin, err := parseOrigin(origin)
	if err != nil {
		return nil, nil, err
	}
	// A pushed configuration counts only when its version is higher than the current one. There is none higher.
	return orchestratorWith(ctx, origin, math.MaxInt32, closedDialer(), tags, log)
}

// orchestratorWith is what lockedOrchestrator is made of. Only it and the tests of a broken lock call this.
func orchestratorWith(ctx context.Context, origin string, version int32, last *ingress.Dialer, tags []pogs.Tag, log *zerolog.Logger) (*orchestration.Orchestrator, *ingress.OriginDialerService, error) {
	config, err := json.Marshal(map[string]any{"ingress": []map[string]string{{"service": origin}}})
	if err != nil {
		return nil, nil, err
	}
	dialer := ingress.NewOriginDialer(ingress.OriginConfig{DefaultDialer: closedDialer()}, log)
	// No internal rules: that is where cloudflared puts its remote management door.
	o, err := orchestration.NewOrchestrator(ctx, &orchestration.Config{Ingress: &ingress.Ingress{}, OriginDialerService: dialer}, tags, nil, log)
	if err != nil {
		return nil, nil, err
	}
	if r := o.UpdateConfig(version, config); r.Err != nil {
		return nil, nil, fmt.Errorf("the origin was not taken: %w", r.Err)
	} else if r.LastAppliedVersion != version {
		return nil, nil, fmt.Errorf("the origin was not taken: version %d is in force", r.LastAppliedVersion)
	}
	// Taking a configuration also installs an open dialer; this must stay the last step.
	dialer.UpdateDefaultDialer(last)
	return o, dialer, nil
}
