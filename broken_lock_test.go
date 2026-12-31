package main

import (
	"fmt"
	"math"
	"strings"
	"testing"

	"github.com/cloudflare/cloudflared/config"
	"github.com/cloudflare/cloudflared/ingress"
	"github.com/rs/zerolog"
)

// Each part of the lock is taken out in turn. An attack that then still fails would prove nothing
// about the lock, so here every one of them has to succeed.
func TestAttacksCatchABrokenLock(t *testing.T) {
	log := zerolog.Nop()
	farm, _ := machine(t, "farm")
	router, _ := machine(t, "router")

	t.Run("ordinary version", func(t *testing.T) {
		o, d, err := orchestratorWith(t.Context(), farm.URL, 1, closedDialer(), nil, &log)
		if err != nil {
			t.Fatal(err)
		}
		o.UpdateConfig(2, fmt.Appendf(nil, `{"ingress":[{"service":%q}]}`, router.URL))
		if got := (tunnel{o, d}).get(t, "https://probe.bamdude.farm/"); got != "router" {
			t.Errorf("a newer configuration was not taken: %q", got)
		}
	})
	t.Run("open dialer", func(t *testing.T) {
		open := ingress.NewDialer(ingress.NewWarpRoutingConfig(&config.WarpRoutingConfig{}))
		o, d, err := orchestratorWith(t.Context(), farm.URL, math.MaxInt32, open, nil, &log)
		if err != nil {
			t.Fatal(err)
		}
		if got := (tunnel{o, d}).tcp(t, address(router)); !strings.HasSuffix(got, "router") {
			t.Errorf("the private route did not reach the router: %q", got)
		}
	})
	t.Run("any address", func(t *testing.T) {
		if _, _, err := orchestratorWith(t.Context(), "bastion", math.MaxInt32, closedDialer(), nil, &log); err != nil {
			t.Errorf("cloudflared itself refuses: %v", err)
		}
		if _, _, err := lockedOrchestrator(t.Context(), "bastion", nil, &log); err == nil {
			t.Error("the lock does not")
		}
	})
}
