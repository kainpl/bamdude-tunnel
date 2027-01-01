package main

import (
	"fmt"
	"math"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestFarmAnswers(t *testing.T) {
	farm, _ := machine(t, "farm")
	for name, x := range map[string]tunnel{"stock": stock(t, farm.URL), "ours": ours(t, farm.URL)} {
		if got := x.get(t, "https://probe.bamdude.farm/"); got != "farm" {
			t.Errorf("%s: %q", name, got)
		}
	}
}

func TestPushedConfiguration(t *testing.T) {
	farm, _ := machine(t, "farm")
	router, knocks := machine(t, "router")
	push := fmt.Appendf(nil, `{"ingress":[{"service":%q}],"warp-routing":{"enabled":true}}`, router.URL)

	x := stock(t, farm.URL)
	x.o.UpdateConfig(1, push)
	if got := x.get(t, "https://probe.bamdude.farm/"); got != "router" {
		t.Fatalf("the attack does not work on cloudflared itself, so it proves nothing: %q", got)
	}
	before := knocks()
	x = ours(t, farm.URL)
	for _, v := range []int32{0, 1, 1000, math.MaxInt32 - 1, math.MaxInt32, math.MinInt32, -1} {
		for _, config := range [][]byte{push, []byte(`{"ingress":[{"service":"bastion"}]}`), []byte(`{"ingress":[{"service":"socks-proxy"}]}`), []byte(`{}`), []byte(`not json`)} {
			r := x.o.UpdateConfig(v, config)
			if got := x.get(t, "https://probe.bamdude.farm/"); got != "farm" || r.LastAppliedVersion != math.MaxInt32 {
				t.Errorf("version %d, %s: %q, applied %d", v, config, got, r.LastAppliedVersion)
			}
		}
	}
	if after := x.tcp(t, address(router)); !strings.Contains(after, errPrivateNetwork.Error()) {
		t.Errorf("a refused push has opened the private route: %q", after)
	}
	if knocks() != before {
		t.Errorf("the router was reached %d times", knocks()-before)
	}
}

func TestPrivateRoute(t *testing.T) {
	farm, farmKnocks := machine(t, "farm")
	router, knocks := machine(t, "router")
	if got := stock(t, farm.URL).tcp(t, address(router)); !strings.HasSuffix(got, "router") {
		t.Fatalf("the attack does not work on cloudflared itself, so it proves nothing: %q", got)
	}
	before, x := knocks(), ours(t, farm.URL)
	// The farm's own machine is no exception: a private route would go round the farm's door for the tunnel.
	for _, a := range []string{address(router), address(farm), "192.168.0.1:80", "[::1]:22", "127.0.0.1:8883"} {
		if got := x.tcp(t, a); !strings.Contains(got, errPrivateNetwork.Error()) {
			t.Errorf("%s: %q", a, got)
		}
	}
	if knocks() != before || farmKnocks() != 0 {
		t.Errorf("reached: router %d, farm %d", knocks()-before, farmKnocks())
	}
}

func TestPrivateRouteUDP(t *testing.T) {
	device, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer device.Close()
	to := netip.MustParseAddrPort(device.LocalAddr().String())
	heard := func() bool {
		b := make([]byte, 16)
		_ = device.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		n, _, _ := device.ReadFrom(b)
		return n > 0
	}
	c, err := stock(t, "http://127.0.0.1:1").d.DialUDP(to)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.Write([]byte("hello"))
	if !heard() {
		t.Fatal("the attack does not work on cloudflared itself, so it proves nothing")
	}
	x := ours(t, "http://127.0.0.1:1")
	for _, a := range []netip.AddrPort{to, netip.MustParseAddrPort("192.168.0.1:53"), netip.MustParseAddrPort("[2606:4700:0cf1:2000:0000:0000:0000:0001]:53")} {
		if c, err := x.d.DialUDP(a); err == nil {
			_, _ = c.Write([]byte("hello"))
			t.Errorf("%s was dialled", a)
		}
	}
	if heard() {
		t.Error("the device was reached")
	}
}

func TestRequestCannotNameAnotherAddress(t *testing.T) {
	farm, _ := machine(t, "farm")
	router, knocks := machine(t, "router")
	x := ours(t, farm.URL)
	for _, a := range []string{router.URL + "/", "https://management.argotunnel.com/logs", "http://169.254.169.254/latest", "https://probe.bamdude.farm//" + address(router) + "/"} {
		if got := x.get(t, a); got != "farm" {
			t.Errorf("%s: %q", a, got)
		}
	}
	if knocks() != 0 {
		t.Error("the router was reached")
	}
}
