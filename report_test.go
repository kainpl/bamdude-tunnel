package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/cloudflare/cloudflared/connection"
)

func reported(t *testing.T, out string) []map[string]any {
	t.Helper()
	var rows []map[string]any
	for line := range strings.Lines(out) {
		row := map[string]any{}
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			t.Fatalf("%q: %v", line, err)
		}
		rows = append(rows, row)
	}
	return rows
}

func send(r *reporter, index uint8, s connection.Status) {
	e := connection.Event{Index: index, EventType: s}
	if s == connection.Connected { // cloudflared names the place and the protocol only here
		e.Location, e.Protocol = "waw01", connection.QUIC
	}
	r.OnTunnelEvent(e)
}

func TestLinesAreCounted(t *testing.T) {
	var out bytes.Buffer
	r := newReporter(&out)
	send(r, 0, connection.Connected)
	send(r, 1, connection.Connected)
	send(r, 0, connection.Disconnected)
	send(r, 0, connection.Connected)
	rows := reported(t, out.String())
	if len(rows) != 4 {
		t.Fatalf("%d rows: %v", len(rows), rows)
	}
	for i, want := range []struct {
		index, ready float64
		up           bool
	}{{0, 1, true}, {1, 2, true}, {0, 1, false}, {0, 2, true}} {
		got := rows[i]
		if got["event"] != "line" || got["index"] != want.index || got["ready"] != want.ready || got["up"] != want.up {
			t.Errorf("row %d: %v, want %v", i, got, want)
		}
		// A line that went down is named as it was: the event itself carries neither.
		if got["location"] != "waw01" || got["protocol"] != "quic" {
			t.Errorf("row %d: %v", i, got)
		}
	}
}

func TestARepeatedEventSaysNothing(t *testing.T) {
	var out bytes.Buffer
	r := newReporter(&out)
	send(r, 0, connection.Connected)
	send(r, 0, connection.Connected)
	send(r, 3, connection.Disconnected)
	send(r, 0, connection.RegisteringTunnel)
	send(r, 0, connection.SetURL)
	if rows := reported(t, out.String()); len(rows) != 1 {
		t.Errorf("%v", rows)
	}
}

func TestReconnectingIsALineDown(t *testing.T) {
	for _, down := range []connection.Status{connection.Reconnecting, connection.Unregistering} {
		var out bytes.Buffer
		r := newReporter(&out)
		send(r, 0, connection.Connected)
		send(r, 0, down)
		send(r, 0, connection.Disconnected)
		if rows := reported(t, out.String()); len(rows) != 2 || rows[0]["ready"] != 1.0 || rows[1]["ready"] != 0.0 {
			t.Errorf("%v: %v", down, rows)
		}
	}
}

func TestEveryLineIsOneJSONObject(t *testing.T) {
	var out bytes.Buffer
	message := "line one\nline \"two\"\r\n<three> & \u2028four"
	newReporter(&out).failed("failed", message)
	rows := reported(t, out.String())
	if len(rows) != 1 || rows[0]["event"] != "failed" || rows[0]["code"] != "failed" || rows[0]["message"] != message {
		t.Errorf("%v", rows)
	}
}

func TestNothingFollowsTheEnd(t *testing.T) {
	for name, end := range map[string]func(*reporter){
		"stopped": (*reporter).stopped,
		"failed":  func(r *reporter) { r.failed("failed", "x") },
	} {
		var out bytes.Buffer
		r := newReporter(&out)
		r.starting("1")
		send(r, 0, connection.Connected)
		end(r)
		send(r, 0, connection.Disconnected) // cloudflared delivers its events late
		r.stopped()
		r.failed("failed", "y")
		rows := reported(t, out.String())
		if len(rows) != 3 || rows[2]["event"] != name {
			t.Errorf("%s: %v", name, rows)
		}
	}
}
