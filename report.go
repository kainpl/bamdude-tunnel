package main

import (
	"encoding/json"
	"io"
	"sync"

	"github.com/cloudflare/cloudflared/connection"
)

// reporter tells BamDude, one JSON object a line, how the tunnel is doing. BamDude decides by these
// lines and by the exit code alone; the log on stderr is for people.
type reporter struct {
	mu    sync.Mutex
	out   *json.Encoder
	up    map[uint8]line // the lines that are up now
	ended bool
}

type line struct {
	Event    string `json:"event"`
	Index    uint8  `json:"index"`
	Up       bool   `json:"up"`
	Location string `json:"location"`
	Protocol string `json:"protocol"`
	Ready    int    `json:"ready"`
}

func newReporter(w io.Writer) *reporter {
	return &reporter{out: json.NewEncoder(w), up: map[uint8]line{}}
}

// OnTunnelEvent is cloudflared's connection.EventSink.
func (r *reporter) OnTunnelEvent(e connection.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	l, wasUp := r.up[e.Index]
	switch e.EventType {
	case connection.Connected:
		if wasUp {
			return
		}
		l = line{Event: "line", Index: e.Index, Up: true, Location: e.Location, Protocol: e.Protocol.String()}
		r.up[e.Index] = l
	case connection.Disconnected, connection.Reconnecting, connection.Unregistering:
		if !wasUp {
			return
		}
		l.Up = false
		delete(r.up, e.Index)
	default:
		return
	}
	l.Ready = len(r.up)
	r.write(l, false)
}

// ready is how many lines are up.
func (r *reporter) ready() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.up)
}

func (r *reporter) starting(version string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.write(map[string]string{"event": "starting", "version": version, "cloudflared": cloudflaredVersion}, false)
}

func (r *reporter) stopped() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.write(map[string]string{"event": "stopped"}, true)
}

func (r *reporter) failed(code, message string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.write(map[string]string{"event": "failed", "code": code, "message": message}, true)
}

// write is called with the lock held. The last word is said once, and nothing follows it.
func (r *reporter) write(row any, last bool) {
	if r.ended {
		return
	}
	r.ended = last
	_ = r.out.Encode(row) // a reader that has gone also closed stdin, and that is what stops the program
}
