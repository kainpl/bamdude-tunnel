package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	stdlog "log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/cloudflare/cloudflared/connection"
	"github.com/cloudflare/cloudflared/tunnelrpc/pogs"
	"github.com/google/uuid"
	"github.com/rs/zerolog"
)

// The release the packages in go.mod come from. scripts/build_wheels.py checks one against the other.
const cloudflaredVersion = "2026.12.2"

// version is the wheel's; scripts/build_wheels.py sets it.
var version = "dev"

const (
	exitFailed  = 1
	exitRefused = 3
	exitUsage   = 64 // not 2: that is how Go itself ends a program that has crashed

	longestKey  = 4096
	keyTimeout  = 10 * time.Second
	stopTimeout = 5 * time.Second
)

var (
	errNoToken  = errors.New("no tunnel key came on stdin")
	errBadToken = errors.New("what came on stdin is not a tunnel key")
	errEnded    = errors.New("all connections to Cloudflare have ended")
)

// starter runs the tunnel until ctx ends; startTunnel is the real one.
type starter func(ctx context.Context, token connection.TunnelToken, origin, protocol string, rep *reporter, log *zerolog.Logger) error

func main() {
	// Everything cloudflared has to say comes through the logger given to it. What is left is Go's own
	// debugging of HTTP/2, which GODEBUG turns on and which prints headers, sign-in tokens included.
	stdlog.SetOutput(io.Discard)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(realMain(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr, startTunnel))
}

func realMain(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer, start starter) int {
	rep := newReporter(stdout)
	usage := func(code string, err error) int {
		rep.failed(code, err.Error())
		return exitUsage
	}

	flags := flag.NewFlagSet("bamdude-tunnel", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	rawOrigin := flags.String("origin", "", "BamDude's address, http://127.0.0.1:<port>")
	protocol := flags.String("protocol", "auto", "auto, http2 or quic")
	showVersion := flags.Bool("version", false, "print the versions and exit")
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		flags.SetOutput(stderr)
		flags.Usage()
		return 0
	} else if err != nil {
		return usage("usage", err)
	}
	if flags.NArg() > 0 {
		return usage("usage", fmt.Errorf("unexpected argument %q", flags.Arg(0)))
	}
	if *showVersion {
		_ = json.NewEncoder(stdout).Encode(map[string]string{"version": version, "cloudflared": cloudflaredVersion})
		return 0
	}
	if p := *protocol; p != "auto" && p != "http2" && p != "quic" {
		return usage("usage", fmt.Errorf("unknown protocol %q", p))
	}
	origin, err := parseOrigin(*rawOrigin)
	if err != nil {
		return usage("bad_origin", err)
	}

	in := bufio.NewReader(stdin)
	line, err := firstLine(in, keyTimeout)
	if err != nil {
		return usage("no_token", err)
	}
	token, err := parseToken(line)
	if err != nil {
		return usage("bad_token", err)
	}

	// From here on the key exists in the program, so everything printed goes through hide.
	hide := hiding(line, token)
	rep = newReporter(hidden{stdout, hide})
	// Never the debug level: cloudflared then writes every request's headers, sign-in tokens included.
	log := zerolog.New(hidden{stderr, hide}).Level(zerolog.InfoLevel).With().Timestamp().Logger()
	rep.starting(version)

	// The parent keeps stdin open for as long as it wants the tunnel. A dead parent wants none.
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	go func() {
		_, _ = io.Copy(io.Discard, in)
		stop()
	}()

	ended := make(chan error, 1)
	go func() { ended <- start(ctx, token, origin, *protocol, rep, &log) }()
	select {
	case err = <-ended:
	case <-ctx.Done():
		select {
		case err = <-ended:
		case <-time.After(stopTimeout):
		}
	}
	code, exit := outcome(err, ctx.Err() != nil)
	if exit == 0 {
		rep.stopped()
		return 0
	}
	if err == nil {
		err = errEnded
	}
	rep.failed(code, err.Error())
	return exit
}

// firstLine reads up to the end of the line and no further; the rest of stdin stays in the reader.
// One byte more than the longest key is enough to know that it is too long.
func firstLine(in *bufio.Reader, timeout time.Duration) (string, error) {
	read := make(chan string, 1)
	go func() {
		var line []byte
		for len(line) <= longestKey {
			b, err := in.ReadByte()
			if err != nil || b == '\n' {
				break
			}
			line = append(line, b)
		}
		read <- strings.TrimSuffix(string(line), "\r")
	}()
	select {
	case line := <-read:
		if line == "" {
			return "", errNoToken
		}
		return line, nil
	case <-time.After(timeout):
		return "", errNoToken
	}
}

// parseToken says only that the key is wrong: an error from the decoder would quote a part of it.
func parseToken(line string) (connection.TunnelToken, error) {
	var token connection.TunnelToken
	if len(line) > longestKey {
		return token, errBadToken
	}
	raw, err := base64.StdEncoding.DecodeString(line)
	if err != nil || json.Unmarshal(raw, &token) != nil {
		return token, errBadToken
	}
	if token.AccountTag == "" || len(token.TunnelSecret) == 0 || token.TunnelID == uuid.Nil {
		return token, errBadToken
	}
	return token, nil
}

// outcome tells BamDude what to do next: nothing, start again after a pause, or get a new key.
func outcome(err error, asked bool) (code string, exit int) {
	switch {
	case asked:
		return "", 0
	case refusedKey(err):
		return "refused", exitRefused
	default:
		return "failed", exitFailed
	}
}

// refusedKey is true only when Cloudflare itself has answered that this key opens nothing.
// cloudflared marks more as permanent: a broken connection, a timeout, too many connections.
func refusedKey(err error) bool {
	registration, ok := errors.AsType[connection.ServerRegisterTunnelError](err)
	if !ok || !registration.Permanent {
		return false
	}
	if _, broken := errors.AsType[*pogs.RPCError](err); broken {
		return false
	}
	return !errors.Is(err, connection.ErrRateLimitExceeded) && !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, context.Canceled)
}

// hiding knows the key in every spelling it could be printed in.
func hiding(line string, token connection.TunnelToken) *strings.Replacer {
	const instead = "[key]"
	return strings.NewReplacer(
		line, instead,
		base64.RawStdEncoding.EncodeToString(token.TunnelSecret), instead,
		base64.RawURLEncoding.EncodeToString(token.TunnelSecret), instead,
		hex.EncodeToString(token.TunnelSecret), instead,
	)
}

// hidden takes the key out of a line. It is given whole lines, by the reporter and by zerolog, and passes
// each on in one Write: goroutines share the log, and two writes of one line could be torn apart.
type hidden struct {
	w    io.Writer
	hide *strings.Replacer
}

func (h hidden) Write(p []byte) (int, error) {
	if _, err := io.WriteString(h.w, h.hide.Replace(string(p))); err != nil {
		return 0, err
	}
	return len(p), nil
}
