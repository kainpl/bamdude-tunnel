# bamdude-tunnel

A [Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/)
client that can reach one address: [BamDude](https://bamdude.top) on the same machine. It comes as a
Python wheel with the program inside, for Windows x64, Linux x86_64, aarch64 and armv7l, and macOS 13
or later.

It is built on the packages of [cloudflared](https://github.com/cloudflare/cloudflared), used unchanged.
It is an independent program, not made, sponsored or endorsed by Cloudflare.

## Why not cloudflared

With cloudflared, whoever controls the Cloudflare account decides where a tunnel leads. A configuration
pushed from the account replaces the address, and a private route makes the program connect to any
address a request names, so a tunnel to one application is a door to the whole network behind it.

This program decides both on the machine it runs on:

- The address is given at the start and has to be `http://127.0.0.1:<port>`. It is held at the highest
  configuration version there is, and cloudflared takes a pushed configuration only when its version is
  higher.
- Every connection a private route asks for, TCP or UDP, is refused before a packet leaves.
- Ping, the remote management door, self-update and the metrics port are not connected at all.
- cloudflared lets a DNS record of Cloudflare's switch new features on. Here they are fixed by the release.

`go test ./...` sends each of these attacks to cloudflared as it is, where it has to succeed, and to
this program, where it must not. It also takes the lock apart piece by piece to see that the attacks
notice, and runs the whole program against a test edge that speaks Cloudflare's side of the tunnel, over
QUIC and over HTTP/2.

What Cloudflare still learns about the farm: its public address, the computer's address in the local
network, the operating system and the processor, and everything that passes through the tunnel, which it
decrypts on its side like any site behind it.

## Use

BamDude starts the program and looks after it. The wheel has no manager of its own:

```python
import bamdude_tunnel

bamdude_tunnel.binary_path()  # where the program is
bamdude_tunnel.tunnel_version()  # "2026.12.2.1"
bamdude_tunnel.cloudflared_version()  # "2026.12.2"
```

```
bamdude-tunnel --origin http://127.0.0.1:<port> [--protocol auto|http2|quic]
bamdude-tunnel --version
```

**stdin.** The first line is the tunnel's key, as Cloudflare gives it. The program waits ten seconds for
it. After that stdin has to stay open: the program stops when it closes, so it does not outlive the
process that started it, however that one ended.

**stdout.** One JSON object a line.

| `event` | Fields | When |
|---|---|---|
| `starting` | `version`, `cloudflared` | the key has been read |
| `line` | `index`, `up`, `location`, `protocol`, `ready` | a connection to Cloudflare came up or went down; `ready` is how many are up now |
| `stopped` | | stopped because it was asked to |
| `failed` | `code`, `message` | the program ends by itself |

**Exit code.**

| Exit | `code` | Meaning |
|---|---|---|
| 0 | | stopped because it was asked to |
| 1 | `failed` | anything that may pass: no network, too many connections. Start again after a pause |
| 3 | `refused` | Cloudflare has answered "Unauthorized" for a minute with no connection up. The tunnel is deleted or the key is an old one; a new key is needed |
| 64 | `usage`, `bad_origin`, `no_token`, `bad_token` | the program was started wrongly. Starting again does not help |

A program that ends without a `failed` line has crashed; treat it as `failed`. A program that runs with
`ready` at 0 is trying to connect and does so for as long as it takes.

A lost network shows in `ready` within seconds over QUIC. Over HTTP/2 the program learns of it only from the
operating system's TCP: after two minutes without a network it still reported four connections, and the farm
came back about 100 seconds after the network did. Whoever has to know that the farm is reachable should ask
its public address.

**stderr.** cloudflared's log, one JSON object a line. Both stdout and stderr have to be read all the
time: a full pipe stops the program. Secrets stay out of it: the key and the addresses of requests, which
may hold a sign-in token, are taken out of every line, and there is no debug level, because on that level
cloudflared writes the headers of every request.

## Versions

`2026.12.2.1` is cloudflared 2026.12.2, first build of ours.

## Build

Go 1.27.5 and Python 3.12:

```
go test ./...
python -m pip install build "setuptools>=77" wheel
python scripts/build_wheels.py all        # or one target: windows_amd64, linux_arm64, ...
python scripts/verify_wheels.py dist
```

## Licence

Apache-2.0. The licences of cloudflared, Go and every module linked into the program are in the wheel,
under `bamdude_tunnel/licenses/`, and listed with checksums in `bamdude_tunnel/build_manifest.json`.
