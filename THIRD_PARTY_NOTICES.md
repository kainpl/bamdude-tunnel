# Bundled software

The wheel includes a program built on the packages of
[cloudflared](https://github.com/cloudflare/cloudflared), licensed under Apache-2.0, and on the Go
modules those packages need. Each wheel's `bamdude_tunnel/build_manifest.json` lists the modules
linked into its program, with their versions and checksums. Their licences, with the notices of the
modules that have one, are under `bamdude_tunnel/licenses/` and are identified by checksums in that
manifest. The licence of the Go standard library is there as `go_standard_library.txt`.
