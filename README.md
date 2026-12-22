# wormhole

[![Sponsor](https://img.shields.io/badge/Sponsor-GitHub%20Sponsors-ea4aaa?logo=githubsponsors&logoColor=white)](https://github.com/sponsors/KessokuNet)

Wormhole is an L4 reverse tunnel over QUIC. A client behind NAT connects out to
a relay server and asks it to publish ports. Traffic arriving on a published
port reaches a local service on the client: TCP over QUIC streams, UDP over
QUIC datagrams.

## Install

Download and install the static binary for your platform with the install
script. It verifies the SHA-256 checksum before installing:

```sh
curl -fsSL https://wormhole.nijika.dev/install.sh | sh
```

Pin a version with `WORMHOLE_VERSION` (for example `WORMHOLE_VERSION=v0.1.0`)
or pick a directory other than `/usr/local/bin` with `WORMHOLE_INSTALL_DIR`.
Read `install.sh` before piping it to a shell if you prefer.

## Certificates

The `key` subcommand writes PEM certificates and keys. Generate a CA, then a
server certificate signed by it:

```sh
# ca.crt, ca.key
wormhole key generate-ca
# wormhole.crt, wormhole.key
wormhole key generate --hostname 127.0.0.1 \
    --ca-cert ca.crt --ca-key ca.key
```

Without `--ca-cert/--ca-key`, `key generate` writes a self-signed certificate
instead. External CA files (for example from OpenSSL) work as
`--ca-cert/--ca-key` inputs too. Key files are written with mode `0600`, and
existing files are never overwritten.

## Tokens

A relay server can require client tokens (JWT, ML-DSA-65-signed). The server
holds only the public key. Whoever mints tokens holds the private key:

```sh
wormhole token keygen                    # token.key (signing), token.pub (verification)
wormhole token mint --key token.key --subject alice --ttl 24h \
    -p 8080:127.0.0.1:3000               # prints the token to stdout
```

Each `-p` rule is stored in the token in canonical form. The server is started
with `--token-key token.pub`. Clients present the token with `--token-file` /
`WORMHOLE_TOKEN_FILE` (read from a file, for secret mounts) or with the raw
value `--token` / `WORMHOLE_TOKEN`. The server binds only rules the token
authorizes and rejects tokens that are missing, expired, or signed for another
issuer or audience.

## Running

```sh
# Terminal 1: relay server
wormhole server

# Terminal 2 (same directory): publish local port 3000 on server port 8080
wormhole client --relay-addr 127.0.0.1:4433 \
    -p 8080:127.0.0.1:3000
```

With no `--tls-cert`/`--tls-key` and no token key flags, the relay uses a cert
store in the working directory (override with `--cert-dir` /
`WORMHOLE_CERT_DIR`). On first run it generates a CA, a server certificate, a
token signing key, and a client token there, and enables token authentication
with the store key. The client reads `ca.crt` and `client.token` from the same
directory, so a single-machine setup needs no TLS or token flags.

Across machines, copy `ca.crt` and `client.token` to the client (never `ca.key`
or `token.key`). Explicit `--tls-cert`/`--tls-key`, `--tls-ca`, `--token-file`,
`--token`, and `--token-key` take precedence over the store.

The client validates the server certificate against `--tls-ca` (repeat the flag
for several roots; for a self-signed server certificate, pass that certificate
file itself). `--insecure-skip-verify` accepts any server certificate instead:
encryption without authentication, for quick local tests only.

With an explicit `--token-key` and no cert store in use, the server generates a
fresh self-signed certificate per process and enables token authentication
with the given key. Without any token key flag and without a cert store, any
client may publish any port.

## PROXY protocol v2

Two independent flags preserve the original source and destination addresses
with PROXY protocol version 2 headers. Start the server with
`--accept-proxy-v2` when a trusted proxy in front of it (such as a load
balancer) sends those headers to the published ports. The server strips each
header and forwards the advertised endpoints. Start the client with
`--send-proxy-v2` when the local service expects a header. The client writes
one ahead of each forwarded TCP stream and UDP datagram.

## Documentation

- [install](docs/content/docs/install.mdx): binaries, manual downloads, container images, and building from source.
- [quickstart](docs/content/docs/quickstart.mdx): a first run.
- [publish](docs/content/docs/publish.mdx): `-p/--publish` syntax and semantics.
- [certificates](docs/content/docs/certificates.mdx): certificate setup.
- [authentication](docs/content/docs/authentication.mdx): authenticated runs.
- [PROXY protocol v2](docs/content/docs/proxy-v2.mdx): header details and the security caveat.
