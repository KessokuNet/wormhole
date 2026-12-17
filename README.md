# wormhole

Wormhole is an L4 reverse tunnel over QUIC. A client behind NAT connects
out to a relay server and asks it to publish ports. Traffic arriving on
a published port reaches a local service on the client: TCP over QUIC
streams, UDP over QUIC datagrams.

## Certificates

The `key` subcommand writes PEM certificates and keys. Generate a CA,
then a server certificate signed by it:

```sh
# ca.crt, ca.key
wormhole key generate-ca
# wormhole.crt, wormhole.key
wormhole key generate --hostname 127.0.0.1 \
    --ca-cert ca.crt --ca-key ca.key
```

Without `--ca-cert/--ca-key`, `key generate` writes a self-signed
certificate instead. External CA files (for example from OpenSSL) work
as `--ca-cert/--ca-key` inputs too. Key files are written with mode
`0600`, and existing files are never overwritten.

## Tokens

A relay server can require client tokens (JWT, ML-DSA-65-signed;
legacy Ed25519 tokens are accepted during key rotation). The
server holds only the public key; whoever mints tokens holds the
private key:

```sh
wormhole token keygen                    # token.key (signing), token.pub (verification)
wormhole token mint --key token.key --subject alice --ttl 24h \
    -p 8080:127.0.0.1:3000               # prints the token to stdout
```

Each `-p` rule is stored in the token in canonical form. The server is
started with `--token-key token.pub`; clients present the token with
`--token` or the `WORMHOLE_TOKEN` environment variable. The server
binds only rules the token authorizes and rejects tokens that are
missing, expired, or signed for another issuer or audience.

## Running

```sh
# Terminal 1: relay server (QUIC transport on UDP 127.0.0.1:4433)
wormhole server --tls-cert wormhole.crt --tls-key wormhole.key

# Terminal 2: client, publishing its local port 3000 on server port 8080
wormhole client --relay-addr 127.0.0.1:4433 --tls-ca ca.crt \
    -p 8080:127.0.0.1:3000
```

The client validates the server certificate against `--tls-ca` (repeat
the flag for several roots; for a self-signed server certificate, pass
that certificate file itself). `--insecure-skip-verify` accepts any
server certificate instead: encryption without authentication, for
quick local tests only. Without `--tls-cert/--tls-key` the server
generates a fresh self-signed certificate per process. Without
`--token-key` any client may publish any port.

See `docs/publish.md` for the `-p/--publish` syntax and semantics,
and `docs/USAGE.md` for a hands-on walkthrough (smoke test,
authenticated run, UDP check, and failure cases).
