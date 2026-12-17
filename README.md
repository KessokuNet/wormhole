# wormhole

Wormhole is an L4 reverse tunnel over QUIC. A client behind NAT connects
out to a relay server and asks it to publish ports. Traffic arriving on
a published port reaches a local service on the client: TCP over QUIC
streams, UDP over QUIC datagrams.

```sh
# Terminal 1: relay server (QUIC transport on UDP 127.0.0.1:4433)
cargo run -- server

# Terminal 2: client, publishing its local port 3000 on server port 8080
cargo run -- client --relay-addr 127.0.0.1:4433 --insecure-skip-verify \
    -p 8080:127.0.0.1:3000
```

`--insecure-skip-verify` accepts any relay server certificate. It exists
for local development with per-process self-signed certificates and
gives encryption without authentication.

See `docs/publish.md` for the `-p/--publish` syntax and semantics.
