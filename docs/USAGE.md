# Usage

How to use wormhole and its relay server to publish local services behind NATs and firewalls.

## Quickstart

This requires 2 nodes: a relay server and an ingress client.
The relay server is the outward-facing gateway that accepts connections externally, and forwards them
to the client.
The client is your node behind a NAT or firewall, which reaches out to the relay to advertise its local service.

```mermaid
graph TD
    User["curl / external client"] -->|"published port :8080"| A["Node A: relay server"]
    A -->|"QUIC over UDP :4433 (Node B connects out)"| B["Node B: ingress client"]
    B -->|"local service on same node (127.0.0.1:3000)"| B
```

Start a local service to publish in the background on node B, for example a basic Python HTTP server:

```sh
python3 -m http.server 3000 --bind 127.0.0.1
```

On another session as node A, start the relay server on a UDP port (default 4433):

> [!WARNING]
> This sets up an insecure relay server with no authentication. Anyone who can reach the UDP port can publish ports on your behalf. Use this only for local testing.

```sh
wormhole server --transport-bind 0.0.0.0:4433
```

Now back on node B, start the client to advertise its local service on the relay server's port 8080:

```sh
wormhole client --relay-addr 127.0.0.1:4433 \
    --insecure-skip-verify -p 8080:127.0.0.1:3000
```

Finally, on an external client (or the same machine), test the published port:

```sh
curl -v http://127.0.0.1:8080/
```

Expected: the directory listing from the Python server in terminal 1.
The server log shows a `TCP listener bound` line for port 8080.
Stopping the client frees the published port.

## Authentication

First, mint the credentials in a working directory: a CA, a server
certificate signed by it, and a client token that authorizes only
port 8080.

```sh
wormhole key generate-ca
wormhole key generate --hostname 127.0.0.1 \
    --ca-cert ca.crt --ca-key ca.key
wormhole token keygen
TOKEN=$(wormhole token mint --key token.key \
    --subject alice --ttl 1h -p 8080:127.0.0.1:3000)
```

The `--subject` value is any name you choose for this client, for
example your username or the machine's hostname. Nothing checks it
against an account database. It is stored in the token and appears
in the server log, so you can tell clients apart.

> [!NOTE]
> Token logs go to stderr, so the command substitution above captures
> only the token itself. Print its first characters to sanity-check
> it: `echo "$TOKEN" | cut -c1-30` should start with
> `eyJ0eXAiOiJKV1QiLCJhbGciOiJFZERTQSJ9`.

On node A, start the relay server with the TLS certificate and token
verification required:

```sh
wormhole server --transport-bind 127.0.0.1:4433 \
    --tls-cert wormhole.crt --tls-key wormhole.key \
    --token-key token.pub
```

Now back on node B, start the client validating the server against
the CA and presenting the token through the environment:

```sh
WORMHOLE_TOKEN=$TOKEN wormhole client \
    --relay-addr 127.0.0.1:4433 --tls-ca ca.crt \
    -p 8080:127.0.0.1:3000
```

Finally, test the published port again, exactly as in the quickstart:

```sh
curl -v http://127.0.0.1:8080/
```

Expected: the Python directory listing, and the server log shows
`client authenticated subject=alice`.


## Across multiple machines

A real production use case is to run the relay server on a bastion node with a public IP address, and the client behind a private network with (CG)NAT/firewall.
The relay server accepts connections on its public IP and forwards them to the client, which encapsulates L4 packets over QUIC.

```mermaid
graph TD
    subgraph Priv["Private network: (CG)NAT / firewall"]
        direction LR
        B["Node B: ingress client"]
        B -->|"local service on same node"| B
        C["Node C"]
        B <-->|| C
    end
    User["External user"] -->|"published port :8080 on the public IP"| A["Node A: relay server (bastion, public IP)"]
    A <-->|"QUIC tunnel over UDP :4433, initiated outbound by Node B"| B
```

In this scenario, the bastion relay is the only one with a reachable public IP address, the client behind the private network can reach out to it and advertise its services, and can also forward other neighbouring hosts' services through the same tunnel.

For example, node A advertises its bastion relay listening to the public IP, and clients may request to advertise through it.

Node B may also forward its neighbour given we know the L4 address of the neighbour (node C) and its service port, provided C is reachable from B.


Assume node C's address is `10.10.10.3`:

```sh
# Node C: local service host
python3 -m http.server 3000 --bind
```

```
# Node B
```

## Notes

- `RUST_LOG=trace` enables per-datagram tracing on both sides. The
  default level is `info`.
- A rule whose listen port is taken reports `address already in use`
  for that rule only; other rules still bind.
- `server --default-listen-ip $listen_ip` changes the bind address
  for rules that do not name a listen IP, which otherwise bind the
  wildcard `0.0.0.0`.
- The server logs each bound advert with its subject and full rule,
  for example `advert=[0.0.0.0:8888]:[127.0.0.1:3000]/tcp`, and lists
  all adverts it released when a client disconnects. `subject=-`
  means the server has no token authentication configured.
- Key and token files are never overwritten. Use a fresh directory or
  remove old `ca.crt`, `ca.key`, `wormhole.crt`, `wormhole.key`,
  `token.key`, and `token.pub` files between runs.
- Mint the token after choosing ports: the token stores the exact
  rules it authorizes, in canonical form.
