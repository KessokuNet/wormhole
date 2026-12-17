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

Two credential pairs are involved, and they solve different problems:

- **TLS certificates** authenticate the relay server to the client.
- **Tokens** authenticate the client to the relay server, and limit
  which ports it may publish.

Mint both on an admin machine (or on Node A for a single-machine
test), then distribute only the parts each node needs. Processes load
credentials once at startup, so restart a process whenever its
credentials change.

### Certificates

Create a CA once, then issue the relay server its certificate:

```sh
wormhole key generate-ca
wormhole key generate --hostname 127.0.0.1 \
    --ca-cert ca.crt --ca-key ca.key
```

The `--hostname` values become certificate names and must match the
name or IP the client dials in `--relay-addr`. The default
`localhost` name is only valid when the client dials `localhost`.
Repeat `--hostname` for every form you use, for example a public
hostname and its IP:

```sh
wormhole key generate --hostname $relay_host --hostname $relay_ip \
    --ca-cert ca.crt --ca-key ca.key
```

Check the names in a certificate with
`openssl x509 -in wormhole.crt -noout -ext subjectAltName`.

Distribute the output as follows:

- Node A (relay server) gets `wormhole.crt` and `wormhole.key`.
  The key is the server's private key and does not leave Node A.
- Node B (client) gets `ca.crt` only, passed as `--tls-ca`. This is
  the trust anchor the client validates the server against.
- `ca.key` stays on the admin machine. The relay never needs it.
  Keep it for issuing replacement certificates later.

For a single relay with no CA, a self-signed server certificate
works too: skip `--ca-cert/--ca-key` when generating, then pass the
server certificate file itself to the client as `--tls-ca`.

### Tokens

Generate the signing key pair once, on the machine that mints tokens:

```sh
wormhole token keygen
```

This writes `token.key` (private, mode `0600`) and `token.pub`
(public). Keep `token.key` with the minter. Node A gets `token.pub`
only, as `--token-key`. The server refuses to start if `--token-key`
points at a private key file.

Mint one token per client, with an expiry and every publish rule
that client may request:

```sh
TOKEN=$(wormhole token mint --key token.key \
    --subject alice --ttl 1h -p 8080:127.0.0.1:3000)
```

> [!NOTE]
> Token logs go to stderr, so the command substitution above captures
> only the token itself. Print its first characters to sanity-check
> it: `echo "$TOKEN" | cut -c1-30` should start with
> `eyJ0eXAiOiJKV1QiLCJhbGciOiJFZERTQSJ9`.

The `--subject` value is any name you choose for this client, for
example your username or the machine's hostname. Nothing checks it
against an account database. It is stored in the token and appears
in the server log, so you can tell clients apart.

> [!WARNING]
> Mint the token with `-p` for every rule the client will request.
> A token minted without `-p` authorizes no ports: authentication
> succeeds, then every rule is rejected as `not authorized by token`.

Inspect a token's claims (subject, expiry, authorized rules) by
decoding its payload:

```sh
python3 -c 'import base64, json, os; p = os.environ["WORMHOLE_TOKEN"].split(".")[1]; print(json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4))))'
```

Store the token only on Node B, in its environment: for example a
mode `0600` `.env` file loaded by direnv, or the shell environment
when the client starts. The client reads `WORMHOLE_TOKEN` at
startup. Never commit a token to version control.

### Run authenticated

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

### Rotation

- **Token expiry or rule change:** mint a new token with the new
  rules or a later `--ttl`, update Node B's environment, and restart
  the client. The old token stays valid until it expires; there is
  no revocation list.
- **Signing key compromise:** run `wormhole token keygen` for a new
  pair, deploy the new `token.pub` to Node A and restart the relay,
  then mint and distribute fresh client tokens. Tokens signed by
  the old key stop verifying as soon as the relay restarts.
- **Certificate expiry or reissue:** move the old `wormhole.crt` and
  `wormhole.key` aside (generation never overwrites), issue a new
  pair with the same `--hostname` values, copy the new certificate
  to Node B as its trust root if the key changed, then restart both
  processes.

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

### Run Node A as a systemd user service

On the bastion, run the relay under systemd user service management
so it restarts on failure and starts at boot. Create
`~/.config/systemd/user/wormhole.service`:

```ini
[Unit]
Description=Wormhole relay server
After=network-online.target
Wants=network-online.target

[Service]
WorkingDirectory=%h
ExecStart=%h/wormhole server --token-key token.pub --tls-cert wormhole.crt --tls-key wormhole.key --default-listen-ip 0.0.0.0 --transport-bind 0.0.0.0:4433
Restart=on-failure
RestartSec=2
StandardOutput=append:%h/wormhole.log
StandardError=append:%h/wormhole.log

[Install]
WantedBy=default.target
```

Then enable it, including lingering so the service runs without an
active login session:

```sh
loginctl enable-linger "$USER"
systemctl --user daemon-reload
systemctl --user enable --now wormhole
systemctl --user status wormhole
tail -f ~/wormhole.log
```

A system unit in `/etc/systemd/system` may fail to execute a binary
from a home directory on SELinux hosts. The user unit runs in the
user domain, where the binary and credential files already live.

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
