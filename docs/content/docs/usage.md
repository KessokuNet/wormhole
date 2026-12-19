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

Create a CA once, then issue the relay server its certificate.
The two commands are not alternatives; `generate` never creates
a CA:

| Command | Creates | Typical use |
|---|---|---|
| `key generate-ca` | CA certificate and key (`CA:TRUE`) | Signing server certificates; client trust anchor via `--tls-ca` |
| `key generate` | Server (end-entity) certificate and key | Relay `--tls-cert`/`--tls-key`; self-signed by default, or signed by a CA with `--ca-cert`/`--ca-key` |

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

#### No CA: use the server certificate as the trust root

For a single relay you can skip the CA entirely. Generate a
self-signed server certificate (omit `--ca-cert`/`--ca-key`), serve
it from Node A, copy only the certificate file (never the key) to
Node B, and pass that file as the client's `--tls-ca`:

```sh
# Node A: generate and serve
wormhole key generate --hostname $relay_host --hostname $relay_ip
wormhole server --tls-cert wormhole.crt --tls-key wormhole.key

# Node B: trust that exact certificate
wormhole client --relay-addr $relay_ip:4433 \
    --tls-ca wormhole.crt -p $listen_port:$target_host:$target_port
```

The client loads the certificate as a trust anchor. When the relay
presents it during the handshake, chain validation succeeds
against the stored copy and the certificate names are then checked
against the dialed relay address, exactly as with a CA-signed leaf.

Two consequences are worth knowing:

- Trust rests entirely on how the certificate file reaches Node B.
  Generate it on Node B and copy the certificate to Node A, or copy
  it back from Node A over a trusted channel (for example `scp`).
  A certificate fetched from an untrusted source proves nothing.
- Rotating the relay keypair means redistributing the new
  certificate to every client and restarting each client. With a
  CA, clients keep trusting `ca.crt` and only the relay's leaf
  rotates.

### Tokens

Generate the signing key pair once, on the machine that mints tokens:

```sh
wormhole token keygen
```

This writes `token.key` (private, mode `0600`) and `token.pub`
(public), an ML-DSA-65 key pair (FIPS 204, post-quantum). Keep
`token.key` with the minter. Node A gets `token.pub` only, as
`--token-key`. The server refuses to start if `--token-key` points
at a private key file, or at a key of the wrong algorithm: each
flag takes exactly one algorithm, and the server checks the key
parses as that algorithm before it binds its transport.

`wormhole token keygen --alg EdDSA` writes a legacy Ed25519 pair
instead. Its public key goes to Node A as `--token-key-ed25519`,
and tokens minted with it need `--alg EdDSA` on `token mint` too.
ML-DSA-65 is the default; use the Ed25519 form only to accept
tokens minted with an existing Ed25519 key during rotation
(see Rotation).

Mint one token per client, with an expiry and every publish rule
that client may request:

```sh
TOKEN=$(wormhole token mint --key token.key \
    --subject alice --ttl 1h --allow 8080:127.0.0.1:3000)
```

> [!NOTE]
> Token logs go to stderr, so the command substitution above captures
> only the token itself. Print its first characters to sanity-check
> it: `echo "$TOKEN" | cut -c1-30` should start with
> `eyJ0eXAiOiJKV1QiLCJhbGciOiJNTC1EU0EtNjUifQ` (the base64 of the
> `ML-DSA-65` JOSE header). A legacy Ed25519 token starts with
> `eyJ0eXAiOiJKV1QiLCJhbGciOiJFZERTQSJ9` instead.

The `--subject` value is any name you choose for this client, for
example your username or the machine's hostname. Nothing checks it
against an account database. It is stored in the token and appears
in the server log, so you can tell clients apart.

> [!WARNING]
> Mint the token with `--allow` entries for
> every rule the client will request. A token minted without any
> allowance authorizes no ports: authentication
> succeeds, then every rule is rejected as `not authorized by token`.

Authorization matches field by field against the token's structured
`allow` entries. Listen port, protocol, target host, and target port
each match only when present in the entry; an omitted field matches
anything. So `--allow 5353/udp` authorizes any target on UDP 5353,
and `--allow *` authorizes any port. Changing the target of a port
whose entry names a target is a different rule and needs a reminted
token (see Rotation). This keeps a specifically scoped token from
being retargeted at arbitrary internal hosts behind the client.

### Minting a token for specific ports

The token's publish list is its ACL. To mint a token for specific
ports:

1. Write down every rule the client will request, in publish syntax
   (`$listen_port:$target_host:$target_port[/$protocol]`). Include
   rules for services on other hosts behind the client by naming
   their addresses as targets.
2. Mint one token for that client, listing exactly those rules:

    ```sh
    TOKEN=$(wormhole token mint --key token.key \
        --subject $client_name --ttl 24h \
        --allow $listen_port:$target_host:$target_port)
    ```

    Repeat `--allow` once per entry. Omit the target to authorize
    any target on that listen port, and use `--allow *` for any
    port. Use `--ttl never` only when the token must not expire:
    it remains valid until the signing key is rotated.
3. Verify the decoded claims list exactly those rules (next
   paragraph), then store the token on the client and restart it.

Inspect a token's claims (subject, expiry, authorized rules) by
decoding its payload:

```sh
python3 -c 'import base64, json, os; p = os.environ["WORMHOLE_TOKEN"].split(".")[1]; print(json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4))))'
```

Store the token only on Node B, in its environment: for example a
mode `0600` `.env` file loaded by direnv, or the shell environment
when the client starts. The client reads `WORMHOLE_TOKEN` at
startup. Never commit a token to version control.

#### Allow entry forms

Each `--allow` entry is one ACL rule. The grammar is:

```text
--allow $listen_port[:$target_host:$target_port][/$protocol]
--allow *[/$protocol]
```

The protocol defaults to `tcp`. A `*` listen port means any port,
and a `*` target host means any host. Omitting the target means any
target at all on that listen port.

| Entry | Authorizes |
|---|---|
| `--allow 25565:192.168.1.37:25565` | Only relay port 25565 to `192.168.1.37:25565` over TCP |
| `--allow 25565` | Relay port 25565 to any TCP target |
| `--allow 5353/udp` | Relay port 5353 to any UDP target |
| `--allow 8080:*:80` | Relay port 8080 to port 80 on any host over TCP |
| `--allow *` | Any TCP port to any target |
| `--allow */udp` | Any UDP port to any target |

Combine entries freely, one `--allow` per entry:

```sh
TOKEN=$(wormhole token mint --key token.key \
    --subject $client_name --ttl 24h \
    --allow 25565:192.168.1.37:25565 \
    --allow 5353/udp)
```

The client itself does not change: it still requests ordinary
publish rules with `-p`, and the relay checks each request against
the token. A request inside an any-target entry needs no remint
when the target changes. A request outside every entry is rejected
as `not authorized by token`. Updating the token in the client's
environment always requires restarting the client.

`--ttl never` mints a token whose `exp` claim is `null`: it never
expires and stays valid until the signing key is rotated. Prefer a
finite `--ttl` (the default is `24h`) unless the client cannot be
reconfigured on expiry.

Tokens minted by older versions carry their rules in the `publish`
claim instead of `allow`; the relay accepts both forms, but new
tokens should use `--allow` entries.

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
  pair, deploy the new `token.pub` to Node A (in the flag matching
  its algorithm) and restart the relay, then mint and distribute
  fresh client tokens. Tokens signed by the old key stop verifying
  as soon as the relay restarts.
- **Algorithm change (Ed25519 to ML-DSA-65):** generate an
  ML-DSA-65 pair and deploy its public key as `--token-key` on
  Node A while keeping the Ed25519 public key as
  `--token-key-ed25519`, then restart the relay. The server reads
  the `alg` from each token's header and verifies it against the
  matching slot, so old and new tokens both work during the
  changeover. Mint fresh ML-DSA-65 tokens and restart each client
  on one, then drop `--token-key-ed25519` and restart the relay
  again. Ed25519 tokens stop verifying at that point.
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

### Run Node A as a systemd service

On the bastion, install the binary and credentials in system
locations and run the relay as a system service, so it restarts on
failure and starts at boot:

```sh
# Built binary, from the repo root on a build machine:
scp target/release/wormhole $relay_host:/tmp/wormhole
ssh $relay_host sudo install -m 0755 /tmp/wormhole /usr/local/bin/wormhole

# Credentials directory (certificates and the token public key):
sudo install -d -o "$USER" -g "$USER" -m 0750 /etc/pki/wormhole
sudo cp wormhole.crt token.pub /etc/pki/wormhole/
sudo cp wormhole.key /etc/pki/wormhole/wormhole.key
sudo chown "$USER":"$USER" /etc/pki/wormhole/*
sudo chmod 0600 /etc/pki/wormhole/wormhole.key
```

On SELinux hosts, files copied out of a home directory keep their
home context, which system services cannot execute or read. Relabel
after copying:

```sh
sudo restorecon -R /etc/pki/wormhole /usr/local/bin/wormhole
```

Server configuration lives in `/etc/sysconfig/wormhole`, which the
unit loads through `EnvironmentFile`. The leading `-` makes the
file optional: without it the server uses its built-in defaults.

```sh
WORMHOLE_TRANSPORT_BIND=0.0.0.0:4433
WORMHOLE_TLS_CERT=/etc/pki/wormhole/wormhole.crt
WORMHOLE_TLS_KEY=/etc/pki/wormhole/wormhole.key
WORMHOLE_TOKEN_KEY=/etc/pki/wormhole/token.pub
WORMHOLE_DEFAULT_LISTEN_IP=0.0.0.0
```

Install the shipped unit from `contrib/wormhole.service` (adjust
`User=` to the account that owns the credential files):

```sh
sudo install -m 0644 contrib/wormhole.service /etc/systemd/system/wormhole.service
```

Then enable it:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now wormhole
systemctl status wormhole
sudo journalctl -u wormhole -f
```

Edit `/etc/sysconfig/wormhole` and run
`sudo systemctl restart wormhole` to apply changes; every
`wormhole server` flag has a `WORMHOLE_…` env var (see
`wormhole server --help`).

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
