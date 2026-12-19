# Port-forwarding semantics

Wormhole forwards ports using Docker-style **publish** syntax, so the
command line feels familiar to anyone who has used:

```sh
docker run -p 8080:80 <image>
```

The difference is direction. In Docker, the host publishes a port that
reaches *into* a container. In wormhole (which is a reverse tunnel),
the client publishes a port that the *server* listens on, and traffic received there
is forwarded through the QUIC tunnel to a local service on the client.


## Syntax

There are two equivalent forms. The flat form mirrors Docker; the
bracket-grouped form removes its ambiguities (omitted fields and IPv6
literals both involve colons) by bracketing each endpoint — a socket
address on the server side, and one on the client side.

```text
# Flat (Docker-style)
[[$listen_ip:]$listen_port:]$target_host:$target_port[/$protocol]

# Bracket-grouped (unambiguous)
[$listen_endpoint]:[$target_endpoint][/$protocol]
[$listen_endpoint][$target_endpoint][/$protocol]   # separator colon is optional

# where an endpoint is:
[$host:]$port
```

The two forms may not be mixed within one spec, and a bracketed spec must
have exactly two groups, listen first, target second.

In the flat form, omitted fields default as follows: `$listen_ip` ->
`0.0.0.0`, `$target_host` -> `127.0.0.1`, `$protocol` -> `tcp`. A relay
server started with `--default-listen-ip $listen_ip` binds that address
instead of `0.0.0.0` for rules that omit `$listen_ip`. The same
defaults apply to omitted hosts inside bracketed endpoints. Accepted
flat shapes are `$listen_port:$target_host:$target_port`,
`$listen_ip:$listen_port:$target_host:$target_port`, `$listen_port:$target_port`,
and `$listen_ip:$listen_port:$target_port`.

## Examples

```sh
# Server :8080 -> client 127.0.0.1:80 (HTTP on the client)
wormhole client -p 8080:127.0.0.1:80

# Same, with an explicit server loopback listener and a hostname target
wormhole client -p 127.0.0.1:8080:localhost:3000

# Short form: target host defaults to 127.0.0.1
wormhole client -p 8080:80
wormhole client -p 127.0.0.1:8080:80

# SSH on the client, published on the server's port 2222
wormhole client -p 2222:127.0.0.1:22

# UDP (e.g. DNS)
wormhole client -p 5353:127.0.0.1:53/udp

# IPv6 on both sides — literals must be bracketed
wormhole client -p '[::1]:8080:[::1]:80'

# The same, bracket-grouped (IPv6 literals nest inside the groups)
wormhole client -p '[[::1]:8080]:[[::1]:80]'

# Bracket-grouped forms of the examples above
wormhole client -p '[127.0.0.1:8080]:[127.0.0.1:80]'
wormhole client -p '[8080]:[80]'
wormhole client -p '[127.0.0.1:2222][127.0.0.1:22]'  # separator colon optional

# Multiple publishes: repeat the flag
wormhole client -p 8080:3000 -p 8443:8443 -p 2222:127.0.0.1:22
```

## Semantics

1. The client connects to the server over the single reserved QUIC
   transport port (`server --transport-bind`: UDP, defaulting to
   `127.0.0.1:4433`) to encapsulate packets over.
2. The client sends its publish rules to the server over the tunnel's
   control stream, preceded by an auth line carrying its JWT (`auth
   none` when it has no token). A server started with `--token-key`
   requires a valid token and binds only the rules the token
   authorizes; each other rule is reported back as an error.
3. The server binds each rule's `listen` address and port.
4. For every TCP connection accepted on a published port, the server
   opens one bidirectional QUIC stream to the client. The stream starts
   with the rule index, and the client dials the rule's
   `$target_host:$target_port` and proxies bytes in both directions.
5. UDP traffic on a published port travels as QUIC datagrams. Each
   datagram carries a `$rule_id` and a `$flow_id` (4 bytes each, little
   endian) ahead of the UDP payload. A flow is one source address
   talking to one rule; the server allocates flow ids, and replies
   carry the id of the datagram they answer. The client keeps one
   socket per flow to the rule's target and returns replies as
   datagrams. A flow with no traffic for 60 seconds expires on both
   sides. A payload that does not fit in one QUIC datagram is dropped,
   not fragmented.
6. A rule that fails to bind (for example, a port already in use on the
   server) is reported back to the client as a per-rule error. Other
   rules in the same request still bind. Listeners belong to the client
   connection that requested them: they close when that connection ends.


### Publishing vs. transport bind

These are unrelated concepts that both mention ports:

- `--transport-bind` is the **transport** socket: the server's one reserved UDP port
  for QUIC, and the client's local UDP socket (ephemeral by default) for
  its outbound connection.
- `-p/--publish` rules are **forwarded service ports**: TCP/UDP
  listeners created on the server, one per rule, purely because a client
  asked for them.

A wormhole server therefore needs exactly one reserved port (the
transport). Everything else is dynamic, created by client requests.

## Parsing rules

A publish spec is only valid if it conforms to the syntax above:

- Colons separate fields only **outside** `[...]` brackets. IPv6
  literals must be bracketed (`[::1]:8080:[::1]:80`); a bare
  `::1:8080:...` is ambiguous and invalid.
- In the bracket form, brackets nest: an IPv6 endpoint looks
  like `[[::1]:8080]`. Plain IPv6 inside a group (`[::1:8080]`) is also
  valid within a group, the *last* colon separates host from port.
  Exactly two groups are required; extra groups (`[8080]:[80]:[90]`)
  and empty groups (`[8080]:[]`) are invalid.
- The flat form has 2-4 colon-separated parts (see [Syntax](#syntax)).
  Empty parts (`8080::80`, leading/trailing colons) are invalid.
- The three-part flat form is disambiguated by shape: if the first and
  third parts are ports, it is `$listen_port:$target_host:$target_port`;
  otherwise it is `$listen_ip:$listen_port:$target_port`.
- Ports are in `1`–`65535`. The listen port is never implicit.
- `$listen_ip`, when present, is an IP literal. Hostnames are never
  resolved for the server's bind address.
- `$target_host` is a hostname (e.g. `localhost`) or an IP literal. It is
  resolved only when the client dials the local service for a forwarded
  connection, not when the rule is written or exchanged.
- `/$protocol` is case-insensitive and is `tcp` or `udp`. Anything else
  (`sctp`, empty, …) is invalid.
- Whitespace anywhere in the host or address parts is invalid.
- The canonical form of a rule is bracket-grouped with all defaults
  made explicit: `[$listen_ip:$listen_port]:[$target_host:$target_port]/$protocol`
  (IPv6 bracketed, hence nested). Rules are shown to users in this
  form.

Invalid examples:

```text
8080                        # too few parts
0:80                        # zero port
99999:80                    # port out of range
8080:127.0.0.1:80/sctp      # unsupported protocol
8080::80                    # empty part
localhost:8080:127.0.0.1:80 # listen side must be an IP literal
[localhost:8080]:[127.0.0.1:80] # listen side must be an IP literal
[8080]:[80]:[90]            # too many bracketed groups
```

## How this differs from Docker

Deliberate deviations, mostly consequences of being a reverse tunnel:

- **No implicit/random listen port.** Docker treats `-p 80` as "pick a
  random free host port", which works because the user then reads it back
  with `docker ps`. For wormhole, external clients need to know the
  published port in advance, so `$listen_port` must always be explicit.
- **No port ranges** (`8000-8002:9000-9002`, …). There is no
  equivalent of Docker's `-P`/publish-all either; every listener is an
  explicit client request.
- **Reversed initiation.** Docker binds the published port itself. Here
  the *client* (which may sit behind NAT) initiates the QUIC connection
  and *asks* the server to bind the published ports.
- **Explicit target host.** Docker's container side has no hostname
  because the container is the namespace boundary. A wormhole client's
  "local service" can be any host the client can reach, hence
  `$target_host` — defaulting to `127.0.0.1` for the common case.

## Open questions

- **Default listen IP:** IPv4 `0.0.0.0`. Whether omitting the
  listen IP should also/instead bind IPv6, and how that interacts with a
  bracketed IPv6 target, is undecided.
- **Unix sockets** as targets (and possibly as listeners).
- **Port ranges** and any `-P`-like convenience for local services.
