# Agent conventions

This codebase permits partially AI-assisted code. Major changes must be tested
and reviewed by a human before they are considered viable. A human contributor owning
the agent and code is required to be responsible for the code's correctness, security, and maintainability, as with IBM's ancient runbook says: "A computer can never be held accountable. Therefore a computer must never make a management decision."

## Writing

- Keep prose short, plain, direct, and human-friendly. Write complete,
  readable sentences. No filler, no hedging, and no restating what the
  code or syntax already says.
- Do not use em-dashes or other decorative punctuation. Use plain
  punctuation: periods, commas, colons, parentheses, and hyphens where
  needed.
- Docs describe the intended architecture and semantics, in the present
  tense. Do not document the current implementation state: no
  "currently", "not yet implemented", or references to where
  something happens to be implemented.
- Placeholders are `$snake_case` variables, e.g. `$listen_port`,
  `$target_host`, `$listen_ip`, `$protocol`. Concrete values (ports,
  IPs, hostnames, literals) are written as-is.
- Comments explain non-obvious intent, constraints, or tradeoffs only.
  Do not comment code that is obvious from reading it.
- Use ASCII arrows (`->`), not Unicode arrows.
- User-specific notes live in `.agents/private/`. That directory is
  gitignored. Check there first for per-developer context, and keep
  those notes out of docs, comments, and other committed files.

## Domain terms

- **Relay server** = the server side (`wormhole server`). **Client** =
  ingress endpoint serving the actual local service, and it connects
  out to the relay server.
- `--transport-bind` is the single reserved UDP port for the QUIC
  transport. It is not a forwarded port.
- `-p`/`--publish` rules are forwarded ports requested by the client
  and bound by the relay server. See `docs/content/docs/publish.mdx` for the syntax and
  semantics; keep it in sync when they change.


## Code

- Dependencies are declared once in the root `Cargo.toml`
  (`[workspace.dependencies]`); crates opt in with `workspace = true`.
- `wormhole-core` is the library: protocol, parsing, and typed errors
  via `thiserror`, with no CLI concerns. `wormhole` is the CLI binary:
  `clap` parsing, `tracing` setup, and `stable-eyre` at the boundary.
- Tests should be simple and minimal. Prefer a small table-driven test
  for parsers over many bespoke test functions.

## Commits

- Commit messages follow Conventional Commits
  (`type(scope): description`, scope optional).
- Prefer a one-line message. Add a body only when the change needs
  extra explanation that the subject line cannot carry.

## Validation

```sh
cargo fmt --all
cargo test --workspace
```
