# ADR 0001: UI/edge stack is Elm + Melange (not MoonBit)

## Status

Accepted — 2026-07-22

## Context

The optional admin/login UI and edge add-on was originally sketched as MoonBit. We want a stronger pure front-end story and a clear place for interop (ports) and edge server glue without putting non-critical code in the Rust security path.

## Decision

Replace MoonBit with:

1. **[Elm](https://elm-lang.org)** — browser UI (admin console, account/login components).
2. **[Melange](https://melange.re/v7.0.1/)** — edge/backend components for the add-on and places Elm is insufficient (especially **ports** and Worker-style glue).

Rust remains the sole owner of tokens, crypto, sessions, store, and OIDC/Admin APIs. The UI add-on stays optional and headless-first.

## Consequences

- Repo layout uses `web/elm/` and `web/melange/` (Wave 4+), not `moonbit/`.
- Slice 1 is unchanged: minimal Rust-served login HTML is enough until Wave 4.
- Contributors must not put key material or password verification in Elm/Melange.
- Toolchain docs and Wave 4 PBIs should name Elm + Melange explicitly.

## Alternatives considered

- **MoonBit only** — dropped by product direction.
- **Elm only** — insufficient for edge workers and ports without a JS/OCaml interop layer; Melange covers that.
- **React/TS SPA** — rejected earlier; we want Elm’s purity for UI.
