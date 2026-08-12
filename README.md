# velumobex

A clean-slate IdP aimed at Keycloak-level feature parity. Rust owns the security and performance path. Optional UI/edge add-on uses **Elm** (front-end) and **Melange** (edge/backend glue, ports). Standards first (OIDC and friends). Learning project with production-minded security on the critical path.

**velum obex** — the veil and the bolt. Identity behind a hard door.

## What it is

Headless identity provider. One modular Rust binary. Optional admin/login UI at the edge (Cloudflare Worker-style), not required to run the IdP.

Long-term goal: full feature parity with Keycloak. Near-term goal: a dogfoodable OIDC core you can trust.

Not a drop-in Keycloak clone. Clean-slate APIs and data model. Targeted compatibility shims later where migration pain is real. Wire protocols stay standard.

## Locked design (read this before coding)

| Decision | Choice |
| --- | --- |
| Compatibility | Feature parity over time; clean-slate core; shims later |
| Isolation | **Realm** = hard boundary (users, clients, keys, sessions) |
| Federation | Links between realms / external IdPs (not the isolation model) |
| Runtime | One modular Rust binary; crisp internal crates |
| UI / edge add-on | Optional; **Elm** UI + **Melange** edge/ports; headless-first |
| Sessions / tokens | Rust owns cookies, `/authorize`, `/token`, signing keys |
| Durable store | Customer picks **SQLite** (SQL) or **Redis** (NoSQL) |
| Cache | **kevy** preferred; Redis optional |
| HA | Out of scope for us; operator owns DB deploy |
| AuthZ (early) | Realm roles + client roles + groups; fine-grained later |
| Tokens | JWT access + ID tokens; opaque refresh (server-side, revocable) |
| Keys | Per-realm asymmetric signing; JWKS |
| IDs | Prefixed nanoIDs — `void_` (user), `realm_`, `client_`, `sess_`, `evt_`, `key_` (role_/group_ later) |
| Admin | Admin REST is source of truth; CLI is an HTTP client |
| Bootstrap | One-time bootstrap when store is empty; no lasting backdoor |
| Agents | OpenAPI + JSON errors, scriptable CLI, MCP later — same authz as humans |
| Events | Append-only domain event log from day one; audit is first consumer |
| Claims | Standard OIDC + small declarative mappers; no script engine in v1 |
| TLS | External termination in prod; HTTP localhost dev is first-class |
| Management plane | Distinguished **`ops`** realm for platform admins |
| Observability | Structured logs + OpenTelemetry traces + core metrics from day one |
| Quality bar | Missing features OK; auth bugs are not |

### Front-end / edge stack (Wave 4+)

| Layer | Tech | Owns |
| --- | --- | --- |
| Browser UI | [Elm](https://elm-lang.org) | Admin console and account/login UI components |
| Edge / non-critical server | [Melange](https://melange.re/v7.0.1/) | Edge workers, HTTP glue, **Elm ports** and anything Elm cannot do alone |
| IdP critical path | **Rust** | Tokens, crypto, sessions, store, OIDC/Admin APIs |

Rules that do not change:

- UI is an **optional add-on**; Rust IdP is fully usable headless.
- Edge never mints tokens and never holds realm signing keys.
- Elm/Melange talk to Rust over the versioned Admin/Account HTTP APIs.
- Slice 1 login may stay minimal HTML from Rust until Wave 4.

### First vertical slice

OIDC Authorization Code + PKCE, one realm, one public client:

- Admin API/CLI: realm, user, client
- Password login (minimal HTML from Rust is fine)
- Access + refresh + ID tokens
- Discovery + JWKS + refresh + logout
- SQLite first; Redis durable backend second
- Domain events for login, token, admin mutations, bootstrap

### Expansion waves

1. **Slice 1** — OIDC core above  
2. **Wave 2** — groups, roles, password policy, brute-force, email verify/reset, refresh rotation, key rotation  
3. **Wave 3** — external OIDC broker + realm-to-realm federation  
4. **Wave 4** — Elm + Melange edge UI add-on + MCP  

Later: SAML, LDAP user federation, fine-grained authz, theme marketplace.

## Repository layout

```
.
├── .pinto/                 # Scrum backlog (PBIs, sprints) — source of truth for work
├── crates/                 # Rust workspace
│   ├── velumobex/              # binary: composition, router, bootstrap
│   ├── velumobex-domain/       # types, invariants, event kinds
│   ├── velumobex-store/        # UoW port + sqlite (redis later)
│   ├── velumobex-crypto/       # pure crypto (no store)
│   ├── velumobex-admin/        # Admin HTTP adapter
│   ├── velumobex-protocol/     # OIDC HTTP adapter (realm-scoped)
│   └── velumobex-observability/
├── web/                    # optional UI + edge (Wave 4+)
│   ├── elm/                # Elm front-end (admin / account UI)
│   └── melange/            # Melange edge, ports, non-critical server glue
├── openapi/                # Admin API specs (agents and humans)
├── docs/                   # ADRs, glossary, threat notes
├── LICENSE
└── README.md
```

Rust owns tokens, crypto, sessions, persistence, admin API, protocol endpoints.  
Elm owns optional pure UI. Melange owns edge runtime and interop (ports) that Elm cannot cover.  
Neither mints tokens or holds realm signing keys.

### Project management

Work lives in **[pinto](https://github.com/moriturus/pinto)** under `.pinto/`. Plain Markdown PBIs, git-native board, agent-safe `pinto automate` plans.

```bash
cargo install pinto-cli
pinto init          # once
pinto board
pinto next
```

## Status

Slice 1 foundation is in progress on the backlog branch: workspace, domain IDs, observability, SQLite store UoW. OIDC/admin/bootstrap still ahead. See `.pinto/` for the board.

## Prerequisites

- Rust stable (edition and MSRV pinned in `rust-toolchain.toml`)
- SQLite (default durable backend for local dev)
- Optional: Redis (durable NoSQL backend), [kevy](https://github.com/goliajp/kevy) (cache)
- Optional later (Wave 4): [Elm](https://elm-lang.org) + [Melange](https://melange.re/v7.0.1/) toolchains for `web/`
- `pinto` for backlog work

## Get running

```bash
git clone <repo-url> velumobex && cd velumobex

cargo build --workspace
cargo test --workspace

# liveness only today
cargo run -p velumobex
# GET http://127.0.0.1:8080/healthz → ok
```

### Minimal config shape (planned)

```toml
public_base_url = "http://localhost:8080"

[store]
backend = "sqlite"          # or "redis"
sqlite_path = "./data/velumobex.db"
# redis_url = "redis://127.0.0.1:6379"

[cache]
backend = "kevy"            # or "redis" or "none"

[log]
level = "info"
```

Env overrides use the `VELUMOBEX_` prefix (12-factor). On empty store, the process bootstraps once into the **`ops`** realm and prints one-time admin material — then refuses to bootstrap again.

### Smoke the IdP (planned)

```bash
# discovery (realm-scoped once T-13 lands)
curl -s http://localhost:8080/.well-known/openid-configuration | jq .

# admin via CLI (HTTP client of Admin API)
velumobex admin whoami --json
```

OpenAPI under `openapi/` is the contract for humans, scripts, and agents. MCP wraps that API later; it does not get a side door.

## Rules for contributors and agents

1. **Security path stays in Rust.** No token minting, password checks, or key material in Elm, Melange, or edge workers.  
2. **Store goes through the trait.** Domain code does not talk SQL or Redis directly.  
3. **Events are not optional.** State changes that matter emit domain events in the same unit of work when the backend allows.  
4. **Admin API is the control plane.** CLI and future MCP call it. Same authz for agents and humans.  
5. **IDs are forever.** Prefixed nanoIDs; don't invent a second identifier scheme.  
6. **`ops` is sacred.** Platform admin lives there. Normal realms don't escalate into it.  
7. **No script engines for claims in v1.** Declarative mappers only.  
8. **Production-minded on auth.** Argon2id, no custom crypto, constant-time where it counts, tests for authz bypasses.  
9. **Backlog in pinto.** Don't invent a parallel todo system in random markdown.  
10. **Docs for decisions.** Non-obvious choices land in `docs/` as short ADRs.  
11. **UI stack:** Elm for UI; Melange for edge/ports; never a second source of truth for identity.

## Docs map

| Path | Purpose |
| --- | --- |
| `docs/` | ADRs, domain glossary, threat notes |
| `openapi/` | Admin API contract |
| `.pinto/` | What to build next |
| this README | Orientation and runbook |

## License

MIT. See [LICENSE](./LICENSE).
