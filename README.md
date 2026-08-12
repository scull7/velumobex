# velumobex

Clean-slate identity provider aimed at Keycloak-level feature parity over time.

**Rust** owns every security and performance path. Optional UI/edge add-on is **Elm** (browser) + **Melange** (edge, ports). Wire protocols stay standards-based (OIDC first). Learning project with production-minded security on the critical path.

**velum obex** — the veil and the bolt. Identity behind a hard door.

## What it is

A **headless IdP**: one modular Rust binary. Admin REST is the control plane; CLI and future MCP are clients of that API. Browser UI is optional and never required to run the product.

Not a drop-in Keycloak clone. Clean-slate APIs and data model. Targeted compatibility shims later where migration pain is real.

| Horizon | Goal |
| --- | --- |
| Near-term (Slice 1) | Dogfoodable OIDC Authorization Code + PKCE on SQLite |
| Mid-term | Identity depth, federation, optional Elm/Melange UI |
| Long-term | Feature parity with Keycloak-class IdP surfaces |

## Locked architecture

### System shape

```
                    ┌─────────────────────────────────────┐
  optional edge     │  Elm UI  ←ports→  Melange worker     │  Wave 4+
  (never holds keys)│         HTTP Admin / Account APIs     │
                    └──────────────────┬──────────────────┘
                                       │
                    ┌──────────────────▼──────────────────┐
                    │     velumobex (Rust binary)           │
                    │  composition root · router · bootstrap│
                    │  ┌────────────┐  ┌─────────────────┐ │
                    │  │ admin HTTP │  │ protocol (OIDC) │ │
                    │  └─────┬──────┘  └────────┬────────┘ │
                    │        │   use-cases in bin only      │
                    │  ┌─────▼──────────────────▼────────┐ │
                    │  │ domain · crypto · store · obs    │ │
                    │  └─────────────────────────────────┘ │
                    └──────────────────────────────────────┘
```

| Layer | Responsibility |
| --- | --- |
| **Binary (`velumobex`)** | Composition root only: wire deps, HTTP router, bootstrap orchestration. **Use-cases live here**, not in domain. |
| **domain** | Types, invariants, event **kinds/payloads**, `Clock`, prefixed IDs. No I/O, no SQL, no workspace deps. |
| **store** | Persistence **port** + SQLite (Redis later). **Unit of work**: state + domain events commit together. Depends on domain only. |
| **crypto** | Pure crypto (Argon2id, Ed25519 JWT/JWKS helpers). **No store dep.** |
| **admin** | Admin HTTP adapter. Domain (+ obs later). Does **not** depend on store; bin injects ports. |
| **protocol** | OIDC HTTP adapter (realm-scoped). Same rules as admin. |
| **observability** | tracing, correlation ids, in-process metrics counters. No workspace deps. |

**Forbidden edges:** `domain`/`crypto`/`observability` → other workspace crates · `store` → admin\|protocol\|crypto · `admin` ↔ `protocol` · any lib → bin.

### Isolation, federation, management

| Concept | Decision |
| --- | --- |
| **Realm** | Hard isolation boundary: users, clients, keys, sessions, artifacts |
| **Federation** | Optional **links** between realms / external IdPs — not the isolation model |
| **`ops` realm** | Distinguished management plane for platform admins (not named `master`) |
| **User id** | Prefixed nanoID `void_…` (intentional product language). Token `sub` = `void_` id |
| **HA** | Out of project scope; operator owns database deploy |

### Identity, tokens, crypto

| Topic | Decision |
| --- | --- |
| Access / ID tokens | JWT, signed with **per-realm** keys |
| Signing algorithm (Slice 1) | **Ed25519 (EdDSA)** — no alg negotiation |
| Refresh tokens | **Opaque**, hashed at rest, server-side revoke; reuse rejected |
| Private keys at rest | **Filesystem path** in store + public JWK in DB; bytes never in SQLite |
| Password hashing | **Argon2id** |
| Claims (v1) | Standard OIDC + small declarative mappers; **no** script engine |
| Public clients only (Slice 1) | Auth code + **PKCE S256 required** (missing/`plain` rejected) |
| OIDC surface | **Realm-scoped** path, `iss`, JWKS, cookies, and lookups |

### Persistence and events

| Topic | Decision |
| --- | --- |
| Durable backends | Customer chooses **SQLite** (SQL) or **Redis** (NoSQL document-style) |
| Slice 1 default | **SQLite** via `rusqlite`; Redis is Wave 2 / stretch (**T-15**), not a dogfood gate |
| Cache | **kevy** preferred; Redis optional |
| Write model | `Store::with_uow` — multi-entity writes + `append_event` in one TX |
| Dirty without events | Commit fails (`EventsRequired`) |
| Event types | Live in **domain**; append lives in **store** (no separate events crate) |
| Audit | First consumer of the append-only domain event log |
| Event catalog (Slice 1) | `bootstrap`, `realm_created`, `user_created`, `client_created`, `login_succeeded`, `login_failed`, `code_issued`, `token_issued`, `token_refreshed`, `refresh_revoked`, `logout` |
| Payloads | IDs and non-secret metadata only — never passwords, bearers, raw codes, private keys |

### IDs

Prefixed nanoIDs, fixed alphabet and body length (see `velumobex-domain`):

| Prefix | Entity |
| --- | --- |
| `realm_` | Realm |
| `void_` | User / subject (`sub`) |
| `client_` | OAuth client |
| `sess_` | Session |
| `evt_` | Domain event |
| `key_` | Signing key metadata |

`role_` / `group_` deferred until those features ship. IDs are forever — do not invent a second scheme.

### Admin, agents, bootstrap

| Topic | Decision |
| --- | --- |
| Control plane | **Admin REST** + OpenAPI; stable JSON errors |
| CLI | Thin **HTTP client** of Admin API (`--json`); no direct store access |
| Slice 1 admin surface | **Create + get** realm, user (initial password), public client — not full CRUD |
| Slice 1 admin auth | **Bootstrap admin bearer only** (one secret, printed once, hashed at rest) |
| Agents | Same authz as humans; MCP later wraps Admin API — no side door |
| Empty store | Bootstraps **`ops`** once; second start refuses re-bootstrap |

### Observability and TLS

| Topic | Decision |
| --- | --- |
| Logs | Structured (`tracing`); request/correlation id |
| Metrics (Slice 1) | In-process counters: `auth_success`, `auth_fail`, `token_issue`, `store_error` |
| OTLP | Optional traces; no-op when unset; tests never need a collector |
| Domain events vs logs | Separate — logs are not the audit trail |
| TLS | External termination in prod; HTTP localhost dev first-class; origin-aware via `public_base_url` |

### Optional UI / edge (Wave 4+)

| Layer | Tech | Owns |
| --- | --- | --- |
| Browser UI | [Elm](https://elm-lang.org) | Admin / account UI |
| Edge / ports | [Melange](https://melange.re/v7.0.1/) | Workers, glue, Elm ports |
| Critical path | Rust | Tokens, crypto, sessions, store, OIDC/Admin |

See [docs/adr/0001-ui-stack-elm-melange.md](./docs/adr/0001-ui-stack-elm-melange.md).

Rules that do not move:

- UI is an **add-on**; IdP runs fully headless.
- Edge **never** mints tokens or holds realm signing keys.
- Elm/Melange call versioned Rust HTTP APIs only.
- Slice 1 login may stay minimal HTML from Rust.

## Slice 1

### Dogfood definition

**Done = T-14 green on SQLite:**

bootstrap → admin bearer → create realm (with signing key) → create user → create public client → realm-scoped auth code + PKCE S256 → tokens → userinfo → refresh → logout

Plus negative matrix (bad password, PKCE/redirect failures, code replay, revoke, cross-realm admin deny).

### In scope

- OIDC: discovery, JWKS, authorize, token, refresh, logout, userinfo (realm-scoped)
- Admin API/CLI create+get: realm, user, public client
- Password login (minimal Rust HTML + resume to authorize)
- Domain events + thin observability
- SQLite durable store

### Out of Slice 1

Redis as a gate · confidential clients · roles/groups · MFA · federation/SAML/LDAP · Elm/Melange UI · full admin CRUD · MCP · HA · external OIDC certification suite

### Expansion waves

1. **Slice 1** — dogfoodable OIDC core (above)  
2. **Wave 2** — groups, roles, password policy, brute-force, email flows, refresh rotation, key rotation, Redis durable backend  
3. **Wave 3** — external OIDC broker + realm-to-realm federation  
4. **Wave 4** — Elm + Melange UI add-on + MCP  

Later: SAML, LDAP user federation, fine-grained authz, theme marketplace.

## Repository layout

```
.
├── .pinto/                      # Scrum board (source of truth for work)
├── crates/
│   ├── velumobex/               # bin: composition, router, bootstrap
│   ├── velumobex-domain/        # types, IDs, event kinds, Clock
│   ├── velumobex-store/         # UoW port + SQLite (Redis later)
│   ├── velumobex-crypto/        # pure crypto (Argon2id, Ed25519 JWT/JWKS)
│   ├── velumobex-admin/         # Admin HTTP adapter
│   ├── velumobex-protocol/      # OIDC HTTP adapter (realm-scoped)
│   └── velumobex-observability/ # tracing + counters
├── web/                         # Wave 4+ (not scaffolded yet)
│   ├── elm/
│   └── melange/
├── openapi/                     # Admin API specs (as Admin ships)
├── docs/
│   └── adr/                     # Architecture decision records
├── LICENSE
└── README.md
```

### Project management

Work is tracked with **[pinto](https://github.com/moriturus/pinto)** under `.pinto/`.

```bash
cargo install pinto-cli   # if needed
pinto board
pinto show T-7
```

Planning consensus uses **AVRIL** (Architect → PO → QA → CTO). Execution uses a code GAN (Dev implements; PO/Arch/QA approve DoD). Scope changes return to planning — execution does not silently re-bless product intent.

## Status

| Area | State |
| --- | --- |
| Workspace + `/healthz` | **Done** (T-2) |
| Domain IDs + entities | **Done** (T-3) |
| Observability foundation | **Done** (T-6) |
| SQLite store UoW + events | **Done** (T-4) |
| Config + bootstrap | **Done** (T-7) |
| Crypto | **Done** (T-8) |
| Admin API + CLI | **Done** (T-9 / T-10) |
| Sessions / login / OIDC | **Done** (T-11…T-13) |
| Slice 1 dogfood IT | **Done** (T-14) |
| Post-slice design grill | T-16 (after T-14) |
| Elm + Melange UI | T-17 (Wave 4) |

Authoritative board: `pinto board`.

## Prerequisites

- Rust stable (`rust-toolchain.toml`)
- SQLite (bundled via `rusqlite` for local dev)
- Optional later: Redis, [kevy](https://github.com/goliajp/kevy), Elm, Melange
- `pinto` for backlog work

## Get running

```bash
git clone <repo-url> velumobex && cd velumobex

cargo build --workspace

# CI / local verification (canonical)
cargo test --workspace

# start the IdP (defaults: http://127.0.0.1:8080, ./data/velumobex.db)
cargo run -p velumobex -- serve
# first start prints once: BOOTSTRAP_BEARER=<secret>  — save it; it is not shown again

curl -s http://127.0.0.1:8080/healthz   # → ok
```

Binary is both server and Admin CLI client:

```bash
export VELUMOBEX_ADMIN_BEARER='<paste BOOTSTRAP_BEARER>'
# optional: cargo run -p velumobex -- admin login --bearer "$VELUMOBEX_ADMIN_BEARER"

cargo run -p velumobex -- admin whoami --json
cargo run -p velumobex -- admin realm create --name app --json
# → {"id":"realm_…","name":"app"}
```

### Config

Optional TOML (`--config path` or `VELUMOBEX_CONFIG`):

```toml
public_base_url = "http://127.0.0.1:8080"
data_dir = "./data"

[store]
backend = "sqlite"
sqlite_path = "./data/velumobex.db"

[log]
level = "info"
```

Env overrides: `VELUMOBEX_PUBLIC_BASE_URL`, `VELUMOBEX_DATA_DIR`, `VELUMOBEX_SQLITE_PATH`, `VELUMOBEX_LOG_LEVEL`, `VELUMOBEX_BASE_URL` (CLI), `VELUMOBEX_ADMIN_BEARER`. Empty store bootstraps **`ops`** once and prints one-time admin bearer material to stdout.

### OIDC discovery (realm-scoped)

Every OIDC surface is under `/{realm_id}/…`. Issuer is `{public_base_url}/{realm_id}`.

```bash
REALM_ID=realm_…   # from admin realm create

curl -s "http://127.0.0.1:8080/${REALM_ID}/.well-known/openid-configuration" | jq .
curl -s "http://127.0.0.1:8080/${REALM_ID}/jwks.json" | jq .
```

### Smoke (admin + discovery)

```bash
# after serve + BOOTSTRAP_BEARER
export VELUMOBEX_ADMIN_BEARER='…'

cargo run -p velumobex -- admin whoami --json
cargo run -p velumobex -- admin realm create --name app --json
REALM_ID=$(cargo run -p velumobex -- admin realm list --json | jq -r '.[] | select(.name=="app") | .id')

cargo run -p velumobex -- admin user create --realm "$REALM_ID" --username alice --password 's3cret-password' --json
cargo run -p velumobex -- admin client create --realm "$REALM_ID" --redirect-uri 'https://app.example/cb' --json

curl -s "http://127.0.0.1:8080/${REALM_ID}/.well-known/openid-configuration" | jq .issuer,.authorization_endpoint,.token_endpoint
# login UI: GET http://127.0.0.1:8080/${REALM_ID}/login
```

Automated exit gate: `crates/velumobex/tests/slice1_dogfood.rs` (`cargo test -p velumobex --test slice1_dogfood`).

## Rules for contributors and agents

1. **Security path stays in Rust.** No token minting, password checks, or key material in Elm, Melange, or edge workers.  
2. **Use-cases live in the bin.** HTTP adapters stay thin; domain stays pure.  
3. **Store goes through the UoW port.** Domain never imports SQL/Redis. Dirty writes require domain events.  
4. **Admin API is the control plane.** CLI and MCP call it. Same authz for agents and humans.  
5. **IDs are forever.** Prefixed nanoIDs only; `void_` is the user.  
6. **`ops` is sacred.** Platform admin lives there; normal realms do not escalate into it.  
7. **OIDC policy (Slice 1):** public clients, PKCE S256 required, realm-scoped everything, Ed25519 JWTs.  
8. **No claim scripting in v1.** Declarative mappers only.  
9. **Production-minded on auth.** Argon2id, no custom crypto, no secrets in logs/events/git.  
10. **Backlog in pinto.** Don’t invent a parallel todo system.  
11. **Decisions in ADRs** under `docs/adr/`.  
12. **UI stack:** Elm + Melange only for the optional add-on — never a second identity source of truth.

## Docs map

| Path | Purpose |
| --- | --- |
| [docs/adr/](./docs/adr/) | Architecture decisions |
| `openapi/` | Admin API contract (as it ships) |
| `.pinto/` | What to build next |
| [docs/pinto-github-issues.md](./docs/pinto-github-issues.md) | Pinto ↔ GitHub issue map |
| this README | Orientation and runbook |

## License

MIT. See [LICENSE](./LICENSE).
