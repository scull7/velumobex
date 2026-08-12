# Slice 1 design stress-test (T-16)

Date: 2026-08-12  
Basis: running dogfood IT (`slice1_dogfood`) + foundation crates after T-2…T-14.

## Keep

- Realm as hard isolation; realm-scoped OIDC paths and `iss`
- Store UoW with mandatory domain events; typed event catalog
- Pure `velumobex-crypto` (no store); Ed25519 JWT; opaque hashed refresh
- Prefixed nanoIDs; `void_` as subject; `ops` management realm
- Headless Admin REST + CLI HTTP client; bootstrap bearer only
- Elm + Melange deferred to Wave 4 (UI never on critical path)
- Injectable `Clock` for expiry tests (no sleep)

## Change / tighten next

- Bootstrap seed write before TX can orphan files on failure — bind key write into UoW or cleanup
- Admin list endpoints arrived with CLI need — keep OpenAPI and handlers in lockstep
- Logout best-effort error swallow — log store_error metrics consistently
- Access token as userinfo credential works; document lifetime/clock skew policy in Wave 2
- Config surface is bin-local — fine for Slice 1; extract only if multi-binary appears

## Drop / still out

- Redis durable as Slice 1 gate (remains T-15 / Wave 2)
- Confidential clients, roles/groups, MFA, federation
- Claim scripting engines
- MoonBit (superseded by Elm/Melange ADR)

## Backlog impact

| Item | Action |
| --- | --- |
| T-15 Redis | Keep Wave 2; trait already documented |
| T-17 Elm/Melange | Keep Wave 4 after dogfood |
| Wave 2 | Password policy, brute-force, key rotation, refresh family, email flows |
| New | Optional: orphan seed cleanup; structured admin audit read API |

## Test strategy sign-off

Negative matrix + FakeClock harness adequate for Slice 1 exit. Protocol and dogfood ITs green. Revisit concurrency soak and external OIDC conformance in later waves.

## Process gate

Wave 2 implementation may start after this document is accepted. Slice 1 dogfood (T-14) is green.
