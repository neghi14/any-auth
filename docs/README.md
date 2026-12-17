# any-auth guides

These guides expand on the [README](../README.md) with complete, practical snippets.

**Required vs optional.** The "basic" path — password registration, password
login, and standard opaque sessions — needs no optional configuration. In the
snippets below, **required** means you must configure it for that feature to
work at all; **optional** means it is opt-in and is only available when your
store implements the matching capability interface. `auth.New` validates
capabilities at startup and returns `ErrUnsupportedCapability` when a configured
feature's capability is missing.

| Guide | Covers | Required / optional |
| --- | --- | --- |
| [sessions.md](sessions.md) | standard sessions, audience, renewal/rotation/idle, refresh tokens | standard: required; audience/renewal/rotation/idle/refresh: optional |
| [oauth.md](oauth.md) | provider interface, PKCE, server-side state, explicit account linking | optional (`WithOAuth`, `WithOAuthStateKey`) |
| [verification.md](verification.md) | email/magic-link, OTP, TOTP | optional (`WithVerification` / `WithCredential`) |
| [passwords.md](passwords.md) | password policy, Argon2id params, hash upgrade | required for password auth |
| [rate-limiting.md](rate-limiting.md) | `limiter/memory`, `PolicyLimiter`, distributed requirement | optional |
| [storage.md](storage.md) | designing your own PostgreSQL store, tables, transactions, `storetest` | required (you own the store) |
| [migration.md](migration.md) | intentional breaking/security changes and key rotation | read before upgrading |

The library ships interfaces plus a reference in-memory store
(`store/memstore`) and a conformance suite (`store/storetest`). It does **not**
ship a PostgreSQL driver or adapter: persistence is the application's
responsibility. See [storage.md](storage.md).
