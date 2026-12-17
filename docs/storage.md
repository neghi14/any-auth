# Storage: your own PostgreSQL store

Persistence is the application's responsibility. The core ships only
**interfaces**, a reference in-memory implementation (`store/memstore`), and a
conformance suite (`store/storetest`). **There is no built-in PostgreSQL driver
or adapter** — you write the store. This page describes the shape a relational
store must have; the exact DDL is yours to adapt.

A custom store satisfies `auth.Store` (identity, credential, verification, and
session CRUD). Optional features require additional interfaces; `auth.New`
checks them at startup and returns `ErrUnsupportedCapability` when one is
missing:

| Interface | Needed for |
| --- | --- |
| `auth.Transactor` | `RegisterIdentity`, OAuth signup (atomic identity + credential) |
| `auth.VerificationManager` + `auth.Transactor` | any `WithVerification` (magic link, OTP) |
| `auth.AtomicCredentialStore` | replay-protected credentials (TOTP) |
| `auth.ManagedSessionStore` | audience, idle timeout, renewal, rotation, listing, revoke-by-ID, expired cleanup |
| `auth.RefreshSessionStore` | refresh-token sessions |
| `auth.OAuthStateStore` | OAuth providers |

## Suggested tables and constraints

The column names are illustrative; the fields and uniqueness rules are what
matter. Every struct maps to one table, and the indexes below are what the
lookup methods use.

```sql
CREATE TABLE identities (
  id          TEXT PRIMARY KEY,
  kind        TEXT NOT NULL,          -- "email" or "phone"
  identifier  TEXT NOT NULL,          -- normalized by the core
  verified    BOOLEAN NOT NULL DEFAULT FALSE,
  status      TEXT NOT NULL,          -- "active" | "suspended"
  created_at  TIMESTAMPTZ NOT NULL
);
CREATE UNIQUE INDEX identities_kind_identifier ON identities (kind, identifier);

CREATE TABLE credentials (
  id          TEXT PRIMARY KEY,
  identity_id TEXT NOT NULL REFERENCES identities(id) ON DELETE CASCADE,
  method      TEXT NOT NULL,          -- password, totp, api_key, oauth:<provider>
  secret      TEXT NOT NULL,          -- password hash, sealed TOTP blob, lookup hash/subject
  metadata    JSONB NOT NULL DEFAULT '{}', -- credential state (e.g. totp_last_step, totp_period)
  confirmed   BOOLEAN NOT NULL,
  created_at  TIMESTAMPTZ NOT NULL,
  version     BIGINT NOT NULL DEFAULT 1
);
CREATE UNIQUE INDEX credentials_identity_method ON credentials (identity_id, method);
CREATE UNIQUE INDEX credentials_method_secret ON credentials (method, secret);

CREATE TABLE verifications (
  id            TEXT PRIMARY KEY,
  challenge_key TEXT NOT NULL,        -- public key; never the internal id
  kind          TEXT NOT NULL,
  identifier    TEXT NOT NULL,
  method        TEXT NOT NULL,
  purpose       TEXT NOT NULL,
  secret_hash   TEXT NOT NULL,        -- OTP MAC / magic-link token hash
  attempts      INT NOT NULL DEFAULT 0,
  used_at       TIMESTAMPTZ,
  created_at    TIMESTAMPTZ NOT NULL,
  expires_at    TIMESTAMPTZ NOT NULL
);
CREATE UNIQUE INDEX verifications_challenge ON verifications (challenge_key);
-- Superseding deletes prior unused rows, so cooldown/frequency history needs
-- its own append-only issuance log keyed by (kind, identifier, method, purpose).
CREATE TABLE verification_issuances (
  kind       TEXT NOT NULL,
  identifier TEXT NOT NULL,
  method     TEXT NOT NULL,
  purpose    TEXT NOT NULL,
  issued_at  TIMESTAMPTZ NOT NULL
);
CREATE INDEX verification_issuances_tuple
  ON verification_issuances (kind, identifier, method, purpose, issued_at);

CREATE TABLE sessions (
  id                  TEXT PRIMARY KEY,
  token_hash          TEXT NOT NULL,  -- sha256 of the bearer; raw token never stored
  identity_id         TEXT NOT NULL REFERENCES identities(id) ON DELETE CASCADE,
  audience            TEXT NOT NULL DEFAULT '',
  amr                 JSONB NOT NULL DEFAULT '[]',
  mode                TEXT NOT NULL DEFAULT 'session', -- "session" | "refresh"
  metadata            JSONB NOT NULL DEFAULT '{}',
  created_at          TIMESTAMPTZ NOT NULL,
  expires_at          TIMESTAMPTZ NOT NULL,
  absolute_expires_at TIMESTAMPTZ NOT NULL DEFAULT 'epoch', -- zero time from the core
  idle_expires_at     TIMESTAMPTZ,    -- NULL when no idle timeout
  last_activity_at    TIMESTAMPTZ NOT NULL,
  version             BIGINT NOT NULL DEFAULT 1
);
CREATE UNIQUE INDEX sessions_token_hash ON sessions (token_hash);
CREATE INDEX sessions_identity ON sessions (identity_id);

CREATE TABLE refresh_tokens (
  token_hash  TEXT PRIMARY KEY,      -- domain-separated hash of the refresh token
  session_id  TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
  created_at  TIMESTAMPTZ NOT NULL,
  expires_at  TIMESTAMPTZ NOT NULL,
  consumed_at TIMESTAMPTZ            -- tombstone until the session ends
);
CREATE INDEX refresh_tokens_session ON refresh_tokens (session_id);

CREATE TABLE oauth_states (
  state_hash    TEXT PRIMARY KEY,    -- hash of the opaque state
  provider      TEXT NOT NULL,
  redirect_uri  TEXT NOT NULL,
  purpose       TEXT NOT NULL,       -- "login" | "link"
  identity_id   TEXT NOT NULL DEFAULT '', -- set for link states
  pkce_verifier TEXT NOT NULL DEFAULT '', -- sealed verifier when provider uses PKCE
  created_at    TIMESTAMPTZ NOT NULL,
  expires_at    TIMESTAMPTZ NOT NULL,
  consumed_at   TIMESTAMPTZ            -- one-shot consumption marker
);
```

Notes:

- Store only hashes/sealed blobs. Never persist a raw session bearer, refresh
  token, magic-link token, or TOTP secret. The core computes `HashToken`,
  `HashRefreshToken`, OTP MACs, and TOTP ciphertext before calling the store.
- Zero `time.Time` values (no absolute cap, no idle deadline) need a sentinel;
  use `NULL` or a fixed epoch and convert at the boundary. Match what the core
  passes back.
- `AMR` and `SessionMetadata` map naturally to JSONB; `CredentialRecord.Metadata`
  is a string map.

## Transactions and conditional updates

Correctness relies on comparing-and-swapping rather than read-then-write. Use
short transactions and conditional `UPDATE ... WHERE` clauses; check the number
of affected rows and translate zero rows into the library's sentinel errors.

**Versioned updates** (credentials and sessions): only update when the stored
version matches the one the core read, otherwise `ErrConflict`.

```sql
UPDATE credentials
  SET secret = $1, metadata = $2, version = version + 1
  WHERE id = $3 AND version = $4;   -- 0 rows => auth.ErrConflict
```

`SaveCredential` upserts by ID and bumps the version; it must enforce unique
`(identity_id, method)` and `(method, secret)` and return `ErrConflict` on
violation. Removing a credential must free its secret for reuse.
`CompareAndSwapCredential` must never mutate on a mismatch.

`ManagedSessionStore.UpdateSession` applies only mutable fields (AMR, metadata,
expiry, idle expiry, last activity) and leaves identity, audience, mode,
creation time, absolute cap, and the token hash unchanged. `RotateSessionToken`
must atomically replace the old token hash with the new one: fail with
`ErrSessionNotFound` when the old hash is not current, `ErrConflict` when the
new hash collides, and `ErrSessionExpired` for an ended session.

**Single-winner consumption** (refresh tokens and OAuth states): guard with
`consumed_at IS NULL` (or an equivalent one-shot flag) so exactly one concurrent
caller succeeds.

```sql
-- Refresh exchange: consume old token, insert its replacement, update the session.
BEGIN;
SELECT ... FROM refresh_tokens WHERE token_hash = $old FOR UPDATE;
-- if consumed_at IS NOT NULL -> replay: revoke the whole family, ErrRefreshReplay
-- if expired / session ended -> revoke family, ErrSessionExpired
UPDATE refresh_tokens SET consumed_at = $now
  WHERE token_hash = $old AND consumed_at IS NULL; -- 0 rows => replay
INSERT INTO refresh_tokens (...) VALUES ($new, ...);
UPDATE sessions SET token_hash = $newHash, ... , version = version + 1
  WHERE id = $sessionID;
COMMIT;
```

`GetRefreshSessionByTokenHash` must return **consumed** records too, so the core
can tell replay from an unknown token. On replay (and on `RevokeRefreshToken`,
including via a consumed token), delete the session and **every** refresh token
in its family, tombstones included; the operation is idempotent. Audience
binding is checked before a live token is consumed, so a mismatch must leave the
token usable. Concurrent exchange must produce exactly one winner.

OAuth state consumption follows the same pattern, but must also match every
binding (provider, redirect URI, purpose, identity ID) and reject expired
records. A binding mismatch must **not** consume a live record.

```sql
UPDATE oauth_states SET consumed_at = $now
  WHERE state_hash = $hash AND consumed_at IS NULL
    AND provider = $provider AND redirect_uri = $redirect
    AND purpose = $purpose AND identity_id = $identity
    AND expires_at > $now;            -- 0 rows => auth.ErrOAuthState
```

`Transactor.WithTx` hands the callback a transaction-bound `auth.Store` that
still implements all the optional interfaces, commits on success, rolls back on
any returned error, and rejects nested `WithTx` calls. Do not retry the callback.

`VerificationManager.IssueVerification` must atomically apply cooldown,
per-window limits, and supersession (delete prior *unused* records for the same
tuple, keep used ones). Count cooldown and per-window limits from the issuance
log, not from rows that supersession or consumption may have removed.
`BeginVerificationAttempt` rejects used/expired records and reserves one
attempt. At the limit it must reject further attempts but **retain** the row so
an already-reserved final attempt can still consume it. `ConsumeVerification`
marks an unused, unexpired record used and returns `ErrInvalidToken` on a second
consume. Verification completion runs inside a `Transactor` callback, so the
transaction-bound store must expose `VerificationManager` as well as `Store`.

## Time comes from the core

Every method that makes an expiry decision receives a `now time.Time` argument
(or the core computes the deadline before writing). Use that value, not the
database clock (`NOW()`/`CURRENT_TIMESTAMP`), for comparisons such as
`expires_at > $now` and `consumed_at`. This makes sessions, challenges, and
OAuth states behave consistently and lets tests inject `auth.WithClock`. The DB
clock may be used only for bookkeeping columns that the core never reads back
for decisions.

## Cleanup

Run these periodically (a worker or cron job):

- `ManagedSessionStore.DeleteExpiredSessions(ctx, now)` — removes sessions whose
  absolute or idle lifetime has ended. A refresh-capable session whose short
  access token expired is not yet ended and is intentionally kept.
- `OAuthStateStore.DeleteExpiredOAuthStates(ctx, now)` — removes consumed and
  expired states (states live 10 minutes).
- Verification rows — the store may delete used/expired records at its own
  pace; used records must survive long enough for superseded-record lookups.
  Prune `verification_issuances` rows older than the larger of the configured
  cooldown and frequency window.
- Refresh tombstones are removed when the family is revoked or ends.

## Conformance testing

Run the suite against every store you write. It creates an isolated store per
subtest and automatically exercises optional subtests when the store implements
the corresponding interface.

```go
package mysqlstore_test

import (
	"testing"

	auth "github.com/neghi14/any-auth"
	"github.com/neghi14/any-auth/store/storetest"
)

func TestStore(t *testing.T) {
	storetest.Run(t, func(t *testing.T) auth.Store {
		return newTestStore(t) // fresh, isolated database/schema per subtest
	})
}
```

Add compile-time assertions so you can see which capabilities you actually
implement — without them the optional `storetest` subtests are silently
skipped:

```go
package mysqlstore

import auth "github.com/neghi14/any-auth"

var (
	_ auth.Store                 = (*Store)(nil)
	_ auth.Transactor            = (*Store)(nil)
	_ auth.VerificationManager   = (*Store)(nil)
	_ auth.AtomicCredentialStore = (*Store)(nil)
	_ auth.ManagedSessionStore   = (*Store)(nil)
	_ auth.RefreshSessionStore   = (*Store)(nil)
	_ auth.OAuthStateStore       = (*Store)(nil)
)
```

`storetest.Run` checks the important edge cases: unique constraints, version
conflicts, rotation with a stale hash, replay revoking a refresh family,
exactly-one-winner concurrency, OAuth binding mismatches not consuming state,
and transaction rollback. Treat a failing subtest as a store bug, not a test bug.
