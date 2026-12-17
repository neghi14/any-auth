# Migration: intentional breaking and security changes

This release changes several security-sensitive behaviors on purpose. Read this
before upgrading, especially if you use OAuth, OTP, TOTP, or a custom store.
Basic password + standard-session usage remains compatible, as described at the
end.

## OAuth: states invalidated, no automatic account linking

- State is now **server-side**. `StartOAuth` stores a hash of an opaque random
  state together with the provider, redirect URI, purpose, identity binding, and
  (for PKCE) a sealed verifier. Configuring a provider now **requires**
  `WithOAuthStateKey` (at least 32 bytes) and a store implementing
  `auth.OAuthStateStore`; `auth.New` fails otherwise. Any in-flight state created
  by an older version is not in this format and will be rejected — let in-flight
  flows finish or expire before upgrading.
- **Automatic email linking is removed.** A provider login whose identifier
  already belongs to a different identity no longer attaches the provider to
  that account; `CompleteOAuth` returns the new `ErrAccountLinkingRequired`.
  Authenticate the user normally and use the explicit flow instead:
  `StartOAuthLink` / `CompleteOAuthLink` (or their `...ForAudience` forms).
- New errors to handle: `ErrAccountLinkingRequired`, `ErrOAuthAccountLinked`
  (that provider subject already belongs to another identity), and
  `ErrInvalidLinkState` (a link state used with the wrong bearer, provider,
  redirect, or purpose). A reused/expired/mismatched login state returns
  `ErrOAuthState`.
- The default linking policy (`DefaultOAuthLinkingPolicy`) allows signup only
  from provider-verified identifiers and allows explicit linking; tune it with
  `WithOAuthLinkingPolicy`. Signup still needs `auth.Transactor` to commit the
  identity and its link atomically. See [oauth.md](oauth.md).

## OTP: unkeyed hashes invalidated, `WithHashKey` required

- `otp.New` now **requires** `otp.WithHashKey(id, secret)` with a secret of at
  least 32 bytes. It fails at construction without one.
- Stored hashes changed to `v1.<keyID>.<base64-mac>`, an HMAC bound to the
  identifier, purpose, and expiry. Legacy unkeyed hashes cannot be verified —
  treat all outstanding OTP challenges as invalid and reissue them after
  upgrading.
- Keys have IDs and are selected by the ID stored with each hash. During
  rotation, register the outgoing key with `otp.WithPreviousHashKeys` (verification
  only) and keep it until every code issued under it has expired or been used.

## TOTP: re-enrollment for legacy records, key IDs and rotation

- Secrets are stored as versioned (`v2`) AES-GCM blobs carrying a key ID and
  bound to the identity and method. Use `totp.WithKey` (32 bytes, ID `default`)
  or `totp.WithKeyRing(activeID, keys...)`.
- Legacy records that stored only `last_code` cannot be mapped to a time step;
  verification fails closed with `totp.ErrReenrollRequired`. Re-enroll those
  users. A stored `totp_period` that differs from the configured period also
  requires re-enrollment.
- TOTP is replay-protected: the core requires `auth.AtomicCredentialStore`, and
  `auth.New` fails with `ErrUnsupportedCapability` without it. A store without
  atomic compare-and-swap can no longer serve TOTP.
- Retired keys stay in `WithKeyRing` for reading; the active key is used for new
  and transparently re-sealed secrets. See [verification.md](verification.md).

## Store capability checklist for custom stores

The base `auth.Store` still covers identity, credential, verification, and
session CRUD, and basic password + session code needs no optional capabilities.
Each feature below now requires its own interface, checked by `auth.New`:

| If you use... | Your store must implement |
| --- | --- |
| Magic-link / OTP verification (`WithVerification`) | `VerificationManager` + `Transactor` |
| OAuth (`WithOAuth`) | `OAuthStateStore` (and `Transactor` for signup) |
| Password registration or OAuth signup | `Transactor` |
| TOTP (or any replay-protected credential) | `AtomicCredentialStore` |
| Audience enforcement, idle timeout, renewal, rotation, listing, revoke-by-ID, expired cleanup | `ManagedSessionStore` |
| Refresh-token sessions (`WithRefreshTokens`) | `RefreshSessionStore` |

`memstore.New()` implements all of them, so the examples are unaffected.
Validate your own store with `storetest.Run` plus compile-time interface
assertions; see [storage.md](storage.md).

## Rate limiting

Per-operation budgets are a new capability: they require `WithPolicyLimiter`
with an `auth.PolicyLimiter` implementation, plus `WithRateLimit` for each
operation you want to enforce. A policy limiter does **not** fall back to the
legacy `auth.Limiter`, and operations without an explicit budget are not limited
by it. `limiter/memory` is process-local; use a shared, atomic `PolicyLimiter`
(across processes) if limits must hold in a multi-instance deployment. See
[rate-limiting.md](rate-limiting.md).

## Key rotation operational guidance

- **OTP / TOTP:** add the new key as primary/active and keep the previous keys
  registered until all records issued under them have been verified, re-sealed,
  or expired. Removing a key early makes outstanding records unverifiable.
- **OAuth state key:** the `WithOAuthStateKey` value seals PKCE verifiers.
  Rotating it invalidates all in-flight states (they live about 10 minutes),
  because stored verifiers can no longer be opened. Drain in-flight flows or
  accept that those callbacks will fail with `ErrOAuthState` before rotating.
- The random token values themselves are never downgraded or reinterpreted:
  session and refresh tokens remain opaque and hashes are domain-separated, so
  a refresh token can never be used as a session bearer.
