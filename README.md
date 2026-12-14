# any-auth

A Go authentication library built on one separation: **auth identifies, profiles authorize.**

`any-auth` handles credentials, identity lifecycle, and sessions. It deliberately knows nothing about customer, merchant, or admin account types, roles, permissions, or application data. Those belong to the profiles your application owns.

## What it does

- Creates and manages identities with a stable internal ID and a configured email or phone identifier.
- Verifies credentials: passwords, TOTP, and API keys (API keys authenticate by key alone).
- Verifies short-lived challenges: email magic links, email or SMS one-time codes, and password resets.
- Supports OAuth as a separate federated login interface.
- Issues opaque, server-side sessions and resolves them back to an identity.
- Records how an identity authenticated so routes can require stronger proof.
- Revokes one session or every session for an identity.
- Works with an application-supplied storage implementation; an in-memory store and a conformance suite are included for tests and development.
- Stays HTTP- and framework-agnostic: your application keeps its routing, cookies, and responses.

## Why identity and profiles are separate

Authentication answers "who is this?" Authorization answers "what may they do?"

- The auth layer owns credentials, sessions, identifier verification, and assurance.
- Your application owns profiles: customer, merchant, admin, staff, and so on.
- A profile references an identity and never stores credentials.
- One identity can hold more than one profile.
- An authenticated identity with no matching profile gets no access.

This keeps authentication reusable while each domain defines its own rules.

## Assurance, not roles

Every session records the methods used to authenticate: password, TOTP, API key, magic link, OTP, or OAuth provider. Sensitive routes can require a combination, such as password plus TOTP. Roles and permissions stay with profiles.

## Security properties

- Session tokens, link/reset tokens, and API keys are high-entropy; only their hashes are stored. OTP codes are short-lived hashes with attempt limits.
- Passwords are hashed with Argon2id and validated against a configurable policy.
- Magic links, reset tokens, and OTPs are single-use and time-limited.
- TOTP secrets are encrypted at rest, and replayed codes are rejected.
- Suspended identities lose access immediately.
- Password resets revoke existing sessions.
- Authentication failures do not reveal whether an email is registered.
- Rate limiting is supplied by the application.

## Scope

`any-auth` provides identities, credentials, challenges, sessions, assurance levels, and one in-memory store for tests and development. Production storage is implemented by the application.

It does not provide profiles, roles, permissions, invite or approval workflows, concrete OAuth provider implementations, database adapters, HTTP handlers, cookie handling, CSRF protection, or a bundled rate limiter.

## License

MIT
