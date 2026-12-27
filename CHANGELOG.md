# Changelog

## 1.0.1

- `MfaOptions.SubjectClaim` is split in two:
  - `SessionSubjectClaim` (default `ClaimTypes.NameIdentifier`): the claim `MfaSessionPrincipal.Build` writes the user id to.
  - `CallerSubjectClaim` (default `sub`): the claim `MfaAdminReset` reads the caller's user id from.
- `SubjectClaim` is removed; an app that set `Mfa:SubjectClaim` sets both new keys instead.
- An app whose reset callers carry the cookie-session principal sets `Mfa:CallerSubjectClaim` to the session claim.
- The admin reset still fails closed: a missing or non-Guid caller id is Forbidden.

## 1.0.0

- First release.
