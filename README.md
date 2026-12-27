# Identity.Mfa

Second-factor (TOTP) sign-in building blocks for an identity service: password step with attempt limits, pending code and setup steps, TOTP check with replay guard, recovery codes, a session gate, admin reset, and the `Mfa:Enabled` switch health check.

The app registers `services.AddIdentityMfa(configuration)`, Data Protection, and its own implementations of `IMfaUserStore`, `IMfaUserDirectory`, `IMfaAudit`, `ISessionRevoker`, `IMfaRolePolicy`, `IMfaPendingStepStore` and `IMfaAttemptFailureStore`; its user and recovery-code rows implement `IMfaUser` and `IMfaRecoveryCode`. `MfaOptions` (section `Mfa`) holds `Enabled`, `Issuer` and the claim names.
