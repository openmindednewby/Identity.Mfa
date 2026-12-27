using System.Security.Claims;

namespace Identity.Mfa;

/// <summary>One audited second-factor change; a null caller means the target acted on its own account.</summary>
public sealed record MfaAuditEntry(string Action, IMfaUser Target, ClaimsPrincipal? Caller, DateTimeOffset At);
