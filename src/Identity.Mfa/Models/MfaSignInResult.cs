using System.Security.Claims;

namespace Identity.Mfa;

public sealed record MfaSignInResult(MfaSignInOutcome Outcome, ClaimsPrincipal? Session, MfaPendingStep? Pending);
