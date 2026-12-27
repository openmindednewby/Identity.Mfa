namespace Identity.Mfa;

public sealed record MfaEnrolment(MfaSignInResult SignIn, IReadOnlyList<string> RecoveryCodes);
