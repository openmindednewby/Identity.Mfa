namespace Identity.Mfa;

public sealed record MfaPasswordAttempt(string Email, string Password, string ClientIp);
