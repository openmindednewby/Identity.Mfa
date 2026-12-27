namespace Identity.Mfa;

public sealed record TotpCheck(bool Valid, long Step);
