namespace Identity.Mfa;

public interface ITotpVerifier
{
  /// <summary>Checks a 6-digit RFC 6238 code at the given time, refusing a step at or before the last used one.</summary>
  TotpCheck Verify(byte[] secret, string code, DateTimeOffset at, long? lastUsedStep);
}
