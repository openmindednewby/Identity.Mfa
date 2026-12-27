namespace Identity.Mfa;

public sealed record MfaRecoveryCodesResult(bool Regenerated, IReadOnlyList<string> Codes, bool Throttled = false)
{
  public static readonly MfaRecoveryCodesResult Refused = new(false, []);

  public static readonly MfaRecoveryCodesResult Locked = new(false, [], Throttled: true);
}
