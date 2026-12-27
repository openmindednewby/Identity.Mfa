using OtpNet;

namespace Identity.Mfa;

public sealed class TotpVerifier : ITotpVerifier
{
  private const int CodeLength = 6;

  private static readonly VerificationWindow OneStepEachWay = new(previous: 1, future: 1);

  private static readonly TotpCheck Refused = new(false, 0);

  /// <inheritdoc/>
  public TotpCheck Verify(byte[] secret, string code, DateTimeOffset at, long? lastUsedStep)
  {
    if (code is not { Length: CodeLength } || !code.All(char.IsAsciiDigit))
      return Refused;
    var totp = new Totp(secret, totpSize: CodeLength);
    if (!totp.VerifyTotp(at.UtcDateTime, code, out var step, OneStepEachWay))
      return Refused;
    return lastUsedStep is { } used && step <= used ? Refused : new TotpCheck(true, step);
  }
}
