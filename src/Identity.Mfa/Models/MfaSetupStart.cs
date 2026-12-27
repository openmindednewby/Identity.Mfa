namespace Identity.Mfa;

public sealed record MfaSetupStart(string ManualKey, string QrSvg)
{
  public static readonly MfaSetupStart Ended = new(string.Empty, string.Empty);

  public bool IsLive => ManualKey.Length > 0;
}
