using System.Security.Claims;

namespace Identity.Mfa;

/// <summary>The global second-factor switch and naming (section "Mfa"); off keeps every sign-in password only.</summary>
public sealed class MfaOptions
{
  public const string SectionName = "Mfa";
  public const string EnabledKey = SectionName + ":Enabled";
  public const string MissingMessage = "Mfa:Enabled is not set, so second factors are off; set Mfa__Enabled to true or false.";

  public bool? Enabled { get; set; }

  /// <summary>The issuer name authenticator apps show beside the account.</summary>
  public string Issuer { get; set; } = string.Empty;

  /// <summary>The claim the cookie-session principal writes the user id to.</summary>
  public string SessionSubjectClaim { get; set; } = ClaimTypes.NameIdentifier;

  /// <summary>The claim the admin reset reads the caller's user id from.</summary>
  public string CallerSubjectClaim { get; set; } = "sub";

  /// <summary>The session claim carrying the user's security stamp.</summary>
  public string SecurityStampClaim { get; set; } = "security_stamp";

  /// <summary>The session claim carrying the sign-in time in Unix seconds.</summary>
  public string AuthTimeClaim { get; set; } = "auth_time";
}
