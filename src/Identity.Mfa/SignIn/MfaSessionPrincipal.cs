using System.Globalization;
using System.Security.Claims;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.Extensions.Options;

namespace Identity.Mfa;

public sealed class MfaSessionPrincipal
{
  public const string AmrClaim = "amr";
  public const string PasswordMethod = "pwd";
  public const string OtpMethod = "otp";

  private readonly MfaOptions _options;

  public MfaSessionPrincipal(IOptions<MfaOptions> options)
  {
    ArgumentNullException.ThrowIfNull(options);
    _options = options.Value;
  }

  /// <summary>The cookie-session principal; when markMethods, amr pwd and, after a second factor, otp.</summary>
  public ClaimsPrincipal Build(IMfaUser user, DateTimeOffset signedInAt, bool withOtp, bool markMethods = true)
  {
    ArgumentNullException.ThrowIfNull(user);
    var identity = new ClaimsIdentity(CookieAuthenticationDefaults.AuthenticationScheme);
    identity.AddClaim(new Claim(_options.SessionSubjectClaim, user.Id.ToString()));
    identity.AddClaim(new Claim(ClaimTypes.Email, user.Email));
    identity.AddClaim(new Claim(_options.SecurityStampClaim, user.SecurityStamp));
    identity.AddClaim(new Claim(ClaimTypes.Name, string.IsNullOrWhiteSpace(user.DisplayName) ? user.Email : user.DisplayName));
    identity.AddClaim(new Claim(_options.AuthTimeClaim, signedInAt.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture), ClaimValueTypes.Integer64));
    if (markMethods)
      identity.AddClaim(new Claim(AmrClaim, PasswordMethod));
    if (markMethods && withOtp)
      identity.AddClaim(new Claim(AmrClaim, OtpMethod));
    foreach (var role in user.Roles)
      identity.AddClaim(new Claim(ClaimTypes.Role, role));
    return new ClaimsPrincipal(identity);
  }
}
