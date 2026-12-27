using System.Security.Claims;

namespace Identity.Mfa;

public sealed class MfaSessionGate
{
  private readonly MfaRequirement _requirement;
  private readonly IMfaUserStore _store;

  public MfaSessionGate(MfaRequirement requirement, IMfaUserStore store)
  {
    _requirement = requirement;
    _store = store;
  }

  /// <summary>True when the subject's user is unknown or the session lacks a needed second factor.</summary>
  public async Task<bool> RequiresFreshSignInAsync(ClaimsPrincipal session, string? subject, CancellationToken ct)
  {
    if (!_requirement.Enabled)
      return false;
    if (!Guid.TryParse(subject, out var userId) || await _store.FindUserAsync(userId, ct) is not { } user)
      return true;
    return await RequiresFreshSignInAsync(session, user, ct);
  }

  /// <summary>True when the session never passed a second factor that the user has set up or must set up.</summary>
  public async Task<bool> RequiresFreshSignInAsync(ClaimsPrincipal session, IMfaUser user, CancellationToken ct)
  {
    ArgumentNullException.ThrowIfNull(session);
    ArgumentNullException.ThrowIfNull(user);
    if (session.HasClaim(MfaSessionPrincipal.AmrClaim, MfaSessionPrincipal.OtpMethod))
      return false;
    return (_requirement.Enabled && user.MfaEnrolledAt is not null) || await _requirement.IsRequiredAsync(user, ct);
  }
}
