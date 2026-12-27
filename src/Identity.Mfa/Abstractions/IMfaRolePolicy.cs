using System.Security.Claims;

namespace Identity.Mfa;

public interface IMfaRolePolicy
{
  /// <summary>True when the user must pass a second factor while the global switch is on.</summary>
  Task<bool> IsSecondFactorRequiredAsync(IMfaUser user, CancellationToken ct);

  /// <summary>True when the caller's role and tenant reach allow resetting the target's second factor.</summary>
  bool MayReset(ClaimsPrincipal caller, IMfaUser target);
}
