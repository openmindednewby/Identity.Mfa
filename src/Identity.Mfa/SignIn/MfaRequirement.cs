using Microsoft.Extensions.Options;

namespace Identity.Mfa;

public sealed class MfaRequirement
{
  private readonly IMfaRolePolicy _policy;
  private readonly MfaOptions _mfa;

  public MfaRequirement(IMfaRolePolicy policy, IOptions<MfaOptions> mfa)
  {
    ArgumentNullException.ThrowIfNull(mfa);
    _policy = policy;
    _mfa = mfa.Value;
  }

  /// <summary>True when the global switch turns second factors on for this deployment.</summary>
  public bool Enabled => _mfa.Enabled is true;

  /// <summary>True when the switch is on and the role policy, read on every call, requires it.</summary>
  public async Task<bool> IsRequiredAsync(IMfaUser user, CancellationToken ct)
  {
    ArgumentNullException.ThrowIfNull(user);
    return Enabled && await _policy.IsSecondFactorRequiredAsync(user, ct);
  }
}
