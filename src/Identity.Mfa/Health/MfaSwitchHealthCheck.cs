using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Options;

namespace Identity.Mfa;

/// <summary>Health shows the second-factor switch: Degraded while Mfa:Enabled is missing, Healthy once it is set.</summary>
public sealed class MfaSwitchHealthCheck : IHealthCheck
{
  private readonly MfaOptions _mfa;

  public MfaSwitchHealthCheck(IOptions<MfaOptions> mfa)
  {
    ArgumentNullException.ThrowIfNull(mfa);
    _mfa = mfa.Value;
  }

  public Task<HealthCheckResult> CheckHealthAsync(HealthCheckContext context, CancellationToken cancellationToken = default) =>
    Task.FromResult(_mfa.Enabled switch
    {
      null => HealthCheckResult.Degraded(MfaOptions.MissingMessage),
      true => HealthCheckResult.Healthy("Second factors are on."),
      false => HealthCheckResult.Healthy("Second factors are off."),
    });
}
