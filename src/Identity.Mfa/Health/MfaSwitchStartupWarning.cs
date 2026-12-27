using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Identity.Mfa;

/// <summary>Warns at startup when Mfa:Enabled is missing; the service then runs with second factors off.</summary>
public sealed class MfaSwitchStartupWarning : IHostedService
{
  private readonly MfaOptions _mfa;
  private readonly ILogger<MfaSwitchStartupWarning> _logger;

  public MfaSwitchStartupWarning(IOptions<MfaOptions> mfa, ILogger<MfaSwitchStartupWarning> logger)
  {
    ArgumentNullException.ThrowIfNull(mfa);
    _mfa = mfa.Value;
    _logger = logger;
  }

  public Task StartAsync(CancellationToken cancellationToken)
  {
    if (_mfa.Enabled is null)
      _logger.LogWarning(MfaOptions.MissingMessage);
    return Task.CompletedTask;
  }

  public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
