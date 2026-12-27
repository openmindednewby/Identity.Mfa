using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Identity.Mfa;

public static class MfaServiceCollectionExtensions
{
  /// <summary>Registers the second-factor services bound to the "Mfa" section; the app adds the stores and policy.</summary>
  public static IServiceCollection AddIdentityMfa(this IServiceCollection services, IConfiguration configuration)
  {
    ArgumentNullException.ThrowIfNull(configuration);
    services.Configure<MfaOptions>(configuration.GetSection(MfaOptions.SectionName));
    services.TryAddSingleton(TimeProvider.System);
    services.TryAddSingleton<ITotpVerifier, TotpVerifier>();
    services.TryAddSingleton<IPasswordHasher<IMfaUser>, PasswordHasher<IMfaUser>>();
    services.AddSingleton<MfaSessionPrincipal>();
    services.AddSingleton<MfaDummyPassword>();
    services.AddScoped<MfaRequirement>();
    services.AddScoped<MfaPendingSteps>();
    services.AddScoped<MfaAttemptLimiter>();
    services.AddScoped<MfaSecrets>();
    services.AddScoped<MfaSessionGate>();
    services.AddScoped<MfaSignInFlow>();
    services.AddScoped<MfaAdminReset>();
    services.AddHostedService<MfaSwitchStartupWarning>();
    return services;
  }
}
