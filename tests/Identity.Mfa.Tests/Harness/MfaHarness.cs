using System.Security.Claims;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Time.Testing;

namespace Identity.Mfa.Tests.Harness;

internal sealed class MfaHarness : IDisposable
{
  public const string Original = "correct-horse-1";
  public const string Ip = "198.51.100.7";
  public const string Issuer = "Test Issuer";
  public static readonly Guid TenantOn = Guid.Parse("aaaaaaaa-0000-0000-0000-000000000001");
  public static readonly Guid TenantOff = Guid.Parse("bbbbbbbb-0000-0000-0000-000000000002");

  private static readonly DateTimeOffset Start = new(2026, 12, 23, 9, 0, 0, TimeSpan.Zero);

  private readonly Shared _shared;
  private readonly bool _mfaEnabled;
  private readonly string? _callerSubjectClaim;

  public MfaHarness(bool mfaEnabled = true, string? callerSubjectClaim = null)
      : this(NewShared(), mfaEnabled, callerSubjectClaim)
  {
  }

  private MfaHarness(Shared shared, bool mfaEnabled, string? callerSubjectClaim)
  {
    _shared = shared;
    _mfaEnabled = mfaEnabled;
    _callerSubjectClaim = callerSubjectClaim;
    var settings = new Dictionary<string, string?>(StringComparer.Ordinal)
    {
      [MfaOptions.EnabledKey] = mfaEnabled ? "true" : "false",
      [MfaOptions.SectionName + ":Issuer"] = Issuer,
    };
    if (callerSubjectClaim is not null)
      settings[MfaOptions.SectionName + ":" + nameof(MfaOptions.CallerSubjectClaim)] = callerSubjectClaim;
    var configuration = new ConfigurationBuilder().AddInMemoryCollection(settings).Build();
    var services = new ServiceCollection();
    services.AddLogging(builder => builder.AddProvider(Log));
    services.Configure<PasswordHasherOptions>(options => options.IterationCount = 1);
    services.AddSingleton<TimeProvider>(shared.Clock);
    services.AddSingleton(shared.Protection);
    services.AddSingleton<RecordingHasher>();
    services.AddSingleton<IPasswordHasher<IMfaUser>>(provider => provider.GetRequiredService<RecordingHasher>());
    services.AddIdentityMfa(configuration);
    services.AddSingleton(shared.Database);
    services.AddSingleton<IMfaPendingStepStore>(shared.Database.Steps);
    services.AddSingleton<IMfaAttemptFailureStore>(shared.Database.Failures);
    services.AddSingleton<IMfaRolePolicy>(shared.Database.Policy);
    services.AddSingleton<ISessionRevoker>(Revoker);
    services.AddScoped<TestMfaUnit>();
    services.AddScoped<IMfaUserStore>(provider => provider.GetRequiredService<TestMfaUnit>());
    services.AddScoped<IMfaUserDirectory>(provider => provider.GetRequiredService<TestMfaUnit>());
    services.AddScoped<IMfaAudit>(provider => provider.GetRequiredService<TestMfaUnit>());
    Services = services.BuildServiceProvider();
  }

  public FakeTimeProvider Clock => _shared.Clock;

  public TestMfaDatabase Database => _shared.Database;

  public RecordingLog Log { get; } = new();

  public RecordingHasher Hasher => Services.GetRequiredService<RecordingHasher>();

  public RecordingRevoker Revoker { get; } = new();

  public ServiceProvider Services { get; }

  public static IReadOnlyList<string> AmrOf(MfaSignInResult result) =>
      result.Session?.FindAll(MfaSessionPrincipal.AmrClaim).Select(claim => claim.Value).ToList() ?? [];

  public void Dispose() => Services.Dispose();

  public MfaHarness Replica() => new(_shared, _mfaEnabled, _callerSubjectClaim);

  public TestUser Seed(string email, string[] roles, Guid? tenantId, bool active = true)
  {
    var user = new TestUser { Email = email, DisplayName = "User " + email, Roles = roles, TenantId = tenantId, Active = active };
    Database.Add(user, Services.GetRequiredService<IPasswordHasher<IMfaUser>>().HashPassword(user, Original));
    return user.Copy();
  }

  public async Task<Enrolled> SeedEnrolledAsync(string email, string[] roles, Guid? tenantId)
  {
    var user = Seed(email, roles, tenantId);
    var pending = await SetupStepAsync(user);
    var start = await FlowAsync(flow => flow.BeginSetupAsync(pending, CancellationToken.None));
    var secret = TestTotp.FromBase32(start.ManualKey);
    var enrolment = await FlowAsync(flow => flow.CompleteSetupAsync(pending, CurrentCode(secret), CancellationToken.None));
    Clock.Advance(TimeSpan.FromSeconds(30));
    return new Enrolled(user, secret, enrolment.RecoveryCodes);
  }

  public Task<MfaPendingStep> SetupStepAsync(IMfaUser user) =>
      WithAsync<MfaPendingSteps, MfaPendingStep>(steps => steps.IssueAsync(user, MfaStepPurpose.Setup, CancellationToken.None));

  public string CurrentCode(byte[] secret) => TestTotp.Code(secret, Clock.GetUtcNow());

  public Task<MfaSignInResult> PasswordAsync(string email, string typed = Original, string ip = Ip) =>
      FlowAsync(flow => flow.PasswordAsync(new MfaPasswordAttempt(email, typed, ip), CancellationToken.None));

  public Task<MfaSignInResult> CodeAsync(MfaPendingStep pending, string code, string ip = Ip) =>
      FlowAsync(flow => flow.CodeAsync(pending, code, ip, CancellationToken.None));

  public Task<MfaSignInResult> RecoveryAsync(MfaPendingStep pending, string recoveryCode) =>
      FlowAsync(flow => flow.RecoveryAsync(pending, recoveryCode, Ip, CancellationToken.None));

  public Task<T> FlowAsync<T>(Func<MfaSignInFlow, Task<T>> step) => WithAsync(step);

  public async Task<T> WithAsync<TService, T>(Func<TService, Task<T>> step)
      where TService : notnull
  {
    using var scope = Services.CreateScope();
    return await step(scope.ServiceProvider.GetRequiredService<TService>());
  }

  public Task<MfaResetOutcome> ResetAsync(TestUser actor, Guid targetUserId, string reason) =>
      ResetAsync(CallerOf(actor), targetUserId, reason);

  public Task<MfaResetOutcome> ResetAsync(ClaimsPrincipal caller, Guid targetUserId, string reason) =>
      WithAsync<MfaAdminReset, MfaResetOutcome>(reset => reset.ResetAsync(caller, targetUserId, reason, CancellationToken.None));

  public Task<bool> GateAsync(ClaimsPrincipal session, IMfaUser user) =>
      WithAsync<MfaSessionGate, bool>(gate => gate.RequiresFreshSignInAsync(session, user, CancellationToken.None));

  public TestUser Reload(Guid id) => Database.Find(id) ?? throw new InvalidOperationException("No stored user " + id);

  public ClaimsPrincipal Session(IMfaUser user, bool withOtp) =>
      Services.GetRequiredService<MfaSessionPrincipal>().Build(user, Clock.GetUtcNow(), withOtp);

  public string Unprotect(string protectedSeed) =>
      _shared.Protection.CreateProtector(MfaSecrets.SeedPurpose).Unprotect(protectedSeed);

  private static Shared NewShared()
  {
    var database = new TestMfaDatabase();
    database.Policy.RequireFor(TenantOn, required: true);
    return new Shared(database, new EphemeralDataProtectionProvider(), new FakeTimeProvider(Start));
  }

  private static ClaimsPrincipal CallerOf(TestUser user)
  {
    var claims = new List<Claim> { new("sub", user.Id.ToString()), new(ClaimTypes.Email, user.Email) };
    claims.AddRange(user.Roles.Select(role => new Claim(ClaimTypes.Role, role)));
    if (user.TenantId is { } tenant)
      claims.Add(new Claim(TestRolePolicy.TenantClaim, tenant.ToString("D")));
    return new ClaimsPrincipal(new ClaimsIdentity(claims, "TestAuth"));
  }

  internal sealed record Enrolled(TestUser User, byte[] Secret, IReadOnlyList<string> RecoveryCodes);

  private sealed record Shared(TestMfaDatabase Database, IDataProtectionProvider Protection, FakeTimeProvider Clock);
}
