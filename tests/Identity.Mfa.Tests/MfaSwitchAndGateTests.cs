using System.Security.Claims;
using Identity.Mfa.Tests.Harness;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Identity.Mfa.Tests;

public sealed class MfaSwitchAndGateTests
{
  private const string Analyst = "analyst@tenant.test";
  private const string Mistyped = "typo-horse-1";

  [Fact]
  public async Task PasswordAsync_WithSwitchOffAndPolicyRequiring_IssuesSessionWithoutStep()
  {
    using var harness = new MfaHarness(mfaEnabled: false);
    harness.Seed("operator@tenant.test", ["operator"], tenantId: null);

    var result = await harness.PasswordAsync("operator@tenant.test");

    Assert.Equal(MfaSignInOutcome.SessionIssued, result.Outcome);
    Assert.Null(result.Pending);
  }

  [Fact]
  public async Task PasswordAsync_WithSwitchOffForEnrolledUser_IssuesSessionWithoutCode()
  {
    using var harness = new MfaHarness(mfaEnabled: false);
    var user = harness.Seed(Analyst, ["analyst"], MfaHarness.TenantOn);
    user.MfaEnrolledAt = harness.Clock.GetUtcNow();
    harness.Database.Add(user, harness.Database.PasswordHashOf(user.Id));

    var result = await harness.PasswordAsync(Analyst);

    Assert.Equal(MfaSignInOutcome.SessionIssued, result.Outcome);
    Assert.Null(result.Pending);
  }

  [Fact]
  public async Task PasswordAsync_WithSwitchOffAfterManyWrongPasswords_IssuesSession()
  {
    using var harness = new MfaHarness(mfaEnabled: false);
    harness.Seed(Analyst, ["analyst"], MfaHarness.TenantOn);
    for (var i = 0; i < MfaAttemptLimiter.PasswordFailuresPerAccount; i++)
      await harness.PasswordAsync(Analyst, Mistyped);

    var result = await harness.PasswordAsync(Analyst);

    Assert.Equal(MfaSignInOutcome.SessionIssued, result.Outcome);
  }

  [Fact]
  public async Task PasswordAsync_WithSwitchOff_IssuesSessionWithoutAmr()
  {
    using var harness = new MfaHarness(mfaEnabled: false);
    harness.Seed(Analyst, ["analyst"], MfaHarness.TenantOn);

    var result = await harness.PasswordAsync(Analyst);

    Assert.Empty(MfaHarness.AmrOf(result));
  }

  [Fact]
  public async Task RequiresFreshSignInAsync_WithSwitchOffForEnrolledUser_ReturnsFalse()
  {
    using var harness = new MfaHarness(mfaEnabled: false);
    var user = harness.Seed("admin@tenant.test", [TestRolePolicy.AdminRole], tenantId: null);
    user.MfaEnrolledAt = harness.Clock.GetUtcNow();
    var session = new ClaimsPrincipal(new ClaimsIdentity([new Claim(MfaSessionPrincipal.AmrClaim, "pwd")], "TestAuth"));

    var fresh = await harness.GateAsync(session, user);

    Assert.False(fresh);
  }

  [Fact]
  public async Task RequiresFreshSignInAsync_WithSwitchOffAndUnknownSubject_ReturnsFalse()
  {
    using var harness = new MfaHarness(mfaEnabled: false);

    var fresh = await harness.WithAsync<MfaSessionGate, bool>(gate => gate.RequiresFreshSignInAsync(new ClaimsPrincipal(), Guid.NewGuid().ToString(), CancellationToken.None));

    Assert.False(fresh);
  }

  [Fact]
  public async Task RequiresFreshSignInAsync_WhenEnrolledSessionLacksOtp_ReturnsTrue()
  {
    using var harness = new MfaHarness();
    var enrolled = await harness.SeedEnrolledAsync("analyst@off.test", ["analyst"], MfaHarness.TenantOff);
    var user = harness.Reload(enrolled.User.Id);

    var required = await harness.GateAsync(harness.Session(user, withOtp: false), user);

    Assert.True(required);
  }

  [Fact]
  public async Task RequiresFreshSignInAsync_WhenEnrolledSessionHasOtp_ReturnsFalse()
  {
    using var harness = new MfaHarness();
    var enrolled = await harness.SeedEnrolledAsync("analyst@on.test", ["analyst"], MfaHarness.TenantOn);
    var user = harness.Reload(enrolled.User.Id);

    var required = await harness.GateAsync(harness.Session(user, withOtp: true), user);

    Assert.False(required);
  }

  [Fact]
  public async Task RequiresFreshSignInAsync_WhenPolicyRequiresAndSessionLacksOtp_ReturnsTrue()
  {
    using var harness = new MfaHarness();
    var user = harness.Seed("analyst@on.test", ["analyst"], MfaHarness.TenantOn);

    var required = await harness.GateAsync(harness.Session(user, withOtp: false), user);

    Assert.True(required);
  }

  [Fact]
  public async Task RequiresFreshSignInAsync_WhenPolicyNotRequiringAndNotEnrolled_ReturnsFalse()
  {
    using var harness = new MfaHarness();
    var user = harness.Seed("analyst@off.test", ["analyst"], MfaHarness.TenantOff);

    var required = await harness.GateAsync(harness.Session(user, withOtp: false), user);

    Assert.False(required);
  }

  [Theory]
  [InlineData(true)]
  [InlineData(false)]
  public async Task IsRequiredAsync_WhenPolicyChangedAfterLastCall_ReturnsNewAnswer(bool requiredNow)
  {
    var tenant = Guid.NewGuid();
    var policy = new TestRolePolicy();
    policy.RequireFor(tenant, !requiredNow);
    var requirement = new MfaRequirement(policy, Options.Create(new MfaOptions { Enabled = true }));
    var admin = new TestUser { TenantId = tenant, Roles = [TestRolePolicy.AdminRole] };
    await requirement.IsRequiredAsync(admin, CancellationToken.None);
    policy.RequireFor(tenant, requiredNow);

    var required = await requirement.IsRequiredAsync(admin, CancellationToken.None);

    Assert.Equal(requiredNow, required);
  }

  [Fact]
  public void Enabled_WithoutEnabledSetting_IsFalse()
  {
    var requirement = new MfaRequirement(new TestRolePolicy(), Options.Create(new MfaOptions()));

    var enabled = requirement.Enabled;

    Assert.False(enabled);
  }

  [Fact]
  public async Task StartAsync_WithoutEnabledSetting_LogsWarning()
  {
    var log = new RecordingLog();
    var warning = new MfaSwitchStartupWarning(Options.Create(new MfaOptions()), new Logger<MfaSwitchStartupWarning>(new LoggerFactory([log])));

    await warning.StartAsync(CancellationToken.None);

    Assert.Single(log.Warnings);
  }

  [Fact]
  public async Task CheckHealthAsync_WithoutEnabledSetting_ReportsDegraded()
  {
    var check = new MfaSwitchHealthCheck(Options.Create(new MfaOptions()));

    var health = await check.CheckHealthAsync(new HealthCheckContext());

    Assert.Equal(HealthStatus.Degraded, health.Status);
    Assert.Equal(MfaOptions.MissingMessage, health.Description);
  }
}
