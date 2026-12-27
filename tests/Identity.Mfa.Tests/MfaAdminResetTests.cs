using System.Security.Claims;
using Identity.Mfa.Tests.Harness;

namespace Identity.Mfa.Tests;

public sealed class MfaAdminResetTests
{
  private const string Reason = "Lost phone, confirmed by call";

  [Fact]
  public async Task ResetAsync_WithAllowedCaller_ClearsFactorAndAudits()
  {
    using var harness = new MfaHarness();
    var admin = harness.Seed("admin@tenant.test", [TestRolePolicy.AdminRole], MfaHarness.TenantOn);
    var target = await harness.SeedEnrolledAsync("analyst@tenant.test", ["analyst"], MfaHarness.TenantOn);

    var outcome = await harness.ResetAsync(admin, target.User.Id, Reason);

    Assert.Equal(MfaResetOutcome.Reset, outcome);
    var stored = harness.Reload(target.User.Id);
    Assert.Null(stored.MfaSeedProtected);
    Assert.Null(stored.MfaEnrolledAt);
    Assert.Empty(harness.Database.CodesOf(target.User.Id));
    var audit = Assert.Single(harness.Database.Audits, entry => entry.Action == "user.mfa_reset");
    Assert.Equal(admin.Id.ToString(), audit.Caller!.FindFirstValue("sub"));
  }

  [Fact]
  public async Task ResetAsync_WhenPolicyRefuses_ReturnsForbidden()
  {
    using var harness = new MfaHarness();
    var admin = harness.Seed("admin@tenant.test", [TestRolePolicy.AdminRole], MfaHarness.TenantOn);
    var target = await harness.SeedEnrolledAsync("analyst@other.test", ["analyst"], MfaHarness.TenantOff);

    var outcome = await harness.ResetAsync(admin, target.User.Id, Reason);

    Assert.Equal(MfaResetOutcome.Forbidden, outcome);
    Assert.NotNull(harness.Reload(target.User.Id).MfaSeedProtected);
  }

  [Fact]
  public async Task ResetAsync_WithSelfAsTarget_ReturnsForbidden()
  {
    using var harness = new MfaHarness();
    var admin = await harness.SeedEnrolledAsync("admin@tenant.test", [TestRolePolicy.AdminRole], MfaHarness.TenantOn);

    var outcome = await harness.ResetAsync(admin.User, admin.User.Id, Reason);

    Assert.Equal(MfaResetOutcome.Forbidden, outcome);
    Assert.NotNull(harness.Reload(admin.User.Id).MfaSeedProtected);
  }

  [Fact]
  public async Task ResetAsync_WithoutReason_ReturnsReasonRequired()
  {
    using var harness = new MfaHarness();
    var admin = harness.Seed("admin@tenant.test", [TestRolePolicy.AdminRole], MfaHarness.TenantOn);
    var target = await harness.SeedEnrolledAsync("analyst@tenant.test", ["analyst"], MfaHarness.TenantOn);

    var outcome = await harness.ResetAsync(admin, target.User.Id, " ");

    Assert.Equal(MfaResetOutcome.ReasonRequired, outcome);
    Assert.NotNull(harness.Reload(target.User.Id).MfaSeedProtected);
  }

  [Fact]
  public async Task ResetAsync_WithEnrolledTarget_RotatesStampAndRevokesSessions()
  {
    using var harness = new MfaHarness();
    var admin = harness.Seed("admin@tenant.test", [TestRolePolicy.AdminRole], MfaHarness.TenantOn);
    var target = await harness.SeedEnrolledAsync("analyst@tenant.test", ["analyst"], MfaHarness.TenantOn);
    var stampBefore = harness.Reload(target.User.Id).SecurityStamp;

    await harness.ResetAsync(admin, target.User.Id, Reason);

    Assert.NotEqual(stampBefore, harness.Reload(target.User.Id).SecurityStamp);
    Assert.Contains(target.User.Id.ToString(), harness.Revoker.Subjects);
  }

  [Fact]
  public async Task ResetAsync_WithReason_LogsNoReasonText()
  {
    using var harness = new MfaHarness();
    var admin = harness.Seed("admin@tenant.test", [TestRolePolicy.AdminRole], MfaHarness.TenantOn);
    var target = await harness.SeedEnrolledAsync("analyst@tenant.test", ["analyst"], MfaHarness.TenantOn);

    await harness.ResetAsync(admin, target.User.Id, Reason);

    Assert.NotEmpty(harness.Log.Warnings);
    Assert.DoesNotContain(harness.Log.Warnings, fields => fields.Values.Any(value => Reason.Equals(value as string, StringComparison.Ordinal)));
  }
}
