using System.Security.Claims;
using Identity.Mfa.Tests.Harness;

namespace Identity.Mfa.Tests;

public sealed class MfaSubjectClaimTests
{
  private const string Reason = "Lost phone, confirmed by call";

  [Fact]
  public void Build_WithDefaultOptions_WritesUserIdAsNameIdentifier()
  {
    using var harness = new MfaHarness();
    var user = harness.Seed("analyst@tenant.test", ["analyst"], MfaHarness.TenantOn);

    var session = harness.Session(user, withOtp: true);

    Assert.Equal(user.Id.ToString(), session.FindFirstValue(ClaimTypes.NameIdentifier));
    Assert.Null(session.FindFirstValue("sub"));
  }

  [Fact]
  public async Task ResetAsync_WithSubCallerOfOtherUser_ReturnsReset()
  {
    using var harness = new MfaHarness();
    var admin = harness.Seed("admin@tenant.test", [TestRolePolicy.AdminRole], MfaHarness.TenantOn);
    var target = await harness.SeedEnrolledAsync("analyst@tenant.test", ["analyst"], MfaHarness.TenantOn);
    var caller = SubCaller(admin.Id);

    var outcome = await harness.ResetAsync(caller, target.User.Id, Reason);

    Assert.Equal(MfaResetOutcome.Reset, outcome);
    Assert.Null(harness.Reload(target.User.Id).MfaSeedProtected);
  }

  [Fact]
  public async Task ResetAsync_WithSubCallerOfSelf_ReturnsForbidden()
  {
    using var harness = new MfaHarness();
    var admin = await harness.SeedEnrolledAsync("admin@tenant.test", [TestRolePolicy.AdminRole], MfaHarness.TenantOn);
    var caller = SubCaller(admin.User.Id);

    var outcome = await harness.ResetAsync(caller, admin.User.Id, Reason);

    Assert.Equal(MfaResetOutcome.Forbidden, outcome);
    Assert.NotNull(harness.Reload(admin.User.Id).MfaSeedProtected);
  }

  [Fact]
  public async Task ResetAsync_WithDefaultOptionsAndSessionPrincipalCaller_ReturnsForbidden()
  {
    using var harness = new MfaHarness();
    var admin = harness.Seed("admin@tenant.test", [TestRolePolicy.AdminRole], MfaHarness.TenantOn);
    var target = await harness.SeedEnrolledAsync("analyst@tenant.test", ["analyst"], MfaHarness.TenantOn);
    var caller = harness.Session(admin, withOtp: true);
    caller.AddIdentity(new ClaimsIdentity([new Claim(TestRolePolicy.TenantClaim, MfaHarness.TenantOn.ToString("D"))]));

    var outcome = await harness.ResetAsync(caller, target.User.Id, Reason);

    Assert.Equal(MfaResetOutcome.Forbidden, outcome);
    Assert.NotNull(harness.Reload(target.User.Id).MfaSeedProtected);
  }

  private static ClaimsPrincipal SubCaller(Guid userId) =>
      new(new ClaimsIdentity(
          [new Claim("sub", userId.ToString()), new Claim(ClaimTypes.Role, TestRolePolicy.AdminRole), new Claim(TestRolePolicy.TenantClaim, MfaHarness.TenantOn.ToString("D"))],
          "TestAuth"));
}
