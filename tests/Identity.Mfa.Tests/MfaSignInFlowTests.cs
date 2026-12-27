using System.Globalization;
using Identity.Mfa.Tests.Harness;

namespace Identity.Mfa.Tests;

public sealed class MfaSignInFlowTests
{
  private const string Analyst = "analyst@tenant.test";
  private const string AttackerIp = "203.0.113.66";
  private const string FreshIp = "192.0.2.50";

  [Fact]
  public async Task PasswordAsync_WhenEnrolled_ReturnsCodeStepWithoutSession()
  {
    using var harness = new MfaHarness();
    await harness.SeedEnrolledAsync(Analyst, ["analyst"], MfaHarness.TenantOn);

    var result = await harness.PasswordAsync(Analyst);

    Assert.Equal(MfaSignInOutcome.CodeStepRequired, result.Outcome);
    Assert.Null(result.Session);
    Assert.NotNull(result.Pending);
  }

  [Fact]
  public async Task PasswordAsync_WhenPolicyNotRequiring_IssuesPasswordOnlySession()
  {
    using var harness = new MfaHarness();
    harness.Seed(Analyst, ["analyst"], MfaHarness.TenantOff);

    var result = await harness.PasswordAsync(Analyst);

    Assert.Equal(MfaSignInOutcome.SessionIssued, result.Outcome);
    Assert.Null(result.Pending);
    Assert.Equal(["pwd"], MfaHarness.AmrOf(result));
  }

  [Fact]
  public async Task PasswordAsync_WithUnknownEmail_VerifiesDummyHash()
  {
    using var harness = new MfaHarness();

    var result = await harness.PasswordAsync("nobody@tenant.test");

    Assert.Equal(MfaSignInOutcome.InvalidCredentials, result.Outcome);
    Assert.Equal(1, harness.Hasher.Verifications);
  }

  [Fact]
  public async Task PasswordAsync_WithInactiveUser_VerifiesDummyHash()
  {
    using var harness = new MfaHarness();
    harness.Seed(Analyst, ["analyst"], MfaHarness.TenantOff, active: false);

    var result = await harness.PasswordAsync(Analyst);

    Assert.Equal(MfaSignInOutcome.InvalidCredentials, result.Outcome);
    Assert.Equal(1, harness.Hasher.Verifications);
  }

  [Fact]
  public async Task CodeAsync_WithValidCode_IssuesSessionWithOtpAmr()
  {
    using var harness = new MfaHarness();
    var enrolled = await harness.SeedEnrolledAsync(Analyst, ["analyst"], MfaHarness.TenantOn);
    var pending = (await harness.PasswordAsync(Analyst)).Pending!;

    var result = await harness.CodeAsync(pending, harness.CurrentCode(enrolled.Secret));

    Assert.Equal(MfaSignInOutcome.SessionIssued, result.Outcome);
    Assert.Equal(["otp", "pwd"], MfaHarness.AmrOf(result).Order(StringComparer.Ordinal));
  }

  [Fact]
  public async Task CodeAsync_WithReusedTimeStep_ReturnsInvalidCode()
  {
    using var harness = new MfaHarness();
    var enrolled = await harness.SeedEnrolledAsync(Analyst, ["analyst"], MfaHarness.TenantOn);
    var code = harness.CurrentCode(enrolled.Secret);
    await harness.CodeAsync((await harness.PasswordAsync(Analyst)).Pending!, code);
    var second = (await harness.PasswordAsync(Analyst)).Pending!;

    var result = await harness.CodeAsync(second, code);

    Assert.Equal(MfaSignInOutcome.InvalidCode, result.Outcome);
    Assert.Null(result.Session);
  }

  [Fact]
  public async Task CodeAsync_WithFiveWrongCodes_ReturnsPendingStepEnded()
  {
    using var harness = new MfaHarness();
    var enrolled = await harness.SeedEnrolledAsync(Analyst, ["analyst"], MfaHarness.TenantOn);
    var pending = (await harness.PasswordAsync(Analyst)).Pending!;
    var wrong = TestTotp.Wrong(harness.CurrentCode(enrolled.Secret));
    for (var attempt = 0; attempt < 5; attempt++)
      await harness.CodeAsync(pending, wrong);

    var result = await harness.CodeAsync(pending, harness.CurrentCode(enrolled.Secret));

    Assert.Equal(MfaSignInOutcome.PendingStepEnded, result.Outcome);
    Assert.Null(result.Session);
  }

  [Fact]
  public async Task CodeAsync_WithOneWrongCode_ReturnsInvalidCode()
  {
    using var harness = new MfaHarness();
    var enrolled = await harness.SeedEnrolledAsync(Analyst, ["analyst"], MfaHarness.TenantOn);
    var pending = (await harness.PasswordAsync(Analyst)).Pending!;
    var wrong = TestTotp.Wrong(harness.CurrentCode(enrolled.Secret));

    var result = await harness.CodeAsync(pending, wrong);

    Assert.Equal(MfaSignInOutcome.InvalidCode, result.Outcome);
    Assert.Null(result.Session);
  }

  [Fact]
  public async Task CodeAsync_WithCodeFromTwoStepsAgo_ReturnsInvalidCode()
  {
    using var harness = new MfaHarness();
    var enrolled = await harness.SeedEnrolledAsync(Analyst, ["analyst"], MfaHarness.TenantOn);
    harness.Clock.Advance(TimeSpan.FromSeconds(90));
    var pending = (await harness.PasswordAsync(Analyst)).Pending!;
    var expired = TestTotp.Code(enrolled.Secret, harness.Clock.GetUtcNow() - TimeSpan.FromSeconds(60));

    var result = await harness.CodeAsync(pending, expired);

    Assert.Equal(MfaSignInOutcome.InvalidCode, result.Outcome);
    Assert.Null(result.Session);
  }

  [Fact]
  public async Task CodeAsync_WhenPendingStepLifetimePassed_ReturnsPendingStepEnded()
  {
    using var harness = new MfaHarness();
    var enrolled = await harness.SeedEnrolledAsync(Analyst, ["analyst"], MfaHarness.TenantOn);
    var pending = (await harness.PasswordAsync(Analyst)).Pending!;
    harness.Clock.Advance(MfaPendingSteps.Lifetime);

    var result = await harness.CodeAsync(pending, harness.CurrentCode(enrolled.Secret));

    Assert.Equal(MfaSignInOutcome.PendingStepEnded, result.Outcome);
    Assert.Null(result.Session);
  }

  [Fact]
  public async Task CodeAsync_WithValidCodeTwoMinutesAfterPassword_StampsAuthTimeAtCodeStep()
  {
    using var harness = new MfaHarness();
    var enrolled = await harness.SeedEnrolledAsync(Analyst, ["analyst"], MfaHarness.TenantOn);
    var pending = (await harness.PasswordAsync(Analyst)).Pending!;
    harness.Clock.Advance(TimeSpan.FromMinutes(2));
    var codeEnteredAt = harness.Clock.GetUtcNow();

    var result = await harness.CodeAsync(pending, harness.CurrentCode(enrolled.Secret));

    Assert.Equal(MfaSignInOutcome.SessionIssued, result.Outcome);
    Assert.Equal(codeEnteredAt.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture), result.Session!.FindFirst("auth_time")!.Value);
  }

  [Theory]
  [InlineData("account")]
  [InlineData("ip")]
  public async Task PasswordAsync_WithFailuresOverLimit_ReturnsThrottled(string partition)
  {
    using var harness = new MfaHarness();
    harness.Seed(Analyst, ["analyst"], MfaHarness.TenantOff);
    var byAccount = partition == MfaAttemptLimiter.AccountPartition;
    var limit = byAccount ? MfaAttemptLimiter.PasswordFailuresPerAccount : MfaAttemptLimiter.PasswordFailuresPerIp;
    for (var i = 0; i < limit; i++)
      await harness.PasswordAsync(byAccount ? Analyst : $"probe{i}@tenant.test", "wrong-password", byAccount ? $"203.0.113.{i + 1}" : AttackerIp);

    var result = await harness.PasswordAsync(Analyst, MfaHarness.Original, byAccount ? FreshIp : AttackerIp);

    Assert.Equal(MfaSignInOutcome.Throttled, result.Outcome);
    Assert.Null(result.Session);
    Assert.Contains(harness.Log.Warnings, fields => fields.TryGetValue("Partition", out var value) && Equals(value, partition));
  }

  [Theory]
  [InlineData("account")]
  [InlineData("ip")]
  public async Task CodeAsync_WithFailuresOverLimit_ReturnsThrottled(string partition)
  {
    using var harness = new MfaHarness();
    var byAccount = partition == MfaAttemptLimiter.AccountPartition;
    var limit = byAccount ? MfaAttemptLimiter.CodeFailuresPerAccount : MfaAttemptLimiter.CodeFailuresPerIp;
    var users = new List<MfaHarness.Enrolled>();
    for (var i = 0; i <= (byAccount ? 0 : limit); i++)
      users.Add(await harness.SeedEnrolledAsync($"user{i}@tenant.test", ["analyst"], MfaHarness.TenantOn));
    for (var i = 0; i < limit; i++)
    {
      var user = users[byAccount ? 0 : i];
      var ip = byAccount ? $"203.0.113.{i + 1}" : AttackerIp;
      var step = (await harness.PasswordAsync(user.User.Email, ip: ip)).Pending!;
      await harness.CodeAsync(step, TestTotp.Wrong(harness.CurrentCode(user.Secret)), ip);
    }
    var last = users[^1];
    var lastIp = byAccount ? FreshIp : AttackerIp;
    var pending = (await harness.PasswordAsync(last.User.Email, ip: lastIp)).Pending!;

    var result = await harness.CodeAsync(pending, harness.CurrentCode(last.Secret), lastIp);

    Assert.Equal(MfaSignInOutcome.Throttled, result.Outcome);
    Assert.Null(result.Session);
    Assert.Contains(harness.Log.Warnings, fields => fields.TryGetValue("Partition", out var value) && Equals(value, partition));
  }
}
