using Identity.Mfa.Tests.Harness;

namespace Identity.Mfa.Tests;

public sealed class MfaSharedStateTests
{
  private const string Analyst = "analyst@tenant.test";
  private const string Mistyped = "typo-horse-1";
  private const string WrongCode = "000000";

  [Fact]
  public async Task CodeAsync_WhenStepIssuedOnOtherInstance_IssuesSession()
  {
    using var first = new MfaHarness();
    using var second = first.Replica();
    var enrolled = await first.SeedEnrolledAsync(Analyst, ["analyst"], MfaHarness.TenantOn);
    var pending = (await first.PasswordAsync(Analyst)).Pending!;

    var result = await second.CodeAsync(pending, second.CurrentCode(enrolled.Secret));

    Assert.Equal(MfaSignInOutcome.SessionIssued, result.Outcome);
  }

  [Fact]
  public async Task PasswordAsync_WhenFailuresRecordedOnOtherInstance_ReturnsThrottled()
  {
    using var first = new MfaHarness();
    using var second = first.Replica();
    first.Seed(Analyst, ["analyst"], MfaHarness.TenantOff);
    for (var i = 0; i < MfaAttemptLimiter.PasswordFailuresPerAccount; i++)
      await first.PasswordAsync(Analyst, Mistyped);

    var result = await second.PasswordAsync(Analyst);

    Assert.Equal(MfaSignInOutcome.Throttled, result.Outcome);
  }

  [Fact]
  public async Task PasswordAsync_WhenLockedOutBeforeRestart_ReturnsThrottled()
  {
    using var restarted = await LockedOutThenRestartedAsync();

    var result = await restarted.PasswordAsync(Analyst);

    Assert.Equal(MfaSignInOutcome.Throttled, result.Outcome);
  }

  [Fact]
  public async Task CodeAsync_WhenStepExpiredBeforeOtherInstanceReadsIt_ReturnsPendingStepEnded()
  {
    using var first = new MfaHarness();
    using var second = first.Replica();
    var enrolled = await first.SeedEnrolledAsync(Analyst, ["analyst"], MfaHarness.TenantOn);
    var pending = (await first.PasswordAsync(Analyst)).Pending!;
    first.Clock.Advance(MfaPendingSteps.Lifetime);

    var result = await second.CodeAsync(pending, second.CurrentCode(enrolled.Secret));

    Assert.Equal(MfaSignInOutcome.PendingStepEnded, result.Outcome);
  }

  [Fact]
  public async Task CodeAsync_WhenStepFailuresUsedOnOtherInstance_ReturnsPendingStepEnded()
  {
    using var first = new MfaHarness();
    using var second = first.Replica();
    var enrolled = await first.SeedEnrolledAsync(Analyst, ["analyst"], MfaHarness.TenantOn);
    var pending = (await first.PasswordAsync(Analyst)).Pending!;
    for (var i = 0; i < MfaPendingSteps.MaxFailures; i++)
      await first.CodeAsync(pending, WrongCode);

    var result = await second.CodeAsync(pending, second.CurrentCode(enrolled.Secret));

    Assert.Equal(MfaSignInOutcome.PendingStepEnded, result.Outcome);
  }

  private static async Task<MfaHarness> LockedOutThenRestartedAsync()
  {
    using var first = new MfaHarness();
    first.Seed(Analyst, ["analyst"], MfaHarness.TenantOff);
    for (var i = 0; i < MfaAttemptLimiter.PasswordFailuresPerAccount; i++)
      await first.PasswordAsync(Analyst, Mistyped);
    return first.Replica();
  }
}
