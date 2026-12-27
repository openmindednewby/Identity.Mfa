using Identity.Mfa.Tests.Harness;

namespace Identity.Mfa.Tests;

public sealed class MfaAttemptRaceTests
{
  private const string Analyst = "analyst@tenant.test";
  private const string Mistyped = "wrong-password";
  private const int ExtraAttempts = 3;

  [Fact]
  public async Task PasswordAsync_WithParallelWrongPasswords_ChecksOnlyAccountLimit()
  {
    using var harness = new MfaHarness();
    harness.Seed(Analyst, ["analyst"], MfaHarness.TenantOff);
    var limit = MfaAttemptLimiter.PasswordFailuresPerAccount;
    harness.Database.Lookups.Hold();
    var attempts = Enumerable.Range(0, limit + ExtraAttempts)
        .Select(i => harness.PasswordAsync(Analyst, Mistyped, $"203.0.113.{i + 1}"))
        .ToList();
    harness.Database.Lookups.Release();

    var results = await Task.WhenAll(attempts);

    Assert.Equal(limit, results.Count(result => result.Outcome == MfaSignInOutcome.InvalidCredentials));
    Assert.Equal(ExtraAttempts, results.Count(result => result.Outcome == MfaSignInOutcome.Throttled));
  }

  [Fact]
  public async Task CodeAsync_WithParallelWrongCodes_ChecksOnlyStepLimit()
  {
    using var harness = new MfaHarness();
    var enrolled = await harness.SeedEnrolledAsync(Analyst, ["analyst"], MfaHarness.TenantOn);
    var pending = (await harness.PasswordAsync(Analyst)).Pending!;
    var wrong = TestTotp.Wrong(harness.CurrentCode(enrolled.Secret));
    var limit = MfaPendingSteps.MaxFailures;
    harness.Database.Steps.FailureGate.Hold();
    var attempts = Enumerable.Range(0, limit + ExtraAttempts).Select(_ => harness.CodeAsync(pending, wrong)).ToList();
    harness.Database.Steps.FailureGate.Release();

    var results = await Task.WhenAll(attempts);

    Assert.Equal(limit, results.Count(result => result.Outcome == MfaSignInOutcome.InvalidCode));
    Assert.Equal(ExtraAttempts, results.Count(result => result.Outcome == MfaSignInOutcome.PendingStepEnded));
  }
}
