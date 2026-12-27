using System.Security.Claims;
using Identity.Mfa.Tests.Harness;

namespace Identity.Mfa.Tests;

public sealed class MfaEnrolmentTests
{
  private const string Analyst = "analyst@tenant.test";

  [Fact]
  public async Task PasswordAsync_WhenRequiredAndNotEnrolled_ReturnsSetupStep()
  {
    using var harness = new MfaHarness();
    harness.Seed(Analyst, ["analyst"], MfaHarness.TenantOn);

    var result = await harness.PasswordAsync(Analyst);

    Assert.Equal(MfaSignInOutcome.SetupRequired, result.Outcome);
    Assert.Null(result.Session);
    Assert.NotNull(result.Pending);
  }

  [Fact]
  public async Task CompleteSetupAsync_WithValidFirstCode_StoresProtectedSeedAndTenHashedCodes()
  {
    using var harness = new MfaHarness();
    var user = harness.Seed(Analyst, ["analyst"], MfaHarness.TenantOn);
    var pending = (await harness.PasswordAsync(Analyst)).Pending!;
    var start = await harness.FlowAsync(flow => flow.BeginSetupAsync(pending, CancellationToken.None));
    var plainKey = start.ManualKey.Replace(" ", string.Empty, StringComparison.Ordinal);
    var firstCode = harness.CurrentCode(TestTotp.FromBase32(plainKey));

    var enrolment = await harness.FlowAsync(flow => flow.CompleteSetupAsync(pending, firstCode, CancellationToken.None));

    Assert.Equal(MfaSignInOutcome.SessionIssued, enrolment.SignIn.Outcome);
    Assert.Equal(10, enrolment.RecoveryCodes.Distinct(StringComparer.Ordinal).Count());
    var stored = harness.Reload(user.Id);
    Assert.NotNull(stored.MfaEnrolledAt);
    Assert.DoesNotContain(plainKey, stored.MfaSeedProtected!, StringComparison.Ordinal);
    Assert.Equal(plainKey, harness.Unprotect(stored.MfaSeedProtected!));
    var rows = harness.Database.CodesOf(user.Id);
    Assert.Equal(10, rows.Count);
    Assert.DoesNotContain(rows, row => enrolment.RecoveryCodes.Contains(row.CodeHash, StringComparer.Ordinal));
  }

  [Fact]
  public async Task CompleteSetupAsync_WithValidFirstCode_RotatesStampAndRevokesSessions()
  {
    using var harness = new MfaHarness();
    var user = harness.Seed(Analyst, ["analyst"], MfaHarness.TenantOff);
    var stampBefore = user.SecurityStamp;
    var pending = await harness.SetupStepAsync(user);
    var start = await harness.FlowAsync(flow => flow.BeginSetupAsync(pending, CancellationToken.None));
    var code = harness.CurrentCode(TestTotp.FromBase32(start.ManualKey));

    var enrolment = await harness.FlowAsync(flow => flow.CompleteSetupAsync(pending, code, CancellationToken.None));

    Assert.Equal(MfaSignInOutcome.SessionIssued, enrolment.SignIn.Outcome);
    var stored = harness.Reload(user.Id);
    Assert.NotEqual(stampBefore, stored.SecurityStamp);
    Assert.Equal(stored.SecurityStamp, enrolment.SignIn.Session!.FindFirstValue("security_stamp"));
    Assert.Contains(user.Id.ToString(), harness.Revoker.Subjects);
  }

  [Fact]
  public async Task BeginSetupAsync_WhenCodeNotConfirmed_LeavesUserWithoutSeed()
  {
    using var harness = new MfaHarness();
    var user = harness.Seed(Analyst, ["analyst"], MfaHarness.TenantOn);
    var pending = (await harness.PasswordAsync(Analyst)).Pending!;

    await harness.FlowAsync(flow => flow.BeginSetupAsync(pending, CancellationToken.None));

    Assert.Null(harness.Reload(user.Id).MfaSeedProtected);
  }

  [Fact]
  public async Task BeginSetupAsync_WithNewPendingStep_IssuesNewSeed()
  {
    using var harness = new MfaHarness();
    harness.Seed(Analyst, ["analyst"], MfaHarness.TenantOn);
    var first = (await harness.PasswordAsync(Analyst)).Pending!;
    var firstKey = (await harness.FlowAsync(flow => flow.BeginSetupAsync(first, CancellationToken.None))).ManualKey;
    var second = (await harness.PasswordAsync(Analyst)).Pending!;

    var secondKey = (await harness.FlowAsync(flow => flow.BeginSetupAsync(second, CancellationToken.None))).ManualKey;

    Assert.NotEqual(firstKey, secondKey);
  }

  [Fact]
  public async Task BeginSetupAsync_WhenCalledAgainInSameStep_KeepsSeed()
  {
    using var harness = new MfaHarness();
    harness.Seed(Analyst, ["analyst"], MfaHarness.TenantOn);
    var pending = (await harness.PasswordAsync(Analyst)).Pending!;
    var firstKey = (await harness.FlowAsync(flow => flow.BeginSetupAsync(pending, CancellationToken.None))).ManualKey;

    var againKey = (await harness.FlowAsync(flow => flow.BeginSetupAsync(pending, CancellationToken.None))).ManualKey;

    Assert.Equal(firstKey, againKey);
  }

  [Fact]
  public async Task CompleteSetupAsync_WithCodeOfEarlierStepSeed_ReturnsInvalidCode()
  {
    using var harness = new MfaHarness();
    harness.Seed(Analyst, ["analyst"], MfaHarness.TenantOn);
    var first = (await harness.PasswordAsync(Analyst)).Pending!;
    var firstKey = (await harness.FlowAsync(flow => flow.BeginSetupAsync(first, CancellationToken.None))).ManualKey;
    var second = (await harness.PasswordAsync(Analyst)).Pending!;
    await harness.FlowAsync(flow => flow.BeginSetupAsync(second, CancellationToken.None));
    var oldCode = harness.CurrentCode(TestTotp.FromBase32(firstKey));

    var enrolment = await harness.FlowAsync(flow => flow.CompleteSetupAsync(second, oldCode, CancellationToken.None));

    Assert.Equal(MfaSignInOutcome.InvalidCode, enrolment.SignIn.Outcome);
  }

  [Fact]
  public async Task RecoveryAsync_WithUnusedRecoveryCode_IssuesSessionAndAudits()
  {
    using var harness = new MfaHarness();
    var enrolled = await harness.SeedEnrolledAsync(Analyst, ["analyst"], MfaHarness.TenantOn);
    var pending = (await harness.PasswordAsync(Analyst)).Pending!;

    var result = await harness.RecoveryAsync(pending, enrolled.RecoveryCodes[0]);

    Assert.Equal(MfaSignInOutcome.SessionIssued, result.Outcome);
    Assert.Single(harness.Database.CodesOf(enrolled.User.Id), code => code.UsedAt is not null);
    Assert.Contains(harness.Database.Audits, entry => entry.Action == "user.mfa_recovery_used" && entry.Target.Id == enrolled.User.Id);
  }

  [Fact]
  public async Task RecoveryAsync_WithUsedRecoveryCode_ReturnsInvalidCode()
  {
    using var harness = new MfaHarness();
    var enrolled = await harness.SeedEnrolledAsync(Analyst, ["analyst"], MfaHarness.TenantOn);
    await harness.RecoveryAsync((await harness.PasswordAsync(Analyst)).Pending!, enrolled.RecoveryCodes[0]);
    var second = (await harness.PasswordAsync(Analyst)).Pending!;

    var result = await harness.RecoveryAsync(second, enrolled.RecoveryCodes[0]);

    Assert.Equal(MfaSignInOutcome.InvalidCode, result.Outcome);
    Assert.Null(result.Session);
  }

  [Fact]
  public async Task RegenerateRecoveryCodesAsync_WithCurrentCode_ReturnsTenNewCodes()
  {
    using var harness = new MfaHarness();
    var enrolled = await harness.SeedEnrolledAsync(Analyst, ["analyst"], MfaHarness.TenantOn);
    var code = harness.CurrentCode(enrolled.Secret);

    var result = await harness.FlowAsync(flow => flow.RegenerateRecoveryCodesAsync(enrolled.User.Id, code, CancellationToken.None));

    Assert.True(result.Regenerated);
    Assert.Equal(10, result.Codes.Count);
    Assert.Empty(result.Codes.Intersect(enrolled.RecoveryCodes, StringComparer.Ordinal));
  }

  [Fact]
  public async Task OtpAuthUri_WithConfiguredIssuer_LabelsAccountWithIssuer()
  {
    using var harness = new MfaHarness();
    const string email = "ana@tenant.test";

    var uri = await harness.WithAsync<MfaSecrets, string>(secrets => Task.FromResult(secrets.OtpAuthUri(email, secrets.NewProtectedSeed())));

    Assert.StartsWith($"otpauth://totp/{Uri.EscapeDataString(MfaHarness.Issuer + ":" + email)}?secret=", uri, StringComparison.Ordinal);
    Assert.EndsWith("&issuer=" + Uri.EscapeDataString(MfaHarness.Issuer), uri, StringComparison.Ordinal);
  }
}
