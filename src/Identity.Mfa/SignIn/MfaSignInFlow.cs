using System.Security.Claims;

namespace Identity.Mfa;

public sealed class MfaSignInFlow
{
  private readonly IMfaUserDirectory _users;
  private readonly IMfaUserStore _store;
  private readonly IMfaAudit _audit;
  private readonly MfaRequirement _requirement;
  private readonly MfaPendingSteps _steps;
  private readonly MfaAttemptLimiter _limiter;
  private readonly MfaSecrets _secrets;
  private readonly MfaSessionPrincipal _principal;
  private readonly TimeProvider _clock;
  private readonly ISessionRevoker _sessions;

  public MfaSignInFlow(
      IMfaUserDirectory users, IMfaUserStore store, IMfaAudit audit, MfaRequirement requirement, MfaPendingSteps steps,
      MfaAttemptLimiter limiter, MfaSecrets secrets, MfaSessionPrincipal principal, TimeProvider clock, ISessionRevoker sessions)
  {
    _users = users;
    _store = store;
    _audit = audit;
    _requirement = requirement;
    _steps = steps;
    _limiter = limiter;
    _secrets = secrets;
    _principal = principal;
    _clock = clock;
    _sessions = sessions;
  }

  public async Task<MfaSignInResult> PasswordAsync(MfaPasswordAttempt attempt, CancellationToken ct)
  {
    ArgumentNullException.ThrowIfNull(attempt);
    var account = NormalizeEmail(attempt.Email);
    if (_requirement.Enabled && await _limiter.IsLockedAsync(MfaAttemptKind.Password, account, attempt.ClientIp, ct))
      return Refused(MfaSignInOutcome.Throttled);
    var user = await _users.FindByEmailAsync(account, ct);
    if (user is null || !user.Active || !_users.VerifyPassword(user, attempt.Password ?? string.Empty))
    {
      if (_requirement.Enabled)
        await _limiter.RecordFailureAsync(MfaAttemptKind.Password, account, attempt.ClientIp, ct);
      return Refused(MfaSignInOutcome.InvalidCredentials);
    }
    if (_requirement.Enabled && user.MfaEnrolledAt is not null)
      return new MfaSignInResult(MfaSignInOutcome.CodeStepRequired, null, await _steps.IssueAsync(user, MfaStepPurpose.Code, ct));
    if (await _requirement.IsRequiredAsync(user, ct))
      return new MfaSignInResult(MfaSignInOutcome.SetupRequired, null, await _steps.IssueAsync(user, MfaStepPurpose.Setup, ct));
    return new MfaSignInResult(MfaSignInOutcome.SessionIssued, Session(user, withOtp: false), null);
  }

  public async Task<MfaSignInResult> CodeAsync(MfaPendingStep pending, string code, string clientIp, CancellationToken ct)
  {
    var user = await LiveUserAsync(pending, MfaStepPurpose.Code, ct);
    if (user is null)
      return Refused(MfaSignInOutcome.PendingStepEnded);
    if (await _limiter.IsLockedAsync(MfaAttemptKind.Code, user.Email, clientIp, ct))
      return Refused(MfaSignInOutcome.Throttled);
    var check = _secrets.CheckCode(user, code, _clock.GetUtcNow());
    if (!check.Valid)
      return await FailedAsync(pending, user, clientIp, ct);
    user.MfaLastUsedStep = check.Step;
    return await _store.TrySaveAsync(ct) ? await CompletedAsync(pending, user, ct) : await FailedAsync(pending, user, clientIp, ct);
  }

  public async Task<MfaSignInResult> RecoveryAsync(MfaPendingStep pending, string recoveryCode, string clientIp, CancellationToken ct)
  {
    var user = await LiveUserAsync(pending, MfaStepPurpose.Code, ct);
    if (user is null)
      return Refused(MfaSignInOutcome.PendingStepEnded);
    if (await _limiter.IsLockedAsync(MfaAttemptKind.Code, user.Email, clientIp, ct))
      return Refused(MfaSignInOutcome.Throttled);
    var codes = await _store.RecoveryCodesAsync(user.Id, ct);
    var match = _secrets.MatchRecoveryCode(user, codes.Where(c => c.UsedAt is null), recoveryCode);
    if (match is null)
      return await FailedAsync(pending, user, clientIp, ct);
    match.UsedAt = _clock.GetUtcNow();
    _audit.Add(SelfAudit(MfaAuditActions.RecoveryUsed, user));
    return await _store.TrySaveAsync(ct) ? await CompletedAsync(pending, user, ct) : await FailedAsync(pending, user, clientIp, ct);
  }

  public async Task<MfaSetupStart> BeginSetupAsync(MfaPendingStep pending, CancellationToken ct)
  {
    var user = await LiveUserAsync(pending, MfaStepPurpose.Setup, ct);
    if (user is null || user.MfaEnrolledAt is not null)
      return MfaSetupStart.Ended;
    var seed = await _steps.SetupSeedAsync(pending, _secrets.NewProtectedSeed, ct);
    return seed is null ? MfaSetupStart.Ended : new MfaSetupStart(_secrets.ManualKey(seed), _secrets.QrSvg(user.Email, seed));
  }

  public async Task<MfaEnrolment> CompleteSetupAsync(MfaPendingStep pending, string firstCode, CancellationToken ct)
  {
    var user = await LiveUserAsync(pending, MfaStepPurpose.Setup, ct);
    var seed = await _steps.BoundSeedAsync(pending, ct);
    if (user is null || user.MfaEnrolledAt is not null || seed is null)
      return new MfaEnrolment(Refused(MfaSignInOutcome.PendingStepEnded), []);
    var check = _secrets.CheckSetupCode(seed, firstCode, _clock.GetUtcNow());
    if (!check.Valid)
    {
      await _steps.RecordFailureAsync(pending, ct);
      return new MfaEnrolment(Refused(MfaSignInOutcome.InvalidCode), []);
    }
    user.MfaSeedProtected = seed;
    user.SecurityStamp = Guid.NewGuid().ToString("N");
    user.MfaEnrolledAt = _clock.GetUtcNow();
    user.MfaLastUsedStep = check.Step;
    var recovery = await ReplaceRecoveryCodesAsync(user, ct);
    _audit.Add(SelfAudit(MfaAuditActions.Enrolled, user));
    if (!await _store.TrySaveAsync(ct))
      return new MfaEnrolment(Refused(MfaSignInOutcome.InvalidCode), []);
    await _sessions.RevokeAllAsync(user.Id.ToString(), ct);
    return new MfaEnrolment(await CompletedAsync(pending, user, ct), recovery.Plain);
  }

  /// <summary>Regenerates without a client IP, so only the per-account code limit applies.</summary>
  public Task<MfaRecoveryCodesResult> RegenerateRecoveryCodesAsync(Guid userId, string currentCode, CancellationToken ct) =>
      RegenerateRecoveryCodesAsync(userId, currentCode, string.Empty, ct);

  public async Task<MfaRecoveryCodesResult> RegenerateRecoveryCodesAsync(Guid userId, string currentCode, string clientIp, CancellationToken ct)
  {
    var user = await _store.FindUserAsync(userId, ct);
    if (user is not { Active: true, MfaEnrolledAt: not null })
      return MfaRecoveryCodesResult.Refused;
    if (await _limiter.IsLockedAsync(MfaAttemptKind.Code, user.Email, clientIp, ct))
      return MfaRecoveryCodesResult.Locked;
    var check = _secrets.CheckCode(user, currentCode, _clock.GetUtcNow());
    if (!check.Valid)
    {
      await _limiter.RecordFailureAsync(MfaAttemptKind.Code, user.Email, clientIp, ct);
      return MfaRecoveryCodesResult.Refused;
    }
    user.MfaLastUsedStep = check.Step;
    var recovery = await ReplaceRecoveryCodesAsync(user, ct);
    _audit.Add(SelfAudit(MfaAuditActions.RecoveryRegenerated, user));
    return await _store.TrySaveAsync(ct) ? new MfaRecoveryCodesResult(true, recovery.Plain) : MfaRecoveryCodesResult.Refused;
  }

  private static MfaSignInResult Refused(MfaSignInOutcome outcome) => new(outcome, null, null);

  private static string NormalizeEmail(string? email) => (email ?? string.Empty).Trim().ToLowerInvariant();

  private async Task<IMfaUser?> LiveUserAsync(MfaPendingStep? pending, MfaStepPurpose purpose, CancellationToken ct)
  {
    if (pending is null || !await _steps.IsLiveAsync(pending, purpose, ct))
      return null;
    var user = await _store.FindUserAsync(pending.UserId, ct);
    if (user is { Active: true } && string.Equals(user.SecurityStamp, pending.SecurityStamp, StringComparison.Ordinal))
      return user;
    await _steps.EndAsync(pending, ct);
    return null;
  }

  private async Task<MfaRecoveryCodeSet> ReplaceRecoveryCodesAsync(IMfaUser user, CancellationToken ct)
  {
    var recovery = _secrets.NewRecoveryCodes(user);
    await _store.ReplaceRecoveryCodesAsync(user.Id, recovery.Hashes, ct);
    return recovery;
  }

  private async Task<MfaSignInResult> FailedAsync(MfaPendingStep pending, IMfaUser user, string clientIp, CancellationToken ct)
  {
    await _limiter.RecordFailureAsync(MfaAttemptKind.Code, user.Email, clientIp, ct);
    await _steps.RecordFailureAsync(pending, ct);
    return Refused(MfaSignInOutcome.InvalidCode);
  }

  private async Task<MfaSignInResult> CompletedAsync(MfaPendingStep pending, IMfaUser user, CancellationToken ct)
  {
    await _steps.EndAsync(pending, ct);
    return new MfaSignInResult(MfaSignInOutcome.SessionIssued, Session(user, withOtp: true), null);
  }

  private ClaimsPrincipal Session(IMfaUser user, bool withOtp) =>
      _principal.Build(user, _clock.GetUtcNow(), withOtp, markMethods: _requirement.Enabled);

  private MfaAuditEntry SelfAudit(string action, IMfaUser user) => new(action, user, Caller: null, _clock.GetUtcNow());
}
