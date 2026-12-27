using System.Security.Claims;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Identity.Mfa;

public sealed class MfaAdminReset
{
  private readonly IMfaUserStore _store;
  private readonly IMfaAudit _audit;
  private readonly IMfaRolePolicy _policy;
  private readonly ISessionRevoker _sessions;
  private readonly string _subjectClaim;
  private readonly TimeProvider _clock;
  private readonly ILogger<MfaAdminReset> _logger;

  public MfaAdminReset(
      IMfaUserStore store, IMfaAudit audit, IMfaRolePolicy policy, ISessionRevoker sessions,
      IOptions<MfaOptions> options, TimeProvider clock, ILogger<MfaAdminReset> logger)
  {
    ArgumentNullException.ThrowIfNull(options);
    _store = store;
    _audit = audit;
    _policy = policy;
    _sessions = sessions;
    _subjectClaim = options.Value.SubjectClaim;
    _clock = clock;
    _logger = logger;
  }

  /// <summary>Clears the target's second factor and recovery codes, ends every session and audits the actor.</summary>
  public async Task<MfaResetOutcome> ResetAsync(ClaimsPrincipal caller, Guid targetUserId, string reason, CancellationToken ct)
  {
    ArgumentNullException.ThrowIfNull(caller);
    var target = await _store.FindUserAsync(targetUserId, ct);
    if (target is null)
      return MfaResetOutcome.NotFound;
    if (!MayReset(caller, target))
      return MfaResetOutcome.Forbidden;
    if (string.IsNullOrWhiteSpace(reason))
      return MfaResetOutcome.ReasonRequired;
    target.MfaSeedProtected = null;
    target.MfaEnrolledAt = null;
    target.MfaLastUsedStep = null;
    target.SecurityStamp = Guid.NewGuid().ToString("N");
    await _store.ReplaceRecoveryCodesAsync(target.Id, [], ct);
    _audit.Add(new MfaAuditEntry(MfaAuditActions.Reset, target, caller, _clock.GetUtcNow()));
    if (!await _store.TrySaveAsync(ct))
      return MfaResetOutcome.Conflict;
    _logger.LogWarning("Second factor of user {TargetUserId} reset by {Actor}", target.Id, caller.FindFirstValue(_subjectClaim));
    await _sessions.RevokeAllAsync(target.Id.ToString(), ct);
    return MfaResetOutcome.Reset;
  }

  private bool MayReset(ClaimsPrincipal caller, IMfaUser target) =>
      !string.Equals(caller.FindFirstValue(_subjectClaim), target.Id.ToString(), StringComparison.OrdinalIgnoreCase)
      && _policy.MayReset(caller, target);
}
