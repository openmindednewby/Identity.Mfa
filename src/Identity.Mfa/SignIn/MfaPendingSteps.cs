namespace Identity.Mfa;

public sealed class MfaPendingSteps
{
  public const int MaxFailures = 5;

  public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(5);

  private readonly IMfaPendingStepStore _store;
  private readonly TimeProvider _clock;

  public MfaPendingSteps(IMfaPendingStepStore store, TimeProvider clock)
  {
    _store = store;
    _clock = clock;
  }

  /// <summary>Starts a pending step for the user that lives five minutes, stored for every instance.</summary>
  public async Task<MfaPendingStep> IssueAsync(IMfaUser user, MfaStepPurpose purpose, CancellationToken ct)
  {
    ArgumentNullException.ThrowIfNull(user);
    var now = _clock.GetUtcNow();
    var step = new MfaPendingStep(Guid.NewGuid(), user.Id, user.SecurityStamp);
    await _store.AddAsync(new MfaPendingStepState(step.StepId, user.Id, purpose, now + Lifetime, Failures: 0, ProtectedSeed: null, SecurityStamp: user.SecurityStamp), now, ct);
    return step;
  }

  /// <summary>True when the step is live, belongs to its user, serves the purpose and has failures left.</summary>
  public async Task<bool> IsLiveAsync(MfaPendingStep? step, MfaStepPurpose purpose, CancellationToken ct)
  {
    if (step is null || await _store.FindAsync(step.StepId, ct) is not { } entry)
      return false;
    var serves = entry.UserId == step.UserId && entry.Purpose == purpose
        && (entry.SecurityStamp is null || string.Equals(entry.SecurityStamp, step.SecurityStamp, StringComparison.Ordinal));
    return serves && entry.ExpiresAt > _clock.GetUtcNow() && entry.Failures < MaxFailures;
  }

  /// <summary>The protected seed bound to this setup step, made once by newSeed; null when the step is unknown.</summary>
  public Task<string?> SetupSeedAsync(MfaPendingStep step, Func<string> newSeed, CancellationToken ct)
  {
    ArgumentNullException.ThrowIfNull(step);
    return _store.BindSeedAsync(step.StepId, newSeed, ct);
  }

  /// <summary>The protected seed already bound to this step, or null.</summary>
  public async Task<string?> BoundSeedAsync(MfaPendingStep step, CancellationToken ct)
  {
    ArgumentNullException.ThrowIfNull(step);
    return (await _store.FindAsync(step.StepId, ct))?.ProtectedSeed;
  }

  /// <summary>Counts one code attempt on the step before the check; false when unknown or out of attempts.</summary>
  public async Task<bool> TryReserveAttemptAsync(MfaPendingStep step, CancellationToken ct)
  {
    ArgumentNullException.ThrowIfNull(step);
    return await _store.AddFailureAsync(step.StepId, ct) is { } attempts && attempts <= MaxFailures;
  }

  /// <summary>Ends the step; it can no longer be used.</summary>
  public Task EndAsync(MfaPendingStep step, CancellationToken ct)
  {
    ArgumentNullException.ThrowIfNull(step);
    return _store.RemoveAsync(step.StepId, ct);
  }
}
