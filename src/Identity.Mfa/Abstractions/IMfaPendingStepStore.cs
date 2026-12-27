namespace Identity.Mfa;

public interface IMfaPendingStepStore
{
  /// <summary>Stores a new pending step and drops steps that expired by now.</summary>
  Task AddAsync(MfaPendingStepState step, DateTimeOffset now, CancellationToken ct);

  /// <summary>The stored step as last saved by any instance, or null.</summary>
  Task<MfaPendingStepState?> FindAsync(Guid stepId, CancellationToken ct);

  /// <summary>The seed bound to the step, binding newSeed when none is bound yet; null when the step is unknown.</summary>
  Task<string?> BindSeedAsync(Guid stepId, Func<string> newSeed, CancellationToken ct);

  /// <summary>Atomically adds one to the step's failures and returns the new count; null when unknown.</summary>
  Task<int?> AddFailureAsync(Guid stepId, CancellationToken ct);

  /// <summary>Deletes the step.</summary>
  Task RemoveAsync(Guid stepId, CancellationToken ct);
}
