namespace Identity.Mfa;

public interface IMfaAttemptFailureStore
{
  /// <summary>Atomically records the attempt per key, drops older than expiredUpTo, returns each key's count.</summary>
  Task<IReadOnlyDictionary<MfaFailureKey, int>> ReserveAsync(MfaAttempt attempt, DateTimeOffset expiredUpTo, CancellationToken ct);

  /// <summary>Removes the reserved attempt from every key it was recorded on.</summary>
  Task ReleaseAsync(MfaAttempt attempt, CancellationToken ct);
}
