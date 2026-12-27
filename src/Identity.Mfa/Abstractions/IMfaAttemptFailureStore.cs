namespace Identity.Mfa;

public interface IMfaAttemptFailureStore
{
  /// <summary>The failures of this kind recorded for the key after since, by any instance.</summary>
  Task<int> CountSinceAsync(MfaAttemptKind kind, MfaFailureKey key, DateTimeOffset since, CancellationToken ct);

  /// <summary>Records one failure at the given time for each key and drops failures older than expiredUpTo.</summary>
  Task AddAsync(MfaAttemptKind kind, IReadOnlyList<MfaFailureKey> keys, DateTimeOffset at, DateTimeOffset expiredUpTo, CancellationToken ct);
}
