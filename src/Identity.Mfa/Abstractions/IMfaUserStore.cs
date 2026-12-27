namespace Identity.Mfa;

public interface IMfaUserStore
{
  /// <summary>The tracked user with this id, or null.</summary>
  Task<IMfaUser?> FindUserAsync(Guid userId, CancellationToken ct);

  /// <summary>Every tracked recovery code row of the user, used or not.</summary>
  Task<IReadOnlyList<IMfaRecoveryCode>> RecoveryCodesAsync(Guid userId, CancellationToken ct);

  /// <summary>Queues removal of the user's recovery codes and adds rows with the given hashes in their place.</summary>
  Task ReplaceRecoveryCodesAsync(Guid userId, IReadOnlyList<string> codeHashes, CancellationToken ct);

  /// <summary>Saves the queued changes and audit entries; false when a parallel write already changed the same row.</summary>
  Task<bool> TrySaveAsync(CancellationToken ct);
}
