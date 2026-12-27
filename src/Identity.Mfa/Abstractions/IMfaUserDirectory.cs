namespace Identity.Mfa;

public interface IMfaUserDirectory
{
  /// <summary>The tracked user with this normalized email, or null.</summary>
  Task<IMfaUser?> FindByEmailAsync(string normalizedEmail, CancellationToken ct);

  /// <summary>True when the password matches the user's stored password.</summary>
  bool VerifyPassword(IMfaUser user, string password);
}
