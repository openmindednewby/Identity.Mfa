using Microsoft.AspNetCore.Identity;

namespace Identity.Mfa;

public sealed class MfaDummyPassword
{
  private readonly IPasswordHasher<IMfaUser> _hasher;
  private readonly Lazy<string> _hash;

  public MfaDummyPassword(IPasswordHasher<IMfaUser> hasher)
  {
    _hasher = hasher;
    _hash = new Lazy<string>(() => hasher.HashPassword(Placeholder.Instance, Guid.NewGuid().ToString("N")));
  }

  /// <summary>Spends one password verification, so an unknown or inactive account answers as slowly as a real one.</summary>
  public void Verify(string password) => _ = _hasher.VerifyHashedPassword(Placeholder.Instance, _hash.Value, password);

  private sealed class Placeholder : IMfaUser
  {
    public static readonly Placeholder Instance = new();

    public Guid Id => Guid.Empty;
    public string Email => string.Empty;
    public string? DisplayName => null;
    public IReadOnlyCollection<string> Roles => [];
    public bool Active => false;
    public string SecurityStamp { get; set; } = string.Empty;
    public string? MfaSeedProtected { get; set; }
    public DateTimeOffset? MfaEnrolledAt { get; set; }
    public long? MfaLastUsedStep { get; set; }
  }
}
