using System.Security.Claims;
using Microsoft.AspNetCore.Identity;

namespace Identity.Mfa.Tests.Harness;

internal sealed class TestUser : IMfaUser
{
  public Guid Id { get; init; } = Guid.NewGuid();
  public string Email { get; init; } = string.Empty;
  public string? DisplayName { get; init; }
  public IReadOnlyCollection<string> Roles { get; init; } = [];
  public Guid? TenantId { get; init; }
  public bool Active { get; init; } = true;
  public string SecurityStamp { get; set; } = Guid.NewGuid().ToString("N");
  public string? MfaSeedProtected { get; set; }
  public DateTimeOffset? MfaEnrolledAt { get; set; }
  public long? MfaLastUsedStep { get; set; }

  public TestUser Copy() => new()
  {
    Id = Id, Email = Email, DisplayName = DisplayName, Roles = Roles, TenantId = TenantId, Active = Active,
    SecurityStamp = SecurityStamp, MfaSeedProtected = MfaSeedProtected, MfaEnrolledAt = MfaEnrolledAt, MfaLastUsedStep = MfaLastUsedStep,
  };
}

internal sealed class TestRecoveryCode : IMfaRecoveryCode
{
  public Guid Id { get; init; } = Guid.NewGuid();
  public Guid UserId { get; init; }
  public string CodeHash { get; init; } = string.Empty;
  public DateTimeOffset? UsedAt { get; set; }

  public TestRecoveryCode Copy() => new() { Id = Id, UserId = UserId, CodeHash = CodeHash, UsedAt = UsedAt };
}

internal sealed record TestCommit(
    IReadOnlyCollection<TestUser> Users,
    IReadOnlyCollection<TestRecoveryCode> Codes,
    IReadOnlyDictionary<Guid, IReadOnlyList<string>> Replacements,
    IReadOnlyList<MfaAuditEntry> Audits);

internal sealed class TestMfaDatabase
{
  private readonly Lock _gate = new();
  private readonly Dictionary<Guid, TestUser> _users = [];
  private readonly Dictionary<Guid, string> _passwords = [];
  private readonly List<TestRecoveryCode> _codes = [];
  private readonly List<MfaAuditEntry> _audits = [];

  public InMemoryPendingStepStore Steps { get; } = new();
  public InMemoryFailureStore Failures { get; } = new();
  public TestRolePolicy Policy { get; } = new();

  public TestGate Lookups { get; } = new();

  public IReadOnlyList<MfaAuditEntry> Audits
  {
    get
    {
      lock (_gate)
        return [.. _audits];
    }
  }

  public void Add(TestUser user, string passwordHash)
  {
    lock (_gate)
    {
      _users[user.Id] = user.Copy();
      _passwords[user.Id] = passwordHash;
    }
  }

  public TestUser? Find(Guid id)
  {
    lock (_gate)
      return _users.TryGetValue(id, out var user) ? user.Copy() : null;
  }

  public TestUser? FindByEmail(string email)
  {
    lock (_gate)
      return _users.Values.FirstOrDefault(u => string.Equals(u.Email, email, StringComparison.Ordinal))?.Copy();
  }

  public string PasswordHashOf(Guid id)
  {
    lock (_gate)
      return _passwords[id];
  }

  public IReadOnlyList<TestRecoveryCode> CodesOf(Guid userId)
  {
    lock (_gate)
      return _codes.Where(c => c.UserId == userId).Select(c => c.Copy()).ToList();
  }

  public void Commit(TestCommit commit)
  {
    lock (_gate)
    {
      foreach (var user in commit.Users)
        _users[user.Id] = user.Copy();
      foreach (var code in commit.Codes)
        _codes.Where(stored => stored.Id == code.Id).ToList().ForEach(stored => stored.UsedAt = code.UsedAt);
      foreach (var (userId, hashes) in commit.Replacements)
      {
        _codes.RemoveAll(c => c.UserId == userId);
        _codes.AddRange(hashes.Select(hash => new TestRecoveryCode { UserId = userId, CodeHash = hash }));
      }
      _audits.AddRange(commit.Audits);
    }
  }
}

internal sealed class TestMfaUnit : IMfaUserStore, IMfaUserDirectory, IMfaAudit
{
  private readonly TestMfaDatabase _db;
  private readonly IPasswordHasher<IMfaUser> _hasher;
  private readonly Dictionary<Guid, TestUser> _users = [];
  private readonly List<TestRecoveryCode> _codes = [];
  private readonly Dictionary<Guid, IReadOnlyList<string>> _replacements = [];
  private readonly List<MfaAuditEntry> _audits = [];

  public TestMfaUnit(TestMfaDatabase db, IPasswordHasher<IMfaUser> hasher)
  {
    _db = db;
    _hasher = hasher;
  }

  public Task<IMfaUser?> FindUserAsync(Guid userId, CancellationToken ct) => Task.FromResult<IMfaUser?>(Track(_db.Find(userId)));

  public async Task<IMfaUser?> FindByEmailAsync(string normalizedEmail, CancellationToken ct)
  {
    await _db.Lookups.PassAsync();
    return Track(_db.FindByEmail(normalizedEmail));
  }

  public bool VerifyPassword(IMfaUser user, string password) =>
      _hasher.VerifyHashedPassword(user, _db.PasswordHashOf(user.Id), password) != PasswordVerificationResult.Failed;

  public Task<IReadOnlyList<IMfaRecoveryCode>> RecoveryCodesAsync(Guid userId, CancellationToken ct)
  {
    var codes = _db.CodesOf(userId);
    _codes.AddRange(codes);
    return Task.FromResult<IReadOnlyList<IMfaRecoveryCode>>([.. codes]);
  }

  public Task ReplaceRecoveryCodesAsync(Guid userId, IReadOnlyList<string> codeHashes, CancellationToken ct)
  {
    _replacements[userId] = codeHashes;
    return Task.CompletedTask;
  }

  public void Add(MfaAuditEntry entry) => _audits.Add(entry);

  public Task<bool> TrySaveAsync(CancellationToken ct)
  {
    _db.Commit(new TestCommit([.. _users.Values], [.. _codes], new Dictionary<Guid, IReadOnlyList<string>>(_replacements), [.. _audits]));
    _replacements.Clear();
    _audits.Clear();
    return Task.FromResult(true);
  }

  private TestUser? Track(TestUser? loaded)
  {
    if (loaded is null)
      return null;
    if (_users.TryGetValue(loaded.Id, out var tracked))
      return tracked;
    _users[loaded.Id] = loaded;
    return loaded;
  }
}

internal sealed class TestRolePolicy : IMfaRolePolicy
{
  public const string AdminRole = "admin";
  public const string TenantClaim = "tenant_id";

  private readonly HashSet<Guid> _requiringTenants = [];

  public void RequireFor(Guid tenantId, bool required)
  {
    if (required)
      _requiringTenants.Add(tenantId);
    else
      _requiringTenants.Remove(tenantId);
  }

  public Task<bool> IsSecondFactorRequiredAsync(IMfaUser user, CancellationToken ct) =>
      Task.FromResult(((TestUser)user).TenantId is not { } tenant || _requiringTenants.Contains(tenant));

  public bool MayReset(ClaimsPrincipal caller, IMfaUser target) =>
      caller.IsInRole(AdminRole)
      && string.Equals(caller.FindFirstValue(TenantClaim), ((TestUser)target).TenantId?.ToString("D"), StringComparison.Ordinal);
}
