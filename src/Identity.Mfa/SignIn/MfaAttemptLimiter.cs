using System.Collections.Frozen;
using Microsoft.Extensions.Logging;

namespace Identity.Mfa;

public sealed class MfaAttemptLimiter
{
  public const int PasswordFailuresPerAccount = 10;
  public const int PasswordFailuresPerIp = 30;
  public const int CodeFailuresPerAccount = 10;
  public const int CodeFailuresPerIp = 30;
  public const string AccountPartition = "account";
  public const string IpPartition = "ip";

  public static readonly TimeSpan Window = TimeSpan.FromMinutes(15);

  private static readonly FrozenDictionary<MfaAttemptKind, Limits> LimitsByKind = new Dictionary<MfaAttemptKind, Limits>
  {
    [MfaAttemptKind.Password] = new Limits(PasswordFailuresPerAccount, PasswordFailuresPerIp),
    [MfaAttemptKind.Code] = new Limits(CodeFailuresPerAccount, CodeFailuresPerIp),
  }.ToFrozenDictionary();

  private readonly IMfaAttemptFailureStore _failures;
  private readonly TimeProvider _clock;
  private readonly ILogger<MfaAttemptLimiter> _logger;

  public MfaAttemptLimiter(IMfaAttemptFailureStore failures, TimeProvider clock, ILogger<MfaAttemptLimiter> logger)
  {
    _failures = failures;
    _clock = clock;
    _logger = logger;
  }

  /// <summary>True, and logged, when the account or IP used up its failed attempts of this kind.</summary>
  public async Task<bool> IsLockedAsync(MfaAttemptKind kind, string account, string clientIp, CancellationToken ct)
  {
    var limits = LimitsByKind[kind];
    var since = _clock.GetUtcNow() - Window;
    string partition;
    if (await _failures.CountSinceAsync(kind, new MfaFailureKey(AccountPartition, account), since, ct) >= limits.Account)
      partition = AccountPartition;
    else if (HasAddress(clientIp) && await _failures.CountSinceAsync(kind, new MfaFailureKey(IpPartition, clientIp), since, ct) >= limits.Ip)
      partition = IpPartition;
    else
      return false;
    _logger.LogWarning("Sign-in {Kind} attempts locked out for the {Partition} partition", kind, partition);
    return true;
  }

  /// <summary>Counts one failed attempt of this kind against the account and, when known, the IP.</summary>
  public Task RecordFailureAsync(MfaAttemptKind kind, string account, string clientIp, CancellationToken ct)
  {
    var now = _clock.GetUtcNow();
    List<MfaFailureKey> keys = [new(AccountPartition, account)];
    if (HasAddress(clientIp))
      keys.Add(new MfaFailureKey(IpPartition, clientIp));
    return _failures.AddAsync(kind, keys, now, now - Window, ct);
  }

  private static bool HasAddress(string clientIp) => !string.IsNullOrEmpty(clientIp);

  private sealed record Limits(int Account, int Ip);
}
