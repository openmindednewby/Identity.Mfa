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

  /// <summary>Counts one attempt on the account and IP; null, logged and taken back when either is over its limit.</summary>
  public async Task<MfaAttempt?> ReserveAsync(MfaAttemptKind kind, string account, string clientIp, CancellationToken ct)
  {
    var limits = LimitsByKind[kind];
    var now = _clock.GetUtcNow();
    var accountKey = new MfaFailureKey(AccountPartition, account);
    var ipKey = HasAddress(clientIp) ? new MfaFailureKey(IpPartition, clientIp) : null;
    var attempt = new MfaAttempt(Guid.NewGuid(), kind, ipKey is null ? [accountKey] : [accountKey, ipKey], now);
    var counts = await _failures.ReserveAsync(attempt, now - Window, ct);
    string partition;
    if (counts[accountKey] > limits.Account)
      partition = AccountPartition;
    else if (ipKey is not null && counts[ipKey] > limits.Ip)
      partition = IpPartition;
    else
      return attempt;
    await _failures.ReleaseAsync(attempt, ct);
    _logger.LogWarning("Sign-in {Kind} attempts locked out for the {Partition} partition", kind, partition);
    return null;
  }

  /// <summary>Takes back a reserved attempt that did not fail, so it counts against no limit.</summary>
  public Task ReleaseAsync(MfaAttempt attempt, CancellationToken ct) => _failures.ReleaseAsync(attempt, ct);

  private static bool HasAddress(string clientIp) => !string.IsNullOrEmpty(clientIp);

  private sealed record Limits(int Account, int Ip);
}
