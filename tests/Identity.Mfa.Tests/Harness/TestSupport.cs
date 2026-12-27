using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Identity.Mfa.Tests.Harness;

internal sealed class InMemoryPendingStepStore : IMfaPendingStepStore
{
  private readonly Lock _gate = new();
  private readonly Dictionary<Guid, MfaPendingStepState> _steps = [];

  public TestGate FailureGate { get; } = new();

  public Task AddAsync(MfaPendingStepState step, DateTimeOffset now, CancellationToken ct)
  {
    lock (_gate)
    {
      foreach (var expired in _steps.Where(pair => pair.Value.ExpiresAt <= now).Select(pair => pair.Key).ToList())
        _steps.Remove(expired);
      _steps[step.StepId] = step;
    }
    return Task.CompletedTask;
  }

  public Task<MfaPendingStepState?> FindAsync(Guid stepId, CancellationToken ct)
  {
    lock (_gate)
      return Task.FromResult(_steps.GetValueOrDefault(stepId));
  }

  public Task<string?> BindSeedAsync(Guid stepId, Func<string> newSeed, CancellationToken ct)
  {
    lock (_gate)
    {
      if (!_steps.TryGetValue(stepId, out var step))
        return Task.FromResult<string?>(null);
      if (step.ProtectedSeed is { } bound)
        return Task.FromResult<string?>(bound);
      var seed = newSeed();
      _steps[stepId] = step with { ProtectedSeed = seed };
      return Task.FromResult<string?>(seed);
    }
  }

  public async Task<int?> AddFailureAsync(Guid stepId, CancellationToken ct)
  {
    await FailureGate.PassAsync();
    lock (_gate)
    {
      if (!_steps.TryGetValue(stepId, out var step))
        return null;
      _steps[stepId] = step with { Failures = step.Failures + 1 };
      return step.Failures + 1;
    }
  }

  public Task RemoveAsync(Guid stepId, CancellationToken ct)
  {
    lock (_gate)
      _steps.Remove(stepId);
    return Task.CompletedTask;
  }
}

internal sealed class InMemoryFailureStore : IMfaAttemptFailureStore
{
  private readonly Lock _gate = new();
  private readonly List<Failure> _failures = [];

  public Task<IReadOnlyDictionary<MfaFailureKey, int>> ReserveAsync(MfaAttempt attempt, DateTimeOffset expiredUpTo, CancellationToken ct)
  {
    lock (_gate)
    {
      _failures.RemoveAll(f => f.Attempt.At < expiredUpTo);
      _failures.AddRange(attempt.Keys.Select(key => new Failure(attempt, key)));
      IReadOnlyDictionary<MfaFailureKey, int> counts = attempt.Keys.Distinct().ToDictionary(
          key => key, key => _failures.Count(f => f.Attempt.Kind == attempt.Kind && f.Key == key));
      return Task.FromResult(counts);
    }
  }

  public Task ReleaseAsync(MfaAttempt attempt, CancellationToken ct)
  {
    lock (_gate)
      _failures.RemoveAll(f => f.Attempt.Id == attempt.Id);
    return Task.CompletedTask;
  }

  private sealed record Failure(MfaAttempt Attempt, MfaFailureKey Key);
}

internal sealed class TestGate
{
  private readonly Lock _lock = new();
  private TaskCompletionSource _open = Opened();

  public void Hold()
  {
    lock (_lock)
      _open = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
  }

  public void Release()
  {
    lock (_lock)
      _open.TrySetResult();
  }

  public Task PassAsync()
  {
    lock (_lock)
      return _open.Task;
  }

  private static TaskCompletionSource Opened()
  {
    var open = new TaskCompletionSource();
    open.SetResult();
    return open;
  }
}

internal sealed class RecordingHasher : IPasswordHasher<IMfaUser>
{
  private readonly PasswordHasher<IMfaUser> _inner;
  private int _verifications;

  public RecordingHasher(IOptions<PasswordHasherOptions> options) => _inner = new PasswordHasher<IMfaUser>(options);

  public int Verifications => Volatile.Read(ref _verifications);

  public string HashPassword(IMfaUser user, string password) => _inner.HashPassword(user, password);

  public PasswordVerificationResult VerifyHashedPassword(IMfaUser user, string hashedPassword, string providedPassword)
  {
    Interlocked.Increment(ref _verifications);
    return _inner.VerifyHashedPassword(user, hashedPassword, providedPassword);
  }
}

internal sealed class RecordingRevoker : ISessionRevoker
{
  private readonly Lock _gate = new();
  private readonly List<string> _subjects = [];

  public IReadOnlyList<string> Subjects
  {
    get
    {
      lock (_gate)
        return [.. _subjects];
    }
  }

  public Task RevokeAllAsync(string subject, CancellationToken cancellationToken)
  {
    lock (_gate)
      _subjects.Add(subject);
    return Task.CompletedTask;
  }
}

internal sealed class RecordingLog : ILoggerProvider
{
  private readonly Lock _gate = new();
  private readonly List<IReadOnlyDictionary<string, object?>> _warnings = [];

  public IReadOnlyList<IReadOnlyDictionary<string, object?>> Warnings
  {
    get
    {
      lock (_gate)
        return [.. _warnings];
    }
  }

  public ILogger CreateLogger(string categoryName) => new Category(this);

  public void Dispose()
  {
  }

  private sealed class Category : ILogger
  {
    private readonly RecordingLog _owner;

    public Category(RecordingLog owner) => _owner = owner;

    public IDisposable? BeginScope<TState>(TState state)
        where TState : notnull => null;

    public bool IsEnabled(LogLevel logLevel) => logLevel >= LogLevel.Warning;

    public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
    {
      if (!IsEnabled(logLevel))
        return;
      var fields = state is IEnumerable<KeyValuePair<string, object?>> pairs
          ? pairs.ToDictionary(pair => pair.Key, pair => pair.Value, StringComparer.Ordinal)
          : [];
      lock (_owner._gate)
        _owner._warnings.Add(fields);
    }
  }
}

internal static class TestTotp
{
  private const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

  public static string Code(byte[] secret, DateTimeOffset at)
  {
    Span<byte> counter = stackalloc byte[8];
    BinaryPrimitives.WriteInt64BigEndian(counter, at.ToUnixTimeSeconds() / 30);
    var hash = HMACSHA1.HashData(secret, counter);
    var offset = hash[^1] & 0x0F;
    var binary = BinaryPrimitives.ReadInt32BigEndian(hash.AsSpan(offset, 4)) & 0x7FFFFFFF;
    return (binary % 1_000_000).ToString("D6", CultureInfo.InvariantCulture);
  }

  public static string Wrong(string code) => (char)('0' + ((code[0] - '0' + 1) % 10)) + code[1..];

  public static byte[] FromBase32(string key)
  {
    var clean = key.Replace(" ", string.Empty, StringComparison.Ordinal).TrimEnd('=').ToUpperInvariant();
    var bytes = new List<byte>();
    int buffer = 0, bits = 0;
    foreach (var c in clean)
    {
      buffer = (buffer << 5) | Alphabet.IndexOf(c, StringComparison.Ordinal);
      bits += 5;
      if (bits < 8)
        continue;
      bytes.Add((byte)(buffer >> (bits - 8)));
      bits -= 8;
    }
    return [.. bytes];
  }
}
