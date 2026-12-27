namespace Identity.Mfa;

public sealed record MfaAttempt(Guid Id, MfaAttemptKind Kind, IReadOnlyList<MfaFailureKey> Keys, DateTimeOffset At);
