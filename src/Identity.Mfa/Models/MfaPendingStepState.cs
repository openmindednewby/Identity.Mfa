namespace Identity.Mfa;

public sealed record MfaPendingStepState(Guid StepId, Guid UserId, MfaStepPurpose Purpose, DateTimeOffset ExpiresAt, int Failures, string? ProtectedSeed, string? SecurityStamp);
