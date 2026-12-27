namespace Identity.Mfa;

public sealed record MfaPendingStep(Guid StepId, Guid UserId, string SecurityStamp);
