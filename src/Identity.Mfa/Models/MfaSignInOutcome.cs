namespace Identity.Mfa;

public enum MfaSignInOutcome
{
  SessionIssued,
  CodeStepRequired,
  SetupRequired,
  InvalidCredentials,
  InvalidCode,
  PendingStepEnded,
  Throttled,
}
