namespace Identity.Mfa;

public enum MfaResetOutcome
{
  Reset,
  Forbidden,
  NotFound,
  ReasonRequired,
  Conflict,
}
