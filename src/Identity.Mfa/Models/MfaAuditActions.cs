namespace Identity.Mfa;

public static class MfaAuditActions
{
  public const string Enrolled = "user.mfa_enrolled";
  public const string RecoveryUsed = "user.mfa_recovery_used";
  public const string RecoveryRegenerated = "user.mfa_recovery_regenerated";
  public const string Reset = "user.mfa_reset";
}
