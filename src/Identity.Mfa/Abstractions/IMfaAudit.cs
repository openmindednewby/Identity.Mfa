namespace Identity.Mfa;

public interface IMfaAudit
{
  /// <summary>Queues an audit entry for the next save of the user store.</summary>
  void Add(MfaAuditEntry entry);
}
