namespace Identity.Mfa;

public interface ISessionRevoker
{
  /// <summary>Ends every session of the subject.</summary>
  Task RevokeAllAsync(string subject, CancellationToken cancellationToken);
}
