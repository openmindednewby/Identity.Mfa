namespace Identity.Mfa;

public interface IMfaRecoveryCode
{
  /// <summary>The password-hasher hash of the normalized code.</summary>
  string CodeHash { get; }

  /// <summary>When the code was used, or null while unused.</summary>
  DateTimeOffset? UsedAt { get; set; }
}
