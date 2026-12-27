namespace Identity.Mfa;

public interface IMfaUser
{
  /// <summary>The account id; its text form is the session subject.</summary>
  Guid Id { get; }

  /// <summary>The normalized sign-in email.</summary>
  string Email { get; }

  /// <summary>The name shown in the session, or null to show the email.</summary>
  string? DisplayName { get; }

  /// <summary>The role names put on the session.</summary>
  IReadOnlyCollection<string> Roles { get; }

  /// <summary>False when the account may not sign in.</summary>
  bool Active { get; }

  /// <summary>Changes whenever existing sessions and pending steps must stop working.</summary>
  string SecurityStamp { get; set; }

  /// <summary>The Data Protection sealed TOTP seed, or null when none is set.</summary>
  string? MfaSeedProtected { get; set; }

  /// <summary>When the second factor was confirmed, or null when not enrolled.</summary>
  DateTimeOffset? MfaEnrolledAt { get; set; }

  /// <summary>The last accepted TOTP time step, so a code is never accepted twice.</summary>
  long? MfaLastUsedStep { get; set; }
}
