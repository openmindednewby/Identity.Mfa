namespace Identity.Mfa;

public sealed record MfaRecoveryCodeSet(IReadOnlyList<string> Plain, IReadOnlyList<string> Hashes);
