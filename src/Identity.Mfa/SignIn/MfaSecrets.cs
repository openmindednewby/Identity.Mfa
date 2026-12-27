using System.Security.Cryptography;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using OtpNet;
using QRCoder;

namespace Identity.Mfa;

public sealed class MfaSecrets
{
  public const string SeedPurpose = "mfa-seed";
  public const int RecoveryCodeCount = 10;

  private const int SeedBytes = 20;
  private const int KeyGroup = 4;
  private const int CodeHalf = 5;
  private const int QrPixelsPerModule = 4;
  private const string CodeAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

  private static readonly TotpCheck Refused = new(false, 0);

  private readonly IDataProtector _seeds;
  private readonly IPasswordHasher<IMfaUser> _hasher;
  private readonly ITotpVerifier _totp;
  private readonly string _issuer;

  public MfaSecrets(IDataProtectionProvider protection, IPasswordHasher<IMfaUser> hasher, ITotpVerifier totp, IOptions<MfaOptions> options)
  {
    ArgumentNullException.ThrowIfNull(protection);
    ArgumentNullException.ThrowIfNull(options);
    _seeds = protection.CreateProtector(SeedPurpose);
    _hasher = hasher;
    _totp = totp;
    _issuer = options.Value.Issuer;
  }

  public string NewProtectedSeed() => _seeds.Protect(Base32Encoding.ToString(RandomNumberGenerator.GetBytes(SeedBytes)));

  public string ManualKey(string protectedSeed) =>
      string.Join(' ', _seeds.Unprotect(protectedSeed).Chunk(KeyGroup).Select(group => new string(group)));

  public string QrSvg(string email, string protectedSeed)
  {
    using var generator = new QRCodeGenerator();
    using var data = generator.CreateQrCode(OtpAuthUri(email, protectedSeed), QRCodeGenerator.ECCLevel.M);
    return new SvgQRCode(data).GetGraphic(QrPixelsPerModule);
  }

  /// <summary>The otpauth URI an authenticator app reads, labelled with the configured issuer.</summary>
  public string OtpAuthUri(string email, string protectedSeed)
  {
    var label = Uri.EscapeDataString($"{_issuer}:{email}");
    return $"otpauth://totp/{label}?secret={_seeds.Unprotect(protectedSeed)}&issuer={Uri.EscapeDataString(_issuer)}";
  }

  public TotpCheck CheckCode(IMfaUser user, string? code, DateTimeOffset at)
  {
    ArgumentNullException.ThrowIfNull(user);
    return user.MfaSeedProtected is null ? Refused : Verify(user.MfaSeedProtected, code, at, user.MfaLastUsedStep);
  }

  public TotpCheck CheckSetupCode(string protectedSeed, string? code, DateTimeOffset at) => Verify(protectedSeed, code, at, lastUsedStep: null);

  public MfaRecoveryCodeSet NewRecoveryCodes(IMfaUser user)
  {
    ArgumentNullException.ThrowIfNull(user);
    var plain = Enumerable.Range(0, RecoveryCodeCount).Select(_ => NewRecoveryCode()).ToList();
    var hashes = plain.Select(code => _hasher.HashPassword(user, Normalize(code))).ToList();
    return new MfaRecoveryCodeSet(plain, hashes);
  }

  public IMfaRecoveryCode? MatchRecoveryCode(IMfaUser user, IEnumerable<IMfaRecoveryCode> unused, string? typed)
  {
    var normalized = Normalize(typed);
    if (normalized.Length != CodeHalf * 2)
      return null;
    return unused.FirstOrDefault(row =>
        _hasher.VerifyHashedPassword(user, row.CodeHash, normalized) is PasswordVerificationResult.Success or PasswordVerificationResult.SuccessRehashNeeded);
  }

  private static string NewRecoveryCode()
  {
    var letters = RandomNumberGenerator.GetItems<char>(CodeAlphabet, CodeHalf * 2);
    return $"{new string(letters, 0, CodeHalf)}-{new string(letters, CodeHalf, CodeHalf)}";
  }

  private static string Normalize(string? typed) =>
      new((typed ?? string.Empty).Where(char.IsAsciiLetterOrDigit).Select(char.ToUpperInvariant).ToArray());

  private TotpCheck Verify(string protectedSeed, string? code, DateTimeOffset at, long? lastUsedStep) =>
      _totp.Verify(Base32Encoding.ToBytes(_seeds.Unprotect(protectedSeed)), (code ?? string.Empty).Trim(), at, lastUsedStep);
}
