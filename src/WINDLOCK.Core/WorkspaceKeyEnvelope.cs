using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Windlock.Core;

/// <summary>
/// A versioned key envelope for a future mounted workspace. The data-encryption key is
/// protected twice: by a non-exportable Windows TPM key and by an independent recovery
/// passphrase. The envelope contains wrapped key material only, never the clear key.
/// </summary>
public sealed class WorkspaceKeyEnvelope
{
    public const int CurrentFormatVersion = 1;
    public const int MinimumRecoveryPasswordLength = 16;
    public const int RecoveryPbkdf2Iterations = 1_200_000;
    public const int DataEncryptionKeyLength = 32;

    private const string RecoveryKdfName = "PBKDF2-HMAC-SHA-256";
    private const string TpmProviderName = "Microsoft Platform Crypto Provider";
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = false,
        MaxDepth = 8
    };

    public int FormatVersion { get; init; }
    public string WorkspaceId { get; init; } = "";
    public string KeyProtection { get; init; } = "";
    public string TpmProvider { get; init; } = "";
    public string TpmKeyName { get; init; } = "";
    public string TpmWrappedKey { get; init; } = "";
    public string RecoveryKdf { get; init; } = "";
    public int RecoveryIterations { get; init; }
    public string RecoverySalt { get; init; } = "";
    public string RecoveryNonce { get; init; } = "";
    public string RecoveryWrappedKey { get; init; } = "";

    /// <summary>Create a TPM + recovery-password envelope for a 256-bit workspace key.</summary>
    [SupportedOSPlatform("windows")]
    public static WorkspaceKeyEnvelope Create(Guid workspaceId, ReadOnlySpan<byte> dataEncryptionKey, string recoveryPassword)
    {
        if (workspaceId == Guid.Empty) throw new ArgumentException("Workspace ID cannot be empty.", nameof(workspaceId));
        ValidateDataEncryptionKey(dataEncryptionKey);
        ValidateRecoveryPassword(recoveryPassword);

        TpmKeySlot slot = TpmKeyProtector.CreateAndWrap(workspaceId, dataEncryptionKey);
        byte[] salt = RandomNumberGenerator.GetBytes(16);
        byte[] nonce = RandomNumberGenerator.GetBytes(12);
        byte[] recoveryKey = DeriveRecoveryKey(recoveryPassword, salt, RecoveryPbkdf2Iterations);
        byte[] wrapped = new byte[DataEncryptionKeyLength + 16];

        try
        {
            using var aes = new AesGcm(recoveryKey, 16);
            aes.Encrypt(nonce, dataEncryptionKey, wrapped.AsSpan(0, DataEncryptionKeyLength),
                wrapped.AsSpan(DataEncryptionKeyLength, 16), BuildRecoveryAad(workspaceId));
            return new WorkspaceKeyEnvelope
            {
                FormatVersion = CurrentFormatVersion,
                WorkspaceId = workspaceId.ToString("N"),
                KeyProtection = "TPM+RecoveryPassword",
                TpmProvider = TpmProviderName,
                TpmKeyName = slot.KeyName,
                TpmWrappedKey = Convert.ToBase64String(slot.WrappedKey),
                RecoveryKdf = RecoveryKdfName,
                RecoveryIterations = RecoveryPbkdf2Iterations,
                RecoverySalt = Convert.ToBase64String(salt),
                RecoveryNonce = Convert.ToBase64String(nonce),
                RecoveryWrappedKey = Convert.ToBase64String(wrapped)
            };
        }
        catch
        {
            TpmKeyProtector.TryDelete(slot.KeyName);
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(recoveryKey);
            CryptographicOperations.ZeroMemory(wrapped);
            CryptographicOperations.ZeroMemory(salt);
            CryptographicOperations.ZeroMemory(nonce);
        }
    }

    /// <summary>Unlock using the TPM on the machine and Windows user profile that created the binding.</summary>
    [SupportedOSPlatform("windows")]
    public byte[] UnlockWithTpm()
    {
        ValidateEnvelope();
        Guid id = ParseWorkspaceId();
        byte[] cipher = Decode(TpmWrappedKey, 256, "TPM-wrapped key");
        try { return TpmKeyProtector.Unwrap(id, TpmKeyName, cipher); }
        finally { CryptographicOperations.ZeroMemory(cipher); }
    }

    /// <summary>
    /// Unlock using the separate recovery passphrase. The returned 32-byte key belongs to
    /// the caller and must be zeroed with CryptographicOperations.ZeroMemory when no longer needed.
    /// </summary>
    public byte[] UnlockWithRecoveryPassword(string recoveryPassword)
    {
        ValidateEnvelope();
        ValidateRecoveryPassword(recoveryPassword);

        Guid id = ParseWorkspaceId();
        byte[] salt = Decode(RecoverySalt, 16, "recovery salt");
        byte[] nonce = Decode(RecoveryNonce, 12, "recovery nonce");
        byte[] wrapped = Decode(RecoveryWrappedKey, DataEncryptionKeyLength + 16, "recovery-wrapped key");
        byte[] recoveryKey = DeriveRecoveryKey(recoveryPassword, salt, RecoveryIterations);
        byte[] plaintext = new byte[DataEncryptionKeyLength];

        try
        {
            using var aes = new AesGcm(recoveryKey, 16);
            aes.Decrypt(nonce,
                wrapped.AsSpan(0, DataEncryptionKeyLength),
                wrapped.AsSpan(DataEncryptionKeyLength, 16),
                plaintext,
                BuildRecoveryAad(id));
            return plaintext;
        }
        catch (CryptographicException ex)
        {
            CryptographicOperations.ZeroMemory(plaintext);
            throw new CryptographicException("Recovery authentication failed. The recovery password may be incorrect or this envelope may have been modified.", ex);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(recoveryKey);
            CryptographicOperations.ZeroMemory(salt);
            CryptographicOperations.ZeroMemory(nonce);
            CryptographicOperations.ZeroMemory(wrapped);
        }
    }

    /// <summary>Delete the TPM key binding after the workspace has been safely migrated or retired.</summary>
    [SupportedOSPlatform("windows")]
    public void DeleteTpmBinding()
    {
        ValidateEnvelope();
        TpmKeyProtector.Delete(ParseWorkspaceId(), TpmKeyName);
    }

    public byte[] ToJson()
    {
        ValidateEnvelope();
        return JsonSerializer.SerializeToUtf8Bytes(this, JsonOptions);
    }

    public static WorkspaceKeyEnvelope FromJson(ReadOnlySpan<byte> json)
    {
        if (json.IsEmpty || json.Length > 16 * 1024)
            throw new InvalidDataException("Workspace key envelope size is invalid.");

        WorkspaceKeyEnvelope? envelope;
        try
        {
            envelope = JsonSerializer.Deserialize<WorkspaceKeyEnvelope>(json, JsonOptions);
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException("Workspace key envelope is not valid JSON.", ex);
        }

        if (envelope is null) throw new InvalidDataException("Workspace key envelope is empty.");
        envelope.ValidateEnvelope();
        return envelope;
    }

    private void ValidateEnvelope()
    {
        if (FormatVersion != CurrentFormatVersion)
            throw new InvalidDataException("Workspace key envelope version is not supported.");
        if (!Guid.TryParseExact(WorkspaceId, "N", out Guid id) || id == Guid.Empty)
            throw new InvalidDataException("Workspace key envelope has an invalid workspace ID.");
        if (!string.Equals(KeyProtection, "TPM+RecoveryPassword", StringComparison.Ordinal) ||
            !string.Equals(TpmProvider, TpmProviderName, StringComparison.Ordinal) ||
            !string.Equals(TpmKeyName, TpmKeyProtector.GetKeyName(id), StringComparison.Ordinal))
            throw new InvalidDataException("Workspace key envelope has an unsupported TPM binding.");
        if (!string.Equals(RecoveryKdf, RecoveryKdfName, StringComparison.Ordinal) ||
            RecoveryIterations != RecoveryPbkdf2Iterations)
            throw new InvalidDataException("Workspace key envelope uses unsupported recovery parameters.");

        byte[] tpm = Decode(TpmWrappedKey, 256, "TPM-wrapped key");
        byte[] salt = Decode(RecoverySalt, 16, "recovery salt");
        byte[] nonce = Decode(RecoveryNonce, 12, "recovery nonce");
        byte[] wrapped = Decode(RecoveryWrappedKey, DataEncryptionKeyLength + 16, "recovery-wrapped key");
        CryptographicOperations.ZeroMemory(tpm);
        CryptographicOperations.ZeroMemory(salt);
        CryptographicOperations.ZeroMemory(nonce);
        CryptographicOperations.ZeroMemory(wrapped);
    }

    private Guid ParseWorkspaceId() => Guid.ParseExact(WorkspaceId, "N");

    private static void ValidateDataEncryptionKey(ReadOnlySpan<byte> key)
    {
        if (key.Length != DataEncryptionKeyLength)
            throw new ArgumentException("Workspace data-encryption key must be exactly 256 bits.", nameof(key));
    }

    private static void ValidateRecoveryPassword(string password)
    {
        if (string.IsNullOrEmpty(password) || password.Length < MinimumRecoveryPasswordLength)
            throw new ArgumentException($"Recovery password must contain at least {MinimumRecoveryPasswordLength} characters.", nameof(password));
        if (Encoding.UTF8.GetByteCount(password.Normalize(NormalizationForm.FormC)) > 1024)
            throw new ArgumentException("Recovery password is too long.", nameof(password));
    }

    private static byte[] DeriveRecoveryKey(string password, byte[] salt, int iterations)
    {
        byte[] passwordBytes = StrictUtf8.GetBytes(password.Normalize(NormalizationForm.FormC));
        try
        {
            return Rfc2898DeriveBytes.Pbkdf2(passwordBytes, salt, iterations, HashAlgorithmName.SHA256, 32);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
        }
    }

    private static byte[] BuildRecoveryAad(Guid workspaceId) =>
        StrictUtf8.GetBytes($"WINDLOCK-WORKSPACE-KEY|{CurrentFormatVersion}|{workspaceId:N}|RECOVERY");

    private static byte[] Decode(string value, int expectedLength, string field)
    {
        byte[] decoded;
        try { decoded = Convert.FromBase64String(value); }
        catch (FormatException ex) { throw new InvalidDataException($"Workspace key envelope has invalid {field} encoding.", ex); }

        if (decoded.Length != expectedLength)
        {
            CryptographicOperations.ZeroMemory(decoded);
            throw new InvalidDataException($"Workspace key envelope has invalid {field} length.");
        }
        return decoded;
    }
}
