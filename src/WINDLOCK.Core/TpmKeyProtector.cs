using System.Runtime.Versioning;
using System.Security.Cryptography;

namespace Windlock.Core;

/// <summary>A wrapped key slot that references a non-exportable TPM-backed CNG RSA key.</summary>
public sealed record TpmKeySlot(string KeyName, byte[] WrappedKey);

/// <summary>
/// Windows TPM-backed key wrapping through Microsoft's Platform Crypto Provider.
/// The private RSA key is persisted by the TPM provider and is never exportable.
/// This protects a workspace key at rest; the workspace key itself is still present in
/// application memory while the workspace is mounted.
/// </summary>
public static class TpmKeyProtector
{
    public const string ProviderName = "Microsoft Platform Crypto Provider";
    private const int RsaKeySize = 2048;
    private const int DataEncryptionKeyLength = 32;
    private const string KeyPrefix = "WINDLOCK-";

    public static string GetKeyName(Guid workspaceId)
    {
        if (workspaceId == Guid.Empty) throw new ArgumentException("Workspace ID cannot be empty.", nameof(workspaceId));
        return KeyPrefix + workspaceId.ToString("N");
    }

    [SupportedOSPlatform("windows")]
    public static TpmKeySlot CreateAndWrap(Guid workspaceId, ReadOnlySpan<byte> dataEncryptionKey)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("TPM-backed workspace unlock is available only on Windows.");
        if (workspaceId == Guid.Empty) throw new ArgumentException("Workspace ID cannot be empty.", nameof(workspaceId));
        if (dataEncryptionKey.Length != DataEncryptionKeyLength)
            throw new ArgumentException("Workspace key must be exactly 256 bits.", nameof(dataEncryptionKey));

        string name = GetKeyName(workspaceId);
        if (CngKey.Exists(name, CngProvider.MicrosoftPlatformCryptoProvider))
            throw new CryptographicException("A TPM key already exists for this workspace. Refusing to overwrite an existing key.");

        var parameters = new CngKeyCreationParameters
        {
            Provider = CngProvider.MicrosoftPlatformCryptoProvider,
            ExportPolicy = CngExportPolicies.None,
            KeyUsage = CngKeyUsages.Decryption,
            KeyCreationOptions = CngKeyCreationOptions.None
        };
        parameters.Parameters.Add(new CngProperty("Length", BitConverter.GetBytes(RsaKeySize), CngPropertyOptions.Persist));

        try
        {
            using CngKey key = CngKey.Create(CngAlgorithm.Rsa, name, parameters);
            using var rsa = new RSACng(key);
            if (rsa.KeySize != RsaKeySize)
                throw new CryptographicException("TPM provider returned an unexpected RSA key size.");

            byte[] plaintext = dataEncryptionKey.ToArray();
            try
            {
                byte[] wrapped = rsa.Encrypt(plaintext, RSAEncryptionPadding.OaepSHA256);
                return new TpmKeySlot(name, wrapped);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plaintext);
            }
        }
        catch
        {
            TryDelete(name);
            throw;
        }
    }

    [SupportedOSPlatform("windows")]
    public static byte[] Unwrap(Guid workspaceId, string keyName, ReadOnlySpan<byte> wrappedKey)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("TPM-backed workspace unlock is available only on Windows.");
        if (workspaceId == Guid.Empty) throw new ArgumentException("Workspace ID cannot be empty.", nameof(workspaceId));
        if (!string.Equals(keyName, GetKeyName(workspaceId), StringComparison.Ordinal))
            throw new InvalidDataException("TPM key name does not match the workspace ID.");
        if (wrappedKey.Length != RsaKeySize / 8)
            throw new InvalidDataException("TPM-wrapped workspace key has an invalid length.");

        using CngKey key = CngKey.Open(keyName, CngProvider.MicrosoftPlatformCryptoProvider, CngKeyOpenOptions.None);
        if (key.AlgorithmGroup != CngAlgorithmGroup.Rsa || key.KeySize != RsaKeySize)
            throw new CryptographicException("The persisted TPM key has an unexpected algorithm or key size.");

        using var rsa = new RSACng(key);
        byte[] ciphertext = wrappedKey.ToArray();
        try
        {
            byte[] plaintext = rsa.Decrypt(ciphertext, RSAEncryptionPadding.OaepSHA256);
            if (plaintext.Length != DataEncryptionKeyLength)
            {
                CryptographicOperations.ZeroMemory(plaintext);
                throw new CryptographicException("TPM returned a workspace key with an invalid size.");
            }
            return plaintext;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ciphertext);
        }
    }

    [SupportedOSPlatform("windows")]
    public static void Delete(Guid workspaceId, string keyName)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("TPM-backed workspace unlock is available only on Windows.");
        if (workspaceId == Guid.Empty || !string.Equals(keyName, GetKeyName(workspaceId), StringComparison.Ordinal))
            throw new InvalidDataException("Refusing to delete a TPM key with a mismatched workspace binding.");
        Delete(keyName);
    }

    /// <summary>
    /// Performs a real create/wrap/unwrap/delete self-test against the TPM provider.
    /// This is a capability check, not a substitute for testing on the target device.
    /// </summary>
    [SupportedOSPlatform("windows")]
    public static bool TryProbe(out string status)
    {
        if (!OperatingSystem.IsWindows())
        {
            status = "Windows TPM provider is not available on this operating system.";
            return false;
        }

        Guid testId = Guid.NewGuid();
        byte[] key = RandomNumberGenerator.GetBytes(DataEncryptionKeyLength);
        byte[]? recovered = null;
        string keyName = GetKeyName(testId);
        try
        {
            TpmKeySlot slot = CreateAndWrap(testId, key);
            recovered = Unwrap(testId, slot.KeyName, slot.WrappedKey);
            bool matches = CryptographicOperations.FixedTimeEquals(key, recovered);
            if (!matches)
                throw new CryptographicException("TPM self-test failed key comparison.");

            status = "Microsoft Platform Crypto Provider passed create, wrap, unwrap and round-trip verification.";
            return true;
        }
        catch (Exception ex) when (ex is CryptographicException or PlatformNotSupportedException or UnauthorizedAccessException)
        {
            status = "TPM self-test unavailable: " + ex.GetType().Name;
            return false;
        }
        finally
        {
            if (recovered is not null) CryptographicOperations.ZeroMemory(recovered);
            CryptographicOperations.ZeroMemory(key);
            TryDelete(keyName);
        }
    }

    [SupportedOSPlatform("windows")]
    internal static void TryDelete(string keyName)
    {
        if (!OperatingSystem.IsWindows()) return;
        try
        {
            if (!CngKey.Exists(keyName, CngProvider.MicrosoftPlatformCryptoProvider)) return;
            using CngKey key = CngKey.Open(keyName, CngProvider.MicrosoftPlatformCryptoProvider, CngKeyOpenOptions.None);
            key.Delete();
        }
        catch
        {
            // Best-effort cleanup only. Callers must never report a successful deletion unless Delete returned.
        }
    }

    [SupportedOSPlatform("windows")]
    private static void Delete(string keyName)
    {
        if (!CngKey.Exists(keyName, CngProvider.MicrosoftPlatformCryptoProvider)) return;
        using CngKey key = CngKey.Open(keyName, CngProvider.MicrosoftPlatformCryptoProvider, CngKeyOpenOptions.None);
        key.Delete();
    }
}
