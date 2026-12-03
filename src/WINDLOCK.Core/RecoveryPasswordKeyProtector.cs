using System.Security.Cryptography;
using System.Text;

namespace Windlock.Core;

/// <summary>Opaque password-based recovery wrapper for a workspace data-encryption key.</summary>
public sealed record RecoveryPasswordKeySlot(int Iterations, byte[] Salt, byte[] Nonce, byte[] WrappedKey);

/// <summary>
/// Protects a random workspace key with an independent recovery passphrase.
/// AES-GCM authenticates both the ciphertext and the workspace ID. The passphrase itself
/// is never stored, and all derived/password byte buffers are cleared after use.
/// </summary>
public static class RecoveryPasswordKeyProtector
{
    public const int MinimumPasswordLength = 16;
    public const int Pbkdf2Iterations = 1_200_000;
    public const int DataEncryptionKeyLength = 32;
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    public static RecoveryPasswordKeySlot Wrap(Guid workspaceId, ReadOnlySpan<byte> dataEncryptionKey, string recoveryPassword)
    {
        ValidateInputs(workspaceId, dataEncryptionKey, recoveryPassword);
        byte[] salt = RandomNumberGenerator.GetBytes(16);
        byte[] nonce = RandomNumberGenerator.GetBytes(12);
        byte[] key = DeriveKey(recoveryPassword, salt);
        byte[] cipher = new byte[DataEncryptionKeyLength];
        byte[] tag = new byte[16];

        try
        {
            using var aes = new AesGcm(key, 16);
            aes.Encrypt(nonce, dataEncryptionKey, cipher, tag, BuildAad(workspaceId));
            byte[] wrapped = new byte[DataEncryptionKeyLength + tag.Length];
            cipher.CopyTo(wrapped, 0);
            tag.CopyTo(wrapped, cipher.Length);
            return new RecoveryPasswordKeySlot(Pbkdf2Iterations, salt, nonce, wrapped);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(salt);
            CryptographicOperations.ZeroMemory(nonce);
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(cipher);
            CryptographicOperations.ZeroMemory(tag);
        }
    }

    /// <summary>
    /// Returns the recovered 32-byte key. The caller must zero the returned buffer
    /// with CryptographicOperations.ZeroMemory when it is no longer needed.
    /// </summary>
    public static byte[] Unwrap(Guid workspaceId, RecoveryPasswordKeySlot slot, string recoveryPassword)
    {
        ArgumentNullException.ThrowIfNull(slot);
        if (workspaceId == Guid.Empty) throw new ArgumentException("Workspace ID cannot be empty.", nameof(workspaceId));
        ValidatePassword(recoveryPassword);
        if (slot.Iterations != Pbkdf2Iterations ||
            slot.Salt is null || slot.Salt.Length != 16 ||
            slot.Nonce is null || slot.Nonce.Length != 12 ||
            slot.WrappedKey is null || slot.WrappedKey.Length != DataEncryptionKeyLength + 16)
            throw new InvalidDataException("Recovery key slot has unsupported or invalid parameters.");

        byte[] key = DeriveKey(recoveryPassword, slot.Salt);
        byte[] plaintext = new byte[DataEncryptionKeyLength];

        try
        {
            using var aes = new AesGcm(key, 16);
            aes.Decrypt(slot.Nonce,
                slot.WrappedKey.AsSpan(0, DataEncryptionKeyLength),
                slot.WrappedKey.AsSpan(DataEncryptionKeyLength, 16),
                plaintext,
                BuildAad(workspaceId));
            return plaintext;
        }
        catch (CryptographicException ex)
        {
            CryptographicOperations.ZeroMemory(plaintext);
            throw new CryptographicException("Recovery authentication failed. The recovery password may be incorrect or this key slot may have been modified.", ex);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    private static void ValidateInputs(Guid workspaceId, ReadOnlySpan<byte> dataEncryptionKey, string recoveryPassword)
    {
        if (workspaceId == Guid.Empty) throw new ArgumentException("Workspace ID cannot be empty.", nameof(workspaceId));
        if (dataEncryptionKey.Length != DataEncryptionKeyLength)
            throw new ArgumentException("Workspace data-encryption key must be exactly 256 bits.", nameof(dataEncryptionKey));
        ValidatePassword(recoveryPassword);
    }

    private static void ValidatePassword(string password)
    {
        if (string.IsNullOrEmpty(password) || password.Length < MinimumPasswordLength)
            throw new ArgumentException($"Recovery password must contain at least {MinimumPasswordLength} characters.", nameof(password));
        if (Encoding.UTF8.GetByteCount(password.Normalize(NormalizationForm.FormC)) > 1024)
            throw new ArgumentException("Recovery password is too long.", nameof(password));
    }

    private static byte[] DeriveKey(string password, byte[] salt)
    {
        byte[] passwordBytes = StrictUtf8.GetBytes(password.Normalize(NormalizationForm.FormC));
        try
        {
            return Rfc2898DeriveBytes.Pbkdf2(passwordBytes, salt, Pbkdf2Iterations, HashAlgorithmName.SHA256, 32);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
        }
    }

    private static byte[] BuildAad(Guid workspaceId) =>
        StrictUtf8.GetBytes($"WINDLOCK-WORKSPACE-KEY|1|{workspaceId:N}|RECOVERY");
}
