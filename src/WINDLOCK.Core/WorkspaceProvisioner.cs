using System.Runtime.Versioning;
using System.Security.Cryptography;

namespace Windlock.Core;

/// <summary>Creates and opens encrypted workspaces using TPM unlock plus a separate recovery password.</summary>
public static class WorkspaceProvisioner
{
    private const string KeyEnvelopeFileName = "workspace.key.json";

    [SupportedOSPlatform("windows")]
    public static void CreateWithTpm(string workspacePath, string recoveryPassword)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(workspacePath);
        string root = Path.GetFullPath(workspacePath);
        if (Directory.Exists(root) || File.Exists(root))
            throw new IOException("Workspace destination already exists.");

        Guid workspaceId = Guid.NewGuid();
        byte[] workspaceKey = RandomNumberGenerator.GetBytes(WorkspaceKeyEnvelope.DataEncryptionKeyLength);
        WorkspaceKeyEnvelope? envelope = null;

        try
        {
            envelope = WorkspaceKeyEnvelope.Create(workspaceId, workspaceKey, recoveryPassword);
            using EncryptedWorkspaceStore store = EncryptedWorkspaceStore.Create(root, workspaceId, workspaceKey);
            byte[] json = envelope.ToJson();
            try
            {
                string temp = Path.Combine(root, KeyEnvelopeFileName + ".tmp-" + Guid.NewGuid().ToString("N"));
                try
                {
                    using var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough);
                    stream.Write(json);
                    stream.Flush(true);
                    File.Move(temp, Path.Combine(root, KeyEnvelopeFileName), false);
                }
                finally
                {
                    try { if (File.Exists(temp)) File.Delete(temp); } catch { }
                }
            }
            finally { CryptographicOperations.ZeroMemory(json); }
        }
        catch
        {
            try { envelope?.DeleteTpmBinding(); } catch { }
            try { if (Directory.Exists(root)) Directory.Delete(root, true); } catch { }
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(workspaceKey);
        }
    }

    [SupportedOSPlatform("windows")]
    public static EncryptedWorkspaceStore OpenWithTpm(string workspacePath)
    {
        WorkspaceKeyEnvelope envelope = ReadEnvelope(workspacePath);
        byte[] key = envelope.UnlockWithTpm();
        try { return EncryptedWorkspaceStore.Open(workspacePath, Guid.ParseExact(envelope.WorkspaceId, "N"), key); }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    /// <summary>
    /// Rebinds a workspace to the TPM on this Windows device after recovery-password unlock.
    /// The current recovery password is retained. The new TPM envelope is verified through
    /// both TPM and recovery paths before it replaces the previous envelope.
    /// </summary>
    [SupportedOSPlatform("windows")]
    public static bool RebindTpmFromRecoveryPassword(string workspacePath, string recoveryPassword)
    {
        WorkspaceKeyEnvelope current = ReadEnvelope(workspacePath);
        byte[] workspaceKey = current.UnlockWithRecoveryPassword(recoveryPassword);
        byte[]? currentTpmKey = null;
        WorkspaceKeyEnvelope? replacement = null;
        bool replacementPublished = false;

        try
        {
            // If this device already has the matching TPM binding, there is nothing to rotate.
            try
            {
                currentTpmKey = current.UnlockWithTpm();
            }
            catch (CryptographicException)
            {
                // Recovery unlock has already succeeded. Re-enrol a new device-bound key below.
            }

            if (currentTpmKey is not null)
            {
                try
                {
                    if (!CryptographicOperations.FixedTimeEquals(workspaceKey, currentTpmKey))
                        throw new CryptographicException("The existing TPM binding decrypted a different workspace key. Refusing to replace it.");
                    return false;
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(currentTpmKey);
                    currentTpmKey = null;
                }
            }

            // Remove an obsolete same-name key only after the recovery key has authenticated.
            // If it is absent on a replacement PC, Delete is a safe no-op.
            current.DeleteTpmBinding();

            replacement = WorkspaceKeyEnvelope.Create(
                Guid.ParseExact(current.WorkspaceId, "N"),
                workspaceKey,
                recoveryPassword);

            byte[] tpmCheck = replacement.UnlockWithTpm();
            byte[] recoveryCheck = replacement.UnlockWithRecoveryPassword(recoveryPassword);
            try
            {
                if (!CryptographicOperations.FixedTimeEquals(workspaceKey, tpmCheck) ||
                    !CryptographicOperations.FixedTimeEquals(workspaceKey, recoveryCheck))
                    throw new CryptographicException("New TPM/recovery key envelope verification failed.");
            }
            finally
            {
                CryptographicOperations.ZeroMemory(tpmCheck);
                CryptographicOperations.ZeroMemory(recoveryCheck);
            }

            byte[] json = replacement.ToJson();
            try
            {
                string root = Path.GetFullPath(workspacePath);
                string target = Path.Combine(root, KeyEnvelopeFileName);
                string temp = target + ".tmp-" + Guid.NewGuid().ToString("N");
                try
                {
                    using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
                    {
                        stream.Write(json);
                        stream.Flush(true);
                    }
                    File.Move(temp, target, true);
                    replacementPublished = true;
                }
                finally
                {
                    try { if (File.Exists(temp)) File.Delete(temp); } catch { }
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(json);
            }
        }
        catch
        {
            if (!replacementPublished && replacement is not null)
            {
                try { replacement.DeleteTpmBinding(); } catch { }
            }
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(workspaceKey);
        }
        return true;
    }

    public static EncryptedWorkspaceStore OpenWithRecoveryPassword(string workspacePath, string recoveryPassword)
    {
        WorkspaceKeyEnvelope envelope = ReadEnvelope(workspacePath);
        byte[] key = envelope.UnlockWithRecoveryPassword(recoveryPassword);
        try { return EncryptedWorkspaceStore.Open(workspacePath, Guid.ParseExact(envelope.WorkspaceId, "N"), key); }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    private static WorkspaceKeyEnvelope ReadEnvelope(string workspacePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(workspacePath);
        string path = Path.Combine(Path.GetFullPath(workspacePath), KeyEnvelopeFileName);
        if (!File.Exists(path)) throw new FileNotFoundException("Workspace key envelope was not found.", path);
        var info = new FileInfo(path);
        if (info.Length is <= 0 or > 16 * 1024) throw new InvalidDataException("Workspace key envelope size is invalid.");
        byte[] json = File.ReadAllBytes(path);
        try { return WorkspaceKeyEnvelope.FromJson(json); }
        finally { CryptographicOperations.ZeroMemory(json); }
    }
}
