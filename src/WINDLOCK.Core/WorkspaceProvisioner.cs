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
