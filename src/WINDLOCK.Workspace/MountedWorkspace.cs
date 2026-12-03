using System.Runtime.Versioning;
using Fsp;

namespace WINDLOCK.Workspace;

/// <summary>
/// Owns a WinFsp mount. The WinFsp driver/runtime must already be installed separately.
/// Disposing this object flushes the encrypted store and unmounts the volume.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class MountedWorkspace : IDisposable
{
    private readonly FileSystemHost _host;
    private readonly EncryptedWorkspaceFileSystem _fileSystem;
    private readonly Windlock.Core.EncryptedWorkspaceStore _store;
    private bool _disposed;

    public string MountPoint { get; }

    public MountedWorkspace(Windlock.Core.EncryptedWorkspaceStore store, string mountPoint)
    {
        ArgumentNullException.ThrowIfNull(store);
        ArgumentException.ThrowIfNullOrWhiteSpace(mountPoint);
        _store = store;
        _fileSystem = new EncryptedWorkspaceFileSystem(store);
        _host = new FileSystemHost(_fileSystem)
        {
            Prefix = ""
        };

        int result = _host.Mount(mountPoint, null, false, 0);
        if (result < 0)
        {
            _host.Dispose();
            throw new IOException($"WinFsp could not mount the workspace at {mountPoint} (NTSTATUS 0x{result:X8}). Ensure the WinFsp runtime is installed and the mount point is available.");
        }
        MountPoint = _host.MountPoint();
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        try { _host.Dispose(); }
        finally
        {
            try { _store.Flush(); }
            finally { _store.Dispose(); }
        }
    }
}
