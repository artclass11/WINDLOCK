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
        try
        {
            _host = new FileSystemHost(_fileSystem)
            {
                Prefix = ""
            };
        }
        catch (DllNotFoundException ex)
        {
            throw new InvalidOperationException(
                "WINDLOCK's mounted workspace requires the separately installed WinFsp runtime and signed driver. Install WinFsp from its official Windows installer, restart WINDLOCK, and try again. WINDLOCK does not download or silently install system drivers.",
                ex);
        }
        catch (EntryPointNotFoundException ex)
        {
            throw new InvalidOperationException(
                "The installed WinFsp runtime is incompatible with the WINDLOCK workspace component. Install a supported WinFsp release and retry.",
                ex);
        }

        int result = _host.Mount(mountPoint, null, false, 0);
        if (result < 0)
        {
            _host.Dispose();
            throw new IOException($"WinFsp could not mount the workspace at {mountPoint} (NTSTATUS 0x{result:X8}). Ensure the WinFsp driver is installed and the mount point is available.");
        }
        MountPoint = _host.MountPoint() ?? throw new IOException("WinFsp did not return an active mount point.");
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
