using System.IO;
using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Security.Cryptography;
using Windlock.Core;
using Fsp;
using Fsp.Interop;
using NativeFileInfo = Fsp.Interop.FileInfo;
using NativeVolumeInfo = Fsp.Interop.VolumeInfo;
using IoFileAttributes = System.IO.FileAttributes;

namespace WINDLOCK.Workspace;

/// <summary>
/// WinFsp user-mode filesystem adapter over EncryptedWorkspaceStore.
/// Paths and file data are decrypted only while serving requests to the mounted drive.
/// The backing store never contains plaintext filenames or file contents.
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed class EncryptedWorkspaceFileSystem : FileSystemBase
{
    private const int MaxIoRequest = 16 * 1024 * 1024;
    private const ulong VolumeLimit = (ulong)EncryptedWorkspaceStore.MaxFileLength;
    private readonly EncryptedWorkspaceStore _store;
    private readonly ConcurrentDictionary<FileDescriptor, byte> _openFiles = new();
    private readonly byte[] _securityDescriptor;
    private readonly DateTime _volumeCreatedUtc = DateTime.UtcNow;
    private readonly uint _volumeSerial = (uint)RandomNumberGenerator.GetInt32(1, int.MaxValue);

    internal EncryptedWorkspaceFileSystem(EncryptedWorkspaceStore store)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        string? sid = WindowsIdentity.GetCurrent().User?.Value;
        if (string.IsNullOrWhiteSpace(sid))
            throw new UnauthorizedAccessException("Cannot determine the current Windows user SID for the workspace ACL.");
        var descriptor = new RawSecurityDescriptor($"O:{sid}G:{sid}D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{sid})");
        _securityDescriptor = new byte[descriptor.BinaryLength];
        descriptor.GetBinaryForm(_securityDescriptor, 0);
    }

    public override int ExceptionHandler(Exception ex)
    {
        return ex switch
        {
            FileNotFoundException => STATUS_OBJECT_NAME_NOT_FOUND,
            DirectoryNotFoundException => STATUS_OBJECT_PATH_NOT_FOUND,
            UnauthorizedAccessException => STATUS_ACCESS_DENIED,
            ArgumentException => STATUS_INVALID_PARAMETER,
            OverflowException => STATUS_INVALID_PARAMETER,
            InvalidDataException => STATUS_DATA_ERROR,
            CryptographicException => STATUS_DATA_ERROR,
            IOException io when io.Message.Contains("not empty", StringComparison.OrdinalIgnoreCase) => STATUS_DIRECTORY_NOT_EMPTY,
            IOException io when io.Message.Contains("already exists", StringComparison.OrdinalIgnoreCase) => STATUS_OBJECT_NAME_COLLISION,
            IOException io when io.Message.Contains("limit", StringComparison.OrdinalIgnoreCase) => STATUS_DISK_FULL,
            _ => STATUS_UNEXPECTED_IO_ERROR
        };
    }

    public override int Init(object host0)
    {
        var host = (FileSystemHost)host0;
        host.SectorSize = 512;
        host.SectorsPerAllocationUnit = (ushort)(EncryptedWorkspaceStore.BlockSize / 512);
        host.MaxComponentLength = 255;
        host.FileInfoTimeout = 1000;
        host.CaseSensitiveSearch = false;
        host.CasePreservedNames = true;
        host.UnicodeOnDisk = true;
        host.PersistentAcls = false; // Security is inherited from the current user at the mount point.
        host.PassQueryDirectoryPattern = true;
        host.PostCleanupWhenModifiedOnly = true;
        host.FlushAndPurgeOnCleanup = true;
        host.VolumeCreationTime = (ulong)_volumeCreatedUtc.ToFileTimeUtc();
        host.VolumeSerialNumber = _volumeSerial;
        return STATUS_SUCCESS;
    }

    public override void Unmounted(object host)
    {
        foreach (FileDescriptor descriptor in _openFiles.Keys)
            descriptor.Dispose();
        _openFiles.Clear();
        _store.Flush();
    }

    public override int GetVolumeInfo(out NativeVolumeInfo volumeInfo)
    {
        volumeInfo = default;
        long used = _store.GetUsedBytes();
        volumeInfo.TotalSize = VolumeLimit;
        volumeInfo.FreeSize = used >= (long)VolumeLimit ? 0 : VolumeLimit - (ulong)used;
        volumeInfo.SetVolumeLabel("WINDLOCK");
        return STATUS_SUCCESS;
    }

    public override int GetSecurityByName(string fileName, out uint fileAttributes, ref byte[] securityDescriptor)
    {
        WorkspaceEntrySnapshot entry = _store.GetEntry(NormalizePath(fileName));
        fileAttributes = (uint)entry.Attributes;
        if (securityDescriptor is not null)
            securityDescriptor = (byte[])_securityDescriptor.Clone();
        return STATUS_SUCCESS;
    }

    public override int Create(
        string fileName,
        uint createOptions,
        uint grantedAccess,
        uint fileAttributes,
        byte[] securityDescriptor,
        ulong allocationSize,
        out object fileNode,
        out object fileDesc,
        out NativeFileInfo fileInfo,
        out string normalizedName)
    {
        string path = NormalizePath(fileName);
        if ((createOptions & FILE_DIRECTORY_FILE) != 0)
        {
            _store.CreateDirectory(path, (IoFileAttributes)fileAttributes);
            WorkspaceEntrySnapshot entry = _store.GetEntry(path);
            fileNode = entry.Id;
            fileDesc = new DirectoryDescriptor(path);
            fileInfo = ToNativeInfo(entry);
        }
        else
        {
            var handle = _store.CreateFile(path, (IoFileAttributes)fileAttributes);
            WorkspaceEntrySnapshot entry = handle.GetInfo();
            fileNode = entry.Id;
            var descriptor = new FileDescriptor(path, handle);
            _openFiles.TryAdd(descriptor, 0);
            fileDesc = descriptor;
            fileInfo = ToNativeInfo(entry);
        }

        normalizedName = fileName;
        return STATUS_SUCCESS;
    }

    public override int Open(
        string fileName,
        uint createOptions,
        uint grantedAccess,
        out object fileNode,
        out object fileDesc,
        out NativeFileInfo fileInfo,
        out string normalizedName)
    {
        string path = NormalizePath(fileName);
        WorkspaceEntrySnapshot entry = _store.GetEntry(path);
        fileNode = entry.Id;
        fileDesc = entry.IsDirectory
            ? new DirectoryDescriptor(path)
            : TrackFile(path, _store.OpenFile(path));
        fileInfo = ToNativeInfo(entry);
        normalizedName = fileName;
        return STATUS_SUCCESS;
    }

    public override int Overwrite(
        object fileNode,
        object fileDesc,
        uint fileAttributes,
        bool replaceFileAttributes,
        ulong allocationSize,
        out NativeFileInfo fileInfo)
    {
        if (fileDesc is not FileDescriptor file)
        {
            fileInfo = default;
            return STATUS_FILE_IS_A_DIRECTORY;
        }

        _store.SetLength(file.Handle, 0);
        if (fileAttributes != uint.MaxValue)
            _store.SetBasicInfo(file.Path, (IoFileAttributes)fileAttributes);
        fileInfo = ToNativeInfo(file.Handle.GetInfo());
        return STATUS_SUCCESS;
    }

    public override void Cleanup(object fileNode, object fileDesc, string fileName, uint flags)
    {
        if ((flags & CleanupDelete) == 0) return;
        string path = fileDesc switch
        {
            FileDescriptor file => file.Path,
            DirectoryDescriptor directory => directory.Path,
            _ => NormalizePath(fileName)
        };
        _store.Delete(path);
    }

    public override void Close(object fileNode, object fileDesc)
    {
        if (fileDesc is FileDescriptor file)
        {
            _openFiles.TryRemove(file, out _);
            file.Dispose();
        }
    }

    public override int Read(
        object fileNode,
        object fileDesc,
        IntPtr buffer,
        ulong offset,
        uint length,
        out uint bytesTransferred)
    {
        bytesTransferred = 0;
        if (fileDesc is not FileDescriptor file) return STATUS_FILE_IS_A_DIRECTORY;
        if (length == 0) return STATUS_SUCCESS;
        if (length > MaxIoRequest) return STATUS_INVALID_PARAMETER;

        WorkspaceEntrySnapshot info = file.Handle.GetInfo();
        if (offset >= (ulong)info.Length) return STATUS_END_OF_FILE;

        byte[] bytes = new byte[(int)Math.Min(length, (ulong)(info.Length - (long)offset))];
        try
        {
            int read = _store.Read(file.Handle, checked((long)offset), bytes);
            if (read > 0) Marshal.Copy(bytes, 0, buffer, read);
            bytesTransferred = (uint)read;
            return STATUS_SUCCESS;
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    public override int Write(
        object fileNode,
        object fileDesc,
        IntPtr buffer,
        ulong offset,
        uint length,
        bool writeToEndOfFile,
        bool constrainedIo,
        out uint bytesTransferred,
        out NativeFileInfo fileInfo)
    {
        bytesTransferred = 0;
        fileInfo = default;
        if (fileDesc is not FileDescriptor file) return STATUS_FILE_IS_A_DIRECTORY;
        if (length > MaxIoRequest) return STATUS_INVALID_PARAMETER;
        if (length == 0)
        {
            fileInfo = ToNativeInfo(file.Handle.GetInfo());
            return STATUS_SUCCESS;
        }

        byte[] bytes = new byte[(int)length];
        try
        {
            Marshal.Copy(buffer, bytes, 0, bytes.Length);
            long fileOffset = writeToEndOfFile ? 0 : checked((long)offset);
            int written = _store.Write(file.Handle, fileOffset, bytes, writeToEndOfFile, constrainedIo);
            bytesTransferred = (uint)written;
            fileInfo = ToNativeInfo(file.Handle.GetInfo());
            return STATUS_SUCCESS;
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    public override int Flush(object fileNode, object fileDesc, out NativeFileInfo fileInfo)
    {
        _store.Flush();
        fileInfo = fileDesc switch
        {
            FileDescriptor file => ToNativeInfo(file.Handle.GetInfo()),
            DirectoryDescriptor directory => ToNativeInfo(_store.GetEntry(directory.Path)),
            _ => default
        };
        return STATUS_SUCCESS;
    }

    public override int GetFileInfo(object fileNode, object fileDesc, out NativeFileInfo fileInfo)
    {
        WorkspaceEntrySnapshot entry = fileDesc switch
        {
            FileDescriptor file => file.Handle.GetInfo(),
            DirectoryDescriptor directory => _store.GetEntry(directory.Path),
            _ => _store.GetEntryById((Guid)fileNode)
        };
        fileInfo = ToNativeInfo(entry);
        return STATUS_SUCCESS;
    }

    public override int SetBasicInfo(
        object fileNode,
        object fileDesc,
        uint fileAttributes,
        ulong creationTime,
        ulong lastAccessTime,
        ulong lastWriteTime,
        ulong changeTime,
        out NativeFileInfo fileInfo)
    {
        string path = GetPath(fileDesc, fileNode);
        IoFileAttributes attributes = fileAttributes == uint.MaxValue
            ? (IoFileAttributes)(-1)
            : (IoFileAttributes)fileAttributes;
        DateTime? creation = creationTime == 0 ? null : DateTime.FromFileTimeUtc(checked((long)creationTime));
        DateTime? lastWrite = lastWriteTime == 0 ? null : DateTime.FromFileTimeUtc(checked((long)lastWriteTime));
        _store.SetBasicInfo(path, attributes, creation, lastWrite);
        fileInfo = ToNativeInfo(_store.GetEntry(path));
        return STATUS_SUCCESS;
    }

    public override int SetFileSize(
        object fileNode,
        object fileDesc,
        ulong newSize,
        bool setAllocationSize,
        out NativeFileInfo fileInfo)
    {
        if (fileDesc is not FileDescriptor file)
        {
            fileInfo = default;
            return STATUS_FILE_IS_A_DIRECTORY;
        }

        WorkspaceEntrySnapshot current = file.Handle.GetInfo();
        if (!setAllocationSize)
            _store.SetLength(file.Handle, checked((long)newSize));

        fileInfo = ToNativeInfo(file.Handle.GetInfo());
        return STATUS_SUCCESS;
    }

    public override int CanDelete(object fileNode, object fileDesc, string fileName)
    {
        string path = fileDesc switch
        {
            FileDescriptor file => file.Path,
            DirectoryDescriptor directory => directory.Path,
            _ => NormalizePath(fileName)
        };
        WorkspaceEntrySnapshot entry = _store.GetEntry(path);
        if (entry.IsDirectory && _store.ListDirectory(path).Count > 0)
            return STATUS_DIRECTORY_NOT_EMPTY;
        return STATUS_SUCCESS;
    }

    public override int Rename(
        object fileNode,
        object fileDesc,
        string fileName,
        string newFileName,
        bool replaceIfExists)
    {
        string oldPath = NormalizePath(fileName);
        string newPath = NormalizePath(newFileName);
        if (oldPath.Length == 0) return STATUS_ACCESS_DENIED;
        _store.Rename(oldPath, newPath, replaceIfExists);
        if (fileDesc is FileDescriptor file) file.Path = newPath;
        if (fileDesc is DirectoryDescriptor directory) directory.Path = newPath;
        return STATUS_SUCCESS;
    }

    public override int GetSecurity(object fileNode, object fileDesc, ref byte[] securityDescriptor)
    {
        securityDescriptor = (byte[])_securityDescriptor.Clone();
        return STATUS_SUCCESS;
    }

    public override int SetSecurity(object fileNode, object fileDesc, AccessControlSections sections, byte[] securityDescriptor)
    {
        // PersistentAcls is false. Per-item ACL mutation is intentionally unsupported until
        // access-control metadata is persisted inside the encrypted manifest.
        return STATUS_ACCESS_DENIED;
    }

    public override bool ReadDirectoryEntry(
        object fileNode,
        object fileDesc,
        string pattern,
        string marker,
        ref object context,
        out string fileName,
        out NativeFileInfo fileInfo)
    {
        fileName = string.Empty;
        fileInfo = default;
        if (fileDesc is not DirectoryDescriptor directory)
            return false;

        DirectoryCursor cursor;
        if (context is DirectoryCursor existing)
        {
            cursor = existing;
        }
        else
        {
            WorkspaceEntrySnapshot current = _store.GetEntry(directory.Path);
            string parentPath = ParentPath(directory.Path);
            WorkspaceEntrySnapshot parent = _store.GetEntry(parentPath);
            var entries = new List<(string Name, WorkspaceEntrySnapshot Entry)>
            {
                (".", current),
                ("..", parent)
            };
            entries.AddRange(_store.ListDirectory(directory.Path).Select(e => (LeafName(e.Path), e)));
            entries = entries.OrderBy(e => e.Name, StringComparer.OrdinalIgnoreCase).ToList();
            int start = 0;
            if (!string.IsNullOrEmpty(marker))
            {
                while (start < entries.Count &&
                    string.Compare(entries[start].Name, marker, StringComparison.OrdinalIgnoreCase) <= 0)
                    start++;
            }
            cursor = new DirectoryCursor(entries, start);
            context = cursor;
        }

        if (cursor.Index >= cursor.Entries.Count)
            return false;

        (string name, WorkspaceEntrySnapshot entry) = cursor.Entries[cursor.Index++];
        fileName = name;
        fileInfo = ToNativeInfo(entry);
        context = cursor;
        return true;
    }

    public override int GetDirInfoByName(
        object fileNode,
        object fileDesc,
        string fileName,
        out string normalizedName,
        out NativeFileInfo fileInfo)
    {
        normalizedName = fileName;
        if (fileDesc is not DirectoryDescriptor directory)
        {
            fileInfo = default;
            return STATUS_NOT_A_DIRECTORY;
        }

        string path = NormalizePath(directory.Path.Length == 0
            ? fileName
            : directory.Path + "/" + fileName);
        fileInfo = ToNativeInfo(_store.GetEntry(path));
        return STATUS_SUCCESS;
    }

    private FileDescriptor TrackFile(string path, EncryptedWorkspaceStore.WorkspaceFileHandle handle)
    {
        var descriptor = new FileDescriptor(path, handle);
        _openFiles.TryAdd(descriptor, 0);
        return descriptor;
    }

    private static NativeFileInfo ToNativeInfo(WorkspaceEntrySnapshot entry)
    {
        ulong size = (ulong)entry.Length;
        ulong allocation = entry.IsDirectory ? 0 : (size + EncryptedWorkspaceStore.BlockSize - 1) /
            EncryptedWorkspaceStore.BlockSize * EncryptedWorkspaceStore.BlockSize;
        ulong creation = FileTime(entry.CreationUtc);
        ulong write = FileTime(entry.LastWriteUtc);
        return new NativeFileInfo
        {
            FileAttributes = (uint)entry.Attributes,
            AllocationSize = allocation,
            FileSize = size,
            CreationTime = creation,
            LastWriteTime = write,
            LastAccessTime = write,
            ChangeTime = write,
            IndexNumber = BitConverter.ToUInt64(entry.Id.ToByteArray(), 0),
            HardLinks = 1
        };
    }

    private static ulong FileTime(DateTime value) => (ulong)Math.Max(0, value.ToFileTimeUtc());

    private static string NormalizePath(string path)
    {
        if (string.IsNullOrEmpty(path) || path == "\\") return "";
        return path.TrimStart('\\').Replace('\\', '/').TrimEnd('/');
    }

    private static string GetPath(object fileDesc, object fileNode) => fileDesc switch
    {
        FileDescriptor file => file.Path,
        DirectoryDescriptor directory => directory.Path,
        _ => NormalizePath(fileNode?.ToString() ?? "")
    };

    private static string ParentPath(string path)
    {
        int slash = path.LastIndexOf('/');
        return slash <= 0 ? "" : path[..slash];
    }

    private static string LeafName(string path) => path[(path.LastIndexOf('/') + 1)..];

    private sealed class FileDescriptor : IDisposable
    {
        internal string Path { get; set; }
        internal EncryptedWorkspaceStore.WorkspaceFileHandle Handle { get; }
        internal FileDescriptor(string path, EncryptedWorkspaceStore.WorkspaceFileHandle handle)
        {
            Path = path;
            Handle = handle;
        }
        public void Dispose() => Handle.Dispose();
    }

    private sealed class DirectoryDescriptor
    {
        internal string Path { get; set; }
        internal DirectoryDescriptor(string path) => Path = path;
    }

    private sealed class DirectoryCursor
    {
        internal IReadOnlyList<(string Name, WorkspaceEntrySnapshot Entry)> Entries { get; }
        internal int Index { get; set; }
        internal DirectoryCursor(IReadOnlyList<(string Name, WorkspaceEntrySnapshot Entry)> entries, int index)
        {
            Entries = entries;
            Index = index;
        }
    }
}
