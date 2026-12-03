using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Windlock.Core;

public sealed record WorkspaceEntrySnapshot(
    Guid Id,
    string Path,
    bool IsDirectory,
    long Length,
    FileAttributes Attributes,
    DateTime CreationUtc,
    DateTime LastWriteUtc);

/// <summary>
/// Local encrypted workspace object store. The namespace/filenames are stored only inside
/// an AES-GCM protected manifest; file content is stored in independently authenticated
/// 64-KiB blocks. Each block update is written to a same-volume temporary file, flushed,
/// then atomically replaced.
/// </summary>
public sealed class EncryptedWorkspaceStore : IDisposable
{
    public const int FormatVersion = 1;
    public const int BlockSize = 64 * 1024;
    public const int DataEncryptionKeyLength = 32;
    public const long MaxFileLength = 1L << 40;
    public const long MaxWorkspaceBytes = 1L << 40;
    public const int MaxEntries = 100_000;
    private const int MaxManifestBytes = 64 * 1024 * 1024;
    private const int TagLength = 16;
    private const int NonceLength = 12;
    private const int ManifestHeaderLength = 4 + 4 + NonceLength + 4;
    private const int BlockHeaderLength = 4 + NonceLength;
    private const int BlockRecordLength = BlockHeaderLength + BlockSize + TagLength;
    private static readonly byte[] ManifestMagic = Encoding.ASCII.GetBytes("WLM1");
    private static readonly byte[] BlockMagic = Encoding.ASCII.GetBytes("WLB1");
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = false,
        MaxDepth = 16
    };

    private readonly object _gate = new();
    private readonly string _root;
    private readonly string _objectsRoot;
    private readonly Guid _workspaceId;
    private readonly byte[] _workspaceKey;
    private readonly Dictionary<string, EntryRecord> _entries = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<Guid, EntryRecord> _entriesById = new();
    private bool _disposed;

    private EncryptedWorkspaceStore(string root, Guid workspaceId, ReadOnlySpan<byte> workspaceKey)
    {
        if (workspaceId == Guid.Empty) throw new ArgumentException("Workspace ID cannot be empty.", nameof(workspaceId));
        if (workspaceKey.Length != DataEncryptionKeyLength)
            throw new ArgumentException("Workspace key must be exactly 256 bits.", nameof(workspaceKey));

        _root = Path.GetFullPath(root);
        _objectsRoot = Path.Combine(_root, "objects");
        _workspaceId = workspaceId;
        _workspaceKey = workspaceKey.ToArray();
    }

    public Guid WorkspaceId => _workspaceId;
    public string WorkspacePath => _root;

    public static EncryptedWorkspaceStore Create(string workspacePath, Guid workspaceId, ReadOnlySpan<byte> workspaceKey)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(workspacePath);
        var store = new EncryptedWorkspaceStore(workspacePath, workspaceId, workspaceKey);
        try
        {
            if (Directory.Exists(store._root) || File.Exists(store._root))
                throw new IOException("Workspace destination already exists. Existing data will not be overwritten.");

            Directory.CreateDirectory(store._root);
            Directory.CreateDirectory(store._objectsRoot);
            DateTime now = DateTime.UtcNow;
            var rootEntry = new EntryRecord
            {
                Id = Guid.NewGuid(),
                Path = "",
                IsDirectory = true,
                Length = 0,
                Attributes = (uint)FileAttributes.Directory,
                CreationUtcTicks = now.Ticks,
                LastWriteUtcTicks = now.Ticks,
                WrappedFileKey = ""
            };
            store.AddEntry(rootEntry);
            store.PersistManifest();
            return store;
        }
        catch
        {
            store.Dispose();
            try { if (Directory.Exists(store._root)) Directory.Delete(store._root, true); } catch { }
            throw;
        }
    }

    public static EncryptedWorkspaceStore Open(string workspacePath, Guid workspaceId, ReadOnlySpan<byte> workspaceKey)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(workspacePath);
        var store = new EncryptedWorkspaceStore(workspacePath, workspaceId, workspaceKey);
        try
        {
            if (!Directory.Exists(store._root)) throw new DirectoryNotFoundException("Workspace directory was not found.");
            if (!Directory.Exists(store._objectsRoot)) throw new InvalidDataException("Workspace object directory is missing.");
            store.LoadManifest();
            return store;
        }
        catch
        {
            store.Dispose();
            throw;
        }
    }

    public long GetUsedBytes()
    {
        lock (_gate)
        {
            ThrowIfDisposed();
            return GetUsedBytesNoLock();
        }
    }

    private long GetUsedBytesNoLock()
    {
        long used = 0;
        foreach (EntryRecord entry in _entries.Values)
        {
            if (entry.IsDirectory) continue;
            used = checked(used + entry.Length);
            if (used > MaxWorkspaceBytes)
                throw new InvalidDataException("Workspace exceeds its 1 TiB capacity limit.");
        }
        return used;
    }

    public WorkspaceEntrySnapshot GetEntry(string path)
    {
        lock (_gate)
        {
            ThrowIfDisposed();
            string normalized = NormalizePath(path);
            if (!_entries.TryGetValue(normalized, out EntryRecord? entry))
                throw new FileNotFoundException("Workspace item was not found.", normalized);
            return Snapshot(entry);
        }
    }

    public IReadOnlyList<WorkspaceEntrySnapshot> ListDirectory(string path)
    {
        lock (_gate)
        {
            ThrowIfDisposed();
            string normalized = NormalizePath(path);
            if (!_entries.TryGetValue(normalized, out EntryRecord? parent))
                throw new DirectoryNotFoundException("Workspace folder was not found.");
            if (!parent.IsDirectory) throw new IOException("Workspace item is not a directory.");

            return _entries.Values
                .Where(e => !string.IsNullOrEmpty(e.Path) && IsDirectChild(normalized, e.Path))
                .OrderBy(e => GetLeafName(e.Path), StringComparer.OrdinalIgnoreCase)
                .Select(Snapshot)
                .ToArray();
        }
    }

    public WorkspaceFileHandle CreateFile(string path, FileAttributes attributes = FileAttributes.Normal)
    {
        lock (_gate)
        {
            ThrowIfDisposed();
            string normalized = NormalizePath(path);
            SafeWorkspacePath.Validate(normalized);
            EnsureNewPathAvailable(normalized);
            EnsureParentDirectory(normalized);

            Guid id = Guid.NewGuid();
            byte[] fileKey = RandomNumberGenerator.GetBytes(DataEncryptionKeyLength);
            byte[] wrappedKey = WrapFileKey(id, fileKey);
            DateTime now = DateTime.UtcNow;
            var entry = new EntryRecord
            {
                Id = id,
                Path = normalized,
                IsDirectory = false,
                Length = 0,
                Attributes = (uint)NormalizeAttributes(attributes | FileAttributes.Archive, false),
                CreationUtcTicks = now.Ticks,
                LastWriteUtcTicks = now.Ticks,
                WrappedFileKey = Convert.ToBase64String(wrappedKey)
            };

            try
            {
                Directory.CreateDirectory(GetObjectDirectory(id));
                AddEntry(entry);
                PersistManifest();
                return new WorkspaceFileHandle(this, id, fileKey);
            }
            catch
            {
                RemoveEntryInMemory(entry);
                TryDeleteDirectory(GetObjectDirectory(id));
                CryptographicOperations.ZeroMemory(fileKey);
                throw;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(wrappedKey);
            }
        }
    }

    public void CreateDirectory(string path, FileAttributes attributes = FileAttributes.Directory)
    {
        lock (_gate)
        {
            ThrowIfDisposed();
            string normalized = NormalizePath(path);
            SafeWorkspacePath.Validate(normalized);
            EnsureNewPathAvailable(normalized);
            EnsureParentDirectory(normalized);

            DateTime now = DateTime.UtcNow;
            var entry = new EntryRecord
            {
                Id = Guid.NewGuid(),
                Path = normalized,
                IsDirectory = true,
                Length = 0,
                Attributes = (uint)NormalizeAttributes(attributes | FileAttributes.Directory, true),
                CreationUtcTicks = now.Ticks,
                LastWriteUtcTicks = now.Ticks,
                WrappedFileKey = ""
            };
            AddEntry(entry);
            try { PersistManifest(); }
            catch { RemoveEntryInMemory(entry); throw; }
        }
    }

    public WorkspaceFileHandle OpenFile(string path)
    {
        lock (_gate)
        {
            ThrowIfDisposed();
            string normalized = NormalizePath(path);
            if (!_entries.TryGetValue(normalized, out EntryRecord? entry))
                throw new FileNotFoundException("Workspace file was not found.", normalized);
            if (entry.IsDirectory) throw new UnauthorizedAccessException("Cannot open a directory as a data stream.");
            byte[] fileKey = UnwrapFileKey(entry.Id, entry.WrappedFileKey);
            return new WorkspaceFileHandle(this, entry.Id, fileKey);
        }
    }

    public int Read(WorkspaceFileHandle handle, long offset, Span<byte> destination)
    {
        ArgumentNullException.ThrowIfNull(handle);
        lock (_gate)
        {
            ThrowIfDisposed();
            EntryRecord entry = GetFileEntry(handle);
            if (offset < 0) throw new ArgumentOutOfRangeException(nameof(offset));
            if (destination.IsEmpty || offset >= entry.Length) return 0;

            int total = (int)Math.Min(destination.Length, entry.Length - offset);
            int copied = 0;
            while (copied < total)
            {
                long absolute = offset + copied;
                long blockIndex = absolute / BlockSize;
                int blockOffset = (int)(absolute % BlockSize);
                int take = Math.Min(BlockSize - blockOffset, total - copied);
                byte[] block = ReadBlock(entry.Id, blockIndex, handle.FileKey);
                try { block.AsSpan(blockOffset, take).CopyTo(destination.Slice(copied, take)); }
                finally { CryptographicOperations.ZeroMemory(block); }
                copied += take;
            }
            return total;
        }
    }

    public int Write(WorkspaceFileHandle handle, long offset, ReadOnlySpan<byte> source, bool writeToEnd = false, bool constrainedIo = false)
    {
        ArgumentNullException.ThrowIfNull(handle);
        lock (_gate)
        {
            ThrowIfDisposed();
            EntryRecord entry = GetFileEntry(handle);
            long actualOffset = writeToEnd ? entry.Length : offset;
            if (actualOffset < 0) throw new ArgumentOutOfRangeException(nameof(offset));
            if (source.IsEmpty) return 0;
            if (constrainedIo)
            {
                if (actualOffset >= entry.Length) return 0;
                source = source[..(int)Math.Min(source.Length, entry.Length - actualOffset)];
            }
            long end = checked(actualOffset + source.Length);
            if (end > MaxFileLength) throw new IOException("Workspace file exceeds the 1 TiB safety limit.");
            long oldLength = entry.Length;
            long totalAfterWrite = checked(GetUsedBytesNoLock() - oldLength + Math.Max(oldLength, end));
            if (totalAfterWrite > MaxWorkspaceBytes)
                throw new IOException("Workspace is full. The 1 TiB capacity limit has been reached.");
            if (actualOffset > oldLength)
            {
                long firstGapBlock = oldLength == 0 ? 0 : ((oldLength - 1) / BlockSize) + 1;
                long lastWriteBlock = (end - 1) / BlockSize;
                byte[] zeroBlock = new byte[BlockSize];
                try
                {
                    for (long index = firstGapBlock; index < lastWriteBlock; index++)
                        WriteBlock(entry.Id, index, handle.FileKey, zeroBlock);
                }
                finally { CryptographicOperations.ZeroMemory(zeroBlock); }
            }

            int copied = 0;
            while (copied < source.Length)
            {
                long absolute = actualOffset + copied;
                long blockIndex = absolute / BlockSize;
                int blockOffset = (int)(absolute % BlockSize);
                int take = Math.Min(BlockSize - blockOffset, source.Length - copied);
                byte[] block = blockIndex * BlockSize >= oldLength
                    ? new byte[BlockSize]
                    : ReadBlock(entry.Id, blockIndex, handle.FileKey);
                try
                {
                    source.Slice(copied, take).CopyTo(block.AsSpan(blockOffset, take));
                    WriteBlock(entry.Id, blockIndex, handle.FileKey, block);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(block);
                }
                copied += take;
            }

            entry.Length = Math.Max(entry.Length, end);
            entry.Attributes |= (uint)FileAttributes.Archive;
            entry.LastWriteUtcTicks = DateTime.UtcNow.Ticks;
            PersistManifest();
            return copied;
        }
    }

    public void SetLength(WorkspaceFileHandle handle, long newLength)
    {
        ArgumentNullException.ThrowIfNull(handle);
        lock (_gate)
        {
            ThrowIfDisposed();
            EntryRecord entry = GetFileEntry(handle);
            if (newLength < 0 || newLength > MaxFileLength)
                throw new ArgumentOutOfRangeException(nameof(newLength));
            if (newLength == entry.Length) return;

            long oldLength = entry.Length;
            long totalAfterResize = checked(GetUsedBytesNoLock() - oldLength + newLength);
            if (totalAfterResize > MaxWorkspaceBytes)
                throw new IOException("Workspace is full. The 1 TiB capacity limit has been reached.");
            if (newLength > oldLength)
            {
                long firstNewBlock = oldLength == 0 ? 0 : ((oldLength - 1) / BlockSize) + 1;
                long lastNewBlock = (newLength - 1) / BlockSize;
                byte[] zeroBlock = new byte[BlockSize];
                try
                {
                    for (long index = firstNewBlock; index <= lastNewBlock; index++)
                        WriteBlock(entry.Id, index, handle.FileKey, zeroBlock);
                }
                finally { CryptographicOperations.ZeroMemory(zeroBlock); }
            }
            else
            {
                long lastBlock = newLength == 0 ? -1 : (newLength - 1) / BlockSize;
                int lastLength = newLength == 0 ? 0 : (int)(newLength % BlockSize);
                if (lastBlock >= 0 && lastLength > 0)
                {
                    byte[] block = ReadBlock(entry.Id, lastBlock, handle.FileKey);
                    try
                    {
                        CryptographicOperations.ZeroMemory(block.AsSpan(lastLength));
                        WriteBlock(entry.Id, lastBlock, handle.FileKey, block);
                    }
                    finally { CryptographicOperations.ZeroMemory(block); }
                }

                string objectDirectory = GetObjectDirectory(entry.Id);
                if (Directory.Exists(objectDirectory))
                {
                    foreach (string file in Directory.EnumerateFiles(objectDirectory, "*.blk"))
                    {
                        if (TryParseBlockIndex(file, out long index) && index > lastBlock)
                            File.Delete(file);
                    }
                }
            }

            entry.Length = newLength;
            entry.LastWriteUtcTicks = DateTime.UtcNow.Ticks;
            PersistManifest();
        }
    }

    public void Rename(string oldPath, string newPath, bool replaceIfExists)
    {
        lock (_gate)
        {
            ThrowIfDisposed();
            string oldNormalized = NormalizePath(oldPath);
            string newNormalized = NormalizePath(newPath);
            SafeWorkspacePath.Validate(newNormalized);

            if (!_entries.TryGetValue(oldNormalized, out EntryRecord? entry))
                throw new FileNotFoundException("Workspace item to rename was not found.", oldNormalized);
            EnsureParentDirectory(newNormalized);
            if (string.Equals(oldNormalized, newNormalized, StringComparison.OrdinalIgnoreCase)) return;

            var moving = _entries.Values
                .Where(e => e.Path.Equals(oldNormalized, StringComparison.OrdinalIgnoreCase) ||
                            (entry.IsDirectory && e.Path.StartsWith(oldNormalized + "/", StringComparison.OrdinalIgnoreCase)))
                .ToArray();

            if (entry.IsDirectory && newNormalized.StartsWith(oldNormalized + "/", StringComparison.OrdinalIgnoreCase))
                throw new IOException("A directory cannot be moved inside itself.");

            var originalPaths = moving.ToDictionary(item => item, item => item.Path);
            var replacements = moving.ToDictionary(item => item, item => newNormalized + item.Path[oldNormalized.Length..]);
            var replaced = new Dictionary<string, EntryRecord>(StringComparer.OrdinalIgnoreCase);

            foreach ((EntryRecord item, string newItemPath) in replacements)
            {
                if (_entries.TryGetValue(newItemPath, out EntryRecord? existing) && !moving.Contains(existing))
                {
                    if (!replaceIfExists) throw new IOException("Rename destination already exists.");
                    if (existing.IsDirectory && _entries.Values.Any(e => e.Path.StartsWith(existing.Path + "/", StringComparison.OrdinalIgnoreCase)))
                        throw new IOException("Cannot replace a non-empty destination directory.");
                    replaced.TryAdd(existing.Path, existing);
                }
            }

            foreach (EntryRecord item in moving) _entries.Remove(item.Path);
            foreach (EntryRecord item in replaced.Values) RemoveEntryInMemory(item);
            foreach ((EntryRecord item, string newItemPath) in replacements)
            {
                item.Path = newItemPath;
                _entries.Add(newItemPath, item);
            }

            try
            {
                PersistManifest();
            }
            catch
            {
                foreach (EntryRecord item in moving) _entries.Remove(item.Path);
                foreach ((EntryRecord item, string oldItemPath) in originalPaths)
                {
                    item.Path = oldItemPath;
                    _entries.Add(oldItemPath, item);
                }
                foreach (EntryRecord item in replaced.Values) AddEntry(item);
                throw;
            }

            foreach (EntryRecord item in replaced.Values.Where(e => !e.IsDirectory))
                TryDeleteDirectory(GetObjectDirectory(item.Id));
        }
    }

    public void Delete(string path)
    {
        lock (_gate)
        {
            ThrowIfDisposed();
            string normalized = NormalizePath(path);
            if (normalized.Length == 0) throw new UnauthorizedAccessException("The workspace root cannot be deleted.");
            if (!_entries.TryGetValue(normalized, out EntryRecord? entry))
                throw new FileNotFoundException("Workspace item was not found.", normalized);
            if (entry.IsDirectory && _entries.Values.Any(e => e.Path.StartsWith(normalized + "/", StringComparison.OrdinalIgnoreCase)))
                throw new IOException("Directory is not empty.");

            RemoveEntryInMemory(entry);
            try { PersistManifest(); }
            catch { AddEntry(entry); throw; }

            if (!entry.IsDirectory) TryDeleteDirectory(GetObjectDirectory(entry.Id));
        }
    }

    public void SetBasicInfo(string path, FileAttributes attributes, DateTime? creationUtc = null, DateTime? lastWriteUtc = null)
    {
        lock (_gate)
        {
            ThrowIfDisposed();
            string normalized = NormalizePath(path);
            if (!_entries.TryGetValue(normalized, out EntryRecord? entry))
                throw new FileNotFoundException("Workspace item was not found.", normalized);

            if (attributes != (FileAttributes)(-1))
            {
                entry.Attributes = (uint)NormalizeAttributes(attributes, entry.IsDirectory);
            }
            if (creationUtc.HasValue) entry.CreationUtcTicks = creationUtc.Value.ToUniversalTime().Ticks;
            if (lastWriteUtc.HasValue) entry.LastWriteUtcTicks = lastWriteUtc.Value.ToUniversalTime().Ticks;
            PersistManifest();
        }
    }

    public void Flush()
    {
        lock (_gate)
        {
            ThrowIfDisposed();
            PersistManifest();
        }
    }

    internal WorkspaceEntrySnapshot GetEntry(Guid id)
    {
        lock (_gate)
        {
            ThrowIfDisposed();
            if (!_entriesById.TryGetValue(id, out EntryRecord? entry))
                throw new FileNotFoundException("Workspace object no longer exists.");
            return Snapshot(entry);
        }
    }

    private EntryRecord GetFileEntry(WorkspaceFileHandle handle)
    {
        if (!ReferenceEquals(handle.Store, this)) throw new ArgumentException("File handle belongs to another workspace.", nameof(handle));
        if (handle.IsDisposed) throw new ObjectDisposedException(nameof(WorkspaceFileHandle));
        if (!_entriesById.TryGetValue(handle.EntryId, out EntryRecord? entry))
            throw new FileNotFoundException("Workspace file no longer exists.");
        if (entry.IsDirectory) throw new IOException("Workspace entry is not a file.");
        return entry;
    }

    private void AddEntry(EntryRecord entry)
    {
        if (_entries.ContainsKey(entry.Path) || _entriesById.ContainsKey(entry.Id))
            throw new IOException("Workspace path or object ID already exists.");
        if (_entries.Count >= MaxEntries) throw new IOException("Workspace contains too many entries.");
        _entries.Add(entry.Path, entry);
        _entriesById.Add(entry.Id, entry);
    }

    private void RemoveEntryInMemory(EntryRecord entry)
    {
        _entries.Remove(entry.Path);
        _entriesById.Remove(entry.Id);
    }

    private void EnsureNewPathAvailable(string path)
    {
        if (_entries.ContainsKey(path)) throw new IOException("Workspace path already exists.");
        if (_entries.Count >= MaxEntries) throw new IOException("Workspace contains too many entries.");
    }

    private void EnsureParentDirectory(string path)
    {
        string? parent = ParentPath(path);
        if (parent is null) throw new InvalidDataException("Workspace item path has no parent.");
        if (!_entries.TryGetValue(parent, out EntryRecord? entry))
            throw new DirectoryNotFoundException("Workspace parent directory does not exist.");
        if (!entry.IsDirectory) throw new IOException("Workspace parent is not a directory.");
    }

    private void LoadManifest()
    {
        string path = ManifestPath;
        var info = new FileInfo(path);
        if (!info.Exists) throw new FileNotFoundException("Encrypted workspace manifest was not found.", path);
        if (info.Length < ManifestHeaderLength + TagLength || info.Length > MaxManifestBytes)
            throw new InvalidDataException("Encrypted workspace manifest size is invalid.");

        byte[] file = File.ReadAllBytes(path);
        byte[]? plaintext = null;
        try
        {
            if (!file.AsSpan(0, 4).SequenceEqual(ManifestMagic))
                throw new InvalidDataException("Workspace manifest magic is invalid.");
            int version = BinaryPrimitives.ReadInt32LittleEndian(file.AsSpan(4, 4));
            if (version != FormatVersion) throw new InvalidDataException("Workspace manifest version is not supported.");
            byte[] nonce = file.AsSpan(8, NonceLength).ToArray();
            int cipherLength = BinaryPrimitives.ReadInt32LittleEndian(file.AsSpan(20, 4));
            if (cipherLength < 0 || cipherLength > MaxManifestBytes - ManifestHeaderLength - TagLength ||
                file.Length != ManifestHeaderLength + cipherLength + TagLength)
                throw new InvalidDataException("Workspace manifest encrypted length is invalid.");

            plaintext = new byte[cipherLength];
            using var aes = new AesGcm(_workspaceKey, TagLength);
            aes.Decrypt(nonce,
                file.AsSpan(ManifestHeaderLength, cipherLength),
                file.AsSpan(ManifestHeaderLength + cipherLength, TagLength),
                plaintext,
                BuildManifestAad());

            var manifest = JsonSerializer.Deserialize<ManifestDto>(plaintext, JsonOptions)
                ?? throw new InvalidDataException("Workspace manifest payload is empty.");
            if (manifest.Version != FormatVersion || !Guid.TryParseExact(manifest.WorkspaceId, "N", out Guid id) || id != _workspaceId)
                throw new InvalidDataException("Workspace manifest identity or version does not match.");
            if (manifest.Entries is null || manifest.Entries.Count is 0 or > MaxEntries)
                throw new InvalidDataException("Workspace manifest entry count is invalid.");

            foreach (EntryDto dto in manifest.Entries)
            {
                string entryPath = dto.Path ?? throw new InvalidDataException("Workspace entry path is missing.");
                if (entryPath.Length > 32_760) throw new InvalidDataException("Workspace entry path is too long.");
                if (entryPath.Length > 0) SafeWorkspacePath.Validate(entryPath);
                if (dto.Id == Guid.Empty || dto.Length < 0 || dto.Length > MaxFileLength)
                    throw new InvalidDataException("Workspace entry has invalid metadata.");
                if (dto.IsDirectory && (dto.Length != 0 || !string.IsNullOrEmpty(dto.WrappedFileKey)))
                    throw new InvalidDataException("Workspace directory metadata is invalid.");
                if (!dto.IsDirectory)
                {
                    byte[] wrapped = Convert.FromBase64String(dto.WrappedFileKey ?? "");
                    if (wrapped.Length != NonceLength + DataEncryptionKeyLength + TagLength)
                        throw new InvalidDataException("Workspace file-key envelope has invalid length.");
                    CryptographicOperations.ZeroMemory(wrapped);
                }

                var entry = new EntryRecord
                {
                    Id = dto.Id,
                    Path = entryPath,
                    IsDirectory = dto.IsDirectory,
                    Length = dto.Length,
                    Attributes = dto.Attributes,
                    CreationUtcTicks = dto.CreationUtcTicks,
                    LastWriteUtcTicks = dto.LastWriteUtcTicks,
                    WrappedFileKey = dto.WrappedFileKey ?? ""
                };
                AddEntry(entry);
            }

            if (!_entries.TryGetValue("", out EntryRecord? root) || !root.IsDirectory)
                throw new InvalidDataException("Workspace root directory is missing.");
            foreach (EntryRecord entry in _entries.Values.Where(e => e.Path.Length > 0))
                EnsureParentDirectory(entry.Path);
            _ = GetUsedBytesNoLock();
        }
        catch (CryptographicException ex)
        {
            throw new CryptographicException("Workspace manifest authentication failed. The key may be incorrect or the workspace may be damaged.", ex);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(file);
            if (plaintext is not null) CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    private void PersistManifest()
    {
        if (_entries.Count == 0 || _entries.Count > MaxEntries)
            throw new InvalidDataException("Workspace entry count is invalid.");

        var manifest = new ManifestDto
        {
            Version = FormatVersion,
            WorkspaceId = _workspaceId.ToString("N"),
            Entries = _entries.Values.Select(e => new EntryDto
            {
                Id = e.Id,
                Path = e.Path,
                IsDirectory = e.IsDirectory,
                Length = e.Length,
                Attributes = e.Attributes,
                CreationUtcTicks = e.CreationUtcTicks,
                LastWriteUtcTicks = e.LastWriteUtcTicks,
                WrappedFileKey = e.WrappedFileKey
            }).ToList()
        };

        byte[] plaintext = JsonSerializer.SerializeToUtf8Bytes(manifest, JsonOptions);
        if (plaintext.Length > MaxManifestBytes - ManifestHeaderLength - TagLength)
        {
            CryptographicOperations.ZeroMemory(plaintext);
            throw new IOException("Workspace manifest exceeds its safety limit.");
        }

        byte[] nonce = RandomNumberGenerator.GetBytes(NonceLength);
        byte[] cipher = new byte[plaintext.Length];
        byte[] tag = new byte[TagLength];
        string tempPath = ManifestPath + ".tmp-" + Guid.NewGuid().ToString("N");
        try
        {
            using var aes = new AesGcm(_workspaceKey, TagLength);
            aes.Encrypt(nonce, plaintext, cipher, tag, BuildManifestAad());

            using (var stream = new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1024 * 1024, FileOptions.WriteThrough))
            {
                stream.Write(ManifestMagic);
                Span<byte> fixedHeader = stackalloc byte[8];
                BinaryPrimitives.WriteInt32LittleEndian(fixedHeader[..4], FormatVersion);
                BinaryPrimitives.WriteInt32LittleEndian(fixedHeader[4..], cipher.Length);
                stream.Write(fixedHeader[..4]);
                stream.Write(nonce);
                stream.Write(fixedHeader[4..]);
                stream.Write(cipher);
                stream.Write(tag);
                stream.Flush(true);
            }

            File.Move(tempPath, ManifestPath, true);
        }
        finally
        {
            TryDeleteFile(tempPath);
            CryptographicOperations.ZeroMemory(plaintext);
            CryptographicOperations.ZeroMemory(nonce);
            CryptographicOperations.ZeroMemory(cipher);
            CryptographicOperations.ZeroMemory(tag);
        }
    }

    private byte[] WrapFileKey(Guid fileId, byte[] fileKey)
    {
        byte[] nonce = RandomNumberGenerator.GetBytes(NonceLength);
        byte[] cipher = new byte[DataEncryptionKeyLength];
        byte[] tag = new byte[TagLength];
        try
        {
            using var aes = new AesGcm(_workspaceKey, TagLength);
            aes.Encrypt(nonce, fileKey, cipher, tag, BuildFileKeyAad(fileId));
            byte[] result = new byte[nonce.Length + cipher.Length + tag.Length];
            nonce.CopyTo(result, 0);
            cipher.CopyTo(result, nonce.Length);
            tag.CopyTo(result, nonce.Length + cipher.Length);
            return result;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(nonce);
            CryptographicOperations.ZeroMemory(cipher);
            CryptographicOperations.ZeroMemory(tag);
        }
    }

    private byte[] UnwrapFileKey(Guid fileId, string wrappedKey)
    {
        byte[] envelope;
        try { envelope = Convert.FromBase64String(wrappedKey); }
        catch (FormatException ex) { throw new InvalidDataException("Encrypted file-key metadata is invalid.", ex); }
        if (envelope.Length != NonceLength + DataEncryptionKeyLength + TagLength)
        {
            CryptographicOperations.ZeroMemory(envelope);
            throw new InvalidDataException("Encrypted file-key metadata length is invalid.");
        }

        byte[] key = new byte[DataEncryptionKeyLength];
        try
        {
            using var aes = new AesGcm(_workspaceKey, TagLength);
            aes.Decrypt(envelope.AsSpan(0, NonceLength),
                envelope.AsSpan(NonceLength, DataEncryptionKeyLength),
                envelope.AsSpan(NonceLength + DataEncryptionKeyLength, TagLength),
                key,
                BuildFileKeyAad(fileId));
            return key;
        }
        catch (CryptographicException)
        {
            CryptographicOperations.ZeroMemory(key);
            throw new CryptographicException("Workspace file-key authentication failed.");
        }
        finally { CryptographicOperations.ZeroMemory(envelope); }
    }

    private byte[] ReadBlock(Guid fileId, long blockIndex, byte[] fileKey)
    {
        string path = GetBlockPath(fileId, blockIndex);
        if (!File.Exists(path))
            throw new InvalidDataException("An encrypted workspace block is missing.");

        var info = new FileInfo(path);
        if (info.Length != BlockRecordLength)
            throw new InvalidDataException("Encrypted workspace block has an invalid record length.");

        byte[] record = File.ReadAllBytes(path);
        byte[] plaintext = new byte[BlockSize];
        try
        {
            if (!record.AsSpan(0, 4).SequenceEqual(BlockMagic))
                throw new InvalidDataException("Encrypted workspace block header is invalid.");
            using var aes = new AesGcm(fileKey, TagLength);
            aes.Decrypt(record.AsSpan(4, NonceLength),
                record.AsSpan(BlockHeaderLength, BlockSize),
                record.AsSpan(BlockHeaderLength + BlockSize, TagLength),
                plaintext,
                BuildBlockAad(fileId, blockIndex));
            return plaintext;
        }
        catch (CryptographicException ex)
        {
            CryptographicOperations.ZeroMemory(plaintext);
            throw new CryptographicException("Workspace block authentication failed. Data may be damaged or modified.", ex);
        }
        finally { CryptographicOperations.ZeroMemory(record); }
    }

    private void WriteBlock(Guid fileId, long blockIndex, byte[] fileKey, ReadOnlySpan<byte> plaintext)
    {
        if (plaintext.Length != BlockSize) throw new ArgumentException("Workspace block must be exactly 64 KiB.", nameof(plaintext));
        string directory = GetObjectDirectory(fileId);
        Directory.CreateDirectory(directory);
        string path = GetBlockPath(fileId, blockIndex);
        string tempPath = path + ".tmp-" + Guid.NewGuid().ToString("N");
        byte[] nonce = RandomNumberGenerator.GetBytes(NonceLength);
        byte[] cipher = new byte[BlockSize];
        byte[] tag = new byte[TagLength];

        try
        {
            using var aes = new AesGcm(fileKey, TagLength);
            aes.Encrypt(nonce, plaintext, cipher, tag, BuildBlockAad(fileId, blockIndex));
            using (var stream = new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1024 * 1024, FileOptions.WriteThrough))
            {
                stream.Write(BlockMagic);
                stream.Write(nonce);
                stream.Write(cipher);
                stream.Write(tag);
                stream.Flush(true);
            }
            File.Move(tempPath, path, true);
        }
        finally
        {
            TryDeleteFile(tempPath);
            CryptographicOperations.ZeroMemory(nonce);
            CryptographicOperations.ZeroMemory(cipher);
            CryptographicOperations.ZeroMemory(tag);
        }
    }

    private byte[] BuildManifestAad() => StrictUtf8.GetBytes($"WINDLOCK-WORKSPACE-MANIFEST|{FormatVersion}|{_workspaceId:N}");
    private byte[] BuildFileKeyAad(Guid fileId) => StrictUtf8.GetBytes($"WINDLOCK-WORKSPACE-FILEKEY|{FormatVersion}|{_workspaceId:N}|{fileId:N}");
    private byte[] BuildBlockAad(Guid fileId, long blockIndex) => StrictUtf8.GetBytes($"WINDLOCK-WORKSPACE-BLOCK|{FormatVersion}|{_workspaceId:N}|{fileId:N}|{blockIndex}");

    private string ManifestPath => Path.Combine(_root, "manifest.wlm");
    private string GetObjectDirectory(Guid id) => Path.Combine(_objectsRoot, id.ToString("N"));
    private string GetBlockPath(Guid id, long index) => Path.Combine(GetObjectDirectory(id), index.ToString("X16") + ".blk");

    private static bool TryParseBlockIndex(string path, out long index)
    {
        string name = Path.GetFileNameWithoutExtension(path);
        return long.TryParse(name, System.Globalization.NumberStyles.HexNumber, System.Globalization.CultureInfo.InvariantCulture, out index);
    }

    private static bool IsDirectChild(string parent, string candidate)
    {
        string prefix = parent.Length == 0 ? "" : parent + "/";
        if (!candidate.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) return false;
        string remaining = candidate[prefix.Length..];
        return remaining.Length > 0 && !remaining.Contains('/');
    }

    private static string GetLeafName(string path) => path[(path.LastIndexOf('/') + 1)..];
    private static string? ParentPath(string path)
    {
        int slash = path.LastIndexOf('/');
        return slash < 0 ? null : slash == 0 ? "" : path[..slash];
    }

    private static string NormalizePath(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        string normalized = path.Replace('\\', '/').Trim('/');
        if (normalized == ".") return "";
        return normalized;
    }

    private static WorkspaceEntrySnapshot Snapshot(EntryRecord entry) =>
        new(entry.Id, entry.Path, entry.IsDirectory, entry.Length, (FileAttributes)entry.Attributes,
            new DateTime(entry.CreationUtcTicks, DateTimeKind.Utc),
            new DateTime(entry.LastWriteUtcTicks, DateTimeKind.Utc));

    private static FileAttributes NormalizeAttributes(FileAttributes attributes, bool isDirectory)
    {
        FileAttributes allowed = attributes & (isDirectory ? AllowedDirectoryAttributes : AllowedFileAttributes);
        if (isDirectory) allowed |= FileAttributes.Directory;
        else allowed &= ~FileAttributes.Directory;

        if ((allowed & ~FileAttributes.Normal) != 0)
            allowed &= ~FileAttributes.Normal;
        else if (!isDirectory)
            allowed = FileAttributes.Normal;

        return allowed;
    }

    private static readonly FileAttributes AllowedFileAttributes =
        FileAttributes.ReadOnly | FileAttributes.Hidden | FileAttributes.System | FileAttributes.Archive | FileAttributes.Normal;
    private static readonly FileAttributes AllowedDirectoryAttributes =
        FileAttributes.ReadOnly | FileAttributes.Hidden | FileAttributes.System | FileAttributes.Directory | FileAttributes.Normal;

    private static void TryDeleteFile(string path)
    {
        try { if (File.Exists(path)) File.Delete(path); } catch { }
    }

    private static void TryDeleteDirectory(string path)
    {
        try { if (Directory.Exists(path)) Directory.Delete(path, true); } catch { }
    }

    private void ThrowIfDisposed()
    {
        if (_disposed) throw new ObjectDisposedException(nameof(EncryptedWorkspaceStore));
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            CryptographicOperations.ZeroMemory(_workspaceKey);
        }
    }

    private sealed class EntryRecord
    {
        public Guid Id { get; set; }
        public string Path { get; set; } = "";
        public bool IsDirectory { get; set; }
        public long Length { get; set; }
        public uint Attributes { get; set; }
        public long CreationUtcTicks { get; set; }
        public long LastWriteUtcTicks { get; set; }
        public string WrappedFileKey { get; set; } = "";
    }

    private sealed class ManifestDto
    {
        public int Version { get; set; }
        public string WorkspaceId { get; set; } = "";
        public List<EntryDto> Entries { get; set; } = [];
    }

    private sealed class EntryDto
    {
        public Guid Id { get; set; }
        public string? Path { get; set; }
        public bool IsDirectory { get; set; }
        public long Length { get; set; }
        public uint Attributes { get; set; }
        public long CreationUtcTicks { get; set; }
        public long LastWriteUtcTicks { get; set; }
        public string? WrappedFileKey { get; set; }
    }

    public sealed class WorkspaceFileHandle : IDisposable
    {
        internal EncryptedWorkspaceStore Store { get; }
        internal Guid EntryId { get; }
        internal byte[] FileKey { get; }
        internal bool IsDisposed { get; private set; }

        internal WorkspaceFileHandle(EncryptedWorkspaceStore store, Guid entryId, byte[] fileKey)
        {
            Store = store;
            EntryId = entryId;
            FileKey = fileKey;
        }

        public WorkspaceEntrySnapshot GetInfo() => Store.GetEntry(EntryId);

        public void Dispose()
        {
            if (IsDisposed) return;
            IsDisposed = true;
            CryptographicOperations.ZeroMemory(FileKey);
        }
    }
}

internal static class SafeWorkspacePath
{
    private static readonly HashSet<string> ReservedNames = BuildReservedNames();

    internal static void Validate(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || path.Length > 32_760 || path.StartsWith('/') ||
            path.Contains('\\') || path.Contains(':') || path.Contains('\0') ||
            path.Any(ch => ch is '<' or '>' or '"' or '|' or '?' or '*'))
            throw new InvalidDataException("Workspace path is invalid.");

        string[] components = path.Split('/');
        foreach (string part in components)
        {
            if (part.Length == 0 || part is "." or ".." || part.EndsWith(' ') || part.EndsWith('.') || part.Any(char.IsControl))
                throw new InvalidDataException("Workspace path component is invalid.");
            string stem = part.Split('.')[0].TrimEnd(' ').ToUpperInvariant();
            if (ReservedNames.Contains(stem))
                throw new InvalidDataException("Workspace path contains a reserved Windows device name.");
        }
    }

    private static HashSet<string> BuildReservedNames()
    {
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "COM¹", "COM²", "COM³", "LPT¹", "LPT²", "LPT³"
        };
        for (int i = 1; i <= 9; i++) { names.Add("COM" + i); names.Add("LPT" + i); }
        return names;
    }
}
