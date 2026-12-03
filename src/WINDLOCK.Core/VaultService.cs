using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace Windlock.Core;

public static class VaultService
{
    public const int MinimumPasswordLength = 16;
    internal const int Iterations = 600_000;
    internal const int ChunkSize = 1024 * 1024;
    internal const int HeaderLength = 44;
    private const int MaxEntries = 100_000;
    private const int MaxPathBytes = 32_760;
    private const long MaxTotalBytes = 1L << 40; // 1 TiB safety limit per vault.
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    public static void CreateVault(IReadOnlyList<string> sources, string vaultPath, string password, Action<string>? status = null)
    {
        ArgumentNullException.ThrowIfNull(sources);
        ValidatePassword(password);
        if (sources.Count == 0) throw new ArgumentException("Add at least one file or folder.", nameof(sources));

        string output = Path.GetFullPath(vaultPath);
        string? outputDirectory = Path.GetDirectoryName(output);
        if (string.IsNullOrWhiteSpace(outputDirectory) || !Directory.Exists(outputDirectory))
            throw new DirectoryNotFoundException("Choose an existing folder for the vault.");
        if (File.Exists(output) || Directory.Exists(output))
            throw new IOException("The selected vault path already exists. Choose a new filename.");

        var normalizedSources = new List<string>();
        var sourceSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (string source in sources)
        {
            string full = Path.GetFullPath(source);
            if (!File.Exists(full) && !Directory.Exists(full))
                throw new FileNotFoundException("A selected source no longer exists.", full);
            if (!sourceSet.Add(full))
                throw new InvalidOperationException("The same file or folder was selected more than once.");
            FileAttributes attributes = File.GetAttributes(full);
            if ((attributes & FileAttributes.ReparsePoint) != 0)
                throw new InvalidOperationException("Symbolic links and reparse points cannot be added to a vault.");
            normalizedSources.Add(full);
        }

        foreach (string source in normalizedSources.Where(Directory.Exists))
        {
            string prefix = Path.TrimEndingDirectorySeparator(source) + Path.DirectorySeparatorChar;
            if (output.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(output, source, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("Save the vault outside every selected source folder.");
        }
        if (normalizedSources.Any(s => File.Exists(s) && string.Equals(s, output, StringComparison.OrdinalIgnoreCase)))
            throw new InvalidOperationException("The vault cannot replace a source file.");

        string temporaryPath = output + ".tmp-" + Guid.NewGuid().ToString("N");
        try
        {
            status?.Invoke("Encrypting selected files and folders…");
            using (var destination = new FileStream(temporaryPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1024 * 1024, FileOptions.SequentialScan))
            using (var encrypted = new VaultEncryptingStream(destination, password))
            {
                WritePayload(encrypted, normalizedSources, status);
                encrypted.Complete();
                destination.Flush(true);
            }

            status?.Invoke("Authenticating the completed encrypted vault before publication…");
            using (var check = new FileStream(temporaryPath, FileMode.Open, FileAccess.Read, FileShare.Read, 1024 * 1024, FileOptions.SequentialScan))
                ValidateVaultContent(check, password, status);

            if (File.Exists(output) || Directory.Exists(output))
                throw new IOException("The destination appeared while WINDLOCK was working; no file was overwritten.");
            File.Move(temporaryPath, output, false);
            status?.Invoke("Encrypted vault created.");
        }
        finally
        {
            TryDeleteFile(temporaryPath);
        }
    }

    public static string RestoreVault(string vaultPath, string password, string destinationFolder, Action<string>? status = null)
    {
        ValidatePassword(password);
        string vault = Path.GetFullPath(vaultPath);
        string destination = Path.GetFullPath(destinationFolder);
        if (!File.Exists(vault)) throw new FileNotFoundException("Vault file not found.", vault);
        if (!Directory.Exists(destination)) throw new DirectoryNotFoundException("Choose an existing restore destination folder.");

        // Preflight the entire vault before creating any plaintext output. The same read-only
        // handle remains open with FileShare.Read, preventing writes/deletes on Windows between
        // verification and extraction.
        using var source = new FileStream(vault, FileMode.Open, FileAccess.Read, FileShare.Read, 1024 * 1024, FileOptions.SequentialScan);
        status?.Invoke("Authenticating the complete vault before restoring any plaintext…");
        ValidateVaultContent(source, password, status);
        source.Position = 0;

        string stagingRoot = CreateStagingDirectory(destination);
        try
        {
            status?.Invoke("Extracting verified vault contents into a private staging folder…");
            using (var decrypted = new VaultDecryptingStream(source, password))
            {
                ReadPayload(decrypted, stagingRoot, status);
                EnsureNoTrailingPayload(decrypted);
            }

            string finalPath = CreateFinalRestorePath(destination);
            File.SetAttributes(stagingRoot, FileAttributes.Directory);
            Directory.Move(stagingRoot, finalPath);
            status?.Invoke("Vault authenticated and restored.");
            return finalPath;
        }
        catch
        {
            TryDeleteDirectory(stagingRoot);
            throw;
        }
    }

    /// <summary>
    /// Re-encrypts a verified vault under a new password into a separate output file.
    /// The original vault is never overwritten, so the caller can verify the new vault
    /// before deciding when to retire the original copy.
    /// </summary>
    public static void ReKeyVault(string vaultPath, string currentPassword, string newPassword, string newVaultPath, Action<string>? status = null)
    {
        ValidatePassword(currentPassword);
        ValidatePassword(newPassword);
        if (string.Equals(currentPassword.Normalize(NormalizationForm.FormC), newPassword.Normalize(NormalizationForm.FormC), StringComparison.Ordinal))
            throw new ArgumentException("Choose a different password for the new vault.", nameof(newPassword));

        string sourcePath = Path.GetFullPath(vaultPath);
        string outputPath = Path.GetFullPath(newVaultPath);
        if (!File.Exists(sourcePath)) throw new FileNotFoundException("Vault file not found.", sourcePath);
        string? outputDirectory = Path.GetDirectoryName(outputPath);
        if (string.IsNullOrWhiteSpace(outputDirectory) || !Directory.Exists(outputDirectory))
            throw new DirectoryNotFoundException("Choose an existing folder for the new vault.");
        if (string.Equals(sourcePath, outputPath, StringComparison.OrdinalIgnoreCase))
            throw new IOException("Password rotation must create a separate new vault; the original is never overwritten.");
        if (File.Exists(outputPath) || Directory.Exists(outputPath))
            throw new IOException("The selected new-vault path already exists. Choose a new filename.");

        string temporaryPath = outputPath + ".tmp-" + Guid.NewGuid().ToString("N");
        try
        {
            using (var source = new FileStream(sourcePath, FileMode.Open, FileAccess.Read, FileShare.Read, 1024 * 1024, FileOptions.SequentialScan))
            {
                status?.Invoke("Authenticating the complete original vault before password rotation…");
                ValidateVaultContent(source, currentPassword, status);
                source.Position = 0;

                using var destination = new FileStream(temporaryPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1024 * 1024, FileOptions.SequentialScan);
                using var decrypted = new VaultDecryptingStream(source, currentPassword);
                using var encrypted = new VaultEncryptingStream(destination, newPassword);
                CopyStreamAndClear(decrypted, encrypted);
                encrypted.Complete();
                destination.Flush(true);
            }

            status?.Invoke("Authenticating the new password-rotated vault before publication…");
            using (var check = new FileStream(temporaryPath, FileMode.Open, FileAccess.Read, FileShare.Read, 1024 * 1024, FileOptions.SequentialScan))
                ValidateVaultContent(check, newPassword, status);

            if (File.Exists(outputPath) || Directory.Exists(outputPath))
                throw new IOException("The new-vault destination appeared while WINDLOCK was working; no file was overwritten.");
            File.Move(temporaryPath, outputPath, false);
            status?.Invoke("New password-protected vault created. The original vault was left unchanged.");
        }
        finally
        {
            TryDeleteFile(temporaryPath);
        }
    }

    public static void VerifyVault(string vaultPath, string password, Action<string>? status = null)
    {
        ValidatePassword(password);
        string vault = Path.GetFullPath(vaultPath);
        if (!File.Exists(vault)) throw new FileNotFoundException("Vault file not found.", vault);

        status?.Invoke("Checking every encrypted chunk and vault entry…");
        using var source = new FileStream(vault, FileMode.Open, FileAccess.Read, FileShare.Read, 1024 * 1024, FileOptions.SequentialScan);
        ValidateVaultContent(source, password, status);
        status?.Invoke("Vault is valid. No files were extracted.");
    }

    private static void ValidateVaultContent(Stream source, string password, Action<string>? status)
    {
        if (!source.CanSeek) throw new ArgumentException("Vault verification requires a seekable file stream.", nameof(source));
        source.Position = 0;
        using var decrypted = new VaultDecryptingStream(source, password);
        ReadPayload(decrypted, null, status);
        EnsureNoTrailingPayload(decrypted);
    }

    private static void ValidatePassword(string password)
    {
        if (string.IsNullOrEmpty(password) || password.Length < MinimumPasswordLength)
            throw new ArgumentException($"Use a password of at least {MinimumPasswordLength} characters.", nameof(password));
        if (Encoding.UTF8.GetByteCount(password.Normalize(NormalizationForm.FormC)) > 1024)
            throw new ArgumentException("Password is too long.", nameof(password));
    }

    private static void WritePayload(Stream payload, IReadOnlyList<string> sources, Action<string>? status)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        int count = 0;
        long totalBytes = 0;

        foreach (SourceEntry entry in EnumerateEntries(sources))
        {
            SafeArchivePath.ValidateRelativePath(entry.RelativePath);
            if (!seen.Add(entry.RelativePath))
                throw new InvalidOperationException($"Two selected sources produce the same vault path: {entry.RelativePath}");

            byte[] pathBytes = StrictUtf8.GetBytes(entry.RelativePath);
            if (pathBytes.Length is 0 or > MaxPathBytes)
                throw new InvalidOperationException("A selected path is too long for the WINDLOCK format.");

            if (entry.IsDirectory)
            {
                payload.WriteByte(2);
                WriteInt32(payload, pathBytes.Length);
                WriteInt64(payload, 0);
                payload.Write(pathBytes);
                status?.Invoke("Adding folder: " + entry.RelativePath);
            }
            else
            {
                using var file = new FileStream(entry.FullPath, FileMode.Open, FileAccess.Read, FileShare.Read, 1024 * 1024, FileOptions.SequentialScan);
                long length = file.Length;
                if (length < 0 || length > MaxTotalBytes - totalBytes)
                    throw new InvalidOperationException("The selected data exceeds WINDLOCK's 1 TiB per-vault safety limit.");

                payload.WriteByte(1);
                WriteInt32(payload, pathBytes.Length);
                WriteInt64(payload, length);
                payload.Write(pathBytes);
                CopyExactly(file, payload, length);
                if (file.ReadByte() != -1)
                    throw new IOException("A source file changed while it was being encrypted: " + entry.FullPath);

                totalBytes += length;
                status?.Invoke($"Encrypted {entry.RelativePath} ({FormatBytes(length)}).");
            }

            count++;
            if (count > MaxEntries)
                throw new InvalidOperationException("The vault contains too many entries (limit: 100,000).");
        }

        payload.WriteByte(0); // Authenticated payload terminator; the crypto stream adds its own authenticated end record.
    }

    private static IEnumerable<SourceEntry> EnumerateEntries(IReadOnlyList<string> sources)
    {
        foreach (string source in sources)
        {
            FileAttributes attributes = File.GetAttributes(source);
            if ((attributes & FileAttributes.ReparsePoint) != 0)
                throw new InvalidOperationException("Symbolic links and reparse points are not supported.");

            if ((attributes & FileAttributes.Directory) == 0)
            {
                string name = Path.GetFileName(source);
                yield return new SourceEntry(source, name, false);
                continue;
            }

            string rootName = new DirectoryInfo(source).Name;
            if (string.IsNullOrWhiteSpace(rootName))
                throw new InvalidOperationException("Select a folder below the drive root, not the drive root itself.");
            yield return new SourceEntry(source, rootName, true);
            foreach (SourceEntry child in WalkDirectory(source, rootName))
                yield return child;
        }
    }

    private static IEnumerable<SourceEntry> WalkDirectory(string directory, string relative)
    {
        string[] children = Directory.GetFileSystemEntries(directory)
            .OrderBy(path => Path.GetFileName(path), StringComparer.OrdinalIgnoreCase)
            .ToArray();

        foreach (string child in children)
        {
            FileAttributes attributes = File.GetAttributes(child);
            if ((attributes & FileAttributes.ReparsePoint) != 0)
                throw new InvalidOperationException("A selected folder contains a symbolic link or reparse point: " + child);

            string childRelative = relative + "/" + Path.GetFileName(child);
            if ((attributes & FileAttributes.Directory) != 0)
            {
                yield return new SourceEntry(child, childRelative, true);
                foreach (SourceEntry descendant in WalkDirectory(child, childRelative))
                    yield return descendant;
            }
            else
            {
                yield return new SourceEntry(child, childRelative, false);
            }
        }
    }

    private static void ReadPayload(Stream payload, string? restoreRoot, Action<string>? status)
    {
        var explicitEntries = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var filePaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var directoryPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        int count = 0;
        long totalBytes = 0;

        while (true)
        {
            int type = payload.ReadByte();
            if (type < 0) throw new InvalidDataException("The vault payload is truncated.");
            if (type == 0) break;
            if (type is not (1 or 2)) throw new InvalidDataException("The vault contains an unknown entry type.");

            count++;
            if (count > MaxEntries) throw new InvalidDataException("The vault exceeds the entry-count safety limit.");

            int pathLength = ReadInt32(payload);
            long fileLength = ReadInt64(payload);
            if (pathLength is <= 0 or > MaxPathBytes || fileLength < 0 || (type == 2 && fileLength != 0))
                throw new InvalidDataException("The vault contains invalid entry metadata.");

            byte[] pathBytes = new byte[pathLength];
            payload.ReadExactly(pathBytes);
            string relative;
            try { relative = StrictUtf8.GetString(pathBytes); }
            catch (DecoderFallbackException ex) { throw new InvalidDataException("The vault contains an invalid path encoding.", ex); }
            SafeArchivePath.ValidateRelativePath(relative);

            if (!explicitEntries.Add(relative))
                throw new InvalidDataException("The vault contains duplicate paths.");
            ValidatePathHierarchy(relative, type == 2, filePaths, directoryPaths);

            if (type == 2)
            {
                if (restoreRoot is not null) CreateDirectoryEntry(restoreRoot, relative);
                status?.Invoke(restoreRoot is null ? "Authenticated folder: " + relative : "Restoring folder: " + relative);
                continue;
            }

            if (fileLength > MaxTotalBytes - totalBytes)
                throw new InvalidDataException("The vault exceeds the 1 TiB data safety limit.");
            totalBytes += fileLength;

            if (restoreRoot is null)
            {
                CopyExactly(payload, Stream.Null, fileLength);
            }
            else
            {
                string target = SafeArchivePath.ResolveUnderRoot(restoreRoot, relative);
                EnsureParentDirectories(restoreRoot, relative);
                if (File.Exists(target) || Directory.Exists(target))
                    throw new InvalidDataException("The restore would overwrite an existing path.");
                using var file = new FileStream(target, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1024 * 1024, FileOptions.SequentialScan);
                CopyExactly(payload, file, fileLength);
                file.Flush(true);
            }
            status?.Invoke(restoreRoot is null ? "Authenticated file: " + relative : "Restored: " + relative);
        }
    }

    private static void ValidatePathHierarchy(string relative, bool isDirectory, HashSet<string> filePaths, HashSet<string> directoryPaths)
    {
        string[] parts = relative.Split('/');
        for (int i = 1; i < parts.Length; i++)
        {
            string parent = string.Join("/", parts.Take(i));
            if (filePaths.Contains(parent))
                throw new InvalidDataException("A file is used as a parent directory in the vault.");
            directoryPaths.Add(parent);
        }

        if (isDirectory)
        {
            if (filePaths.Contains(relative))
                throw new InvalidDataException("A path is both a file and a folder.");
            directoryPaths.Add(relative);
        }
        else
        {
            if (directoryPaths.Contains(relative))
                throw new InvalidDataException("A path is both a file and a folder.");
            filePaths.Add(relative);
        }
    }

    private static void CreateDirectoryEntry(string root, string relative)
    {
        string target = SafeArchivePath.ResolveUnderRoot(root, relative);
        EnsureParentDirectories(root, relative);
        if (File.Exists(target)) throw new InvalidDataException("A folder entry conflicts with a file.");
        if (Directory.Exists(target))
        {
            if ((File.GetAttributes(target) & FileAttributes.ReparsePoint) != 0)
                throw new InvalidDataException("A restore path unexpectedly contains a reparse point.");
            return; // Parent directory may have been created by an earlier child.
        }
        Directory.CreateDirectory(target);
    }

    private static void EnsureParentDirectories(string root, string relative)
    {
        string normalized = relative.Replace('/', Path.DirectorySeparatorChar);
        string? parent = Path.GetDirectoryName(normalized);
        if (string.IsNullOrEmpty(parent)) return;

        string current = root;
        foreach (string part in parent.Split(Path.DirectorySeparatorChar, StringSplitOptions.RemoveEmptyEntries))
        {
            current = Path.Combine(current, part);
            if (File.Exists(current)) throw new InvalidDataException("A file blocks a required restore folder.");
            if (Directory.Exists(current))
            {
                if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
                    throw new InvalidDataException("A restore path unexpectedly contains a reparse point.");
            }
            else
            {
                Directory.CreateDirectory(current);
            }
        }
    }

    private static void EnsureNoTrailingPayload(Stream payload)
    {
        byte[] buffer = new byte[8192];
        try
        {
            if (payload.Read(buffer, 0, buffer.Length) != 0)
                throw new InvalidDataException("The vault contains data after its payload terminator.");
            // Reading to EOF also authenticates the final encrypted end marker and detects truncation.
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }

    private static void CopyStreamAndClear(Stream input, Stream output)
    {
        byte[] buffer = new byte[1024 * 1024];
        try
        {
            while (true)
            {
                int read = input.Read(buffer, 0, buffer.Length);
                if (read == 0) break;
                output.Write(buffer, 0, read);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }

    private static void CopyExactly(Stream input, Stream output, long bytes)
    {
        byte[] buffer = new byte[1024 * 1024];
        try
        {
            long remaining = bytes;
            while (remaining > 0)
            {
                int wanted = (int)Math.Min(buffer.Length, remaining);
                int read = input.Read(buffer, 0, wanted);
                if (read <= 0) throw new EndOfStreamException("The vault or source file ended unexpectedly.");
                output.Write(buffer, 0, read);
                remaining -= read;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }

    private static void WriteInt32(Stream stream, int value)
    {
        Span<byte> bytes = stackalloc byte[4];
        BinaryPrimitives.WriteInt32BigEndian(bytes, value);
        stream.Write(bytes);
    }

    private static void WriteInt64(Stream stream, long value)
    {
        Span<byte> bytes = stackalloc byte[8];
        BinaryPrimitives.WriteInt64BigEndian(bytes, value);
        stream.Write(bytes);
    }

    private static int ReadInt32(Stream stream)
    {
        Span<byte> bytes = stackalloc byte[4];
        stream.ReadExactly(bytes);
        return BinaryPrimitives.ReadInt32BigEndian(bytes);
    }

    private static long ReadInt64(Stream stream)
    {
        Span<byte> bytes = stackalloc byte[8];
        stream.ReadExactly(bytes);
        return BinaryPrimitives.ReadInt64BigEndian(bytes);
    }

    private static string CreateStagingDirectory(string parent)
    {
        for (int i = 0; i < 20; i++)
        {
            string candidate = Path.Combine(parent, ".windlock-staging-" + Guid.NewGuid().ToString("N"));
            if (File.Exists(candidate) || Directory.Exists(candidate)) continue;
            Directory.CreateDirectory(candidate);
            try { File.SetAttributes(candidate, FileAttributes.Directory | FileAttributes.Hidden); }
            catch
            {
                TryDeleteDirectory(candidate);
                throw;
            }
            return candidate;
        }
        throw new IOException("Could not create a new, unused private staging folder.");
    }

    private static string CreateFinalRestorePath(string parent)
    {
        for (int i = 0; i < 20; i++)
        {
            string candidate = Path.Combine(parent, "WINDLOCK-Restored-" + DateTime.Now.ToString("yyyyMMdd-HHmmss") + "-" + Guid.NewGuid().ToString("N")[..8]);
            if (!File.Exists(candidate) && !Directory.Exists(candidate)) return candidate;
        }
        throw new IOException("Could not create a unique final restore folder.");
    }

    private static string FormatBytes(long bytes) => bytes < 1024 * 1024
        ? (bytes / 1024d).ToString("0.0") + " KB"
        : (bytes / (1024d * 1024d)).ToString("0.0") + " MB";

    private static void TryDeleteFile(string path)
    {
        try { if (File.Exists(path)) File.Delete(path); } catch { /* Best-effort cleanup of temporary encrypted output. */ }
    }

    private static void TryDeleteDirectory(string path)
    {
        try { if (Directory.Exists(path)) Directory.Delete(path, true); } catch { /* Preserve the original error. */ }
    }

    private sealed record SourceEntry(string FullPath, string RelativePath, bool IsDirectory);
}

internal static class SafeArchivePath
{
    private static readonly HashSet<string> ReservedNames = BuildReservedNames();

    internal static void ValidateRelativePath(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || path.Length > 32_760 || path.StartsWith('/') ||
            path.Contains('\\') || path.Contains(':') || path.Contains('\0') || path.Any(ch => ch is '<' or '>' or '"' or '|' or '?' or '*'))
            throw new InvalidDataException("The vault contains an unsafe path.");

        string[] parts = path.Split('/');
        if (parts.Any(p => p.Length == 0 || p is "." or ".." || p.EndsWith(' ') || p.EndsWith('.') || p.Any(char.IsControl)))
            throw new InvalidDataException("The vault contains an unsafe path component.");

        foreach (string part in parts)
        {
            string deviceBase = part.Split('.')[0].TrimEnd(' ').ToUpperInvariant();
            if (ReservedNames.Contains(deviceBase))
                throw new InvalidDataException("The vault contains a reserved Windows device name.");
        }
    }

    internal static string ResolveUnderRoot(string root, string relative)
    {
        ValidateRelativePath(relative);
        string fullRoot = Path.GetFullPath(root);
        string target = Path.GetFullPath(Path.Combine(fullRoot, relative.Replace('/', Path.DirectorySeparatorChar)));
        string prefix = Path.TrimEndingDirectorySeparator(fullRoot) + Path.DirectorySeparatorChar;
        if (!target.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("A vault path escapes the restore folder.");
        return target;
    }

    private static HashSet<string> BuildReservedNames()
    {
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$",
            "COM¹", "COM²", "COM³", "LPT¹", "LPT²", "LPT³"
        };
        for (int i = 1; i <= 9; i++)
        {
            names.Add("COM" + i);
            names.Add("LPT" + i);
        }
        return names;
    }
}

internal sealed class VaultEncryptingStream : Stream
{
    private readonly Stream _destination;
    private readonly byte[] _header;
    private readonly byte[] _key;
    private readonly byte[] _noncePrefix;
    private readonly AesGcm _aes;
    private readonly byte[] _buffer = new byte[VaultService.ChunkSize];
    private int _buffered;
    private uint _counter;
    private bool _completed;
    private bool _disposed;

    internal VaultEncryptingStream(Stream destination, string password)
    {
        _destination = destination;
        _header = new byte[VaultService.HeaderLength];
        Encoding.ASCII.GetBytes("WINDLOCK").CopyTo(_header, 0);
        BinaryPrimitives.WriteInt32LittleEndian(_header.AsSpan(8, 4), 1);
        BinaryPrimitives.WriteInt32LittleEndian(_header.AsSpan(12, 4), VaultService.Iterations);
        BinaryPrimitives.WriteInt32LittleEndian(_header.AsSpan(16, 4), VaultService.ChunkSize);

        byte[] salt = RandomNumberGenerator.GetBytes(16);
        _noncePrefix = RandomNumberGenerator.GetBytes(8);
        salt.CopyTo(_header, 20);
        _noncePrefix.CopyTo(_header, 36);
        _key = DeriveKey(password, salt, VaultService.Iterations);
        _aes = new AesGcm(_key, 16);
        _destination.Write(_header);
    }

    public override void Write(ReadOnlySpan<byte> source)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_completed) throw new InvalidOperationException("The encrypted stream is already complete.");
        while (!source.IsEmpty)
        {
            int copied = Math.Min(VaultService.ChunkSize - _buffered, source.Length);
            source[..copied].CopyTo(_buffer.AsSpan(_buffered));
            _buffered += copied;
            source = source[copied..];
            if (_buffered == VaultService.ChunkSize) EmitChunk(_buffered);
        }
    }

    public override void Write(byte[] buffer, int offset, int count)
    {
        ArgumentNullException.ThrowIfNull(buffer);
        Write(buffer.AsSpan(offset, count));
    }

    internal void Complete()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_completed) return;
        if (_buffered > 0) EmitChunk(_buffered);

        Span<byte> lengthBytes = stackalloc byte[4];
        BinaryPrimitives.WriteInt32BigEndian(lengthBytes, 0);
        byte[] tag = new byte[16];
        byte[] nonce = MakeNonce(_noncePrefix, _counter);
        byte[] aad = MakeAad(_header, _counter, 0);
        _aes.Encrypt(nonce, ReadOnlySpan<byte>.Empty, Span<byte>.Empty, tag, aad);
        _destination.Write(lengthBytes);
        _destination.Write(tag);
        _completed = true;
    }

    private void EmitChunk(int length)
    {
        if (_counter == uint.MaxValue) throw new InvalidOperationException("The vault reached its maximum chunk count.");
        byte[] cipher = new byte[length];
        byte[] tag = new byte[16];
        byte[] nonce = MakeNonce(_noncePrefix, _counter);
        byte[] aad = MakeAad(_header, _counter, length);
        _aes.Encrypt(nonce, _buffer.AsSpan(0, length), cipher, tag, aad);

        Span<byte> lengthBytes = stackalloc byte[4];
        BinaryPrimitives.WriteInt32BigEndian(lengthBytes, length);
        _destination.Write(lengthBytes);
        _destination.Write(cipher);
        _destination.Write(tag);
        CryptographicOperations.ZeroMemory(_buffer.AsSpan(0, length));
        _buffered = 0;
        _counter++;
    }

    internal static byte[] DeriveKey(string password, byte[] salt, int iterations)
    {
        byte[] passwordBytes = Encoding.UTF8.GetBytes(password.Normalize(NormalizationForm.FormC));
        try { return Rfc2898DeriveBytes.Pbkdf2(passwordBytes, salt, iterations, HashAlgorithmName.SHA256, 32); }
        finally { CryptographicOperations.ZeroMemory(passwordBytes); }
    }

    internal static byte[] MakeNonce(byte[] prefix, uint counter)
    {
        byte[] nonce = new byte[12];
        prefix.CopyTo(nonce, 0);
        BinaryPrimitives.WriteUInt32BigEndian(nonce.AsSpan(8, 4), counter);
        return nonce;
    }

    internal static byte[] MakeAad(byte[] header, uint counter, int length)
    {
        byte[] aad = new byte[header.Length + 8];
        header.CopyTo(aad, 0);
        BinaryPrimitives.WriteUInt32BigEndian(aad.AsSpan(header.Length, 4), counter);
        BinaryPrimitives.WriteInt32BigEndian(aad.AsSpan(header.Length + 4, 4), length);
        return aad;
    }

    protected override void Dispose(bool disposing)
    {
        if (!_disposed && disposing)
        {
            _aes.Dispose();
            CryptographicOperations.ZeroMemory(_key);
            CryptographicOperations.ZeroMemory(_buffer);
            _disposed = true;
        }
        base.Dispose(disposing);
    }

    public override bool CanRead => false;
    public override bool CanSeek => false;
    public override bool CanWrite => !_disposed && !_completed;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    public override void Flush() => _destination.Flush();
    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
}

internal sealed class VaultDecryptingStream : Stream
{
    private readonly Stream _source;
    private readonly byte[] _header;
    private readonly byte[] _key;
    private readonly byte[] _noncePrefix;
    private readonly AesGcm _aes;
    private byte[] _current = Array.Empty<byte>();
    private int _position;
    private uint _counter;
    private bool _ended;
    private bool _disposed;

    internal VaultDecryptingStream(Stream source, string password)
    {
        _source = source;
        _header = new byte[VaultService.HeaderLength];
        source.ReadExactly(_header);
        if (!Encoding.ASCII.GetString(_header, 0, 8).Equals("WINDLOCK", StringComparison.Ordinal))
            throw new InvalidDataException("This is not a WINDLOCK vault.");
        int version = BinaryPrimitives.ReadInt32LittleEndian(_header.AsSpan(8, 4));
        int iterations = BinaryPrimitives.ReadInt32LittleEndian(_header.AsSpan(12, 4));
        int chunkSize = BinaryPrimitives.ReadInt32LittleEndian(_header.AsSpan(16, 4));
        if (version != 1) throw new InvalidDataException("This WINDLOCK vault version is not supported.");
        if (iterations != VaultService.Iterations || chunkSize != VaultService.ChunkSize)
            throw new InvalidDataException("The vault uses unsupported cryptographic parameters.");

        byte[] salt = _header.AsSpan(20, 16).ToArray();
        _noncePrefix = _header.AsSpan(36, 8).ToArray();
        _key = VaultEncryptingStream.DeriveKey(password, salt, iterations);
        _aes = new AesGcm(_key, 16);
    }

    public override int Read(Span<byte> destination)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (destination.IsEmpty) return 0;

        int written = 0;
        while (!destination.IsEmpty)
        {
            if (_position >= _current.Length)
            {
                if (_ended) break;
                LoadNextChunk();
                if (_ended) break;
            }

            int available = _current.Length - _position;
            int copied = Math.Min(available, destination.Length);
            _current.AsSpan(_position, copied).CopyTo(destination);
            _position += copied;
            destination = destination[copied..];
            written += copied;
        }
        return written;
    }

    public override int Read(byte[] buffer, int offset, int count)
    {
        ArgumentNullException.ThrowIfNull(buffer);
        return Read(buffer.AsSpan(offset, count));
    }

    private void LoadNextChunk()
    {
        if (_current.Length > 0) CryptographicOperations.ZeroMemory(_current);
        _current = Array.Empty<byte>();
        _position = 0;
        Span<byte> lengthBytes = stackalloc byte[4];
        _source.ReadExactly(lengthBytes);
        int length = BinaryPrimitives.ReadInt32BigEndian(lengthBytes);
        if (length == 0)
        {
            byte[] terminalTag = new byte[16];
            _source.ReadExactly(terminalTag);
            byte[] nonce = VaultEncryptingStream.MakeNonce(_noncePrefix, _counter);
            byte[] aad = VaultEncryptingStream.MakeAad(_header, _counter, 0);
            try
            {
                _aes.Decrypt(nonce, ReadOnlySpan<byte>.Empty, terminalTag, Span<byte>.Empty, aad);
            }
            catch (CryptographicException)
            {
                throw new CryptographicException("Vault authentication failed. The password may be incorrect or the vault may be damaged.");
            }

            if (_source.CanSeek && _source.Position != _source.Length)
                throw new InvalidDataException("The vault contains unexpected trailing data.");
            _ended = true;
            _current = Array.Empty<byte>();
            _position = 0;
            return;
        }

        if (length < 0 || length > VaultService.ChunkSize || _counter == uint.MaxValue)
            throw new InvalidDataException("The vault contains an invalid encrypted chunk.");

        byte[] cipher = new byte[length];
        byte[] tag = new byte[16];
        _source.ReadExactly(cipher);
        _source.ReadExactly(tag);
        byte[] plaintext = new byte[length];
        byte[] nonceForChunk = VaultEncryptingStream.MakeNonce(_noncePrefix, _counter);
        byte[] aadForChunk = VaultEncryptingStream.MakeAad(_header, _counter, length);
        try
        {
            _aes.Decrypt(nonceForChunk, cipher, tag, plaintext, aadForChunk);
        }
        catch (CryptographicException)
        {
            CryptographicOperations.ZeroMemory(plaintext);
            throw new CryptographicException("Vault authentication failed. The password may be incorrect or the vault may be damaged.");
        }

        _current = plaintext;
        _position = 0;
        _counter++;
    }

    protected override void Dispose(bool disposing)
    {
        if (!_disposed && disposing)
        {
            _aes.Dispose();
            CryptographicOperations.ZeroMemory(_key);
            if (_current.Length > 0) CryptographicOperations.ZeroMemory(_current);
            _disposed = true;
        }
        base.Dispose(disposing);
    }

    public override bool CanRead => !_disposed;
    public override bool CanSeek => false;
    public override bool CanWrite => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    public override void Flush() => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
}
