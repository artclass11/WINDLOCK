using System.Security.Cryptography;
using Windlock.Core;

internal static class Program
{
    private static int Main()
    {
        (string Name, Action Test)[] tests =
        [
            ("create, verify and restore a folder vault", RoundTrip),
            ("reject an incorrect password without leaving partial output", WrongPassword),
            ("detect modified encrypted data", DetectTampering),
            ("reject late corruption before writing plaintext", RejectLateTamperBeforeRestore),
            ("reject truncated vaults before writing plaintext", RejectTruncatedVault),
            ("rotate password without replacing the original vault", ReKeyVault),
            ("reject traversal and Windows device paths", RejectUnsafePaths),
            ("reject weak passwords", RejectWeakPassword)
        ];

        int failures = 0;
        foreach ((string name, Action test) in tests)
        {
            try
            {
                test();
                Console.WriteLine("PASS  " + name);
            }
            catch (Exception ex)
            {
                failures++;
                Console.Error.WriteLine("FAIL  " + name + ": " + ex);
            }
        }

        Console.WriteLine($"{tests.Length - failures}/{tests.Length} tests passed.");
        return failures == 0 ? 0 : 1;
    }

    private static void RoundTrip()
    {
        WithTempDirectory(root =>
        {
            string source = Path.Combine(root, "source documents");
            string nested = Path.Combine(source, "nested");
            Directory.CreateDirectory(nested);
            Directory.CreateDirectory(Path.Combine(source, "empty-folder"));
            byte[] content = RandomNumberGenerator.GetBytes(1_600_123); // Crosses the 1 MiB authenticated-chunk boundary.
            File.WriteAllBytes(Path.Combine(nested, "private.bin"), content);
            File.WriteAllText(Path.Combine(source, "notes.txt"), "WINDLOCK round-trip test — privacy stays local.", System.Text.Encoding.UTF8);
            File.WriteAllBytes(Path.Combine(source, "empty.bin"), []);

            string vault = Path.Combine(root, "sample.wlk");
            VaultService.CreateVault([source], vault, "correct horse battery staple 2026");
            Assert(File.Exists(vault), "Vault file was not created.");
            string rawVault = System.Text.Encoding.UTF8.GetString(File.ReadAllBytes(vault));
            Assert(!rawVault.Contains("source documents", StringComparison.Ordinal) &&
                   !rawVault.Contains("private.bin", StringComparison.Ordinal) &&
                   !rawVault.Contains("notes.txt", StringComparison.Ordinal),
                "Vault metadata unexpectedly exposed plaintext paths.");
            VaultService.VerifyVault(vault, "correct horse battery staple 2026");

            string restoreParent = Path.Combine(root, "restore");
            Directory.CreateDirectory(restoreParent);
            string restored = VaultService.RestoreVault(vault, "correct horse battery staple 2026", restoreParent);
            string restoredSource = Path.Combine(restored, "source documents");
            Assert(File.ReadAllBytes(Path.Combine(restoredSource, "nested", "private.bin")).SequenceEqual(content), "Restored binary content differs.");
            Assert(File.ReadAllText(Path.Combine(restoredSource, "notes.txt")).Contains("privacy stays local", StringComparison.Ordinal), "Restored text content differs.");
            Assert(Directory.Exists(Path.Combine(restoredSource, "empty-folder")), "Empty directory was not restored.");
            Assert(File.Exists(Path.Combine(restoredSource, "empty.bin")) &&
                   new FileInfo(Path.Combine(restoredSource, "empty.bin")).Length == 0,
                "Empty file was not restored correctly.");
            Assert((File.GetAttributes(restored) & FileAttributes.Hidden) == 0,
                "The final restored folder should not retain its hidden staging attribute.");
            Assert(File.Exists(Path.Combine(source, "notes.txt")), "Original source was unexpectedly removed.");
        });
    }

    private static void WrongPassword()
    {
        WithTempDirectory(root =>
        {
            string source = Path.Combine(root, "secret.txt");
            File.WriteAllText(source, "do not lose this");
            string vault = Path.Combine(root, "wrong-password.wlk");
            VaultService.CreateVault([source], vault, "a sufficiently long test password");
            string destination = Path.Combine(root, "restore");
            Directory.CreateDirectory(destination);

            AssertThrows<CryptographicException>(() => VaultService.RestoreVault(vault, "a different sufficiently long password", destination));
            Assert(!Directory.EnumerateDirectories(destination).Any(), "A partial restore folder was left behind after authentication failure.");
        });
    }

    private static void DetectTampering()
    {
        WithTempDirectory(root =>
        {
            string source = Path.Combine(root, "data.txt");
            File.WriteAllText(source, new string('X', 10_000));
            string vault = Path.Combine(root, "valid.wlk");
            VaultService.CreateVault([source], vault, "tamper test password is long enough");

            byte[] bytes = File.ReadAllBytes(vault);
            int cipherOffset = VaultService.HeaderLength + 4 + 5;
            bytes[cipherOffset] ^= 0x40;
            string damaged = Path.Combine(root, "damaged.wlk");
            File.WriteAllBytes(damaged, bytes);

            AssertThrows<CryptographicException>(() => VaultService.VerifyVault(damaged, "tamper test password is long enough"));
        });
    }

    private static void RejectLateTamperBeforeRestore()
    {
        WithTempDirectory(root =>
        {
            string source = Path.Combine(root, "large-secret.bin");
            File.WriteAllBytes(source, RandomNumberGenerator.GetBytes(1_700_000));
            string vault = Path.Combine(root, "late-tamper.wlk");
            const string password = "late corruption test password";
            VaultService.CreateVault([source], vault, password);

            byte[] bytes = File.ReadAllBytes(vault);
            bytes[^1] ^= 0x20; // Corrupt the final authenticated end record, after all content chunks.
            File.WriteAllBytes(vault, bytes);

            string destination = Path.Combine(root, "restore");
            Directory.CreateDirectory(destination);
            AssertThrows<CryptographicException>(() => VaultService.RestoreVault(vault, password, destination));
            Assert(!Directory.EnumerateFileSystemEntries(destination).Any(),
                "Restore created plaintext output before the entire vault passed authentication.");
        });
    }

    private static void RejectTruncatedVault()
    {
        WithTempDirectory(root =>
        {
            string source = Path.Combine(root, "secret.bin");
            File.WriteAllBytes(source, RandomNumberGenerator.GetBytes(250_000));
            string vault = Path.Combine(root, "truncated.wlk");
            const string password = "truncation test password 2026";
            VaultService.CreateVault([source], vault, password);

            byte[] bytes = File.ReadAllBytes(vault);
            File.WriteAllBytes(vault, bytes[..^5]);

            string destination = Path.Combine(root, "restore");
            Directory.CreateDirectory(destination);
            AssertThrows<EndOfStreamException>(() => VaultService.RestoreVault(vault, password, destination));
            Assert(!Directory.EnumerateFileSystemEntries(destination).Any(),
                "Restore created output from a truncated vault.");
        });
    }

    private static void ReKeyVault()
    {
        WithTempDirectory(root =>
        {
            string source = Path.Combine(root, "rotation-secret.txt");
            File.WriteAllText(source, "Password rotation must preserve encrypted content.", System.Text.Encoding.UTF8);
            string original = Path.Combine(root, "original.wlk");
            string rotated = Path.Combine(root, "rotated.wlk");
            const string oldPassword = "original vault password 2026";
            const string newPassword = "rotated stronger password 2026";
            VaultService.CreateVault([source], original, oldPassword);

            string failedOutput = Path.Combine(root, "must-not-exist.wlk");
            AssertThrows<CryptographicException>(() => VaultService.ReKeyVault(original, "incorrect current password 2026", newPassword, failedOutput));
            Assert(!File.Exists(failedOutput), "A failed password rotation left a new vault behind.");
            VaultService.VerifyVault(original, oldPassword);

            VaultService.ReKeyVault(original, oldPassword, newPassword, rotated);
            Assert(File.Exists(original), "Password rotation removed the original vault.");
            Assert(File.Exists(rotated), "Password rotation did not create a new vault.");
            VaultService.VerifyVault(original, oldPassword);
            VaultService.VerifyVault(rotated, newPassword);
            AssertThrows<CryptographicException>(() => VaultService.VerifyVault(rotated, oldPassword));
            AssertThrows<CryptographicException>(() => VaultService.VerifyVault(original, newPassword));

            string restore = Path.Combine(root, "restore");
            Directory.CreateDirectory(restore);
            string restored = VaultService.RestoreVault(rotated, newPassword, restore);
            Assert(File.ReadAllText(Path.Combine(restored, "rotation-secret.txt")).Contains("preserve encrypted content", StringComparison.Ordinal),
                "Rotated vault content did not restore correctly.");
        });
    }

    private static void RejectUnsafePaths()
    {
        foreach (string path in new[] { "../outside.txt", "folder/../../outside", "C:/Windows/system.ini", "folder\\file.txt", "CON.txt", "COM1.txt", "LPT9.log", "COM¹.txt", "bad?.txt", "bad*.txt", "folder//file.txt" })
            AssertThrows<InvalidDataException>(() => SafeArchivePath.ValidateRelativePath(path));
        SafeArchivePath.ValidateRelativePath("normal folder/subfolder/document.txt");
    }

    private static void RejectWeakPassword()
    {
        WithTempDirectory(root =>
        {
            string source = Path.Combine(root, "file.txt");
            File.WriteAllText(source, "x");
            string weakPassword = new string('P', VaultService.MinimumPasswordLength - 1);
            AssertThrows<ArgumentException>(() => VaultService.CreateVault([source], Path.Combine(root, "weak.wlk"), weakPassword));
            Assert(!File.Exists(Path.Combine(root, "weak.wlk")), "A vault was created with a password below the minimum length.");
        });
    }

    private static void WithTempDirectory(Action<string> action)
    {
        string path = Path.Combine(Path.GetTempPath(), "WINDLOCK-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(path);
        try { action(path); }
        finally { try { Directory.Delete(path, true); } catch { } }
    }

    private static void Assert(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    private static void AssertThrows<TException>(Action action) where TException : Exception
    {
        try { action(); }
        catch (TException) { return; }
        throw new InvalidOperationException($"Expected {typeof(TException).Name}.");
    }
}
