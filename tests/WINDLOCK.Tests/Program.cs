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
            ("reject weak passwords", RejectWeakPassword),
            ("wrap and recover a workspace key with an independent passphrase", WorkspaceRecoveryRoundTrip),
            ("reject incorrect recovery passwords and modified envelopes", WorkspaceRecoveryRejectsTampering),
            ("store workspace files in encrypted random-access blocks", WorkspaceStoreRoundTrip),
            ("detect missing encrypted workspace blocks", WorkspaceStoreDetectsMissingBlock),
            ("reject modified encrypted workspace block ciphertext", WorkspaceStoreDetectsTamperedBlock),
            ("reject a modified encrypted workspace manifest", WorkspaceStoreDetectsTamperedManifest),
            ("open a workspace using the independent recovery envelope", WorkspaceProvisionerRecoveryOpen)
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

    private static void WorkspaceRecoveryRoundTrip()
    {
        Guid workspaceId = Guid.NewGuid();
        byte[] key = RandomNumberGenerator.GetBytes(WorkspaceKeyEnvelope.DataEncryptionKeyLength);
        const string recoveryPassword = "correct recovery passphrase 2026";

        try
        {
            RecoveryPasswordKeySlot slot = RecoveryPasswordKeyProtector.Wrap(workspaceId, key, recoveryPassword);
            byte[] recovered = RecoveryPasswordKeyProtector.Unwrap(workspaceId, slot, recoveryPassword);
            try
            {
                Assert(CryptographicOperations.FixedTimeEquals(key, recovered), "Recovery password returned the wrong workspace key.");
            }
            finally
            {
                CryptographicOperations.ZeroMemory(recovered);
                CryptographicOperations.ZeroMemory(slot.Salt);
                CryptographicOperations.ZeroMemory(slot.Nonce);
                CryptographicOperations.ZeroMemory(slot.WrappedKey);
            }

            // Build a structurally valid envelope with an opaque TPM ciphertext. This exercises
            // JSON compatibility and the recovery path without pretending the CI runner has a TPM.
            RecoveryPasswordKeySlot envelopeSlot = RecoveryPasswordKeyProtector.Wrap(workspaceId, key, recoveryPassword);
            var envelope = new WorkspaceKeyEnvelope
            {
                FormatVersion = WorkspaceKeyEnvelope.CurrentFormatVersion,
                WorkspaceId = workspaceId.ToString("N"),
                KeyProtection = "TPM+RecoveryPassword",
                TpmProvider = TpmKeyProtector.ProviderName,
                TpmKeyName = TpmKeyProtector.GetKeyName(workspaceId),
                TpmWrappedKey = Convert.ToBase64String(RandomNumberGenerator.GetBytes(256)),
                RecoveryKdf = "PBKDF2-HMAC-SHA-256",
                RecoveryIterations = envelopeSlot.Iterations,
                RecoverySalt = Convert.ToBase64String(envelopeSlot.Salt),
                RecoveryNonce = Convert.ToBase64String(envelopeSlot.Nonce),
                RecoveryWrappedKey = Convert.ToBase64String(envelopeSlot.WrappedKey)
            };

            byte[] json = envelope.ToJson();
            try
            {
                WorkspaceKeyEnvelope parsed = WorkspaceKeyEnvelope.FromJson(json);
                byte[] fromEnvelope = parsed.UnlockWithRecoveryPassword(recoveryPassword);
                try
                {
                    Assert(CryptographicOperations.FixedTimeEquals(key, fromEnvelope), "Serialized workspace envelope failed recovery.");
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(fromEnvelope);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(json);
                CryptographicOperations.ZeroMemory(envelopeSlot.Salt);
                CryptographicOperations.ZeroMemory(envelopeSlot.Nonce);
                CryptographicOperations.ZeroMemory(envelopeSlot.WrappedKey);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    private static void WorkspaceRecoveryRejectsTampering()
    {
        Guid workspaceId = Guid.NewGuid();
        byte[] key = RandomNumberGenerator.GetBytes(WorkspaceKeyEnvelope.DataEncryptionKeyLength);
        const string recoveryPassword = "independent recovery password 2026";
        RecoveryPasswordKeySlot slot = RecoveryPasswordKeyProtector.Wrap(workspaceId, key, recoveryPassword);

        try
        {
            AssertThrows<CryptographicException>(() =>
            {
                byte[] wrong = RecoveryPasswordKeyProtector.Unwrap(workspaceId, slot, "incorrect recovery password 2026");
                CryptographicOperations.ZeroMemory(wrong);
            });

            byte[] tamperedCipher = (byte[])slot.WrappedKey.Clone();
            tamperedCipher[^1] ^= 0x80;
            var tampered = new RecoveryPasswordKeySlot(slot.Iterations, slot.Salt, slot.Nonce, tamperedCipher);
            AssertThrows<CryptographicException>(() =>
            {
                byte[] wrong = RecoveryPasswordKeyProtector.Unwrap(workspaceId, tampered, recoveryPassword);
                CryptographicOperations.ZeroMemory(wrong);
            });

            AssertThrows<ArgumentException>(() =>
                RecoveryPasswordKeyProtector.Wrap(workspaceId, key, new string('R', RecoveryPasswordKeyProtector.MinimumPasswordLength - 1)));

            Guid otherWorkspace = Guid.NewGuid();
            AssertThrows<CryptographicException>(() =>
            {
                byte[] wrong = RecoveryPasswordKeyProtector.Unwrap(otherWorkspace, slot, recoveryPassword);
                CryptographicOperations.ZeroMemory(wrong);
            });

            var invalidEnvelope = new WorkspaceKeyEnvelope
            {
                FormatVersion = WorkspaceKeyEnvelope.CurrentFormatVersion,
                WorkspaceId = workspaceId.ToString("N"),
                KeyProtection = "TPM+RecoveryPassword",
                TpmProvider = TpmKeyProtector.ProviderName,
                TpmKeyName = TpmKeyProtector.GetKeyName(workspaceId),
                TpmWrappedKey = Convert.ToBase64String(RandomNumberGenerator.GetBytes(256)),
                RecoveryKdf = "PBKDF2-HMAC-SHA-256",
                RecoveryIterations = slot.Iterations,
                RecoverySalt = Convert.ToBase64String(slot.Salt),
                RecoveryNonce = Convert.ToBase64String(slot.Nonce),
                RecoveryWrappedKey = Convert.ToBase64String(tamperedCipher)
            };
            AssertThrows<CryptographicException>(() => invalidEnvelope.UnlockWithRecoveryPassword(recoveryPassword));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(slot.Salt);
            CryptographicOperations.ZeroMemory(slot.Nonce);
            CryptographicOperations.ZeroMemory(slot.WrappedKey);
        }
    }

    private static void WorkspaceStoreRoundTrip()
    {
        WithTempDirectory(root =>
        {
            string workspacePath = Path.Combine(root, "private-workspace");
            Guid workspaceId = Guid.NewGuid();
            byte[] workspaceKey = RandomNumberGenerator.GetBytes(WorkspaceKeyEnvelope.DataEncryptionKeyLength);
            byte[] first = RandomNumberGenerator.GetBytes(150_000);
            byte[] tail = RandomNumberGenerator.GetBytes(2_345);
            const int tailOffset = 450_000;
            const int finalLength = 700_000;

            try
            {
                using (EncryptedWorkspaceStore store = EncryptedWorkspaceStore.Create(workspacePath, workspaceId, workspaceKey))
                {
                    store.CreateDirectory("personal");
                    using var file = store.CreateFile("personal/secret.bin");
                    Assert(store.Write(file, 0, first) == first.Length, "Initial encrypted block write was incomplete.");
                    Assert(store.Write(file, tailOffset, tail) == tail.Length, "Sparse encrypted block write was incomplete.");
                    store.SetLength(file, finalLength);

                    byte[] expected = new byte[finalLength];
                    first.CopyTo(expected, 0);
                    tail.CopyTo(expected, tailOffset);
                    byte[] actual = new byte[finalLength];
                    int read = store.Read(file, 0, actual);
                    Assert(read == finalLength, "Workspace store returned an incorrect read length.");
                    Assert(actual.SequenceEqual(expected), "Workspace block contents or sparse zero-fill were incorrect.");
                    CryptographicOperations.ZeroMemory(actual);
                    CryptographicOperations.ZeroMemory(expected);

                    WorkspaceEntrySnapshot entry = file.GetInfo();
                    Assert(entry.Path == "personal/secret.bin" && entry.Length == finalLength, "Workspace file metadata is incorrect.");
                    Assert(store.ListDirectory("personal").Count == 1, "Workspace directory listing is incorrect.");
                }

                byte[] rawManifest = File.ReadAllBytes(Path.Combine(workspacePath, "manifest.wlm"));
                try
                {
                    string rawText = System.Text.Encoding.UTF8.GetString(rawManifest);
                    Assert(!rawText.Contains("personal", StringComparison.Ordinal) &&
                           !rawText.Contains("secret.bin", StringComparison.Ordinal),
                        "Workspace manifest exposed plaintext names.");
                }
                finally { CryptographicOperations.ZeroMemory(rawManifest); }

                using (EncryptedWorkspaceStore reopened = EncryptedWorkspaceStore.Open(workspacePath, workspaceId, workspaceKey))
                using (EncryptedWorkspaceStore.WorkspaceFileHandle file = reopened.OpenFile("personal/secret.bin"))
                {
                    byte[] actual = new byte[finalLength];
                    try
                    {
                        Assert(reopened.Read(file, 0, actual) == finalLength, "Reopened workspace returned an incorrect read length.");
                        Assert(actual.AsSpan(0, first.Length).SequenceEqual(first), "Reopened workspace initial data did not match.");
                        Assert(actual.AsSpan(tailOffset, tail.Length).SequenceEqual(tail), "Reopened workspace tail data did not match.");
                        Assert(actual.AsSpan(first.Length, tailOffset - first.Length).IndexOfAnyExcept((byte)0) < 0,
                            "Sparse workspace region was not zero-filled.");
                    }
                    finally { CryptographicOperations.ZeroMemory(actual); }

                    reopened.Rename("personal/secret.bin", "personal/renamed.bin", false);
                    Assert(reopened.GetEntry("personal/renamed.bin").Length == finalLength, "Workspace rename did not preserve file metadata.");
                    reopened.SetLength(file, 128);
                    reopened.SetLength(file, 256);
                    byte[] resized = new byte[256];
                    try
                    {
                        Assert(reopened.Read(file, 0, resized) == 256, "Resized workspace file returned an incorrect length.");
                        Assert(resized.AsSpan(128).IndexOfAnyExcept((byte)0) < 0, "Workspace truncate-then-extend exposed old tail data.");
                    }
                    finally { CryptographicOperations.ZeroMemory(resized); }
                }

                using (EncryptedWorkspaceStore reopened = EncryptedWorkspaceStore.Open(workspacePath, workspaceId, workspaceKey))
                {
                    Assert(reopened.ListDirectory("personal").Single().Path == "personal/renamed.bin",
                        "Workspace rename was not persisted.");
                    reopened.Delete("personal/renamed.bin");
                    Assert(reopened.ListDirectory("personal").Count == 0, "Workspace delete was not persisted.");
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(workspaceKey);
                CryptographicOperations.ZeroMemory(first);
                CryptographicOperations.ZeroMemory(tail);
            }
        });
    }

    private static void WorkspaceStoreDetectsMissingBlock()
    {
        WithTempDirectory(root =>
        {
            string workspacePath = Path.Combine(root, "missing-block-workspace");
            Guid workspaceId = Guid.NewGuid();
            byte[] key = RandomNumberGenerator.GetBytes(EncryptedWorkspaceStore.DataEncryptionKeyLength);
            Guid fileId;
            try
            {
                using (EncryptedWorkspaceStore store = EncryptedWorkspaceStore.Create(workspacePath, workspaceId, key))
                using (var file = store.CreateFile("data.bin"))
                {
                    byte[] marker = [0x43];
                    store.Write(file, 3L * EncryptedWorkspaceStore.BlockSize, marker);
                    fileId = file.GetInfo().Id;
                }

                string missingBlock = Path.Combine(workspacePath, "objects", fileId.ToString("N"), "0000000000000001.blk");
                Assert(File.Exists(missingBlock), "Sparse gap block was not materialized in encrypted storage.");
                File.Delete(missingBlock);

                using EncryptedWorkspaceStore reopened = EncryptedWorkspaceStore.Open(workspacePath, workspaceId, key);
                using EncryptedWorkspaceStore.WorkspaceFileHandle fileHandle = reopened.OpenFile("data.bin");
                byte[] readBuffer = new byte[32];
                AssertThrows<InvalidDataException>(() => reopened.Read(fileHandle, EncryptedWorkspaceStore.BlockSize, readBuffer));
                CryptographicOperations.ZeroMemory(readBuffer);
            }
            finally { CryptographicOperations.ZeroMemory(key); }
        });
    }

    private static void WorkspaceStoreDetectsTamperedBlock()
    {
        WithTempDirectory(root =>
        {
            string workspacePath = Path.Combine(root, "tampered-block-workspace");
            Guid workspaceId = Guid.NewGuid();
            byte[] key = RandomNumberGenerator.GetBytes(EncryptedWorkspaceStore.DataEncryptionKeyLength);
            Guid fileId;

            try
            {
                using (EncryptedWorkspaceStore store = EncryptedWorkspaceStore.Create(workspacePath, workspaceId, key))
                using (EncryptedWorkspaceStore.WorkspaceFileHandle file = store.CreateFile("tamper.bin"))
                {
                    byte[] data = RandomNumberGenerator.GetBytes(128);
                    try { Assert(store.Write(file, 0, data) == data.Length, "Tamper-test data was not fully written."); }
                    finally { CryptographicOperations.ZeroMemory(data); }
                    fileId = file.GetInfo().Id;
                }

                string blockPath = Path.Combine(workspacePath, "objects", fileId.ToString("N"), "0000000000000000.blk");
                byte[] record = File.ReadAllBytes(blockPath);
                try
                {
                    Assert(record.Length > 16, "Encrypted block record is unexpectedly short.");
                    record[16] ^= 0x01; // First ciphertext byte; keep the record structure intact.
                    File.WriteAllBytes(blockPath, record);
                }
                finally { CryptographicOperations.ZeroMemory(record); }

                using EncryptedWorkspaceStore reopened = EncryptedWorkspaceStore.Open(workspacePath, workspaceId, key);
                using EncryptedWorkspaceStore.WorkspaceFileHandle reopenedFile = reopened.OpenFile("tamper.bin");
                byte[] readBuffer = new byte[1];
                try
                {
                    AssertThrows<CryptographicException>(() => reopened.Read(reopenedFile, 0, readBuffer));
                }
                finally { CryptographicOperations.ZeroMemory(readBuffer); }
            }
            finally { CryptographicOperations.ZeroMemory(key); }
        });
    }

    private static void WorkspaceStoreDetectsTamperedManifest()
    {
        WithTempDirectory(root =>
        {
            string workspacePath = Path.Combine(root, "tampered-manifest-workspace");
            Guid workspaceId = Guid.NewGuid();
            byte[] key = RandomNumberGenerator.GetBytes(EncryptedWorkspaceStore.DataEncryptionKeyLength);

            try
            {
                using (EncryptedWorkspaceStore store = EncryptedWorkspaceStore.Create(workspacePath, workspaceId, key))
                    store.CreateDirectory("private");

                string manifestPath = Path.Combine(workspacePath, "manifest.wlm");
                byte[] manifest = File.ReadAllBytes(manifestPath);
                try
                {
                    Assert(manifest.Length > 24, "Encrypted workspace manifest is unexpectedly short.");
                    manifest[24] ^= 0x01; // First encrypted payload byte after the authenticated header.
                    File.WriteAllBytes(manifestPath, manifest);
                }
                finally { CryptographicOperations.ZeroMemory(manifest); }

                AssertThrows<CryptographicException>(() =>
                {
                    using EncryptedWorkspaceStore ignored = EncryptedWorkspaceStore.Open(workspacePath, workspaceId, key);
                });
            }
            finally { CryptographicOperations.ZeroMemory(key); }
        });
    }

    private static void WorkspaceProvisionerRecoveryOpen()
    {
        WithTempDirectory(root =>
        {
            string workspacePath = Path.Combine(root, "recovery-workspace");
            Guid workspaceId = Guid.NewGuid();
            byte[] key = RandomNumberGenerator.GetBytes(WorkspaceKeyEnvelope.DataEncryptionKeyLength);
            const string recoveryPassword = "recovery phrase for workspace 2026";

            try
            {
                using (EncryptedWorkspaceStore store = EncryptedWorkspaceStore.Create(workspacePath, workspaceId, key))
                    store.CreateDirectory("recovered");

                RecoveryPasswordKeySlot recovery = RecoveryPasswordKeyProtector.Wrap(workspaceId, key, recoveryPassword);
                var envelope = new WorkspaceKeyEnvelope
                {
                    FormatVersion = WorkspaceKeyEnvelope.CurrentFormatVersion,
                    WorkspaceId = workspaceId.ToString("N"),
                    KeyProtection = "TPM+RecoveryPassword",
                    TpmProvider = TpmKeyProtector.ProviderName,
                    TpmKeyName = TpmKeyProtector.GetKeyName(workspaceId),
                    TpmWrappedKey = Convert.ToBase64String(RandomNumberGenerator.GetBytes(256)),
                    RecoveryKdf = "PBKDF2-HMAC-SHA-256",
                    RecoveryIterations = recovery.Iterations,
                    RecoverySalt = Convert.ToBase64String(recovery.Salt),
                    RecoveryNonce = Convert.ToBase64String(recovery.Nonce),
                    RecoveryWrappedKey = Convert.ToBase64String(recovery.WrappedKey)
                };
                byte[] json = envelope.ToJson();
                try { File.WriteAllBytes(Path.Combine(workspacePath, "workspace.key.json"), json); }
                finally
                {
                    CryptographicOperations.ZeroMemory(json);
                    CryptographicOperations.ZeroMemory(recovery.Salt);
                    CryptographicOperations.ZeroMemory(recovery.Nonce);
                    CryptographicOperations.ZeroMemory(recovery.WrappedKey);
                }

                using EncryptedWorkspaceStore reopened = WorkspaceProvisioner.OpenWithRecoveryPassword(workspacePath, recoveryPassword);
                Assert(reopened.WorkspaceId == workspaceId, "Recovery-opened workspace has the wrong identity.");
                Assert(reopened.GetEntry("recovered").IsDirectory, "Recovery-opened workspace manifest did not load correctly.");
            }
            finally { CryptographicOperations.ZeroMemory(key); }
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
