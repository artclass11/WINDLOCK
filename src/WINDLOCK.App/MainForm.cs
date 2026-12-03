using Windlock.Core;
using WINDLOCK.Workspace;

namespace WINDLOCK.App;

internal sealed class MainForm : Form
{
    private readonly ListBox _sources = new() { Dock = DockStyle.Fill, IntegralHeight = false };
    private readonly TextBox _password = new() { UseSystemPasswordChar = true, Width = 310, MaxLength = 1024 };
    private readonly TextBox _confirm = new() { UseSystemPasswordChar = true, Width = 310, MaxLength = 1024 };
    private readonly TextBox _newPassword = new() { UseSystemPasswordChar = true, Width = 310, MaxLength = 1024 };
    private readonly Label _status = new() { AutoSize = true, Text = "Ready. Your files stay on this PC." };
    private readonly List<Button> _actionButtons = new();
    private MountedWorkspace? _mountedWorkspace;

    public MainForm()
    {
        Text = "WINDLOCK 0.2.0 — Private File Vault";
        StartPosition = FormStartPosition.CenterScreen;
        MinimumSize = new Size(900, 700);
        Size = new Size(1080, 820);
        Font = new Font("Segoe UI", 10F);
        BackColor = Color.FromArgb(247, 248, 246);

        var root = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            Padding = new Padding(22),
            ColumnCount = 1,
            RowCount = 5,
            BackColor = BackColor
        };
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        Controls.Add(root);

        var heading = new Panel { Dock = DockStyle.Top, Height = 76 };
        heading.Controls.Add(new Label
        {
            Text = "WINDLOCK",
            Font = new Font("Segoe UI Semibold", 23F, FontStyle.Bold),
            ForeColor = Color.FromArgb(34, 48, 39),
            AutoSize = true,
            Location = new Point(0, 0)
        });
        heading.Controls.Add(new Label
        {
            Text = "Local encrypted vault and TPM-backed workspace for Windows.",
            Font = new Font("Segoe UI", 10F),
            ForeColor = Color.FromArgb(90, 100, 92),
            AutoSize = true,
            Location = new Point(2, 43)
        });
        root.Controls.Add(heading, 0, 0);

        var sourceGroup = new GroupBox
        {
            Text = " 1. Choose what to protect ",
            Dock = DockStyle.Fill,
            Padding = new Padding(12),
            ForeColor = Color.FromArgb(45, 60, 49)
        };
        sourceGroup.Controls.Add(_sources);
        root.Controls.Add(sourceGroup, 0, 1);

        var sourceButtons = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            WrapContents = true,
            Padding = new Padding(0, 10, 0, 8)
        };
        sourceButtons.Controls.Add(CreateButton("Add files", OnAddFiles));
        sourceButtons.Controls.Add(CreateButton("Add folder", OnAddFolder));
        sourceButtons.Controls.Add(CreateButton("Remove selected", OnRemoveSelected, secondary: true));
        root.Controls.Add(sourceButtons, 0, 2);

        var securityGroup = new GroupBox
        {
            Text = " 2. Set your vault password ",
            Dock = DockStyle.Top,
            AutoSize = true,
            Padding = new Padding(12),
            ForeColor = Color.FromArgb(45, 60, 49)
        };
        var securityTable = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            ColumnCount = 2,
            RowCount = 4
        };
        securityTable.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 170));
        securityTable.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        securityTable.Controls.Add(new Label { Text = "Password / current", AutoSize = true, Anchor = AnchorStyles.Left }, 0, 0);
        securityTable.Controls.Add(_password, 1, 0);
        securityTable.Controls.Add(new Label { Text = "Confirm / new password", AutoSize = true, Anchor = AnchorStyles.Left }, 0, 1);
        securityTable.Controls.Add(_confirm, 1, 1);
        securityTable.Controls.Add(new Label { Text = "Confirm new password", AutoSize = true, Anchor = AnchorStyles.Left }, 0, 2);
        securityTable.Controls.Add(_newPassword, 1, 2);
        securityTable.Controls.Add(new Label
        {
            Text = "Use at least 16 characters. Passwords are never saved or recoverable by WINDLOCK.",
            AutoSize = true,
            ForeColor = Color.FromArgb(100, 103, 100),
            Padding = new Padding(0, 7, 0, 0)
        }, 1, 3);
        securityGroup.Controls.Add(securityTable);
        root.Controls.Add(securityGroup, 0, 3);

        var bottom = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            ColumnCount = 1,
            RowCount = 3,
            Padding = new Padding(0, 12, 0, 0)
        };
        var actions = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, WrapContents = true };
        actions.Controls.Add(CreateButton("Create encrypted vault", OnCreateVault, primary: true));
        actions.Controls.Add(CreateButton("Verify vault", OnVerifyVault, secondary: true));
        actions.Controls.Add(CreateButton("Restore vault", OnRestoreVault, secondary: true));
        actions.Controls.Add(CreateButton("Rotate password → new vault", OnReKeyVault, secondary: true));
        actions.Controls.Add(CreateButton("Create TPM workspace", OnCreateTpmWorkspace, primary: true));
        actions.Controls.Add(CreateButton("Mount workspace (TPM)", OnMountWorkspaceWithTpm, secondary: true));
        actions.Controls.Add(CreateButton("Mount workspace (recovery)", OnMountWorkspaceWithRecovery, secondary: true));
        actions.Controls.Add(CreateButton("Rebind TPM (recovery)", OnRebindTpm, secondary: true));
        actions.Controls.Add(CreateButton("Lock / unmount workspace", OnLockWorkspace, secondary: true));
        actions.Controls.Add(CreateButton("Check TPM readiness", OnCheckTpmReadiness, secondary: true));
        bottom.Controls.Add(actions, 0, 0);
        bottom.Controls.Add(_status, 0, 1);
        bottom.Controls.Add(new Label
        {
            AutoSize = true,
            MaximumSize = new Size(820, 0),
            ForeColor = Color.FromArgb(105, 105, 105),
            Text = "Privacy note: creating a vault does not remove or encrypt the original files. Keep a backup, test restoration, and only then decide how to manage the originals."
        }, 0, 2);
        root.Controls.Add(bottom, 0, 4);

        ToolTip tip = new();
        tip.SetToolTip(_password, "Your password derives the encryption key. It is never saved by WINDLOCK.");
        tip.SetToolTip(_confirm, "For Create: confirm the new vault password. For Rotate: enter the new password.");
        tip.SetToolTip(_newPassword, "Only used to confirm the new password during vault rotation.");
    }

    private Button CreateButton(string text, EventHandler handler, bool primary = false, bool secondary = false)
    {
        var button = new Button
        {
            Text = text,
            AutoSize = true,
            Height = 38,
            Padding = new Padding(12, 4, 12, 4),
            FlatStyle = FlatStyle.Flat,
            BackColor = primary ? Color.FromArgb(47, 72, 56) : Color.White,
            ForeColor = primary ? Color.White : Color.FromArgb(48, 59, 51),
            Margin = new Padding(0, 0, 8, 8),
            Cursor = Cursors.Hand
        };
        button.FlatAppearance.BorderColor = secondary ? Color.FromArgb(205, 212, 205) : Color.FromArgb(47, 72, 56);
        button.Click += handler;
        _actionButtons.Add(button);
        return button;
    }

    private void OnAddFiles(object? sender, EventArgs e)
    {
        using var dialog = new OpenFileDialog
        {
            Title = "Choose files to add to WINDLOCK",
            Multiselect = true,
            CheckFileExists = true
        };
        if (dialog.ShowDialog(this) == DialogResult.OK)
            foreach (string file in dialog.FileNames) AddSource(file);
    }

    private void OnAddFolder(object? sender, EventArgs e)
    {
        using var dialog = new FolderBrowserDialog { Description = "Choose a folder to add to the encrypted vault." };
        if (dialog.ShowDialog(this) == DialogResult.OK) AddSource(dialog.SelectedPath);
    }

    private void AddSource(string path)
    {
        if (!_sources.Items.Cast<string>().Any(existing => string.Equals(existing, path, StringComparison.OrdinalIgnoreCase)))
            _sources.Items.Add(path);
    }

    private void OnRemoveSelected(object? sender, EventArgs e)
    {
        while (_sources.SelectedIndices.Count > 0)
            _sources.Items.RemoveAt(_sources.SelectedIndices[0]);
    }

    private async void OnCreateVault(object? sender, EventArgs e)
    {
        string[] sources = _sources.Items.Cast<string>().ToArray();
        if (sources.Length == 0)
        {
            MessageBox.Show(this, "Add at least one file or folder first.", "WINDLOCK", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        string password = _password.Text;
        string confirmation = _confirm.Text;
        if (password.Length < VaultService.MinimumPasswordLength || !string.Equals(password, confirmation, StringComparison.Ordinal))
        {
            MessageBox.Show(this, "Enter a password of at least 16 characters and confirm it exactly.", "WINDLOCK", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        using var dialog = new SaveFileDialog
        {
            Title = "Save encrypted WINDLOCK vault",
            Filter = "WINDLOCK vault (*.wlk)|*.wlk",
            DefaultExt = "wlk",
            AddExtension = true,
            FileName = "PrivateData.wlk",
            OverwritePrompt = false
        };
        if (dialog.ShowDialog(this) != DialogResult.OK) return;

        bool success = await RunBusy(report => Task.Run(() => VaultService.CreateVault(sources, dialog.FileName, password, report)));
        _password.Clear();
        _confirm.Clear();
        _newPassword.Clear();
        if (success)
            MessageBox.Show(this, "Your encrypted vault has been created. The original files were left unchanged. Use Verify vault before relying on the new vault.", "WINDLOCK", MessageBoxButtons.OK, MessageBoxIcon.Information);
    }

    private async void OnVerifyVault(object? sender, EventArgs e)
    {
        string password = _password.Text;
        if (password.Length < VaultService.MinimumPasswordLength)
        {
            MessageBox.Show(this, "Enter the vault password first.", "WINDLOCK", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }
        using var dialog = new OpenFileDialog { Title = "Select a WINDLOCK vault", Filter = "WINDLOCK vault (*.wlk)|*.wlk|All files (*.*)|*.*", CheckFileExists = true };
        if (dialog.ShowDialog(this) != DialogResult.OK) return;

        bool success = await RunBusy(report => Task.Run(() => VaultService.VerifyVault(dialog.FileName, password, report)));
        _password.Clear();
        _confirm.Clear();
        _newPassword.Clear();
        if (success)
            MessageBox.Show(this, "The password is correct and all encrypted chunks and vault entries passed authentication. Nothing was extracted.", "WINDLOCK", MessageBoxButtons.OK, MessageBoxIcon.Information);
    }

    private async void OnRestoreVault(object? sender, EventArgs e)
    {
        string password = _password.Text;
        if (password.Length < VaultService.MinimumPasswordLength)
        {
            MessageBox.Show(this, "Enter the vault password first.", "WINDLOCK", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        using var open = new OpenFileDialog { Title = "Select a WINDLOCK vault to restore", Filter = "WINDLOCK vault (*.wlk)|*.wlk|All files (*.*)|*.*", CheckFileExists = true };
        if (open.ShowDialog(this) != DialogResult.OK) return;

        using var folder = new FolderBrowserDialog { Description = "Choose where WINDLOCK should create a new restored folder." };
        if (folder.ShowDialog(this) != DialogResult.OK) return;

        string? restored = null;
        bool success = await RunBusy(report => Task.Run(() => restored = VaultService.RestoreVault(open.FileName, password, folder.SelectedPath, report)));
        _password.Clear();
        _confirm.Clear();
        _newPassword.Clear();
        if (success && restored is not null)
            MessageBox.Show(this, "Files restored to:\n" + restored + "\n\nExisting files were not overwritten.", "WINDLOCK", MessageBoxButtons.OK, MessageBoxIcon.Information);
    }

    private async void OnReKeyVault(object? sender, EventArgs e)
    {
        string currentPassword = _password.Text;
        string newPassword = _confirm.Text;
        string newPasswordConfirmation = _newPassword.Text;

        if (currentPassword.Length < VaultService.MinimumPasswordLength || newPassword.Length < VaultService.MinimumPasswordLength ||
            !string.Equals(newPassword, newPasswordConfirmation, StringComparison.Ordinal))
        {
            MessageBox.Show(this, "Enter the current password, a new password of at least 16 characters, and confirm the new password exactly.", "WINDLOCK", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        using var open = new OpenFileDialog
        {
            Title = "Select the existing vault",
            Filter = "WINDLOCK vault (*.wlk)|*.wlk|All files (*.*)|*.*",
            CheckFileExists = true
        };
        if (open.ShowDialog(this) != DialogResult.OK) return;

        using var save = new SaveFileDialog
        {
            Title = "Save the newly encrypted vault",
            Filter = "WINDLOCK vault (*.wlk)|*.wlk",
            DefaultExt = "wlk",
            AddExtension = true,
            FileName = Path.GetFileNameWithoutExtension(open.FileName) + "-rotated.wlk",
            OverwritePrompt = false
        };
        if (save.ShowDialog(this) != DialogResult.OK) return;

        bool success = await RunBusy(report => Task.Run(() =>
            VaultService.ReKeyVault(open.FileName, currentPassword, newPassword, save.FileName, report)));
        _password.Clear();
        _confirm.Clear();
        _newPassword.Clear();

        if (success)
            MessageBox.Show(this,
                "A new vault protected by the new password has been created. The original vault remains unchanged. Verify the new vault before retiring the old copy.",
                "WINDLOCK — Password rotation complete",
                MessageBoxButtons.OK,
                MessageBoxIcon.Information);
    }

    private async void OnCreateTpmWorkspace(object? sender, EventArgs e)
    {
        if (_mountedWorkspace is not null)
        {
            MessageBox.Show(this, "Lock the currently mounted workspace before creating another one.", "WINDLOCK", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        string recoveryPassword = _password.Text;
        string recoveryConfirmation = _confirm.Text;
        if (recoveryPassword.Length < RecoveryPasswordKeyProtector.MinimumPasswordLength ||
            !string.Equals(recoveryPassword, recoveryConfirmation, StringComparison.Ordinal))
        {
            MessageBox.Show(this, "Enter a recovery passphrase of at least 16 characters and confirm it exactly. Keep it separate from the workspace.", "WINDLOCK", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        using var parent = new FolderBrowserDialog
        {
            Description = "Choose the parent folder. WINDLOCK will create a new encrypted workspace folder inside it.",
            UseDescriptionForTitle = true
        };
        if (parent.ShowDialog(this) != DialogResult.OK) return;

        string workspacePath = Path.Combine(parent.SelectedPath,
            "WINDLOCK-Workspace-" + DateTime.UtcNow.ToString("yyyyMMdd-HHmmss") + "-" + Guid.NewGuid().ToString("N")[..8]);

        bool success = await RunBusy(report => Task.Run(() =>
            WorkspaceProvisioner.CreateWithTpm(workspacePath, recoveryPassword)));
        _password.Clear();
        _confirm.Clear();
        _newPassword.Clear();

        if (success)
        {
            _status.Text = "Encrypted TPM workspace created.";
            MessageBox.Show(this,
                "The encrypted workspace was created and its key was wrapped by the Windows TPM provider." +
                Environment.NewLine + Environment.NewLine +
                "Workspace: " + workspacePath + Environment.NewLine + Environment.NewLine +
                "Keep the recovery passphrase separately. Verify recovery on another device before placing critical files here.",
                "WINDLOCK — Workspace created",
                MessageBoxButtons.OK,
                MessageBoxIcon.Information);
        }
    }

    private async void OnMountWorkspaceWithTpm(object? sender, EventArgs e)
    {
        if (_mountedWorkspace is not null)
        {
            MessageBox.Show(this, "A workspace is already mounted. Lock it before mounting another.", "WINDLOCK", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        using var folder = new FolderBrowserDialog
        {
            Description = "Select the WINDLOCK workspace folder to unlock with this device's TPM.",
            UseDescriptionForTitle = true,
            ShowNewFolderButton = false
        };
        if (folder.ShowDialog(this) != DialogResult.OK) return;

        string mountPoint;
        try { mountPoint = FindAvailableDriveLetter(); }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, "WINDLOCK", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        MountedWorkspace? mounted = null;
        bool success = await RunBusy(report => Task.Run(() =>
        {
            EncryptedWorkspaceStore store = WorkspaceProvisioner.OpenWithTpm(folder.SelectedPath);
            try { mounted = new MountedWorkspace(store, mountPoint); }
            catch { store.Dispose(); throw; }
        }));

        if (success && mounted is not null)
        {
            _mountedWorkspace = mounted;
            _status.Text = "Encrypted workspace mounted at " + mounted.MountPoint;
            MessageBox.Show(this,
                "Your encrypted workspace is mounted at " + mounted.MountPoint +
                Environment.NewLine + Environment.NewLine +
                "Files written to this drive are encrypted in the workspace backing store. Use Lock / unmount before removing the workspace disk or backing it up.",
                "WINDLOCK — Workspace unlocked",
                MessageBoxButtons.OK,
                MessageBoxIcon.Information);
        }
    }

    private async void OnMountWorkspaceWithRecovery(object? sender, EventArgs e)
    {
        if (_mountedWorkspace is not null)
        {
            MessageBox.Show(this, "A workspace is already mounted. Lock it before mounting another.", "WINDLOCK", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        string recoveryPassword = _password.Text;
        if (recoveryPassword.Length < RecoveryPasswordKeyProtector.MinimumPasswordLength)
        {
            MessageBox.Show(this, "Enter the 16-character minimum recovery passphrase first.", "WINDLOCK", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        using var folder = new FolderBrowserDialog
        {
            Description = "Select the WINDLOCK workspace folder to unlock using its independent recovery passphrase.",
            UseDescriptionForTitle = true,
            ShowNewFolderButton = false
        };
        if (folder.ShowDialog(this) != DialogResult.OK) return;

        string mountPoint;
        try { mountPoint = FindAvailableDriveLetter(); }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, "WINDLOCK", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        MountedWorkspace? mounted = null;
        bool success = await RunBusy(report => Task.Run(() =>
        {
            EncryptedWorkspaceStore store = WorkspaceProvisioner.OpenWithRecoveryPassword(folder.SelectedPath, recoveryPassword);
            try { mounted = new MountedWorkspace(store, mountPoint); }
            catch { store.Dispose(); throw; }
        }));
        _password.Clear();
        _confirm.Clear();
        _newPassword.Clear();

        if (success && mounted is not null)
        {
            _mountedWorkspace = mounted;
            _status.Text = "Recovery-unlocked workspace mounted at " + mounted.MountPoint;
            MessageBox.Show(this,
                "The workspace was unlocked using its independent recovery passphrase and mounted at " + mounted.MountPoint +
                Environment.NewLine + Environment.NewLine +
                "Use this recovery path when the original TPM device is unavailable. Re-enrol a new TPM binding on the replacement device after verifying recovery.",
                "WINDLOCK — Workspace recovered",
                MessageBoxButtons.OK,
                MessageBoxIcon.Information);
        }
    }

    private async void OnRebindTpm(object? sender, EventArgs e)
    {
        if (_mountedWorkspace is not null)
        {
            MessageBox.Show(this, "Lock the currently mounted workspace before rebinding its TPM key.", "WINDLOCK", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        string recoveryPassword = _password.Text;
        if (recoveryPassword.Length < RecoveryPasswordKeyProtector.MinimumPasswordLength)
        {
            MessageBox.Show(this, "Enter the 16-character minimum recovery passphrase first.", "WINDLOCK", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        using var folder = new FolderBrowserDialog
        {
            Description = "Select the recovered WINDLOCK workspace folder on this device.",
            UseDescriptionForTitle = true,
            ShowNewFolderButton = false
        };
        if (folder.ShowDialog(this) != DialogResult.OK) return;

        bool rebound = false;
        bool success = await RunBusy(report => Task.Run(() =>
            rebound = WorkspaceProvisioner.RebindTpmFromRecoveryPassword(folder.SelectedPath, recoveryPassword)));
        _password.Clear();
        _confirm.Clear();
        _newPassword.Clear();

        if (success)
        {
            _status.Text = rebound ? "Workspace TPM binding replaced and verified." : "Existing workspace TPM binding verified.";
            MessageBox.Show(this,
                rebound
                    ? "The recovery passphrase was verified, a new TPM key was enrolled on this device, and both TPM and recovery unlock paths passed verification. The existing workspace data and recovery passphrase were preserved."
                    : "This device already has a working TPM binding for this workspace. Both TPM and recovery unlock paths were verified; no key was changed.",
                "WINDLOCK — TPM binding verified",
                MessageBoxButtons.OK,
                MessageBoxIcon.Information);
        }
    }

    private async void OnLockWorkspace(object? sender, EventArgs e)
    {
        if (_mountedWorkspace is null)
        {
            MessageBox.Show(this, "No WINDLOCK workspace is currently mounted.", "WINDLOCK", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        MountedWorkspace mounted = _mountedWorkspace;
        bool success = await RunBusy(report => Task.Run(() => mounted.Dispose()));
        if (success)
        {
            _mountedWorkspace = null;
            _status.Text = "Workspace unmounted and key material released.";
            MessageBox.Show(this, "The workspace has been unmounted and its in-memory workspace key has been cleared.", "WINDLOCK — Workspace locked", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
        else
        {
            _mountedWorkspace = null; // Dispose was attempted; do not keep offering a possibly torn-down mount.
        }
    }

    private static string FindAvailableDriveLetter()
    {
        var occupied = new HashSet<string>(DriveInfo.GetDrives().Select(d => d.Name[..1]), StringComparer.OrdinalIgnoreCase);
        for (char letter = 'Z'; letter >= 'D'; letter--)
        {
            string candidate = letter.ToString();
            if (!occupied.Contains(candidate)) return candidate + ":";
        }
        throw new IOException("No free drive letter is available. Disconnect an unused drive and try again.");
    }

    private async void OnCheckTpmReadiness(object? sender, EventArgs e)
    {
        SetBusy(true);
        try
        {
            var result = await Task.Run(() =>
            {
                bool available = TpmKeyProtector.TryProbe(out string status);
                return (Available: available, Status: status);
            });

            _status.Text = result.Status;
            MessageBox.Show(this,
                result.Status + Environment.NewLine + Environment.NewLine +
                "This checks TPM-backed key creation and round-trip access. It does not create or mount an encrypted workspace.",
                result.Available ? "WINDLOCK — TPM ready" : "WINDLOCK — TPM unavailable",
                MessageBoxButtons.OK,
                result.Available ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
        }
        catch (Exception ex)
        {
            _status.Text = "TPM readiness check failed.";
            MessageBox.Show(this, ex.Message, "WINDLOCK — TPM check failed", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
        finally
        {
            SetBusy(false);
        }
    }

    private async Task<bool> RunBusy(Func<Action<string>, Task> operation)
    {
        SetBusy(true);
        try
        {
            await operation(ReportStatus);
            return true;
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, "WINDLOCK — Operation failed", MessageBoxButtons.OK, MessageBoxIcon.Error);
            ReportStatus("Operation failed. No success was reported.");
            return false;
        }
        finally
        {
            SetBusy(false);
        }
    }

    private void ReportStatus(string message)
    {
        if (IsDisposed || !IsHandleCreated) return;
        try { BeginInvoke((Action)(() => { if (!IsDisposed) _status.Text = message; })); }
        catch (InvalidOperationException) { }
    }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        if (_mountedWorkspace is not null)
        {
            try
            {
                _mountedWorkspace.Dispose();
                _mountedWorkspace = null;
            }
            catch (Exception ex)
            {
                e.Cancel = true;
                MessageBox.Show(this,
                    "WINDLOCK could not confirm the workspace was unmounted. Keep the application open and retry Lock / unmount." +
                    Environment.NewLine + Environment.NewLine + ex.Message,
                    "WINDLOCK — Unmount required",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Error);
                return;
            }
        }
        base.OnFormClosing(e);
    }

    private void SetBusy(bool busy)
    {
        foreach (Button button in _actionButtons) button.Enabled = !busy;
        _sources.Enabled = !busy;
        _password.Enabled = !busy;
        _confirm.Enabled = !busy;
        _newPassword.Enabled = !busy;
        UseWaitCursor = busy;
        if (busy) _status.Text = "Working locally…";
    }
}
