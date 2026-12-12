using System;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace FreeDot.Gui
{
    // FreeDot.exe started without arguments: the project (assembly, protections, license file), its licenses and the
    // protection log in one window. Protection output (Console) is redirected to the Log page.
    internal sealed class MainForm : Form
    {
        private Project project = new Project();
        private string projectPath;
        private bool dirty, binding;
        private readonly LicensesPage licenses = new LicensesPage { Dock = DockStyle.Fill };
        private readonly TextBox log = new TextBox { Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Both, WordWrap = false, Dock = DockStyle.Fill, Font = new Font(FontFamily.GenericMonospace, 9f), BackColor = SystemColors.Window };
        private readonly TextBox input = new TextBox { Dock = DockStyle.Fill }, output = new TextBox { Dock = DockStyle.Fill }, licenseFile = new TextBox { Dock = DockStyle.Fill };
        private readonly CheckBox strings = new CheckBox { Text = "Strings encryption", AutoSize = true }, controlFlow = new CheckBox { Text = "Control flow (calli proxy)", AutoSize = true },
            virtualization = new CheckBox { Text = "Virtualization", AutoSize = true }, licensing = new CheckBox { Text = "Licensing: the app needs a valid license file to start", AutoSize = true };

        [DllImport("kernel32.dll")] private static extern bool FreeConsole();

        internal static void Run()
        {
            FreeConsole();
            var thread = new Thread(() => { Application.EnableVisualStyles(); Application.Run(new MainForm()); });
            thread.SetApartmentState(ApartmentState.STA);
            thread.Start();
            thread.Join();
        }

        private MainForm()
        {
            Text = "FreeDot";
            Font = new Font("Segoe UI", 9f);
            Size = new Size(960, 600);
            StartPosition = FormStartPosition.CenterScreen;
            Console.SetOut(new LogWriter(log));

            // ---- Project page
            var form = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 3, Padding = new Padding(12), AutoScroll = true };
            form.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            form.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            form.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            void Row(string label, Control field, Control button = null)
            {
                form.Controls.Add(new Label { Text = label, AutoSize = true, Anchor = AnchorStyles.Left, Margin = new Padding(3, 8, 12, 3) });
                form.Controls.Add(field);
                form.Controls.Add(button ?? new Label());
            }
            Button Browse(Func<FileDialog> dialog, TextBox target)
            {
                var button = new Button { Text = "Browse...", AutoSize = true };
                button.Click += (s, e) => { using var d = dialog(); if (d.ShowDialog(this) == DialogResult.OK) target.Text = d.FileName; };
                return button;
            }
            Row("Assembly", input, Browse(() => new OpenFileDialog { Filter = "Assemblies (*.exe;*.dll)|*.exe;*.dll|All files|*.*" }, input));
            Row("Output (optional)", output, Browse(() => new SaveFileDialog { Filter = "Assemblies (*.exe;*.dll)|*.exe;*.dll|All files|*.*" }, output));
            var protections = new FlowLayoutPanel { FlowDirection = FlowDirection.TopDown, AutoSize = true, Dock = DockStyle.Fill };
            protections.Controls.AddRange(new Control[] { strings, controlFlow, virtualization, licensing });
            Row("Protections", protections);
            Row("License file (optional)", licenseFile);
            Row("", new Label { AutoSize = true, MaximumSize = new Size(560, 0), ForeColor = SystemColors.GrayText, Text = "Read from the protected app's folder. Default: license.lic. Without a valid one, the app shows its Hardware ID and exits. Each build writes Licenses\\<registration name>\\license.lic next to the output, ready to zip and send. Keep the project file private: its key pair signs the licenses." });

            input.TextChanged += (s, e) => Edit(() => project.InputPath = input.Text);
            output.TextChanged += (s, e) => Edit(() => project.OutputPath = output.Text);
            licenseFile.TextChanged += (s, e) => Edit(() => project.LicenseFile = licenseFile.Text);
            strings.CheckedChanged += (s, e) => Edit(() => project.Strings = strings.Checked);
            controlFlow.CheckedChanged += (s, e) => Edit(() => project.ControlFlow = controlFlow.Checked);
            virtualization.CheckedChanged += (s, e) => Edit(() => project.Virtualization = virtualization.Checked);
            licensing.CheckedChanged += (s, e) => Edit(() => project.Licensing = licensing.Checked);
            licenses.Changed += () => Edit(() => { });

            // ---- navigation on the left, pages on the right
            Control[] pages = { form, licenses, log };
            var navigation = new ToolStrip { Dock = DockStyle.Left, GripStyle = ToolStripGripStyle.Hidden, LayoutStyle = ToolStripLayoutStyle.VerticalStackWithOverflow, AutoSize = false, Width = 120, Padding = new Padding(4, 8, 4, 0), RenderMode = ToolStripRenderMode.System };
            var buttons = new[] { "Project", "Licenses", "Log" }.Select(name => new ToolStripButton(name) { Font = new Font("Segoe UI", 11f), TextAlign = ContentAlignment.MiddleLeft, Margin = new Padding(0, 2, 0, 2) }).ToArray();
            void ShowPage(int page)
            {
                for (int n = 0; n < pages.Length; n++) { pages[n].Visible = n == page; buttons[n].Checked = n == page; }
            }
            for (int n = 0; n < buttons.Length; n++) { int page = n; buttons[n].Click += (s, e) => ShowPage(page); }
            navigation.Items.AddRange(buttons);
            var content = new Panel { Dock = DockStyle.Fill, Padding = new Padding(6) };
            content.Controls.AddRange(pages);

            // ---- toolbar
            var toolbar = new ToolStrip { GripStyle = ToolStripGripStyle.Hidden, Padding = new Padding(4, 2, 4, 2) };
            var build = new ToolStripButton("Build");
            toolbar.Items.Add("New Project", null, (s, e) => { if (ConfirmDiscard()) Bind(new Project(), null); });
            toolbar.Items.Add("Open Project...", null, (s, e) =>
            {
                using var dialog = new OpenFileDialog { Filter = "FreeDot projects (*.freedot)|*.freedot" };
                if (!ConfirmDiscard() || dialog.ShowDialog(this) != DialogResult.OK) return;
                try { Bind(Project.Load(dialog.FileName), dialog.FileName); }
                catch (Exception ex) { MessageBox.Show(this, ex.Message, "Cannot open the project", MessageBoxButtons.OK, MessageBoxIcon.Error); }
            });
            toolbar.Items.Add("Save Project...", null, (s, e) => Save());
            toolbar.Items.Add(new ToolStripSeparator());
            toolbar.Items.Add(build);
            build.Click += async (s, e) =>
            {
                if (!File.Exists(project.InputPath)) { MessageBox.Show(this, "Choose the assembly to protect on the Project page.", "Build", MessageBoxButtons.OK, MessageBoxIcon.Information); return; }
                log.Clear();
                ShowPage(2);
                build.Enabled = false;
                Console.WriteLine($"==== {DateTime.Now:T} building {project.InputPath}");
                try { Console.WriteLine("Output: " + await Task.Run(() => project.Build())); }
                catch (Exception ex) { Console.WriteLine(ex); }
                build.Enabled = true;
            };

            Controls.Add(content);
            Controls.Add(navigation);
            Controls.Add(toolbar);
            FormClosing += (s, e) => e.Cancel = !ConfirmDiscard();
            Bind(project, null);
            ShowPage(0);
        }

        private void Edit(Action change)
        {
            change();
            if (binding) return;
            dirty = true;
            Text = Text.EndsWith("*") ? Text : Text + " *";
        }

        private void Bind(Project value, string path)
        {
            (project, projectPath, binding) = (value, path, true);
            input.Text = project.InputPath;
            output.Text = project.OutputPath;
            licenseFile.Text = project.LicenseFile;
            strings.Checked = project.Strings;
            controlFlow.Checked = project.ControlFlow;
            virtualization.Checked = project.Virtualization;
            licensing.Checked = project.Licensing;
            licenses.Project = project;
            (binding, dirty) = (false, false);
            Text = "FreeDot - " + (path == null ? "New Project" : Path.GetFileName(path));
        }

        private bool Save()
        {
            if (projectPath == null)
            {
                using var dialog = new SaveFileDialog { Filter = "FreeDot projects (*.freedot)|*.freedot", FileName = Path.GetFileNameWithoutExtension(project.InputPath) };
                if (dialog.ShowDialog(this) != DialogResult.OK) return false;
                projectPath = dialog.FileName;
            }
            project.Save(projectPath);
            Bind(project, projectPath);
            return true;
        }

        // Unsaved licenses would be lost with the key pair that signed them: ask first
        private bool ConfirmDiscard() => !dirty || MessageBox.Show(this, "Save the changes to the project?", "FreeDot", MessageBoxButtons.YesNoCancel, MessageBoxIcon.Question) switch
        {
            DialogResult.Yes => Save(),
            DialogResult.No => true,
            _ => false,
        };

        private sealed class LogWriter : TextWriter
        {
            private readonly TextBox box;
            public LogWriter(TextBox box) => this.box = box;
            public override Encoding Encoding => Encoding.UTF8;
            public override void Write(char value) => Write(value.ToString());
            public override void Write(char[] buffer, int index, int count) => Write(new string(buffer, index, count));
            public override void Write(string value)
            {
                if (box.IsHandleCreated) box.BeginInvoke(new Action(() => box.AppendText(value)));
            }
        }
    }
}
