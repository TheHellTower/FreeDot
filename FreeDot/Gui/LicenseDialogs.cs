using FreeDot.Licensing;
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Windows.Forms;

namespace FreeDot.Gui
{
    // Fixed-size dialog with OK / Cancel; OK closes it only when accept says the input is complete
    internal class DialogForm : Form
    {
        internal DialogForm(string title, Size size)
        {
            Text = title;
            Font = new Font("Segoe UI", 9f);
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = MinimizeBox = ShowInTaskbar = false;
            StartPosition = FormStartPosition.CenterParent;
            ClientSize = size;
        }

        protected void AddContent(Control content, Func<bool> accept)
        {
            var ok = new Button { Text = "OK", Width = 80 };
            var cancel = new Button { Text = "Cancel", Width = 80, DialogResult = DialogResult.Cancel };
            ok.Click += (s, e) => { if (accept()) DialogResult = DialogResult.OK; };
            var buttons = new FlowLayoutPanel { Dock = DockStyle.Bottom, FlowDirection = FlowDirection.RightToLeft, AutoSize = true, Padding = new Padding(8) };
            buttons.Controls.AddRange(new Control[] { cancel, ok });
            Controls.Add(content);
            Controls.Add(buttons);
            AcceptButton = ok;
            CancelButton = cancel;
        }

        protected bool Refuse(string message)
        {
            MessageBox.Show(this, message, Text, MessageBoxButtons.OK, MessageBoxIcon.Information);
            return false;
        }
    }

    internal sealed class LicenseDialog : DialogForm
    {
        internal License License { get; private set; }

        internal LicenseDialog(string keyPair) : base("New License", new Size(580, 370))
        {
            var name = new TextBox { Dock = DockStyle.Fill };
            var email = new TextBox { Dock = DockStyle.Fill };
            var expires = new CheckBox { Text = "Enable expiration date", AutoSize = true };
            var expiration = new DateTimePicker { Value = DateTime.Today.AddYears(1), Width = 260 };
            var limited = new CheckBox { Text = "Enable maximum build date", AutoSize = true };
            var maxBuild = new DateTimePicker { Value = DateTime.Today.AddYears(1), Width = 260 };
            var locked = new CheckBox { Text = "Enable hardware ID", AutoSize = true };
            var hardware = new TextBox { Dock = DockStyle.Fill };
            var generate = new Button { Text = "Generate...", AutoSize = true };
            var hasData = new CheckBox { Text = "Add user data", AutoSize = true };
            var data = new TextBox { Multiline = true, ScrollBars = ScrollBars.Vertical, Dock = DockStyle.Fill, Height = 80 };
            generate.Click += (s, e) =>
            {
                using var dialog = new HardwareIdDialog(hardware.Text);
                if (dialog.ShowDialog(this) == DialogResult.OK) hardware.Text = dialog.HardwareId;
            };

            var table = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 3, Padding = new Padding(10) };
            table.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            table.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            table.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            void Row(Control label, Control field, Control extra = null)
            {
                table.Controls.Add(label);
                table.Controls.Add(field);
                table.Controls.Add(extra ?? new Label());
                var enabled = new[] { field, extra }.Where(c => c != null).ToArray();
                if (label is CheckBox box)
                {
                    foreach (var control in enabled) control.Enabled = false;
                    box.CheckedChanged += (s, e) => { foreach (var control in enabled) control.Enabled = box.Checked; };
                }
            }
            Label Caption(string text) => new Label { Text = text, AutoSize = true, Anchor = AnchorStyles.Left };
            Row(Caption("Registration name"), name);
            Row(Caption("Registration e-mail"), email);
            Row(expires, expiration);
            Row(limited, maxBuild);
            Row(locked, hardware, generate);
            Row(hasData, data);
            var note = new Label { AutoSize = true, MaximumSize = new Size(420, 0), ForeColor = SystemColors.GrayText, Text = "Builds made after the maximum build date reject the license. A protected app without a valid license shows its hardware ID: paste it here, then Generate... to choose the components it is bound to." };
            Row(new Label(), note);
            table.SetColumnSpan(note, 2);

            AddContent(table, () =>
            {
                if (name.Text.Trim().Length == 0) return Refuse("Enter the registration name.");
                if (locked.Checked && !(HardwareIdDialog.Parse(hardware.Text) is { } parsed && parsed.required >= 2 && parsed.required <= parsed.parts.Count))
                    return Refuse("Enter a FreeDot hardware ID or use Generate..., or uncheck it.");
                License = License.Create(keyPair, name.Text.Trim(), email.Text.Trim(), expires.Checked ? expiration.Value : null, limited.Checked ? maxBuild.Value : null,
                    locked.Checked ? hardware.Text : null, hasData.Checked ? data.Text : null);
                return true;
            });
        }
    }

    // The components a license is bound to and how many of them must match (at least 2), so a changed disk or processor
    // can still run. Starts from the hardware ID already in the license (a user's) when it is valid, otherwise from this
    // computer; components that ID does not hold cannot be ticked.
    internal sealed class HardwareIdDialog : DialogForm
    {
        internal string HardwareId { get; private set; }

        // See LicenseRuntime.HardwareId: required matches, component mask, 4 bytes per component; null when it is not one
        internal static (int required, Dictionary<int, byte[]> parts)? Parse(string id)
        {
            try
            {
                var bytes = Convert.FromBase64String(id.Trim());
                var components = Enumerable.Range(0, 8).Where(n => (bytes[1] & (1 << n)) != 0).ToList();
                return components.Count == 0 || bytes.Length != 2 + 4 * components.Count ? null
                    : (bytes[0], components.Select((n, k) => (n, k)).ToDictionary(x => x.n, x => bytes.Skip(2 + 4 * x.k).Take(4).ToArray()));
            }
            catch (Exception) { return null; }
        }

        internal HardwareIdDialog(string current) : base("Generate Hardware Id", new Size(360, 370))
        {
            var given = Parse(current);
            var source = (given ?? Parse(LicenseRuntime.HardwareId())).Value.parts;
            // an ID made here before (some components only) keeps its choice; a full one starts with CPU and motherboard
            bool chosen = given?.parts.Count < LicenseRuntime.Components.Length;
            var boxes = LicenseRuntime.Components.Select((text, n) => new CheckBox
            {
                Text = text, AutoSize = true, Enabled = source.ContainsKey(n), Checked = source.ContainsKey(n) && (chosen || n == 1 || n == 2), Margin = new Padding(3, 2, 3, 2),
            }).ToArray();
            var required = new NumericUpDown { Minimum = 2, Maximum = 2, Width = 45 };
            var id = new TextBox { ReadOnly = true, Width = 250, BackColor = SystemColors.Window };
            var copy = new Button { Text = "Copy", AutoSize = true };
            copy.Click += (s, e) => { if (id.Text.Length != 0) Clipboard.SetText(id.Text); };
            void Update()
            {
                var ticked = boxes.Select((box, n) => (box, n)).Where(x => x.box.Checked).Select(x => x.n).ToList();
                required.Maximum = Math.Max(2, ticked.Count);
                id.Text = HardwareId = ticked.Count < 2 ? "" : Convert.ToBase64String(new[] { (byte)required.Value, (byte)ticked.Sum(n => 1 << n) }.Concat(ticked.SelectMany(n => source[n])).ToArray());
            }
            foreach (var box in boxes) box.CheckedChanged += (s, e) => Update();
            required.ValueChanged += (s, e) => Update();
            Update();
            required.Value = chosen ? Math.Min(Math.Max(given.Value.required, 2), required.Maximum) : 2;

            FlowLayoutPanel Line(params Control[] controls)
            {
                var line = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = new Padding(0, 6, 0, 0) };
                line.Controls.AddRange(controls);
                return line;
            }
            Label Caption(string text) => new Label { Text = text, AutoSize = true, Margin = new Padding(3, 6, 3, 0) };
            var panel = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, Padding = new Padding(12, 10, 12, 0), WrapContents = false };
            panel.Controls.AddRange(boxes);
            panel.Controls.Add(Line(Caption("At least"), required, Caption("of the ticked components must match")));
            panel.Controls.Add(Caption("Hardware Id:"));
            panel.Controls.Add(Line(id, copy));
            panel.Controls.Add(new Label { Text = given != null ? "From the hardware ID in the license" : "From this computer", AutoSize = true, ForeColor = SystemColors.GrayText });
            AddContent(panel, () => id.Text.Length != 0 || Refuse("Tick at least 2 components."));
        }
    }
}
