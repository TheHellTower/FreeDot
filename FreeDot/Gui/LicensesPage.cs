using FreeDot.Licensing;
using System;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Windows.Forms;

namespace FreeDot.Gui
{
    // The project's licenses: list on the left, the selected one's details on the right (only Blocked can be edited there)
    internal sealed class LicensesPage : UserControl
    {
        private Project project;
        private readonly ListView list = new ListView { View = View.Details, FullRowSelect = true, HideSelection = false, MultiSelect = false, Dock = DockStyle.Fill };
        private readonly PropertyGrid details = new PropertyGrid { Dock = DockStyle.Fill, ToolbarVisible = false, PropertySort = PropertySort.Categorized };
        internal event Action Changed;

        internal Project Project { set { project = value; Fill(); } }

        private License Selected => list.SelectedItems.Count == 0 ? null : (License)list.SelectedItems[0].Tag;

        internal LicensesPage()
        {
            foreach (var (name, width) in new[] { ("User Name", 150), ("E-mail", 140), ("Expires", 80), ("Status", 70) }) list.Columns.Add(name, width);
            var toolbar = new ToolStrip { GripStyle = ToolStripGripStyle.Hidden };
            var block = new ToolStripButton("Block");
            toolbar.Items.Add("Add...", null, (s, e) =>
            {
                using var dialog = new LicenseDialog(project.KeyPair);
                if (dialog.ShowDialog(this) == DialogResult.OK) Change(() => project.Licenses.Add(dialog.License), dialog.License);
            });
            toolbar.Items.Add("Remove", null, (s, e) =>
            {
                if (Selected != null && MessageBox.Show(this, $"Remove the license of {Selected.Name}? It keeps working unless you block it instead.", "Remove", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) == DialogResult.Yes)
                    Change(() => project.Licenses.Remove(Selected), null);
            });
            toolbar.Items.Add(block);
            block.Click += (s, e) => { if (Selected != null) Change(() => Selected.Blocked = !Selected.Blocked, Selected); };
            toolbar.Items.Add(new ToolStripSeparator());
            toolbar.Items.Add("Copy Serial Key", null, (s, e) => { if (Selected != null) Clipboard.SetText(Selected.SerialKey); });
            toolbar.Items.Add("Save License File...", null, (s, e) =>
            {
                using var dialog = new SaveFileDialog { FileName = project.LicenseFileName, Filter = "License files (*.lic)|*.lic|All files|*.*" };
                if (Selected != null && dialog.ShowDialog(this) == DialogResult.OK) File.WriteAllText(dialog.FileName, Selected.SerialKey);
            });
            toolbar.Items.Add("Import Key...", null, (s, e) =>
            {
                using var dialog = new OpenFileDialog { Filter = "License files (*.lic)|*.lic|All files|*.*" };
                if (dialog.ShowDialog(this) != DialogResult.OK) return;
                try
                {
                    var license = License.FromSerialKey(File.ReadAllText(dialog.FileName), project.KeyPair, false);
                    if (project.Licenses.Any(l => l.Id == license.Id)) MessageBox.Show(this, "This license is already in the project.", "Import", MessageBoxButtons.OK, MessageBoxIcon.Information);
                    else Change(() => project.Licenses.Add(license), license);
                }
                catch (Exception ex) { MessageBox.Show(this, ex.Message + " It was not made with this project's key pair.", "Import", MessageBoxButtons.OK, MessageBoxIcon.Error); }
            });
            list.SelectedIndexChanged += (s, e) => { details.SelectedObject = Selected; block.Text = Selected?.Blocked == true ? "Unblock" : "Block"; };
            details.PropertyValueChanged += (s, e) => Change(() => { }, Selected);
            var split = new SplitContainer { FixedPanel = FixedPanel.Panel2, Dock = DockStyle.Fill };
            Load += (s, e) => split.SplitterDistance = Math.Max(split.Panel1MinSize, split.Width - 360);
            split.Panel1.Controls.Add(list);
            split.Panel2.Controls.Add(details);
            Controls.Add(split);
            Controls.Add(toolbar);
        }

        private void Change(Action change, License select)
        {
            change();
            Fill();
            foreach (ListViewItem item in list.Items) item.Selected = item.Tag == select;
            Changed?.Invoke();
        }

        private void Fill()
        {
            list.Items.Clear();
            list.Items.AddRange(project.Licenses.Select(l => new ListViewItem(new[] { l.Name, l.Email, l.Expiration?.ToShortDateString() ?? "Never",
                l.Blocked ? "Blocked" : l.Expiration < DateTime.Today ? "Expired" : "Active" }) { Tag = l, ForeColor = l.Blocked ? Color.Firebrick : SystemColors.WindowText }).ToArray());
            details.SelectedObject = null;
        }
    }
}
