using dnlib.DotNet;
using dnlib.DotNet.Writer;
using FreeDot.Licensing;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Xml.Linq;

namespace FreeDot
{
    // What to protect and how, plus the licensing key pair and the licenses; saved as a .freedot XML file. The key pair's
    // private half signs licenses: whoever has the project file can make licenses, so keep it private.
    public sealed class Project
    {
        public string InputPath = "", OutputPath = "", LicenseFile = "";
        public bool Strings, ControlFlow, Virtualization/* = true*/, Licensing;
        public string KeyPair = NewKeyPair();
        public List<License> Licenses = new List<License>();

        public static string NewKeyPair()
        {
            using var rsa = new RSACryptoServiceProvider(2048) { PersistKeyInCsp = false };
            return rsa.ToXmlString(true);
        }

        // license.lic unless the project names the file
        public string LicenseFileName => LicenseFile.Trim().Length != 0 ? LicenseFile.Trim() : "license.lic";

        public string Output => OutputPath.Trim().Length != 0 ? OutputPath.Trim() : Path.Combine(Path.GetDirectoryName(InputPath) ?? "", Path.GetFileNameWithoutExtension(InputPath) + "-FreeDot" + Path.GetExtension(InputPath));

        public void Save(string path) => new XDocument(new XElement("FreeDot",
            new XElement("Input", InputPath), new XElement("Output", OutputPath),
            new XElement("Protections", new XAttribute("strings", Strings), new XAttribute("controlFlow", ControlFlow), new XAttribute("virtualization", Virtualization), new XAttribute("licensing", Licensing)),
            new XElement("Licensing", new XElement("File", LicenseFile), new XElement("KeyPair", KeyPair),
                new XElement("Licenses", Licenses.Select(l => new XElement("License", new XAttribute("blocked", l.Blocked), l.SerialKey)))))).Save(path);

        public static Project Load(string path)
        {
            var root = XDocument.Load(path).Root;
            var protections = root.Element("Protections");
            var licensing = root.Element("Licensing");
            bool Flag(string name) => (bool?)protections?.Attribute(name) ?? false;
            var project = new Project
            {
                InputPath = (string)root.Element("Input") ?? "", OutputPath = (string)root.Element("Output") ?? "", LicenseFile = (string)licensing?.Element("File") ?? "",
                Strings = Flag("strings"), ControlFlow = Flag("controlFlow"), Virtualization = Flag("virtualization"), Licensing = Flag("licensing"),
            };
            project.KeyPair = (string)licensing?.Element("KeyPair") ?? project.KeyPair;
            project.Licenses = licensing?.Element("Licenses")?.Elements("License").Select(l => License.FromSerialKey(l.Value, project.KeyPair, (bool?)l.Attribute("blocked") ?? false)).ToList() ?? new List<License>();
            return project;
        }

        // Licensing first so its runtime gets the other protections too; then the original order: strings, control flow, VM
        public string Build()
        {
            var output = Output;
            using var module = ModuleDefMD.Load(InputPath, ModuleDef.CreateModuleContext());
            try
            {
                if (Licensing) LicenseProtection.Execute(module, this);
                if (Strings) Protections.Strings.Execute(module);
                if (ControlFlow) Protections.CalliProxy.Execute(module);
                if (Virtualization) Protections.VM.Execute(module);
            }
            catch (Exception e)
            {
                Console.WriteLine(e.ToString());
            }
            try
            {
                module.Write(output);
                Console.WriteLine("Protected with success !");
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Error: {ex}");
                var options = new ModuleWriterOptions(module) { Logger = DummyLogger.NoThrowInstance };
                options.MetadataOptions.Flags = MetadataFlags.KeepOldMaxStack;
                module.Write(output, options);
            }
            if (Licensing)
            {
                // one folder per license next to the output, ready to zip and send: Licenses\<registration name>\license.lic; a
                // blocked license's file is removed so it is not sent by mistake
                var folder = Path.Combine(Path.GetDirectoryName(Path.GetFullPath(output)), "Licenses");
                var used = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (var license in Licenses)
                {
                    var name = string.Concat(license.Name.Select(c => Path.GetInvalidFileNameChars().Contains(c) ? '_' : c)).Trim().TrimEnd('.');
                    name = Enumerable.Range(1, int.MaxValue).Select(n => (name.Length == 0 ? "_" : name) + (n == 1 ? "" : $" ({n})")).First(used.Add);
                    var file = Path.Combine(folder, name, LicenseFileName);
                    if (license.Blocked) { if (File.Exists(file)) File.Delete(file); }
                    else
                    {
                        Directory.CreateDirectory(Path.GetDirectoryName(file));
                        File.WriteAllText(file, license.SerialKey);
                    }
                }
                Console.WriteLine($"[Licensing] Wrote {Licenses.Count(l => !l.Blocked)} license files to {folder}");
            }
            return output;
        }
    }
}
