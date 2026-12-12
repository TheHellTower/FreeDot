using Microsoft.Win32;
using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace FreeDot.Licensing
{
    // Copied into the protected module (and virtualized there with it): the module initializer calls Check, which reads the
    // license file next to the exe and ends the process when it is missing or not valid here. It only uses mscorlib, no
    // lambdas, LINQ or string switches, so it injects as one plain type. The placeholder strings are replaced when it is
    // injected. FreeDot calls HardwareId and Read itself (the GUI's "This PC" button, importing and listing keys).
    internal static class LicenseRuntime
    {
        private static readonly string PublicKey = "{FreeDot.PublicKey}", Blocked = "{FreeDot.Blocked}", BuildTicks = "{FreeDot.BuildTicks}",
            WindowsApp = "{FreeDot.WindowsApp}", FileName = "{FreeDot.FileName}";

        // Hardware id components, in mask bit order (at most 8: the mask is one byte)
        internal static readonly string[] Components = { "HDD", "CPU", "Motherboard", "BIOS", "Computer model", "Windows installation", "Computer name" };

        internal static void Check()
        {
            string path = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, FileName), hardwareId = HardwareId();
            object[] info = new object[7];
            string error = File.Exists(path) ? Read(File.ReadAllText(path), PublicKey, info) : "No license file was found (" + FileName + ").";
            if (error == null)
            {
                long id = (long)info[0], expiration = (long)info[3], maxBuild = (long)info[4];
                // a license bound to some components runs when at least the required number of them match this computer
                bool otherComputer = false;
                if (((string)info[5]).Length != 0)
                    try
                    {
                        byte[] wanted = Convert.FromBase64String((string)info[5]), actual = Convert.FromBase64String(hardwareId);
                        int matches = 0, offset = 2;
                        for (int component = 0; component < 8; component++)
                            if ((wanted[1] & (1 << component)) != 0)
                            {
                                bool same = component < actual[0];
                                for (int n = 0; n < 4 && same; n++) same = wanted[offset + n] == actual[2 + 4 * component + n];
                                if (same) matches++;
                                offset += 4;
                            }
                        otherComputer = matches < wanted[0];
                    }
                    catch (Exception) { otherComputer = true; }
                error = ("," + Blocked + ",").IndexOf("," + id.ToString("x16") + ",", StringComparison.Ordinal) >= 0 ? "This license has been blocked."
                    : expiration != 0 && DateTime.UtcNow.Ticks > expiration ? "This license has expired."
                    : maxBuild != 0 && long.Parse(BuildTicks) > maxBuild ? "This license does not cover this version."
                    : otherComputer ? "This license is for another computer." : null;
            }
            if (error == null)
            {
                // the app can read the license through AppDomain.CurrentDomain.GetData("FreeDot.License.Name") and so on
                string[] names = { "Id", "Name", "Email", "Expiration", "MaxBuildDate", "HardwareId", "UserData" };
                for (int n = 0; n < names.Length; n++) AppDomain.CurrentDomain.SetData("FreeDot.License." + names[n], info[n]);
                return;
            }
            string message = error + Environment.NewLine + "Hardware ID: " + hardwareId;
            Type box = WindowsApp == "1" ? Type.GetType("System.Windows.Forms.MessageBox, System.Windows.Forms, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089") : null;
            if (box != null) box.GetMethod("Show", new[] { typeof(string), typeof(string) }).Invoke(null, new object[] { message, "License" });
            else Console.Error.WriteLine(message);
            Environment.Exit(1);
        }

        // A hardware id is base64 of: how many components must match, a mask of the components it holds, then 4 bytes (SHA-256
        // prefix) per component in mask order. This gives all of them; a license holds the ticked ones. Registry only (no WMI),
        // readable without administrator rights.
        internal static string HardwareId()
        {
            string[] values = new string[Components.Length];
            try
            {
                using (RegistryKey machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, Environment.Is64BitOperatingSystem ? RegistryView.Registry64 : RegistryView.Default))
                using (RegistryKey disk = machine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\disk\Enum"))
                using (RegistryKey processor = machine.OpenSubKey(@"HARDWARE\DESCRIPTION\System\CentralProcessor\0"))
                using (RegistryKey bios = machine.OpenSubKey(@"HARDWARE\DESCRIPTION\System\BIOS"))
                using (RegistryKey cryptography = machine.OpenSubKey(@"SOFTWARE\Microsoft\Cryptography"))
                {
                    values[0] = "" + disk?.GetValue("0");
                    values[1] = processor?.GetValue("VendorIdentifier") + "|" + processor?.GetValue("Identifier") + "|" + processor?.GetValue("ProcessorNameString") + "|" + Environment.ProcessorCount;
                    values[2] = bios?.GetValue("BaseBoardManufacturer") + "|" + bios?.GetValue("BaseBoardProduct") + "|" + bios?.GetValue("BaseBoardVersion");
                    values[3] = bios?.GetValue("BIOSVendor") + "|" + bios?.GetValue("BIOSVersion") + "|" + bios?.GetValue("BIOSReleaseDate");
                    values[4] = bios?.GetValue("SystemManufacturer") + "|" + bios?.GetValue("SystemProductName") + "|" + bios?.GetValue("SystemSKU");
                    values[5] = "" + cryptography?.GetValue("MachineGuid");
                }
            }
            catch (Exception) { }
            values[6] = Environment.MachineName;
            byte[] id = new byte[2 + 4 * values.Length];
            id[0] = (byte)values.Length;
            id[1] = (byte)((1 << values.Length) - 1);
            using (SHA256 sha = SHA256.Create())
                for (int n = 0; n < values.Length; n++) Array.Copy(sha.ComputeHash(Encoding.UTF8.GetBytes(n + ":" + values[n])), 0, id, 2 + 4 * n, 4);
            return Convert.ToBase64String(id);
        }

        // A key is base64(payload) "." base64(RSA-SHA256 signature). The payload: version 1, id, name, e-mail, expiration ticks
        // (UTC, 0 = none), maximum build ticks (UTC, 0 = none), hardware id ("" = any computer), user data; info gets them in
        // that order. Returns null when the signature is good.
        internal static string Read(string key, string publicKey, object[] info)
        {
            try
            {
                string[] parts = key.Trim().Split('.');
                byte[] payload = Convert.FromBase64String(parts[0]);
                using (RSA rsa = RSA.Create())
                {
                    rsa.FromXmlString(publicKey);
                    if (parts.Length != 2 || !rsa.VerifyData(payload, Convert.FromBase64String(parts[1]), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)) return "The license is not valid.";
                }
                BinaryReader reader = new BinaryReader(new MemoryStream(payload), Encoding.UTF8);
                if (reader.ReadByte() != 1) return "The license is not valid.";
                info[0] = reader.ReadInt64();
                info[1] = reader.ReadString();
                info[2] = reader.ReadString();
                info[3] = reader.ReadInt64();
                info[4] = reader.ReadInt64();
                info[5] = reader.ReadString();
                info[6] = reader.ReadBytes(reader.ReadInt32());
                return null;
            }
            catch (Exception) { return "The license is not valid."; }
        }
    }
}
