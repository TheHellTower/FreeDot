using System;
using System.ComponentModel;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace FreeDot.Licensing
{
    // A license as the GUI shows it. The project stores only its serial key and blocked flag: everything else is read back
    // from the key, so what is shown is always what the protected app will see.
    public sealed class License
    {
        private const string Information = "Serial Key Information";

        [Category(Information), DisplayName("Registration Name")] public string Name { get; private set; }
        [Category(Information), DisplayName("Registration E-mail")] public string Email { get; private set; }
        [Category(Information), DisplayName("Expiration Date")] public DateTime? Expiration { get; private set; }
        [Category(Information), DisplayName("Maximum Build Date")] public DateTime? MaxBuildDate { get; private set; }
        [Category(Information), DisplayName("Hardware Id")] public string HardwareId { get; private set; }
        [Category(Information), DisplayName("License Id")] public string Id { get; private set; }
        [Category(Information), DisplayName("Serial Key"), Description("The content of the license file")] public string SerialKey { get; private set; }
        [Category("Misc"), DisplayName("User Data")] public string UserData { get; private set; }
        [Category("Misc"), Description("If true, builds made from now on reject this license")] public bool Blocked { get; set; }

        // Dates are inclusive: a license expiring on a day still works that whole day, in the time zone it was made in
        public static License Create(string keyPair, string name, string email, DateTime? expiration, DateTime? maxBuildDate, string hardwareId, string userData)
        {
            var payload = new MemoryStream();
            var writer = new BinaryWriter(payload, Encoding.UTF8);
            var data = Encoding.UTF8.GetBytes(userData ?? "");
            writer.Write((byte)1);
            writer.Write(BitConverter.ToInt64(Guid.NewGuid().ToByteArray(), 0));
            writer.Write(name);
            writer.Write(email ?? "");
            foreach (var date in new[] { expiration, maxBuildDate }) writer.Write(date?.Date.AddDays(1).ToUniversalTime().Ticks ?? 0L);
            writer.Write(hardwareId?.Trim() ?? "");
            writer.Write(data.Length);
            writer.Write(data);
            using var rsa = RSA.Create();
            rsa.FromXmlString(keyPair);
            var bytes = payload.ToArray();
            return FromSerialKey(Convert.ToBase64String(bytes) + "." + Convert.ToBase64String(rsa.SignData(bytes, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)), keyPair, false);
        }

        // Throws when the key was not signed with this project's key pair
        public static License FromSerialKey(string key, string keyPair, bool blocked)
        {
            var info = new object[7];
            var error = LicenseRuntime.Read(key, keyPair, info);
            if (error != null) throw new InvalidDataException(error);
            DateTime? Date(object ticks) => (long)ticks == 0 ? null : new DateTime((long)ticks, DateTimeKind.Utc).ToLocalTime().AddDays(-1).Date;
            return new License
            {
                Id = ((long)info[0]).ToString("x16"), Name = (string)info[1], Email = (string)info[2], Expiration = Date(info[3]), MaxBuildDate = Date(info[4]),
                HardwareId = (string)info[5], UserData = Encoding.UTF8.GetString((byte[])info[6]), SerialKey = key.Trim(), Blocked = blocked,
            };
        }
    }
}
