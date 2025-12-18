using System;

namespace FreeDot
{
    public class Generator
    {
        public static Random Random = new Random();
        public static string RandomName() => $"[{Guid.NewGuid().ToString().ToUpper()}]".Replace("[", "{").Replace("]", "}");
    }
}