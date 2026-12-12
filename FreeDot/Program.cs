using System;
using System.IO;

namespace FreeDot
{
    internal class Program
    {
        static string filePath = string.Empty;
        private static bool justVM = true;
        static void Main(string[] args)
        {
            // No arguments: the GUI (projects, licenses). A .freedot project: build it. An assembly: protect it as before.
            if (args.Length == 0)
            {
                Gui.MainForm.Run();
                return;
            }
            Console.Title = "ArmDot Cheap/Free Remake";
            filePath = args[0].Trim('"');

            while (!File.Exists(filePath))
            {
                Console.WriteLine("File Path: ");
                filePath = Console.ReadLine().Trim('"');
                Console.Clear();
            }

            if (Path.GetExtension(filePath).Equals(".freedot", StringComparison.OrdinalIgnoreCase))
                Project.Load(filePath).Build();
            else
                new Project { InputPath = filePath, Strings = !justVM, ControlFlow = !justVM, Virtualization = true }.Build();

            Console.ReadLine();
        }
    }
}
