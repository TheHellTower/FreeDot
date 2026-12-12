using dnlib.DotNet;
using dnlib.DotNet.Emit;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Xml.Linq;

namespace FreeDot.Licensing
{
    // Copies LicenseRuntime from FreeDot itself into the module under a random name, fills in its placeholders (public key,
    // blocked ids, build time, GUI or console, license file name) and calls its Check from the module initializer.
    internal static class LicenseProtection
    {
        internal static void Execute(ModuleDefMD module, Project project)
        {
            Console.WriteLine("[Licensing] Starting license protection...");
            using var self = ModuleDefMD.Load(typeof(LicenseRuntime).Module);
            var source = self.Find(typeof(LicenseRuntime).FullName, false);
            var importer = new Importer(module);
            var type = new TypeDefUser("", Generator.RandomName(), importer.Import(source.BaseType)) { Attributes = source.Attributes & ~TypeAttributes.VisibilityMask };
            module.Types.Add(type);
            var map = new Dictionary<IMemberRef, IMemberRef>();
            foreach (var field in source.Fields) type.Fields.Add((FieldDef)(map[field] = new FieldDefUser(Generator.RandomName(), importer.Import(field.FieldSig), field.Attributes)));
            foreach (var method in source.Methods) type.Methods.Add((MethodDef)(map[method] = new MethodDefUser(method.IsConstructor ? method.Name : Generator.RandomName(), importer.Import(method.MethodSig), method.ImplAttributes, method.Attributes)));
            var values = new Dictionary<string, string>
            {
                // only the public half (modulus and exponent) goes into the app
                ["{FreeDot.PublicKey}"] = new XElement("RSAKeyValue", XElement.Parse(project.KeyPair).Elements().Where(e => e.Name == "Modulus" || e.Name == "Exponent")).ToString(SaveOptions.DisableFormatting),
                ["{FreeDot.Blocked}"] = string.Join(",", project.Licenses.Where(l => l.Blocked).Select(l => l.Id)),
                ["{FreeDot.BuildTicks}"] = DateTime.UtcNow.Ticks.ToString(),
                ["{FreeDot.WindowsApp}"] = module.Kind == ModuleKind.Windows ? "1" : "0",
                ["{FreeDot.FileName}"] = project.LicenseFileName,
            };
            foreach (var method in source.Methods.Where(m => m.HasBody))
            {
                var copy = (MethodDef)map[method];
                var body = copy.Body = new CilBody { InitLocals = method.Body.InitLocals, MaxStack = method.Body.MaxStack };
                var locals = method.Body.Variables.ToDictionary(v => v, v => body.Variables.Add(new Local(importer.Import(v.Type))));
                var instructions = method.Body.Instructions.ToDictionary(i => i, i => new Instruction(i.OpCode, i.Operand));
                foreach (var instruction in method.Body.Instructions)
                    body.Instructions.Add(instructions[instruction]);
                foreach (var instruction in body.Instructions)
                    instruction.Operand = instruction.Operand switch
                    {
                        Instruction target => instructions[target],
                        IList<Instruction> targets => targets.Select(t => instructions[t]).ToArray(),
                        Local local => locals[local],
                        Parameter parameter => copy.Parameters[parameter.Index],
                        string text => values.TryGetValue(text, out var value) ? value : text,
                        IMemberRef member when map.TryGetValue(member, out var mapped) => mapped,
                        IMethod called => importer.Import(called),
                        IField field => importer.Import(field),
                        ITypeDefOrRef typeRef => importer.Import(typeRef),
                        MethodSig signature => importer.Import(signature),
                        var other => other,
                    };
                foreach (var handler in method.Body.ExceptionHandlers)
                    body.ExceptionHandlers.Add(new ExceptionHandler(handler.HandlerType)
                    {
                        TryStart = instructions[handler.TryStart], TryEnd = handler.TryEnd == null ? null : instructions[handler.TryEnd],
                        HandlerStart = instructions[handler.HandlerStart], HandlerEnd = handler.HandlerEnd == null ? null : instructions[handler.HandlerEnd],
                        FilterStart = handler.FilterStart == null ? null : instructions[handler.FilterStart], CatchType = handler.CatchType == null ? null : importer.Import(handler.CatchType),
                    });
            }
            var initializer = module.GlobalType.FindOrCreateStaticConstructor();
            initializer.Body.Instructions.Insert(0, Instruction.Create(OpCodes.Call, (MethodDef)map[source.FindMethod("Check")]));
            Console.WriteLine($"[Licensing] Protection completed. The app now needs {project.LicenseFileName} ({project.Licenses.Count(l => l.Blocked)} blocked)");
        }
    }
}
