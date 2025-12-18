using dnlib.DotNet;
using dnlib.DotNet.Emit;
using System;
using System.Collections.Generic;
using System.Linq;

namespace FreeDot.Protections
{
    internal static class Strings
    {
        private static readonly Random Rng = new Random();
        private static int randomNameSoYouWasteTimeReadingIt = 0;
        public static void Execute(ModuleDefMD module)
        {
            Console.WriteLine("[Strings] Starting Strings protection...");
            
            foreach (var type in module.GetTypes().Where(t => t.HasMethods).ToArray())
                foreach (var method in type.Methods.Where(m => m.HasBody && m.Body.HasInstructions).ToArray())
                {
                    try
                    {
                        method.Body.SimplifyMacros(method.Parameters);
                        method.Body.SimplifyBranches();

                        // Create a brand new Type+Field for THIS method
                        var methodBlobField = CreateRvaBlobFieldForMethod(module, method, blobSize: 64);

                        var instrs = method.Body.Instructions;
                        for (int i = 0; i < instrs.Count; i++)
                        {
                            if (instrs[i].OpCode != OpCodes.Ldstr) continue;

                            string s = (string)instrs[i].Operand;
                            var repl = BuildArmDotStyleStringIL(module, method, s, methodBlobField, blobSize: 64);

                            instrs[i] = repl[0];
                            for (int k = 1; k < repl.Count; k++)
                                instrs.Insert(i + k, repl[k]);

                            i += repl.Count - 1;

                            randomNameSoYouWasteTimeReadingIt++;
                        }

                        method.Body.MaxStack = 64;
                        method.Body.OptimizeBranches();
                        method.Body.OptimizeMacros();
                    }
                    catch (Exception ex)
                    {
                        Console.WriteLine($"[Strings] {method.FullName}: {ex}");
                    }
                }

            Console.WriteLine($"[Strings] Protection completed. Protected {randomNameSoYouWasteTimeReadingIt} strings");
        }

        private static FieldDef CreateRvaBlobFieldForMethod(ModuleDefMD module, MethodDef method, int blobSize)
        {
            string blobName = Generator.RandomName();

            // Create the blob struct (explicit size)
            var blobType = new TypeDefUser("", blobName, module.Import(typeof(ValueType)))
            {
                Attributes = TypeAttributes.NotPublic | TypeAttributes.Sealed | TypeAttributes.ExplicitLayout | TypeAttributes.AnsiClass | TypeAttributes.BeforeFieldInit,
                ClassLayout = new ClassLayoutUser(packingSize: 1, classSize: (uint)blobSize)
            };

            module.Types.Add(blobType);

            // Static RVA field INSIDE the struct
            var field = new FieldDefUser(Generator.RandomName(), new FieldSig(new ValueTypeSig(blobType)), FieldAttributes.Public | FieldAttributes.Static)
            {
                HasFieldRVA = true
            };

            var bytes = new byte[blobSize];
            Rng.NextBytes(bytes);
            field.InitialValue = bytes;

            blobType.Fields.Add(field);
            return field;
        }
        
        private static List<Instruction> BuildArmDotStyleStringIL(ModuleDefMD module, MethodDef method, string text, FieldDef rvaBlobField, int blobSize)
        {
            var list = new List<Instruction>();

            // locals: object obj; char[] array;
            var objLocal = new Local(module.CorLibTypes.Object);
            var arrLocal = new Local(new SZArraySig(module.CorLibTypes.Char));
            method.Body.Variables.Add(objLocal);
            method.Body.Variables.Add(arrLocal);
            method.Body.InitLocals = true;

            // char[] array = (obj = new char[len]);
            list.Add(Instruction.Create(OpCodes.Ldc_I4, text.Length));
            list.Add(Instruction.Create(OpCodes.Newarr, module.CorLibTypes.Char.ToTypeDefOrRef()));
            list.Add(Instruction.Create(OpCodes.Dup));
            list.Add(Instruction.Create(OpCodes.Stloc, objLocal));
            list.Add(Instruction.Create(OpCodes.Stloc, arrLocal));

            int fieldChancePercent = 35; // how often to use "(byte*)(&Field)[i] ^ C" over "A ^ B" | 35%

            for (int i = 0; i < text.Length; i++)
            {
                char ch = text[i];

                // store into ((char[])obj)[i]
                list.Add(Instruction.Create(OpCodes.Ldloc, objLocal));
                //list.Add(Instruction.Create(OpCodes.Castclass, arrLocal.Type.ToTypeDefOrRef())); //Show char for me not sure why but might looks cool if randomly added idk
                list.Add(Instruction.Create(OpCodes.Ldc_I4, i));

                bool useField = (Rng.Next(0, 100) < fieldChancePercent);

                if (!useField)
                {
                    int a = Rng.Next(0, 669);
                    int b = a ^ (int)ch;

                    list.Add(Instruction.Create(OpCodes.Ldc_I4, a));
                    list.Add(Instruction.Create(OpCodes.Ldc_I4, b));
                    list.Add(Instruction.Create(OpCodes.Xor));
                    list.Add(Instruction.Create(OpCodes.Stelem_I2));
                }
                else
                {
                    int idx = i % blobSize;

                    // *(byte*)(&rvaBlobField + idx)
                    list.Add(Instruction.Create(OpCodes.Ldsflda, rvaBlobField));
                    list.Add(Instruction.Create(OpCodes.Conv_U));
                    list.Add(Instruction.Create(OpCodes.Ldc_I4, idx));
                    list.Add(Instruction.Create(OpCodes.Add));
                    list.Add(Instruction.Create(OpCodes.Ldind_U1));

                    // choose C so (byte ^ C) == ch
                    byte runtimeByte = rvaBlobField.InitialValue[idx];
                    int c = runtimeByte ^ (int)ch;

                    list.Add(Instruction.Create(OpCodes.Ldc_I4, c));
                    list.Add(Instruction.Create(OpCodes.Xor));
                    list.Add(Instruction.Create(OpCodes.Stelem_I2));
                }
            }

            // new string(array)
            var stringCtor = module.Import(typeof(string).GetConstructor(new[] { typeof(char[]) }));
            list.Add(Instruction.Create(OpCodes.Ldloc, arrLocal));
            list.Add(Instruction.Create(OpCodes.Newobj, stringCtor));

            return list;
        }
    }
}