using dnlib.DotNet;
using dnlib.DotNet.Emit;
using System;
using System.Collections.Generic;
using System.Linq;

namespace FreeDot.Protections
{
    internal static class Strings
    {

        // Raw bytes in the PE image: an explicit-layout value type of the data's size and a static RVA field of that type
        public static FieldDef DataField(ModuleDef Module, byte[] data)
        {
            var type = new TypeDefUser("", Generator.RandomName(), Module.CorLibTypes.GetTypeRef("System", "ValueType"))
            {
                Attributes = TypeAttributes.NotPublic | TypeAttributes.Sealed | TypeAttributes.ExplicitLayout,
                ClassLayout = new ClassLayoutUser(1, (uint)data.Length),
            };
            Module.Types.Add(type);
            var field = new FieldDefUser(Generator.RandomName(), new FieldSig(new ValueTypeSig(type)), FieldAttributes.Assembly | FieldAttributes.Static | FieldAttributes.InitOnly | FieldAttributes.HasFieldRVA)
            {
                InitialValue = data,
            };
            type.Fields.Add(field);
            return field;
        }

        // Every ldstr becomes: new char[len], each char = key ^ (c ^ key) stored with stelem.i2, then new string(char[]).
        // Each key is either an inline constant or a byte read from the string's own RVA field.
        internal static void Execute(ModuleDefMD Module)
        {
            Console.WriteLine("[Strings] Starting Strings protection...");
            int count = 0;
            var stringCtor = new MemberRefUser(Module, ".ctor", MethodSig.CreateInstance(Module.CorLibTypes.Void, new SZArraySig(Module.CorLibTypes.Char)), Module.CorLibTypes.String.TypeDefOrRef);

            foreach (MethodDef Method in Module.GetTypes().SelectMany(T => T.Methods).ToArray())
            {
                if (!Method.HasBody || VM.Protected.Contains(Method) || !Method.Body.Instructions.Any(I => I.OpCode.Code == Code.Ldstr))
                    continue;

                Method.Body.SimplifyMacros(Method.Parameters);
                var buffer = new Local(Module.CorLibTypes.Object);
                Method.Body.Variables.Add(buffer);

                var instrs = Method.Body.Instructions;
                for (int i = 0; i < instrs.Count; i++)
                {
                    if (instrs[i].OpCode.Code != Code.Ldstr) continue;
                    List<Instruction> code = Encode(Module, (string)instrs[i].Operand, buffer, stringCtor);

                    // The ldstr itself becomes the first instruction, so branches and handlers that pointed at it still do
                    instrs[i].OpCode = code[0].OpCode;
                    instrs[i].Operand = code[0].Operand;
                    for (int k = 1; k < code.Count; k++)
                        instrs.Insert(i + k, code[k]);
                    i += code.Count - 1;
                    count++;
                }

                Method.Body.OptimizeMacros();
                Method.Body.OptimizeBranches();
            }

            Console.WriteLine($"[Strings] Protection completed. Protected {count} strings");
        }

        private static List<Instruction> Encode(ModuleDef Module, string text, Local buffer, IMethod stringCtor)
        {
            var keys = new byte[text.Length];
            var fieldLoads = new List<Instruction>();
            var list = new List<Instruction>
            {
                Instruction.Create(OpCodes.Ldc_I4, text.Length),
                Instruction.Create(OpCodes.Newarr, Module.CorLibTypes.Char.TypeDefOrRef),
                Instruction.Create(OpCodes.Dup),
                Instruction.Create(OpCodes.Stloc, buffer),
            };

            for (int i = 0; i < text.Length; i++)
            {
                list.Add(Instruction.Create(OpCodes.Ldloc, buffer));
                list.Add(Instruction.Create(OpCodes.Ldc_I4, i));
                byte key = (byte)Generator.Random.Next(int.MaxValue);
                if (Generator.Random.Next() % 2 == 0)
                {
                    // *((byte*)&field + i)
                    keys[i] = key;
                    var load = new Instruction(OpCodes.Ldsflda);
                    fieldLoads.Add(load);
                    list.Add(load);
                    list.Add(Instruction.Create(OpCodes.Conv_I));
                    list.Add(Instruction.Create(OpCodes.Ldc_I4, i));
                    list.Add(Instruction.Create(OpCodes.Add));
                    list.Add(Instruction.Create(OpCodes.Ldind_U1));
                    list.Add(Instruction.Create(OpCodes.Conv_I4));
                }
                else
                {
                    keys[i] = (byte)Generator.Random.Next(int.MaxValue);
                    list.Add(Instruction.Create(OpCodes.Ldc_I4, (int)key));
                }
                list.Add(Instruction.Create(OpCodes.Ldc_I4, text[i] ^ key));
                list.Add(Instruction.Create(OpCodes.Xor));
                list.Add(Instruction.Create(OpCodes.Stelem_I2));
            }
            list.Add(Instruction.Create(OpCodes.Newobj, stringCtor));

            if (text.Length > 0)
            {
                FieldDef field = DataField(Module, keys);
                foreach (Instruction load in fieldLoads)
                    load.Operand = field;
            }
            return list;
        }
    }
}