using dnlib.DotNet;
using dnlib.DotNet.Emit;
using System;
using System.Collections.Generic;
using System.Linq;

namespace FreeDot.Protections
{
    internal static class CalliProxy
    {
        private static Dictionary<TypeDef, FieldDef> typeMethodTables = new Dictionary<TypeDef, FieldDef>();
        private static Dictionary<TypeDef, List<MethodDef>> typeStubMethods = new Dictionary<TypeDef, List<MethodDef>>();
        private static Dictionary<MethodDef, int> methodIndices = new Dictionary<MethodDef, int>();
        private static int nextMethodIndex = 0;

        internal static void Execute(ModuleDefMD Module)
        {
            try
            {
                Console.WriteLine("[CalliProxy] Starting Calli Proxy protection...");

                foreach (TypeDef Type in Module.GetTypes().Where(T => !T.IsGlobalModuleType && T.HasMethods))
                    if (ShouldProcessType(Type))
                        ProcessType(Type);

                Console.WriteLine($"[CalliProxy] Protection completed. Protected {methodIndices.Count} methods");
                //Console.WriteLine($"[CalliProxy] Protection completed. Protected {methodIndices.Count} methods across {typeMethodTables.Count} types");
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[CalliProxy] Error: {ex.Message}");
                Console.WriteLine($"[CalliProxy] StackTrace: {ex.StackTrace}");
                throw;
            }
        }

        private static bool ShouldProcessType(TypeDef Type)
        {
            if (Type.IsGlobalModuleType || Type.IsRuntimeSpecialName || Type.IsNested)
                return false;

            if (Type.IsInterface || Type.IsAbstract)
                return false;

            return Type.Methods.Any(M => M.HasBody && M.Body.HasInstructions && ShouldProtectMethod(M));
        }

        private static void ProcessType(TypeDef Type)
        {
            try
            {

                typeStubMethods[Type] = new List<MethodDef>();
                var typeMethodIndex = 0;

                FieldDef methodTableField = CreateMethodTableField(Type);
                typeMethodTables[Type] = methodTableField;

                List<MethodDef> methodsToProtect = Type.Methods.Where(ShouldProtectMethod).ToList();

                foreach (MethodDef Method in methodsToProtect)
                {
                    try
                    {
                        ProtectMethodInType(Method, Type, typeMethodIndex++, methodTableField);
                    }
                    catch (Exception ex)
                    {
                        Console.WriteLine($"[CalliProxy] Error protecting Method {Method.Name} in Type {Type.Name}: {ex.Message}");
                    }
                }

                AddTypeInitialization(Type, methodTableField);
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[CalliProxy] Error processing Type {Type.Name}: {ex.Message}");
            }
        }

        private static FieldDef CreateMethodTableField(TypeDef Type)
        {
            string fieldName = Generator.RandomName();
            FieldDefUser methodTableField = new FieldDefUser(fieldName, new FieldSig(new SZArraySig(Type.Module.CorLibTypes.IntPtr)), FieldAttributes.Private | FieldAttributes.Static);

            Type.Fields.Add(methodTableField);

            return methodTableField;
        }

        private static bool ShouldProtectMethod(MethodDef Method)
        {
            if (Method.IsAbstract || Method.IsPinvokeImpl || Method.IsRuntimeSpecialName || Method.DeclaringType.IsDelegate)
                return false;

            if (Method.IsStaticConstructor)
                return false;

            if (Method.Body == null || !Method.Body.HasInstructions)
                return false;

            if (methodIndices.ContainsKey(Method))
                return false;

            return true;
        }

        private static void ProtectMethodInType(MethodDef Method, TypeDef Type, int methodIndex, FieldDef methodTableField)
        {
            methodIndices[Method] = nextMethodIndex++;

            MethodDef stubMethod = CreateStubMethod(Method, methodIndex, Type);
            typeStubMethods[Type].Add(stubMethod);

            ReplaceMethodWithStateMachine(Method, methodIndex, stubMethod, Type, methodTableField);

            Type.Methods.Add(stubMethod);
        }

        private static MethodDef CreateStubMethod(MethodDef originalMethod, int methodIndex, TypeDef type)
        {
            string stubName = Generator.RandomName();
            MethodSig stubSig = CreateStubMethodSignature(originalMethod, type.Module);

            MethodDefUser stubMethod = new MethodDefUser(stubName, stubSig, MethodAttributes.Private | MethodAttributes.Static);

            CilBody body = new CilBody();

            // Get the original body instructions
            CilBody originalBody = originalMethod.Body;

            // Copy variables
            foreach (Local local in originalBody.Variables)
                body.Variables.Add(new Local(local.Type));

            // Copy exception handlers
            foreach (ExceptionHandler eh in originalBody.ExceptionHandlers)
            {
                body.ExceptionHandlers.Add(new ExceptionHandler(eh.HandlerType)
                {
                    TryStart = eh.TryStart,
                    TryEnd = eh.TryEnd,
                    HandlerStart = eh.HandlerStart,
                    HandlerEnd = eh.HandlerEnd,
                    CatchType = eh.CatchType,
                    FilterStart = eh.FilterStart
                });
            }

            // Create a mapping of original instructions to new ones
            var instructionMap = new Dictionary<Instruction, Instruction>();

            // First pass: create all instructions
            foreach (Instruction Instruction in originalBody.Instructions)
            {
                Instruction newInstr = null;
                
                // Handle parameter loads with another sexy If-Wall
                if (Instruction.OpCode == OpCodes.Ldarg_0)
                {
                    if (originalMethod.IsStatic)
                    {
                        // Static Method: param0 -> stub param3
                        newInstr = Instruction.Create(OpCodes.Ldarg_3);
                    }
                    else
                    {
                        // Instance Method: 'this' -> stub param3
                        newInstr = Instruction.Create(OpCodes.Ldarg_3);
                    }
                }
                else if (Instruction.OpCode == OpCodes.Ldarg_1)
                {
                    // Original param1 -> stub param4
                    newInstr = Instruction.Create(OpCodes.Ldarg_S, (byte)4);
                }
                else if (Instruction.OpCode == OpCodes.Ldarg_2)
                {
                    // Original param2 -> stub param5
                    newInstr = Instruction.Create(OpCodes.Ldarg_S, (byte)5);
                }
                else if (Instruction.OpCode == OpCodes.Ldarg_3)
                {
                    // Original param3 -> stub param6
                    newInstr = Instruction.Create(OpCodes.Ldarg_S, (byte)6);
                }
                else if (Instruction.OpCode == OpCodes.Ldarg_S && Instruction.Operand is byte paramIndex)
                {
                    // Adjust parameter index
                    byte newIndex = (byte)(paramIndex + 3);
                    newInstr = Instruction.Create(OpCodes.Ldarg_S, newIndex);
                }
                else if (Instruction.OpCode == OpCodes.Ldarg && Instruction.Operand is int paramIndexInt)
                {
                    // Adjust parameter index
                    int newIndex = paramIndexInt + 3;
                    newInstr = Instruction.Create(OpCodes.Ldarg, newIndex);
                }
                else
                {
                    // Copy other instructions as-is
                    newInstr = new Instruction(Instruction.OpCode, Instruction.Operand);
                }

                instructionMap[Instruction] = newInstr;
                body.Instructions.Add(newInstr);
            }

            // Remove the final ret instruction if it exists
            if (body.Instructions.Count > 0 && body.Instructions[body.Instructions.Count - 1].OpCode == OpCodes.Ret)
                body.Instructions.RemoveAt(body.Instructions.Count - 1); //Infinite loop prevention

            // Second pass: fix instruction references
            foreach (Instruction Instruction in body.Instructions)
            {
                if (Instruction.Operand is Instruction target && instructionMap.ContainsKey(target))
                {
                    Instruction.Operand = instructionMap[target];
                }
                else if (Instruction.Operand is Instruction[] targets)
                {
                    var newTargets = new Instruction[targets.Length];
                    for (int i = 0; i < targets.Length; i++)
                        if (instructionMap.ContainsKey(targets[i]))
                            newTargets[i] = instructionMap[targets[i]];

                    Instruction.Operand = newTargets;
                }
            }

            // Add the state setting at the end
            int breakCondition = methodIndex == 0 ? 2 : 0;
            body.Instructions.Add(Instruction.Create(OpCodes.Ldarg_1));
            body.Instructions.Add(Instruction.Create(OpCodes.Ldc_I4, breakCondition));
            body.Instructions.Add(Instruction.Create(OpCodes.Stind_I4));
            body.Instructions.Add(Instruction.Create(OpCodes.Ret));

            stubMethod.Body = body;

            // Update parameter names
            for (int i = 0; i < stubMethod.Parameters.Count; i++)
                stubMethod.Parameters[i].Name = $"A_{i}";

            return stubMethod;
        }

        private static MethodSig CreateStubMethodSignature(MethodDef originalMethod, ModuleDef Module)
        {
            var paramTypes = new List<TypeSig>();

            paramTypes.Add(new ByRefSig(Module.CorLibTypes.Int32));
            paramTypes.Add(new ByRefSig(Module.CorLibTypes.Int32));
            paramTypes.Add(new ByRefSig(Module.CorLibTypes.Int32));

            if (!originalMethod.IsStatic)
                paramTypes.Add(originalMethod.DeclaringType.ToTypeSig());

            if (originalMethod.Parameters.Count != 0)
                foreach (var param in originalMethod.Parameters)
                    paramTypes.Add(param.Type);

            return MethodSig.CreateStatic(Module.CorLibTypes.Void, paramTypes.ToArray());
        }

        private static void ReplaceMethodWithStateMachine(MethodDef Method, int methodIndex, MethodDef stubMethod, TypeDef Type, FieldDef methodTableField)
        {
            CilBody body = new CilBody();
            ModuleDef Module = Type.Module;

            // Local variables
            var localNum = new Local(Module.CorLibTypes.Int32);
            var localNum2 = new Local(Module.CorLibTypes.Int32);
            var localNum3 = new Local(Module.CorLibTypes.Int32);

            body.Variables.Add(localNum);
            body.Variables.Add(localNum2);
            body.Variables.Add(localNum3);

            // Initial setup
            body.Instructions.Add(Instruction.Create(OpCodes.Ldc_I4, methodIndex));
            body.Instructions.Add(Instruction.Create(OpCodes.Stloc_0));

            body.Instructions.Add(Instruction.Create(OpCodes.Ldc_I4, methodIndex));
            body.Instructions.Add(Instruction.Create(OpCodes.Stloc_1));

            body.Instructions.Add(Instruction.Create(OpCodes.Ldc_I4, methodIndex));
            body.Instructions.Add(Instruction.Create(OpCodes.Stloc_1));

            var loopStart = new Instruction(OpCodes.Nop);
            var loopEnd = new Instruction(OpCodes.Nop);

            body.Instructions.Add(Instruction.Create(OpCodes.Br, loopEnd));
            body.Instructions.Add(loopStart);

            // Load address of locals for A_0, A_1, A_2
            body.Instructions.Add(Instruction.Create(OpCodes.Ldloca, localNum));
            body.Instructions.Add(Instruction.Create(OpCodes.Ldloca, localNum2));
            body.Instructions.Add(Instruction.Create(OpCodes.Ldloca, localNum3));

            // Load original Method arguments
            int paramIndex = 0;
            if (!Method.IsStatic)
            {
                body.Instructions.Add(Instruction.Create(OpCodes.Ldarg_0));
                paramIndex++;
            }

            for (int i = 0; i < Method.Parameters.Count; i++)
            {
                switch (paramIndex)
                {
                    case 0: body.Instructions.Add(Instruction.Create(OpCodes.Ldarg_0)); break;
                    case 1: body.Instructions.Add(Instruction.Create(OpCodes.Ldarg_1)); break;
                    case 2: body.Instructions.Add(Instruction.Create(OpCodes.Ldarg_2)); break;
                    case 3: body.Instructions.Add(Instruction.Create(OpCodes.Ldarg_3)); break;
                    default: body.Instructions.Add(Instruction.Create(OpCodes.Ldarg, paramIndex)); break;
                }
                paramIndex++;
            }

            // Load Method pointer from table
            body.Instructions.Add(Instruction.Create(OpCodes.Ldsfld, methodTableField));
            body.Instructions.Add(Instruction.Create(OpCodes.Ldloc_0));
            body.Instructions.Add(Instruction.Create(OpCodes.Ldelem_I));

            // Calli instruction
            body.Instructions.Add(new Instruction(OpCodes.Calli)
            {
                Operand = stubMethod.MethodSig
            });

            // Loop condition
            body.Instructions.Add(loopEnd);
            body.Instructions.Add(Instruction.Create(OpCodes.Ldloc_1));
            int breakCondition = methodIndex == 0 ? 2 : 0;
            body.Instructions.Add(Instruction.Create(OpCodes.Ldc_I4, breakCondition));
            body.Instructions.Add(Instruction.Create(OpCodes.Bne_Un, loopStart));

            // Final assignment
            body.Instructions.Add(Instruction.Create(OpCodes.Ldc_I4, methodIndex));
            body.Instructions.Add(Instruction.Create(OpCodes.Stloc_1));

            // Return
            body.Instructions.Add(Instruction.Create(OpCodes.Ret));

            Method.Body = body;
        }

        private static void AddTypeInitialization(TypeDef type, FieldDef methodTableField)
        {
            MethodDef staticConstructor = type.FindOrCreateStaticConstructor();

            string initMethodName = Generator.RandomName();
            MethodDefUser initMethod = new MethodDefUser(initMethodName, MethodSig.CreateStatic(type.Module.CorLibTypes.Void), MethodAttributes.Private | MethodAttributes.Static);

            CilBody initBody = new CilBody();

            var stubMethods = typeStubMethods[type];

            initBody.Instructions.Add(OpCodes.Ldc_I4.ToInstruction(stubMethods.Count));
            initBody.Instructions.Add(OpCodes.Newarr.ToInstruction(type.Module.CorLibTypes.IntPtr));
            initBody.Instructions.Add(OpCodes.Stsfld.ToInstruction(methodTableField));

            for (int i = 0; i < stubMethods.Count; i++)
            {
                initBody.Instructions.Add(OpCodes.Ldsfld.ToInstruction(methodTableField));
                initBody.Instructions.Add(OpCodes.Ldc_I4.ToInstruction(i));
                initBody.Instructions.Add(OpCodes.Ldftn.ToInstruction(stubMethods[i]));
                initBody.Instructions.Add(OpCodes.Stelem_I.ToInstruction());
            }

            initBody.Instructions.Add(OpCodes.Ret.ToInstruction());
            initMethod.Body = initBody;

            type.Methods.Add(initMethod);

            CilBody cctorBody = staticConstructor.Body;
            int retIndex = cctorBody.Instructions.Count - 1;
            cctorBody.Instructions.Insert(retIndex, OpCodes.Call.ToInstruction(initMethod));
        }
    }
}