using dnlib.DotNet;
using dnlib.DotNet.Emit;
using System;
using System.Collections.Generic;
using System.Linq;

namespace FreeDot.Protections
{
    // Control flow obfuscation: a method is cut into code groups (a group starts where the evaluation stack is empty and takes
    // in every block it reaches with values still on the stack). Each group becomes a private static method
    //     ret Group(ref int state, locals..., args...)
    // that ends by storing the next group's number in state. The method itself becomes a loop calling table[state] with
    // calli until state is the return number. The table is one IntPtr[] per type, filled with ldftn in the type initializer.
    internal static class CalliProxy
    {
        private sealed class Refused : Exception { public Refused(string message) : base(message) { } }

        internal static void Execute(ModuleDefMD Module)
        {
            Console.WriteLine("[CalliProxy] Starting Calli Proxy protection...");
            int count = 0;

            foreach (TypeDef Type in Module.GetTypes().Where(T => !T.IsGlobalModuleType && !T.IsInterface && !T.HasGenericParameters).ToArray())
            {
                var table = new FieldDefUser(Generator.RandomName(), new FieldSig(new SZArraySig(Module.CorLibTypes.IntPtr)), FieldAttributes.Private | FieldAttributes.Static);
                var stateMethods = new List<MethodDef>();

                foreach (MethodDef Method in Type.Methods.ToArray())
                {
                    if (!ShouldProtectMethod(Method)) continue;
                    try
                    {
                        ProtectMethod(Method, table, stateMethods);
                        count++;
                    }
                    catch (Refused ex)
                    {
                        Method.Body.OptimizeMacros();
                        Console.WriteLine($"[CalliProxy] Skipped {Method.FullName}: {ex.Message}");
                    }
                }

                if (stateMethods.Count == 0) continue;
                Type.Fields.Add(table);
                foreach (MethodDef stateMethod in stateMethods)
                    Type.Methods.Add(stateMethod);
                AddTypeInitialization(Type, table, stateMethods);
            }

            Console.WriteLine($"[CalliProxy] Protection completed. Protected {count} methods");
        }

        private static bool ShouldProtectMethod(MethodDef Method)
        {
            if (!Method.HasBody || !Method.Body.HasInstructions || VM.Protected.Contains(Method))
                return false;
            // Exception handlers, generic code (the group methods are non-generic) and code that needs the method's own frame
            if (Method.Body.HasExceptionHandlers || Method.HasGenericParameters || Method.MethodSig.IsVarArg)
                return false;
            if (Method.Body.Variables.Any(L => L.Type.IsByRef || L.Type.IsPinned))
                return false;
            return !Method.Body.Instructions.Any(I => I.OpCode.Code == Code.Jmp || I.OpCode.Code == Code.Arglist || I.OpCode.Code == Code.Localloc || I.OpCode.Code == Code.Tailcall);
        }

        private static void ProtectMethod(MethodDef Method, FieldDef table, List<MethodDef> stateMethods)
        {
            CilBody body = Method.Body;
            ModuleDef Module = Method.Module;
            body.SimplifyMacros(Method.Parameters);
            IList<Instruction> instrs = body.Instructions;
            int n = instrs.Count;
            var index = new Dictionary<Instruction, int>();
            for (int i = 0; i < n; i++) index[instrs[i]] = i;

            // Stack depth before each instruction (-1: unreachable)
            int[] depth = Enumerable.Repeat(-1, n).ToArray();
            var work = new Stack<int>();
            depth[0] = 0;
            work.Push(0);
            while (work.Count > 0)
            {
                int i = work.Pop();
                instrs[i].CalculateStackUsage(Method.HasReturnType, out int pushes, out int pops);
                int after = depth[i] - pops + pushes;
                if (pops < 0 || after < 0) throw new Refused("stack");
                foreach (int s in Successors(instrs, index, i))
                {
                    if (s >= n) throw new Refused("falls off the end");
                    if (depth[s] == -1) { depth[s] = after; work.Push(s); }
                    else if (depth[s] != after) throw new Refused("inconsistent stack");
                }
            }

            // Basic blocks
            var leader = new bool[n + 1];
            leader[0] = leader[n] = true;
            for (int i = 0; i < n; i++)
            {
                FlowControl flow = instrs[i].OpCode.FlowControl;
                if (flow == FlowControl.Branch || flow == FlowControl.Cond_Branch || flow == FlowControl.Return || flow == FlowControl.Throw)
                {
                    leader[i + 1] = true;
                    foreach (Instruction target in Targets(instrs[i]))
                        leader[index[target]] = true;
                }
            }
            var blockStart = new List<int>();
            for (int i = 0; i < n; i++)
                if (leader[i]) blockStart.Add(i);
            var blockOf = new int[n];
            for (int b = 0; b < blockStart.Count; b++)
                for (int i = blockStart[b]; i < n && (i == blockStart[b] || !leader[i]); i++)
                    blockOf[i] = b;
            Func<int, int> blockEnd = b => b + 1 < blockStart.Count ? blockStart[b + 1] : n;

            // Code groups: a reachable block entered with an empty stack starts one; blocks entered with values on the stack
            // join the group of the block that jumps or falls into them
            var groupOf = Enumerable.Repeat(-1, blockStart.Count).ToArray();
            var groups = new List<List<int>>();
            var entries = new List<int>();
            for (int b = 0; b < blockStart.Count; b++)
            {
                if (depth[blockStart[b]] != 0) continue;
                var group = new List<int>();
                var pending = new Stack<int>();
                groupOf[b] = groups.Count;
                pending.Push(b);
                while (pending.Count > 0)
                {
                    int current = pending.Pop();
                    group.Add(current);
                    foreach (int s in Successors(instrs, index, blockEnd(current) - 1))
                    {
                        int sb = blockOf[s];
                        if (depth[s] == 0) continue;
                        if (groupOf[sb] == -1) { groupOf[sb] = groups.Count; pending.Push(sb); }
                        else if (groupOf[sb] != groups.Count) throw new Refused("stack shared between groups");
                    }
                }
                group.Sort();
                groups.Add(group);
                entries.Add(b);
            }

            // Group numbers are table indices, in random order; the return number is outside the table
            var order = Enumerable.Range(0, groups.Count).OrderBy(_ => Generator.Random.Next()).ToArray();
            Func<int, int> stateOf = i => stateMethods.Count + order[groupOf[blockOf[i]]];
            int retState = -1 - Generator.Random.Next(int.MaxValue - 1);

            // Group method signature: a local or argument the method writes or takes the address of is passed by reference
            var byRefLocals = new HashSet<Local>(instrs.Where(I => I.OpCode.Code == Code.Stloc || I.OpCode.Code == Code.Ldloca).Select(I => (Local)I.Operand));
            var byRefArgs = new HashSet<Parameter>(instrs.Where(I => I.OpCode.Code == Code.Starg || I.OpCode.Code == Code.Ldarga).Select(I => (Parameter)I.Operand));
            if (byRefArgs.Any(P => P.Type.IsByRef)) throw new Refused("writes a by-ref argument");
            var paramTypes = new List<TypeSig> { new ByRefSig(Module.CorLibTypes.Int32) };
            paramTypes.AddRange(body.Variables.Select(L => byRefLocals.Contains(L) ? new ByRefSig(L.Type) : L.Type));
            paramTypes.AddRange(Method.Parameters.Select(P => byRefArgs.Contains(P) ? new ByRefSig(P.Type) : P.Type));
            MethodSig sig = MethodSig.CreateStatic(Method.ReturnType, paramTypes.ToArray());

            var built = new MethodDef[groups.Count];
            for (int g = 0; g < groups.Count; g++)
                built[order[g]] = BuildGroup(Method, groups[g], entries[g], sig.Clone(), instrs, index, depth, blockStart, blockEnd, stateOf, retState, byRefLocals, byRefArgs);

            // The method becomes the dispatcher
            var dispatcher = new CilBody { InitLocals = true };
            foreach (Local local in body.Variables.ToArray())
                dispatcher.Variables.Add(local);
            var state = new Local(Module.CorLibTypes.Int32);
            dispatcher.Variables.Add(state);
            Local result = Method.HasReturnType ? new Local(Method.ReturnType) : null;
            if (result != null) dispatcher.Variables.Add(result);

            var code = dispatcher.Instructions;
            var loop = Instruction.Create(OpCodes.Ldloca, state);
            var head = Instruction.Create(OpCodes.Ldloc, state);
            code.Add(Instruction.Create(OpCodes.Ldc_I4, stateOf(0)));
            code.Add(Instruction.Create(OpCodes.Stloc, state));
            code.Add(Instruction.Create(OpCodes.Br, head));
            code.Add(loop);
            foreach (Local local in body.Variables)
                code.Add(Instruction.Create(byRefLocals.Contains(local) ? OpCodes.Ldloca : OpCodes.Ldloc, local));
            foreach (Parameter param in Method.Parameters)
                code.Add(Instruction.Create(byRefArgs.Contains(param) ? OpCodes.Ldarga : OpCodes.Ldarg, param));
            code.Add(Instruction.Create(OpCodes.Ldsfld, table));
            code.Add(Instruction.Create(OpCodes.Ldloc, state));
            code.Add(Instruction.Create(OpCodes.Ldelem_I));
            code.Add(Instruction.Create(OpCodes.Calli, sig.Clone()));
            if (result != null) code.Add(Instruction.Create(OpCodes.Stloc, result));
            code.Add(head);
            code.Add(Instruction.Create(OpCodes.Ldc_I4, retState));
            code.Add(Instruction.Create(OpCodes.Bne_Un, loop));
            if (result != null) code.Add(Instruction.Create(OpCodes.Ldloc, result));
            code.Add(Instruction.Create(OpCodes.Ret));

            Method.Body = dispatcher;
            dispatcher.OptimizeMacros();
            dispatcher.OptimizeBranches();
            stateMethods.AddRange(built);
        }

        private static MethodDef BuildGroup(MethodDef Method, List<int> group, int entry, MethodSig sig, IList<Instruction> instrs, Dictionary<Instruction, int> index, int[] depth,
            List<int> blockStart, Func<int, int> blockEnd, Func<int, int> stateOf, int retState, HashSet<Local> byRefLocals, HashSet<Parameter> byRefArgs)
        {
            var stateMethod = new MethodDefUser(Generator.RandomName(), sig, MethodAttributes.Private | MethodAttributes.Static | MethodAttributes.HideBySig);
            var body = new CilBody { InitLocals = true };
            stateMethod.Body = body;
            var code = body.Instructions;
            int locals = Method.Body.Variables.Count;
            Parameter stateParam = stateMethod.Parameters[0];
            Func<Local, Parameter> localParam = L => stateMethod.Parameters[1 + L.Index];
            Func<Parameter, Parameter> argParam = P => stateMethod.Parameters[1 + locals + P.Index];
            var temps = new Dictionary<object, Local>();
            Func<object, TypeSig, Local> temp = (key, type) =>
            {
                if (!temps.TryGetValue(key, out Local t)) { t = new Local(type); body.Variables.Add(t); temps[key] = t; }
                return t;
            };
            Local defaultValue = Method.HasReturnType ? new Local(Method.ReturnType) : null;
            if (defaultValue != null) body.Variables.Add(defaultValue);

            var first = new Dictionary<Instruction, Instruction>();
            var branches = new List<Instruction>();
            Instruction mark = null;
            Action<Instruction> add = I => { if (mark == null) mark = I; code.Add(I); };
            // state = next; return (default value)
            Action<int> exit = next =>
            {
                add(Instruction.Create(OpCodes.Ldarg, stateParam));
                add(Instruction.Create(OpCodes.Ldc_I4, next));
                add(Instruction.Create(OpCodes.Stind_I4));
                if (defaultValue != null) add(Instruction.Create(OpCodes.Ldloc, defaultValue));
                add(Instruction.Create(OpCodes.Ret));
            };

            // the group starts at its entry block, which a block merged from a backward jump may precede
            if (group[0] != entry)
            {
                var jump = new Instruction(OpCodes.Br, instrs[blockStart[entry]]);
                code.Add(jump);
                branches.Add(jump);
            }

            foreach (int b in group)
            {
                int end = blockEnd(b);
                for (int i = blockStart[b]; i < end; i++)
                {
                    Instruction I = instrs[i];
                    mark = null;
                    switch (I.OpCode.Code)
                    {
                        case Code.Ldloc:
                        {
                            var local = (Local)I.Operand;
                            add(Instruction.Create(OpCodes.Ldarg, localParam(local)));
                            if (byRefLocals.Contains(local)) add(Instruction.Create(OpCodes.Ldobj, local.Type.ToTypeDefOrRef()));
                            break;
                        }
                        case Code.Stloc:
                        {
                            var local = (Local)I.Operand;
                            Local t = temp(local, local.Type);
                            add(Instruction.Create(OpCodes.Stloc, t));
                            add(Instruction.Create(OpCodes.Ldarg, localParam(local)));
                            add(Instruction.Create(OpCodes.Ldloc, t));
                            add(Instruction.Create(OpCodes.Stobj, local.Type.ToTypeDefOrRef()));
                            break;
                        }
                        case Code.Ldloca:
                            add(Instruction.Create(OpCodes.Ldarg, localParam((Local)I.Operand)));
                            break;
                        case Code.Ldarg:
                        {
                            var param = (Parameter)I.Operand;
                            add(Instruction.Create(OpCodes.Ldarg, argParam(param)));
                            if (byRefArgs.Contains(param)) add(Instruction.Create(OpCodes.Ldobj, param.Type.ToTypeDefOrRef()));
                            break;
                        }
                        case Code.Starg:
                        {
                            var param = (Parameter)I.Operand;
                            Local t = temp(param, param.Type);
                            add(Instruction.Create(OpCodes.Stloc, t));
                            add(Instruction.Create(OpCodes.Ldarg, argParam(param)));
                            add(Instruction.Create(OpCodes.Ldloc, t));
                            add(Instruction.Create(OpCodes.Stobj, param.Type.ToTypeDefOrRef()));
                            break;
                        }
                        case Code.Ldarga:
                            add(Instruction.Create(OpCodes.Ldarg, argParam((Parameter)I.Operand)));
                            break;
                        case Code.Ret:
                            // the return value (if any) stays on the stack
                            add(Instruction.Create(OpCodes.Ldarg, stateParam));
                            add(Instruction.Create(OpCodes.Ldc_I4, retState));
                            add(Instruction.Create(OpCodes.Stind_I4));
                            add(Instruction.Create(OpCodes.Ret));
                            break;
                        default:
                            if (I.Operand is Instruction target && depth[index[target]] == 0)
                            {
                                if (I.OpCode.Code == Code.Br) { exit(stateOf(index[target])); break; }
                                // conditional exit: both ways leave the group
                                var taken = Instruction.Create(OpCodes.Ldarg, stateParam);
                                add(new Instruction(I.OpCode, taken));
                                exit(stateOf(i + 1));
                                code.Add(taken);
                                code.Add(Instruction.Create(OpCodes.Ldc_I4, stateOf(index[target])));
                                code.Add(Instruction.Create(OpCodes.Stind_I4));
                                if (defaultValue != null) code.Add(Instruction.Create(OpCodes.Ldloc, defaultValue));
                                code.Add(Instruction.Create(OpCodes.Ret));
                            }
                            else if (I.Operand is IList<Instruction> cases && depth[i] == 1)
                            {
                                // switch with an empty stack after it: every case leaves the group
                                var labels = cases.Select(_ => Instruction.Create(OpCodes.Ldarg, stateParam)).ToList();
                                add(Instruction.Create(OpCodes.Switch, labels));
                                exit(stateOf(i + 1));
                                for (int c = 0; c < cases.Count; c++)
                                {
                                    code.Add(labels[c]);
                                    code.Add(Instruction.Create(OpCodes.Ldc_I4, stateOf(index[cases[c]])));
                                    code.Add(Instruction.Create(OpCodes.Stind_I4));
                                    if (defaultValue != null) code.Add(Instruction.Create(OpCodes.Ldloc, defaultValue));
                                    code.Add(Instruction.Create(OpCodes.Ret));
                                }
                            }
                            else
                            {
                                var copy = new Instruction(I.OpCode, I.Operand);
                                add(copy);
                                if (I.Operand is Instruction || I.Operand is IList<Instruction>) branches.Add(copy);
                            }
                            break;
                    }
                    first[I] = mark;
                }

                // falling into a block that starts another group
                FlowControl flow = instrs[end - 1].OpCode.FlowControl;
                if (end < instrs.Count && depth[end] == 0 && flow != FlowControl.Branch && flow != FlowControl.Cond_Branch && flow != FlowControl.Return && flow != FlowControl.Throw)
                {
                    mark = null;
                    exit(stateOf(end));
                }
            }

            // branches that stay inside the group
            foreach (Instruction branch in branches)
            {
                if (branch.Operand is Instruction target) branch.Operand = first[target];
                else branch.Operand = ((IList<Instruction>)branch.Operand).Select(T => first[T]).ToArray();
            }
            body.OptimizeMacros();
            body.OptimizeBranches();
            return stateMethod;
        }

        private static IEnumerable<Instruction> Targets(Instruction I)
        {
            if (I.Operand is Instruction target) return new[] { target };
            if (I.Operand is IList<Instruction> targets) return targets;
            return new Instruction[0];
        }

        private static IEnumerable<int> Successors(IList<Instruction> instrs, Dictionary<Instruction, int> index, int i)
        {
            FlowControl flow = instrs[i].OpCode.FlowControl;
            if (flow == FlowControl.Return || flow == FlowControl.Throw) yield break;
            foreach (Instruction target in Targets(instrs[i]))
                yield return index[target];
            if (flow != FlowControl.Branch) yield return i + 1;
        }

        private static void AddTypeInitialization(TypeDef Type, FieldDef table, List<MethodDef> stateMethods)
        {
            ModuleDef Module = Type.Module;
            var initMethod = new MethodDefUser(Generator.RandomName(), MethodSig.CreateStatic(Module.CorLibTypes.Void), MethodAttributes.Private | MethodAttributes.Static);
            var body = new CilBody();
            body.Instructions.Add(OpCodes.Ldc_I4.ToInstruction(stateMethods.Count));
            body.Instructions.Add(OpCodes.Newarr.ToInstruction(Module.CorLibTypes.IntPtr));
            body.Instructions.Add(OpCodes.Stsfld.ToInstruction(table));
            for (int i = 0; i < stateMethods.Count; i++)
            {
                body.Instructions.Add(OpCodes.Ldsfld.ToInstruction(table));
                body.Instructions.Add(OpCodes.Ldc_I4.ToInstruction(i));
                body.Instructions.Add(OpCodes.Ldftn.ToInstruction(stateMethods[i]));
                body.Instructions.Add(OpCodes.Stelem_I.ToInstruction());
            }
            body.Instructions.Add(OpCodes.Ret.ToInstruction());
            initMethod.Body = body;
            Type.Methods.Add(initMethod);

            // the table is filled before anything else the type initializer does
            CilBody cctor = Type.FindOrCreateStaticConstructor().Body;
            cctor.SimplifyBranches();
            cctor.Instructions.Insert(0, OpCodes.Call.ToInstruction(initMethod));
            cctor.OptimizeBranches();
        }
    }
}
