using dnlib.DotNet;
using FreeDot.Protections.VirtualMachine;
using System;
using System.Collections.Generic;
using System.Linq;

namespace FreeDot.Protections
{
    // Code virtualization, inlined: every method becomes an interpreter loop plus its program, both inside the method itself
    // (no runtime library).
    //   - the program is a byte blob in an RVA field; each operation starts with a variable-length key that the dispatch
    //     tree (a balanced binary search on the key bytes) maps to its handler, operands follow, XOR-encoded strings inline
    //   - the evaluation stack is objects (object[]) by index plus stackalloc'd values and function indices by pointer, laid out
    //     at random per method
    //   - primitive locals and arguments live in the same stackalloc'd block as the stack, at random offsets; the others in an
    //     object storage; ldloca / ldarga / ldflda / ldelema are (owner, index, thunk) entries on the stack
    //   - calls, field accesses and references go through calli on a function table of generated thunks
    //   - exception handlers run on an emitted exception runtime (context records + one catch around the loop)
    internal static class VM
    {
        // Virtualized methods and the VM's own helpers: the other protections leave them alone
        internal static readonly HashSet<MethodDef> Protected = new HashSet<MethodDef>();

        internal static void Execute(ModuleDefMD module)
        {
            Console.WriteLine("[VM] Starting VM protection...");
            var session = new ConversionSession(module);
            int count = 0;
            foreach (var method in module.GetTypes().Where(t => !t.IsGlobalModuleType).SelectMany(t => t.Methods).Where(m => m.HasBody).ToArray())
            {
                // The body is replaced at the very end of a conversion: a refused method gets its original code back
                var body = method.Body;
                var instructions = body.Instructions.ToList();
                var variables = body.Variables.ToList();
                var handlers = body.ExceptionHandlers.ToList();
                try
                {
                    new VmMethodConverter(session, method).Convert();
                    Protected.Add(method);
                    count++;
                }
                catch (Exception ex)
                {
                    void Restore<T>(IList<T> list, List<T> saved) { list.Clear(); saved.ForEach(list.Add); }
                    Restore(body.Instructions, instructions);
                    Restore(body.Variables, variables);
                    Restore(body.ExceptionHandlers, handlers);
                    body.OptimizeMacros();
                    Console.WriteLine($"[VM] Skipped {method.FullName}: {(ex is VmException ? ex.Message : ex.ToString())}");
                }
            }
            Console.WriteLine($"[VM] Protection completed. Virtualized {count} methods");
        }
    }
}
