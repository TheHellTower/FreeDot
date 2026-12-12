using dnlib.DotNet;
using dnlib.DotNet.Emit;
using System;
using System.Collections.Generic;
using System.Linq;

namespace FreeDot.Protections.VirtualMachine
{
    internal enum FlowTrait { FallThrough, Terminates, Branch, ConditionalBranch }

    internal sealed class FlowRecord
    {
        public FlowTrait Trait;
        public readonly List<Instruction> Successors = new List<Instruction>();
        public AbstractStack State;   // stack on entry
    }

    // Control flow of a body and the stack state at the entry of every reachable instruction (unreachable ones get no record)
    internal sealed class StackDataflow
    {
        private readonly Dictionary<Instruction, FlowRecord> records = new Dictionary<Instruction, FlowRecord>();

        public StackDataflow(TypeSystemView ts, MethodDef method, CilBody body)
        {
            var pending = new Dictionary<Instruction, AbstractStack>();
            var processed = new HashSet<Instruction>();
            var regions = new ExceptionRegions(body);
            void Enqueue(Instruction target, AbstractStack state)
            {
                if (!processed.Contains(target) && !pending.ContainsKey(target)) pending.Add(target, state);
            }
            var exceptionType = ts.Import(typeof(Exception)).ResolveOrThrow().ToTypeSig();
            AbstractStack Caught() => new AbstractStack(new Stack<StackSlot>(new[] { new StackSlot(ts, exceptionType) }));

            Enqueue(body.Instructions[0], new AbstractStack());
            while (pending.Count > 0)
            {
                var instruction = pending.First().Key;
                var state = pending[instruction];
                pending.Remove(instruction);
                processed.Add(instruction);
                for (bool afterTail = false; instruction != null && !records.ContainsKey(instruction);)
                {
                    // every handler protecting the instruction is reachable from it
                    for (var region = regions.Find(instruction); region != null; region = region.Parent)
                        foreach (var handler in region.Handlers)
                        {
                            if (handler.HandlerType == ExceptionHandlerType.Filter) Enqueue(handler.FilterStart, Caught());
                            Enqueue(handler.HandlerStart, handler.HandlerType == ExceptionHandlerType.Catch || handler.HandlerType == ExceptionHandlerType.Filter
                                ? Caught() : new AbstractStack());
                        }

                    var record = records[instruction] = new FlowRecord { State = state };
                    state = state.Execute(ts, method, instruction);
                    var code = instruction.OpCode.Code;
                    record.Trait = instruction.OpCode.FlowControl switch
                    {
                        FlowControl.Branch => FlowTrait.Branch,
                        FlowControl.Cond_Branch => FlowTrait.ConditionalBranch,
                        FlowControl.Return or FlowControl.Throw => FlowTrait.Terminates,
                        FlowControl.Break or FlowControl.Call or FlowControl.Meta or FlowControl.Next =>
                            code == Code.Jmp || afterTail && code == Code.Call ? FlowTrait.Terminates : FlowTrait.FallThrough,
                        _ => throw new VmException($"Unexpected operand {instruction.Operand} of instruction {instruction}")
                    };
                    if (record.Trait is FlowTrait.FallThrough or FlowTrait.ConditionalBranch) record.Successors.Add(instruction.Next());
                    if (record.Trait is FlowTrait.Branch or FlowTrait.ConditionalBranch)
                    {
                        var targets = instruction.Operand as IList<Instruction> ?? new[] { instruction.Operand as Instruction
                            ?? throw new VmException($"Unexpected `instruction.OpCode.FlowControl` {instruction.OpCode.FlowControl} of instruction {instruction}") };
                        record.Successors.AddRange(targets);
                        foreach (var target in targets) Enqueue(target, state);
                    }
                    afterTail = code == Code.Tailcall;
                    instruction = record.Trait is FlowTrait.FallThrough or FlowTrait.ConditionalBranch ? instruction.Next() : null;
                }
            }
        }

        public FlowRecord Get(Instruction instruction) => records.TryGetValue(instruction, out var record) ? record : null;
    }

    // A protected range: the handlers sharing it, and the ranges nested in it
    internal sealed class ExceptionRegion
    {
        public Instruction Start, End;
        public ExceptionRegion Parent;
        public List<ExceptionHandler> Handlers;
        public int Index;
        public readonly List<ExceptionRegion> Children = new List<ExceptionRegion>();

        public bool Contains(uint offset) => Start.Offset <= offset && offset < End.Offset;
    }

    internal sealed class ExceptionRegions
    {
        private readonly List<ExceptionRegion> all = new List<ExceptionRegion>();

        // outer ranges come before the ranges they contain, so each one's parent is on the chain of the previous one
        public ExceptionRegions(CilBody body)
        {
            ExceptionRegion current = null;
            foreach (var group in body.ExceptionHandlers.GroupBy(h => (h.TryStart, h.TryEnd))
                         .OrderBy(g => g.Key.TryStart.Offset).ThenByDescending(g => g.Key.TryEnd.Offset))
            {
                while (current != null && !current.Contains(group.Key.TryEnd.Offset)) current = current.Parent;
                var region = new ExceptionRegion { Start = group.Key.TryStart, End = group.Key.TryEnd, Handlers = group.ToList(), Index = all.Count, Parent = current };
                current?.Children.Add(region);
                all.Add(current = region);
            }
        }

        public IEnumerable<ExceptionRegion> Items => all;

        public bool HasRegions => all.Count > 0;

        // the innermost region containing the instruction
        public ExceptionRegion Find(Instruction instruction)
        {
            ExceptionRegion found = null;
            for (var next = all.FirstOrDefault(r => r.Parent == null && r.Contains(instruction.Offset)); next != null;
                 next = next.Children.FirstOrDefault(r => r.Contains(instruction.Offset)))
                found = next;
            return found;
        }
    }
}
