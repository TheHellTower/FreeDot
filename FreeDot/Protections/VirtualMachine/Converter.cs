using dnlib.DotNet;
using dnlib.DotNet.Emit;
using System;
using System.Collections.Generic;
using System.Linq;
using static dnlib.DotNet.Emit.OpCodes;
using static FreeDot.Protections.VirtualMachine.Il;

namespace FreeDot.Protections.VirtualMachine
{
    // Handlers by opcode (dnlib's two-byte opcodes are 0xFExx, so a dictionary); a missing opcode reads as null
    internal sealed class HandlerTable : Dictionary<int, OpHandler>
    {
        public new OpHandler this[int code] { get => TryGetValue(code, out var handler) ? handler : null; set => base[code] = value; }
    }

    // Where an argument or local lives: a lane (index = lane number), the object storage, or (ByRef argument) a pinned pointer
    internal enum StorageKind { SByteLane, Int16Lane, Int32Lane, Int64Lane, NativeIntLane, SingleLane, DoubleLane, BoxedValueType, Object, ArgumentRef = 18 }

    // The kind byte of a VM stack entry; 6 + storage kind is the address of a storage slot
    internal enum ValueKind : byte { Int32, Int64, NativeInt, Float, ValueType, Object }

    internal sealed class StorageSlot
    {
        public StorageSlot(int index, StorageKind kind, int lane, TypeSig type) { Index = index; Kind = kind; Lane = lane; Type = type; }

        public int Index { get; }
        public StorageKind Kind { get; }
        public int Lane { get; }
        public TypeSig Type { get; }
    }

    // What makes two instructions share a handler: the opcode and whatever its emitted IL depends on
    internal sealed class OpIdentity
    {
        private readonly List<int> items;

        public OpIdentity(Code code, IEnumerable<int> values) => items = new[] { (int)code }.Concat(values).ToList();

        public OpIdentity(Code code, params int[] values) : this(code, (IEnumerable<int>)values) { }

        public OpIdentity With(IEnumerable<int> values)
        {
            items.AddRange(values);
            return this;
        }

        public override bool Equals(object obj) => obj is OpIdentity other && other.items.SequenceEqual(items);

        public override int GetHashCode() => items.Aggregate(23, (hash, item) => hash * 31 + item);
    }

    // An opcode's handler: its identity, its IL in the dispatch loop, and its operand bytes in the program (length and content)
    internal sealed class OpHandler
    {
        public OpHandler(Func<Instruction, AbstractStack, OpIdentity> build, Func<Instruction, AbstractStack, IEnumerable<Instruction>> emit,
                         Func<Instruction, AbstractStack, int> length = null, Func<Instruction, AbstractStack, IEnumerable<byte>> write = null)
        {
            Build = build;
            Emit = emit;
            Length = length ?? ((i, s) => 0);
            Write = write ?? ((i, s) => Enumerable.Empty<byte>());
        }

        public Func<Instruction, AbstractStack, OpIdentity> Build { get; }
        public Func<Instruction, AbstractStack, IEnumerable<Instruction>> Emit { get; }
        public Func<Instruction, AbstractStack, int> Length { get; }
        public Func<Instruction, AbstractStack, IEnumerable<byte>> Write { get; }
    }

    // A straight-line run entered with one stack state; TargetInstruction: where it falls through when that is not laid out next
    internal sealed class VmBlock
    {
        public VmBlock(List<Instruction> instructions, AbstractStack entryState) { Instructions = instructions; EntryState = entryState; }

        public List<Instruction> Instructions { get; }
        public AbstractStack EntryState { get; }
        public AbstractStack ExitState { get; set; }
        public Instruction TargetInstruction { get; set; }
    }

    // Turns one method into a program for an interpreter loop inlined into it
    internal sealed partial class VmMethodConverter
    {
        internal const int SByteLane = 0, Int16Lane = 1, Int32Lane = 2, Int64Lane = 3, NativeIntLane = 4, SingleLane = 5, DoubleLane = 6, LaneCount = 7;

        // pseudo opcode of the explicit jump to a block that is not laid out next
        private const int JumpToTarget = 0xFFFF;

        private readonly ConversionSession session;
        private readonly MethodDef method;
        private readonly Random random;

        private CilBody body;
        private StackDataflow flow;
        private ExceptionRegions regions;
        // the thunks called through calli, by index: a static IntPtr[] of the type, filled by its .cctor; in a generic context a local
        // filled by the prologue, the thunks being instantiated over the method's generic parameters
        private readonly List<MethodDef> thunks = new List<MethodDef>();
        private FieldDef thunkField;
        private Local thunkLocal;
        private TempLocals temps;
        private StorageSlot[] argumentSlots = new StorageSlot[0];
        private StorageSlot[] localSlots = new StorageSlot[0];
        private int objectStorageSize;
        private int largestString;   // bytes of the longest encoded string
        private readonly Dictionary<(Instruction, AbstractStack), int> programIndexAt = new Dictionary<(Instruction, AbstractStack), int>();
        private readonly Dictionary<Code, Instruction> ehLabels = new Dictionary<Code, Instruction>();   // blocks behind endfilter/endfinally/leave/rethrow

        // VM stack (objects and their index; stackalloc'd values and function indices and their pointer, its start), storage, program pointers
        private Local stackObjects, stackPointer, stackTop, stackBase, objectsStorage, storage, stringBuffer;
        // the stack's layout, random per method (see EntryField): entry size, the value's (8 bytes) and the function index's (4)
        // positions in an entry, growth direction, pointer bias; all constants of the emitted code, so free at run time
        private readonly int entrySize, valueField, functionField, stackBias;
        private readonly bool stackGrowsDown;
        private Local ip, programBase, current, operandOffset, operandOffset8, key;

        public VmMethodConverter(ConversionSession session, MethodDef method)
        {
            this.session = session;
            this.method = method;
            random = new Random(Generator.Random.Next());
            entrySize = 8 * random.Next(2, 5);
            valueField = 8 * random.Next(entrySize / 8);
            functionField = Enumerable.Range(0, entrySize / 4).Select(n => 4 * n).Where(n => n + 4 <= valueField || n >= valueField + 8).OrderBy(_ => random.Next()).First();
            stackGrowsDown = random.Next(2) == 0;
            stackBias = random.Next(1, 64);
        }

        private TypeSystemView TypeSystem => session.TypeSystem;

        // A generic method or a method of a generic type: its thunks are generic too and its function table is a local
        private bool GenericContext => method.HasGenericParameters || method.DeclaringType.HasGenericParameters;

        public void Convert()
        {
            if (!method.HasBody) throw new VmException($"Can't virtualize method {method.FullName} because it has no body");
            body = method.Body;
            if (GenericContext) thunkLocal = body.AddLocal(new SZArraySig(TypeSystem.IntPtr));
            body.SimplifyMacros(method.Parameters);
            var instructions = body.Instructions;
            Neighbours = instructions.Select((x, n) => (x, n)).ToDictionary(p => p.x, p => (p.n > 0 ? instructions[p.n - 1] : null, p.n + 1 < instructions.Count ? instructions[p.n + 1] : null));
            body.UpdateInstructionOffsets();
            flow = new StackDataflow(TypeSystem, method, body);
            regions = new ExceptionRegions(body);
            var originalVariables = body.Variables.ToList();

            // ---- blocks: every straight-line run once per stack state it is entered with, in offset order
            // straight-line runs, by first instruction, walked from the method entry and every handler: a run closes after a branch,
            // endfinally, leave or endfilter and is split where a try starts
            var tryStarts = new HashSet<Instruction>(body.ExceptionHandlers.Select(h => h.TryStart));
            var runs = new Dictionary<Instruction, List<Instruction>>();
            var walked = new HashSet<Instruction>();
            for (var starts = new Stack<Instruction>(body.ExceptionHandlers.SelectMany(h => new[] { h.TryStart, h.HandlerStart, h.FilterStart }).Prepend(body.Instructions[0]).Where(i => i != null));
                starts.Count > 0;)
            {
                var run = new List<Instruction>();
                for (var instruction = starts.Pop(); instruction != null && (run.Any() || walked.Add(instruction));)
                {
                    var record = flow.Get(instruction);
                    if (run.Any() && tryStarts.Contains(instruction)) run = new List<Instruction>();
                    if (!run.Any() && !runs.ContainsKey(instruction)) runs[instruction] = run;
                    run.Add(instruction);
                    if (instruction.OpCode.Code is >= Code.Br and <= Code.Switch or Code.Endfinally or Code.Leave or Code.Endfilter) run = new List<Instruction>();
                    (record.Trait == FlowTrait.Branch ? record.Successors.Take(1) : record.Successors.Skip(1)).ToList().ForEach(starts.Push);
                    instruction = record.Trait is FlowTrait.FallThrough or FlowTrait.ConditionalBranch ? record.Successors[0] : null;
                }
            }
            var blocks = new[] { body.Instructions[0] }.Concat(body.ExceptionHandlers.Select(h => h.TryStart)).Concat(body.ExceptionHandlers.Select(h => h.HandlerStart))
                .Concat(body.ExceptionHandlers.Select(h => h.FilterStart).Where(x => x != null)).Distinct()
                .Select(entry => new VmBlock(runs[entry], flow.Get(entry).State)).ToList();
            var known = new HashSet<(Instruction, AbstractStack)>(blocks.Select(b => (b.Instructions[0], b.EntryState)));
            for (var work = blocks.ToList(); work.Any();)
            {
                var found = new List<VmBlock>();
                foreach (var block in work)
                {
                    var exit = block.ExitState = block.Instructions.Aggregate(block.EntryState, Execute);
                    found.AddRange(flow.Get(block.Instructions.Last()).Successors.Where(successor => known.Add((successor, exit))).Select(successor => new VmBlock(runs[successor], exit)));
                }
                blocks.AddRange(found);
                work = found;
            }
            blocks = blocks.OrderBy(b => b.Instructions[0].Offset).ToList();
            IEnumerable<(Instruction instruction, AbstractStack state)> Walk(VmBlock block)
            {
                var state = block.EntryState;
                foreach (var instruction in block.Instructions)
                {
                    yield return (instruction, state);
                    state = Execute(state, instruction);
                }
            }

            // ---- VM state locals and storage: primitive arguments and locals go to the storage memory, the others to the object storage
            int maxDepth = body.Instructions.Select(i => flow.Get(i)).Where(r => r != null).Max(r => r.State.Stack.Count);
            body.InitLocals = true;
            stackObjects = body.AddLocal(new SZArraySig(TypeSystem.Object));
            stackPointer = body.AddLocal(TypeSystem.Int32);
            stackTop = body.AddLocal(new PtrSig(TypeSystem.Byte));
            stackBase = body.AddLocal(new PtrSig(TypeSystem.Byte));
            stringBuffer = body.AddLocal(new PinnedSig(new SZArraySig(TypeSystem.Byte)));
            temps = new TempLocals(session, body);
            storage = body.AddLocal(new PtrSig(TypeSystem.Byte));
            objectsStorage = body.AddLocal(new SZArraySig(TypeSystem.Object));

            var copies = new List<Instruction>();
            // a primitive slot is placed in the storage memory once all are known (place gets its offset)
            var storageSlots = new List<(int lane, Action<int> place)>();
            int NewObjectSlot() => objectStorageSize++;
            var usedArguments = new HashSet<int>(body.Instructions.Select(i => i.Operand).OfType<Parameter>().Select(p => p.Index));
            var parameters = method.Parameters.Where(p => usedArguments.Contains(p.Index)).ToList();
            argumentSlots = new StorageSlot[method.Parameters.Count];
            foreach (var parameter in parameters.Where(p => !p.IsHiddenThisParameter && TypeSystemView.ParameterType(p, method).IsScalarOrEnum()))
            {
                var type = TypeSystemView.ParameterType(parameter, method);
                int lane = LaneOf(type.GetUnderlyingElementType());
                if (lane < 0) throw new VmException($"Unexpected element type {type.GetUnderlyingElementType()} for argument {parameter.Name} (type {type})");
                storageSlots.Add((lane, offset =>
                {
                    copies.AddRange(Seq(Ldloc, storage, Plus(offset), Ldarg, parameter, new[] { Stind_I1, Stind_I2, Stind_I4, Stind_I8, Stind_I, Stind_R4, Stind_R8 }[lane]));
                    argumentSlots[parameter.Index] = new StorageSlot(offset, (StorageKind)lane, lane, type);
                }));
            }
            foreach (var parameter in parameters.Where(p => !p.IsHiddenThisParameter && !TypeSystemView.ParameterType(p, method).IsScalarOrEnum()).Concat(parameters.Where(p => p.IsHiddenThisParameter)))
            {
                var type = TypeSystemView.ParameterType(parameter, method);
                var elementType = type.StripModifiers().GetUnderlyingElementType();
                if (elementType is ElementType.Void or ElementType.TypedByRef or ElementType.CModReqd or ElementType.CModOpt or ElementType.Sentinel or ElementType.Pinned)
                    throw new VmException($"Can't virtualize method {method.FullName} because it has an argument {parameter.Name} whose type {type} has unsupported element type {type.ElementType}");
                if (elementType == ElementType.ByRef)
                {
                    // the method keeps running while the VM does (the loop is inlined), so its own ByRef argument stays valid: it is pinned
                    // for the whole call and its address kept as a boxed IntPtr; ldarg pushes a reference whose thunk unboxes the pointer
                    var pinned = body.AddLocal(new PinnedSig(type.StripModifiers()));
                    int index = NewObjectSlot();
                    copies.AddRange(Seq(Ldarg, parameter, Stloc, pinned, Ldloc, objectsStorage, Ldc_I4, index, Ldloc, pinned, Conv_U, Box, TypeSystem.IntPtr, Stelem_Ref));
                    argumentSlots[parameter.Index] = new StorageSlot(index, StorageKind.ArgumentRef, -1, type.StripModifiers());
                }
                else if (elementType is ElementType.ValueType or ElementType.Var or ElementType.MVar || elementType == ElementType.GenericInst && type.IsValueTypeLike())
                {
                    int index = NewObjectSlot();
                    copies.AddRange(StoreBoxed(Seq(Ldloc, objectsStorage), Seq(Ldc_I4, index), type, Seq(Ldarg, parameter)));
                    argumentSlots[parameter.Index] = new StorageSlot(index, StorageKind.BoxedValueType, -1, type);
                }
                else if (elementType is ElementType.String or ElementType.Class or ElementType.Array or ElementType.SZArray or ElementType.Object or ElementType.GenericInst)
                {
                    int index = NewObjectSlot();
                    copies.AddRange(Seq(Ldloc, objectsStorage, Ldc_I4, index, Ldarg, parameter, Stelem_Ref));
                    argumentSlots[parameter.Index] = new StorageSlot(index, StorageKind.Object, -1, type);
                }
            }
            localSlots = new StorageSlot[originalVariables.Count];
            var usedLocals = new HashSet<Local>(body.Instructions.Select(i => i.Operand).OfType<Local>());
            foreach (var variable in originalVariables.Where(usedLocals.Contains))
            {
                var elementType = variable.Type.StripModifiersAndPinned().GetUnderlyingElementType();
                int lane = LaneOf(elementType);
                if (lane >= 0)
                    storageSlots.Add((lane, offset => localSlots[variable.Index] = new StorageSlot(offset, (StorageKind)lane, lane, variable.Type)));
                else if (elementType is ElementType.String or ElementType.Class or ElementType.Array or ElementType.SZArray or ElementType.Object
                         || elementType == ElementType.GenericInst && !variable.Type.IsValueTypeLike())
                    localSlots[variable.Index] = new StorageSlot(NewObjectSlot(), StorageKind.Object, -1, variable.Type);
                else if (elementType is ElementType.ValueType or ElementType.Var or ElementType.MVar or ElementType.GenericInst)
                {
                    if (variable.Type.IsByRefLike())
                        throw new VmException($"Can't virtualize method {method.FullName} because it contains a local variable of the type {variable.Type} that is ref struct type");
                    // a struct local starts as its default: a never-written local in a generic context (no static field on an open
                    // type; InitLocals zeroes it), a static field otherwise
                    var type = variable.Type.StripModifiersAndPinned();
                    var loadDefault = GenericContext ? Seq(Ldloc, body.AddLocal(type))
                        : Seq(Ldsfld, Cached(("default", type.FullName), () => session.CreateField(method.DeclaringType, FieldAttributes.Private | FieldAttributes.Static, session.Import(type))));
                    int index = NewObjectSlot();
                    copies.AddRange(StoreBoxed(Seq(Ldloc, objectsStorage), Seq(Ldc_I4, index), variable.Type, loadDefault));
                    localSlots[variable.Index] = new StorageSlot(index, StorageKind.BoxedValueType, -1, variable.Type);
                }
                else if (elementType == ElementType.ByRef)
                    throw new VmException("not supported: by-ref locals (reference storage)");
                else if (elementType is ElementType.Void or ElementType.TypedByRef or ElementType.CModReqd or ElementType.CModOpt or ElementType.Sentinel or ElementType.Pinned)
                    throw new VmException($"Can't virtualize method {method.FullName} because it has a variable V_{variable.Index} whose type {variable.Type} has unsupported element type {variable.Type.ElementType}");
            }
            // the primitive slots in a random order, each aligned to its size, with random gaps; an offset is from the biased storage pointer
            int storageSize = 0, storageBias = random.Next(1, 64);
            foreach (var (lane, place) in storageSlots.OrderBy(_ => random.Next()).ToList())
            {
                int size = new[] { 1, 2, 4, 8, 8, 4, 8 }[lane];
                storageSize = (storageSize + size - 1) / size * size + size * random.Next(2);
                place(storageSize - storageBias);
                storageSize += size;
            }
            // one stackalloc'd block (zeroed: InitLocals) for the stack and the storage, in a random order: no array, nothing pinned; the
            // stack pointer starts at the first entry (the top one when the stack grows down)
            int stackArea = maxDepth * entrySize, storageArea = (storageSize + 7) / 8 * 8;
            bool storageFirst = random.Next(2) == 0;
            var allocations = Seq(Ldc_I4, maxDepth, Newarr, TypeSystem.Object, Stloc, stackObjects,
                stackArea + storageArea > 0 ? Seq(Ldc_I4, stackArea + storageArea, Conv_U, Localloc,
                    storageArea > 0 ? Seq(Dup, Plus((storageFirst ? 0 : stackArea) + storageBias), Stloc, storage) : null,
                    Plus((storageFirst ? storageArea : 0) + (stackGrowsDown ? stackArea - entrySize : 0) + stackBias), Stloc, stackTop) : null,
                objectStorageSize > 0 ? Seq(Ldc_I4, objectStorageSize, Newarr, TypeSystem.Object, Stloc, objectsStorage) : null);

            // ---- handler identities, then keys: 1..254, escaped by 0 bytes once those are used up
            var table = BuildHandlerTable();
            var unsupported = body.Instructions.FirstOrDefault(i => flow.Get(i) != null && table[(int)i.OpCode.Code] == null);
            if (unsupported != null) throw new VmException($"not supported: handler for {unsupported.OpCode}");
            var identities = new Dictionary<OpIdentity, int>();
            var identityAt = new Dictionary<(Instruction, AbstractStack), int>();
            foreach (var at in blocks.SelectMany(Walk).OrderBy(x => x.instruction.Offset))
            {
                var identity = table[(int)at.instruction.OpCode.Code].Build(at.instruction, at.state);
                if (!identities.TryGetValue(identity, out int index)) identities.Add(identity, index = identities.Count);
                identityAt[at] = index;
            }
            if (regions.HasRegions && !identities.ContainsKey(new OpIdentity(Code.Endfilter))) identities.Add(new OpIdentity(Code.Endfilter), identities.Count);
            // a block falling through to an instruction that is not laid out next ends with an explicit jump
            for (int n = 0; n < blocks.Count; n++)
            {
                var record = flow.Get(blocks[n].Instructions.Last());
                if (record.Trait is FlowTrait.FallThrough or FlowTrait.ConditionalBranch && (n + 1 == blocks.Count || record.Successors[0].Offset != blocks[n + 1].Instructions[0].Offset))
                    blocks[n].TargetInstruction = record.Successors[0];
            }
            if (blocks.Any(b => b.TargetInstruction != null)) identities.Add(new OpIdentity((Code)JumpToTarget), identities.Count);
            // ret has no handler: its key is a random byte above the first group's range, so that group's upper guard is the exit
            int retIdentity = identities.TryGetValue(new OpIdentity(Code.Ret), out int retIndex) ? retIndex : -1;
            var keys = identities.Values.Where(index => index != retIdentity).Select((index, n) => (index, n))
                .ToDictionary(x => x.index, x => Enumerable.Repeat((byte)0, x.n / 254).Concat(new[] { (byte)(x.n % 254 + 1) }).ToList());
            var groups = keys.GroupBy(k => k.Value.Count).OrderBy(g => g.Key).ToList();
            if (retIdentity >= 0) keys[retIdentity] = new List<byte> { (byte)random.Next(Math.Min(keys.Count, 254) + 1, 256) };
            int targetIdentity = identities.TryGetValue(new OpIdentity((Code)JumpToTarget), out int targetIndex) ? targetIndex : -1;

            // ---- layout: program index of every instruction (per state) and the protected/handler ranges for the exception runtime
            var programOrder = new List<(Instruction instruction, AbstractStack state)>();
            var blockRanges = new List<Tuple<ProgramRange, ExceptionRegion>>();
            var handlerRanges = new List<Tuple<ProgramRange, ExceptionHandler>>();
            int position = 0;
            foreach (var block in blocks)
            {
                var start = block.Instructions[0];
                var region = regions.Find(start);
                if (!blockRanges.Any() || blockRanges.Last().Item2 != region) blockRanges.Add(Tuple.Create(new ProgramRange { Start = position }, region));
                var handler = body.ExceptionHandlers.Where(h => h.HandlerStart.Offset <= start.Offset && (h.HandlerEnd == null || start.Offset < h.HandlerEnd.Offset))
                    .OrderByDescending(h => h.HandlerStart.Offset).FirstOrDefault();
                if (!handlerRanges.Any() || handlerRanges.Last().Item2 != handler) handlerRanges.Add(Tuple.Create(new ProgramRange { Start = position }, handler));
                foreach (var at in Walk(block))
                {
                    programOrder.Add(at);
                    if (!programIndexAt.ContainsKey(at)) programIndexAt[at] = position;
                    position += keys[identityAt[at]].Count + table[(int)at.instruction.OpCode.Code].Length(at.instruction, at.state);
                }
                if (block.TargetInstruction != null) position += keys[targetIdentity].Count + table[JumpToTarget].Length(block.TargetInstruction, block.ExitState);
            }
            void FixLengths<T>(List<Tuple<ProgramRange, T>> ranges)
            {
                for (int n = 0; n < ranges.Count; n++) ranges[n].Item1.Length = (n + 1 < ranges.Count ? ranges[n + 1].Item1.Start : position) - ranges[n].Item1.Start;
            }
            FixLengths(blockRanges);
            FixLengths(handlerRanges);
            var program = blocks.SelectMany(block => Walk(block).SelectMany(at => keys[identityAt[at]].Concat(table[(int)at.instruction.OpCode.Code].Write(at.instruction, at.state)))
                .Concat(block.TargetInstruction == null ? Enumerable.Empty<byte>() : keys[targetIdentity].Concat(table[JumpToTarget].Write(block.TargetInstruction, block.ExitState)))).ToArray();

            // ---- prologue: the operand byte order probe (operands are written big- then little-endian), allocations, argument copies
            var probe = body.AddLocal(TypeSystem.Int32);
            operandOffset = body.AddLocal(TypeSystem.Int32);
            operandOffset8 = body.AddLocal(TypeSystem.Int32);
            ip = body.AddLocal(new PtrSig(TypeSystem.Byte));
            programBase = body.AddLocal(new PtrSig(TypeSystem.Byte));
            current = body.AddLocal(new PtrSig(TypeSystem.Byte));
            key = body.AddLocal(TypeSystem.Byte);
            // handler blocks, one per identity, in first-use order
            var opBlocks = new Dictionary<int, List<Instruction>>();
            if (regions.HasRegions) opBlocks[identities[new OpIdentity(Code.Endfilter)]] = table[(int)Code.Endfilter].Emit(null, null).ToList();
            if (targetIdentity >= 0) opBlocks[targetIdentity] = table[JumpToTarget].Emit(null, null).ToList();
            foreach (var at in programOrder.Where(at => identityAt[at] != retIdentity && !opBlocks.ContainsKey(identityAt[at])))
                opBlocks[identityAt[at]] = table[(int)at.instruction.OpCode.Code].Emit(at.instruction, at.state).ToList();
            int entry = programIndexAt[(body.Instructions[0], new AbstractStack())];
            var probeStore = body.AddLocal(TypeSystem.Int32);
            var prologue = Seq(largestString > 0 ? Seq(Ldc_I4, largestString, Newarr, TypeSystem.Byte, Stloc, stringBuffer) : null,
                Ldloca, probeStore, Dup, Ldc_I4, 1, Stind_I4, Ldind_I1, Stloc, probe,
                Ldloc, probe, Ldc_I4, 4, Mul, Stloc, operandOffset, Ldloc, probe, Ldc_I4, 8, Mul, Stloc, operandOffset8,
                allocations, regions.HasRegions || ehLabels.Any() ? Seq(Ldloc, stackTop, Stloc, stackBase) : null, copies, Ldsflda, DataField(program), Stloc, programBase, Ldloc, programBase, entry != 0 ? Seq(Ldc_I4, entry, Add) : null,
                Stloc, ip, Ldloc, ip, Stloc, current);

            // ---- dispatch loop: keys grouped by length; each group gets a range guard and a balanced tree on its last byte, its
            // out-of-range target reads the next key byte (the last group's is the bad-key label, which falls into the first handler);
            // the first group's upper guard is the exit (leaving the try when there are regions)
            var readyToReturn = Label();
            var loopHead = Label();
            var badKey = Label();
            var done = regions.HasRegions ? Label() : readyToReturn;
            List<Instruction> ReadKey() => Seq(Ldloc, ip, Ldind_I1, Stloc, key, Ldloc, ip, Ldc_I4, 1, Add, Stloc, ip);
            var loop = Seq(loopHead, Ldloc, ip, Stloc, current, ReadKey(), groups.Any() ? null : Seq(Br, done));
            var opStarts = opBlocks.ToDictionary(x => x.Key, x => x.Value[0]);
            for (int g = 0; g < groups.Count; g++)
            {
                var nextByte = g + 1 < groups.Count ? ReadKey() : null;
                var outOfRange = nextByte?[0] ?? badKey;
                var sorted = groups[g].OrderBy(k => k.Value.Last()).ToList();
                loop.AddRange(Seq(Ldloc, key, Ldc_I4, (int)sorted[0].Value.Last(), Blt, outOfRange, Ldloc, key, Ldc_I4, (int)sorted.Last().Value.Last(), Bgt, g == 0 && retIdentity >= 0 ? done : outOfRange));
                var pending = new Stack<(int lo, int hi, Instruction patch)>();
                pending.Push((0, sorted.Count - 1, null));
                while (pending.Count > 0)
                {
                    var (lo, hi, patch) = pending.Pop();
                    Instruction first;
                    if (lo > hi) loop.Add(first = Instruction.Create(Br, outOfRange));
                    else
                    {
                        int mid = lo + (hi - lo) / 2, value = sorted[mid].Value.Last();
                        var less = new Instruction(Blt, null);
                        var greater = new Instruction(Bgt, null);
                        loop.AddRange(Seq(first = Instruction.Create(Ldc_I4, value), Ldloc, key, less, Ldc_I4, value, Ldloc, key, greater, Br, opStarts[sorted[mid].Key]));
                        pending.Push((mid + 1, hi, less));
                        pending.Push((lo, mid - 1, greater));
                    }
                    if (patch != null) patch.Operand = first;
                }
                if (nextByte != null) loop.AddRange(nextByte);
            }
            loop.Add(badKey);
            loop.AddRange(Seq(opBlocks.Values.SelectMany(block => Seq(block, Br, loopHead)), regions.HasRegions ? Seq(done, Leave, readyToReturn) : null));

            // ---- exception plumbing, the return value
            var (ehPrologue, ehCode) = ExceptionRuntime(loopHead, readyToReturn, blockRanges, handlerRanges);
            var code = Seq(prologue, ehPrologue, loop, ehCode);
            var returnType = method.MethodSig.RetType.StripModifiers();
            code.AddRange(Seq(readyToReturn, returnType.IsVoid() ? null : returnType.GetUnderlyingElementType() switch
            {
                ElementType.Boolean or ElementType.Char or ElementType.I1 or ElementType.U1 or ElementType.I2 or ElementType.U2 or ElementType.I4 or ElementType.U4 => LoadPrimitive(1, SlotKind.Int32),
                ElementType.I8 or ElementType.U8 => LoadPrimitive(1, SlotKind.Int64),
                ElementType.R4 or ElementType.R8 => LoadPrimitive(1, SlotKind.Float),
                ElementType.Ptr or ElementType.I or ElementType.U or ElementType.FnPtr => LoadPrimitive(1, SlotKind.NativeInt),
                ElementType.String or ElementType.Class or ElementType.Array or ElementType.SZArray or ElementType.Object => Seq(ObjectAt(1), Castclass, session.Import(returnType)),
                ElementType.GenericInst when !returnType.IsValueTypeLike() => Seq(ObjectAt(1), Castclass, session.Import(returnType)),
                ElementType.ValueType or ElementType.Var or ElementType.MVar or ElementType.GenericInst => LoadBoxed(Seq(Ldloc, stackObjects), At(1), returnType),
                _ => throw new VmException($"Unsupported element type {returnType.ElementType} for return type {returnType}")
            }, Ret));

            // ---- the new body; its locals are the ones in use, in a random order
            // the thunk table: new IntPtr[n] with every thunk's address, a thunk as the method's own instantiation sees it in a generic
            // context (Type<!0..>::Thunk<!!0..>)
            var (loadTable, storeTable, thunkTable) = GenericContext ? (Ldloc, Stloc, (object)thunkLocal) : (Ldsfld, Stsfld, thunkField);
            var declaring = method.DeclaringType;
            var fillTable = Seq(Ldc_I4, thunks.Count, Newarr, TypeSystem.IntPtr, storeTable, thunkTable, thunks.SelectMany((thunk, n) =>
            {
                IMethod entry = thunk;
                if (GenericContext)
                {
                    IMethodDefOrRef reference = !declaring.HasGenericParameters ? (IMethodDefOrRef)thunk : new MemberRefUser(session.Module, thunk.Name, thunk.MethodSig.Clone(),
                        new TypeSpecUser(new GenericInstSig((ClassOrValueTypeSig)declaring.ToTypeSig(), declaring.GenericParameters.Select(gp => (TypeSig)new GenericVar(gp.Number)).ToList())));
                    entry = !thunk.HasGenericParameters ? (IMethod)reference
                        : new MethodSpecUser(reference, new GenericInstMethodSig(method.GenericParameters.Select(gp => (TypeSig)new GenericMVar(gp.Number)).ToList()));
                }
                return Seq(loadTable, thunkTable, Ldc_I4, n, Ldftn, entry, Stelem_I);
            }));
            if (GenericContext) code.InsertRange(0, fillTable);
            body.Instructions.Clear();
            code.ForEach(body.Instructions.Add);
            method.CustomDebugInfos.Clear();
            var used = body.Instructions.Select(i => i.Operand).OfType<Local>().Distinct().ToList();
            body.Variables.Clear();
            used.ForEach(v => body.Variables.Add(v));
            // the static table is filled by a generated initialiser (left alone by the other protections and by a later
            // virtualization of the .cctor) called first thing in the type's .cctor
            if (thunkField != null)
            {
                var initialiser = session.CreateMethod(declaring, MethodAttributes.Private | MethodAttributes.Static, TypeSystem.Void);
                Seq(fillTable, Ret).ForEach(initialiser.Body.Instructions.Add);
                var cctor = declaring.Methods.FirstOrDefault(m => m.Name == ".cctor")
                    ?? session.CreateMethod(declaring, MethodAttributes.Static | MethodAttributes.SpecialName | MethodAttributes.RTSpecialName, TypeSystem.Void, ".cctor");
                if (!cctor.Body.Instructions.Any()) cctor.Body.Instructions.Add(Instruction.Create(Ret));
                cctor.Body.Instructions.Insert(0, Instruction.Create(OpCodes.Call, initialiser));
            }
            body.SimplifyMacros(method.Parameters);
            body.MaxStack = 65535;
            var shuffled = body.Variables.OrderBy(_ => random.Next()).ToList();
            body.Variables.Clear();
            shuffled.ForEach(v => body.Variables.Add(v));
        }

        // a static field holding the bytes (RVA data, the size of a new explicit-layout struct)
        private FieldDef DataField(byte[] data)
        {
            var type = new TypeDefUser(string.Empty, Generator.RandomName(), TypeSystem.Import(typeof(ValueType)).ToTypeDefOrRef())
            {
                Attributes = TypeAttributes.ExplicitLayout | TypeAttributes.Sealed,
                ClassLayout = new ClassLayoutUser(1, (uint)data.Length),
            };
            session.Module.Types.Add(type);
            var field = new FieldDefUser(Generator.RandomName(), new FieldSig(new ValueTypeSig(type)),
                FieldAttributes.Assembly | FieldAttributes.Static | FieldAttributes.InitOnly | FieldAttributes.HasFieldRVA) { InitialValue = data };
            type.Fields.Add(field);
            return field;
        }
    }
}
