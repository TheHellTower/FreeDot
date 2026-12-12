using dnlib.DotNet;
using dnlib.DotNet.Emit;
using System;
using System.Collections.Generic;
using System.Linq;
using static dnlib.DotNet.Emit.OpCodes;
using static FreeDot.Protections.VirtualMachine.Il;
using Load = System.Func<System.Collections.Generic.List<dnlib.DotNet.Emit.Instruction>>;

namespace FreeDot.Protections.VirtualMachine
{
    internal sealed class ProgramRange
    {
        public int Start, Length;
    }

    // Exception handling inside the VM. The method's handlers become a table: handler records, protected block records, and
    // which block / handler each program range belongs to. One real catch around the loop feeds IL that walks the table the way
    // the CLR does (search, then finally blocks on the way out); a chain of contexts (object[]) tracks the handlers running.
    internal sealed partial class VmMethodConverter
    {
        private const int SlotSize = 8;   // every table value is written big- then little-endian, like the operands
        private const int CtxType = 0, CtxParent = 1, CtxHandler = 2, CtxHandlerKind = 3, CtxException = 4, CtxSourceBlock = 5, CtxTargetCatch = 6, CtxTargetOffset = 7, ContextLength = 8;
        private const int ContextLeave = 0, ContextHandler = 1, KindFinally = 0, KindFilter = 1, KindCatch = 2;
        private const int HandlerBlock = 0, HandlerType = 1, HandlerCatchType = 2, HandlerStart = 3, HandlerFilter = 4, HandlerNext = 5, HandlerFields = 6;
        private const int BlockParent = 0, BlockFirstHandler = 1, BlockFinally = 2, BlockStart = 3, BlockFields = 4;
        private const int RangeStart = 0, RangeSize = 1, RangeTarget = 2, RangeFields = 3;

        // The prologue part (catch type handles, table pointer) and the code after the loop; registers the catch around the loop
        private (List<Instruction> prologue, List<Instruction> code) ExceptionRuntime(Instruction loopHead, Instruction readyToReturn,
            List<Tuple<ProgramRange, ExceptionRegion>> blockRanges, List<Tuple<ProgramRange, ExceptionHandler>> handlerRanges)
        {
            var exceptionType = TypeSystem.Import(typeof(Exception));
            var contextType = new SZArraySig(TypeSystem.Object);
            var handleType = TypeSystem.Import(typeof(RuntimeTypeHandle));
            var typeType = TypeSystem.Import(typeof(Type));
            var context = body.AddLocal(contextType);
            var rethrowing = body.AddLocal(TypeSystem.Int32);
            var exception = body.AddLocal(exceptionType);
            var sourceBlock = body.AddLocal(TypeSystem.Int32);
            var targetOffset = body.AddLocal(TypeSystem.Int32);
            var catchTypeHandles = body.AddLocal(new SZArraySig(handleType));
            var catchTypeObjects = body.AddLocal(new SZArraySig(typeType));
            var tablePointer = body.AddLocal(new PtrSig(TypeSystem.Byte));
            var searchLabel = Label();
            var filterDoneLabel = Label();
            var leaveLabel = Label();

            // ---- the table: handlers (by body order), blocks (by region index), block ranges, handler ranges; offsets are bytes, -1 is none
            var handlers = body.ExceptionHandlers.ToList();
            var regionOf = regions.Items.SelectMany(r => r.Handlers.Select(h => (h, r))).ToDictionary(x => x.h, x => x.r);
            var catchTypes = new List<TypeSig>();
            var catchIndex = new Dictionary<ExceptionHandler, int>();
            foreach (var handler in handlers.Where(h => h.CatchType != null && !CecilTypeComparer.NameOnly.Equals(h.CatchType.ToTypeSig(), exceptionType)))
            {
                catchIndex[handler] = catchTypes.Count;
                catchTypes.Add(handler.CatchType.ToTypeSig());
            }
            int HandlerOffset(ExceptionHandler h) => h == null ? -1 : SlotSize * HandlerFields * handlers.IndexOf(h);
            int BlockOffset(ExceptionRegion r) => r == null ? -1 : SlotSize * (HandlerFields * handlers.Count + BlockFields * r.Index);
            int PositionOf(Instruction instruction) => programIndexAt.First(p => p.Key.Item1 == instruction).Value;
            int blockRangesOffset = SlotSize * (HandlerFields * handlers.Count + BlockFields * regions.Items.Count());
            int handlerRangesOffset = blockRangesOffset + SlotSize * RangeFields * blockRanges.Count;
            var prologue = !regions.HasRegions ? Seq() : Seq(
                catchTypes.Any() ? Seq(Ldc_I4, catchTypes.Count, Newarr, handleType, Stloc, catchTypeHandles, Ldc_I4, catchTypes.Count, Newarr, typeType, Stloc, catchTypeObjects) : null,
                catchTypes.SelectMany((type, n) => Seq(Ldloc, catchTypeHandles, Ldc_I4, n, Ldtoken, session.Import(type), Stelem, handleType)),
                Ldsflda, DataField(handlers.SelectMany(h => new[] { BlockOffset(regionOf[h]), (int)h.HandlerType, catchIndex.TryGetValue(h, out int c) ? c : -1,
                        PositionOf(h.HandlerStart), h.FilterStart != null ? PositionOf(h.FilterStart) : -1,
                        // the next handler to try: the next one of the same block, then the first one of the enclosing block
                        HandlerOffset(regionOf[h].Handlers.SkipWhile(x => x != h).Skip(1).FirstOrDefault() ?? regionOf[h].Parent?.Handlers[0]) })
                    .Concat(regions.Items.SelectMany(r => new[] { BlockOffset(r.Parent), HandlerOffset(r.Handlers[0]),
                        HandlerOffset(r.Handlers.FirstOrDefault(h => h.HandlerType == ExceptionHandlerType.Finally)), PositionOf(r.Start) }))
                    .Concat(blockRanges.SelectMany(r => new[] { r.Item1.Start, r.Item1.Length, BlockOffset(r.Item2) }))
                    // a filter's handler is known by its filter start, so a range in its handler body has no handler
                    .Concat(handlerRanges.SelectMany(r => new[] { r.Item1.Start, r.Item1.Length, r.Item2?.FilterStart != null ? -1 : HandlerOffset(r.Item2) }))
                    .SelectMany(value => Encode(value, 4)).ToArray()), Stloc, tablePointer);

            // ---- table and context access
            Load Var(Local variable) => () => Seq(Ldloc, variable);
            List<Instruction> RecordField(Load offset, int field) =>
                Seq(Ldloc, tablePointer, offset, Add, field != 0 ? Seq(Ldc_I4, SlotSize * field, Add) : null, Ldloc, operandOffset, Add, Ldind_I4);
            List<Instruction> RangeField(int rangesOffset, Load index, int field) => Seq(Ldloc, tablePointer, rangesOffset != 0 ? Seq(Ldc_I4, rangesOffset, Add) : null,
                index, Ldc_I4, SlotSize * RangeFields, Mul, Add, field != 0 ? Seq(Ldc_I4, SlotSize * field, Add) : null, Ldloc, operandOffset, Add, Ldind_I4);
            // binary search of the range containing the position; its target
            List<Instruction> TargetAt(Load loadPosition, int count, int rangesOffset)
            {
                using (var scope = temps.Open())
                {
                    var (index, result, position, lo, hi, mid, start, size) = (scope.Allocate(TypeSystem.Int32), scope.Allocate(TypeSystem.Int32), scope.Allocate(TypeSystem.Int32),
                        scope.Allocate(TypeSystem.Int32), scope.Allocate(TypeSystem.Int32), scope.Allocate(TypeSystem.Int32), scope.Allocate(TypeSystem.Int32), scope.Allocate(TypeSystem.Int32));
                    var (loop, right, left, done) = (Label(), Label(), Label(), Label());
                    return Seq(loadPosition, Stloc, position, Ldc_I4, 0, Stloc, lo, Ldc_I4, count - 1, Stloc, hi,
                        loop, Ldloc, lo, Ldloc, hi, Add, Ldc_I4, 2, Div, Stloc, mid,
                        RangeField(rangesOffset, Var(mid), RangeStart), Stloc, start, RangeField(rangesOffset, Var(mid), RangeSize), Stloc, size,
                        Ldloc, position, Ldloc, start, Ldloc, size, Add, Bge, right, Ldloc, start, Ldloc, position, Bgt, left, Ldloc, mid, Br, done,
                        right, Ldloc, mid, Ldc_I4, 1, Add, Stloc, lo, Br, loop,
                        left, Ldloc, mid, Ldc_I4, 1, Sub, Stloc, hi, Br, loop,
                        done, Stloc, index, RangeField(rangesOffset, Var(index), RangeTarget), Stloc, result, Ldloc, result);
                }
            }
            List<Instruction> BlockAt(Load position) => TargetAt(position, blockRanges.Count, blockRangesOffset);
            List<Instruction> HandlerAt(Load position) => TargetAt(position, handlerRanges.Count, handlerRangesOffset);
            List<Instruction> ContextInt(Load ofContext, int slot) => Seq(ofContext, Ldc_I4, slot, Ldelem_Ref, Unbox_Any, TypeSystem.Int32);
            List<Instruction> CurrentInt(int slot) => ContextInt(Var(context), slot);
            List<Instruction> ContextException(Load ofContext, bool cast) => Seq(ofContext, Ldc_I4, CtxException, Ldelem_Ref, cast ? Seq(Castclass, session.Import(exceptionType)) : null);
            List<Instruction> PopContext() => Seq(Ldloc, context, Ldc_I4, CtxParent, Ldelem_Ref, Castclass, session.Import(contextType), Stloc, context);
            List<Instruction> SetSlot(int slot, params object[] value) => Seq(Ldloc, context, Ldc_I4, slot, Seq(value), Box, TypeSystem.Int32, Stelem_Ref);
            // a new context on top of the current one; every slot but the parent and the exception is a boxed int
            List<Instruction> PushContext(int type, params (int slot, Load value)[] slots)
            {
                using (var scope = temps.Open())
                {
                    var created = scope.Allocate(session.Import(contextType));
                    return Seq(Ldc_I4, ContextLength, Newarr, TypeSystem.Object, Stloc, created,
                        new (int slot, Load value)[] { (CtxType, () => Seq(Ldc_I4, type)), (CtxParent, Var(context)) }.Concat(slots).Where(x => x.value != null)
                            .SelectMany(x => Seq(Ldloc, created, Ldc_I4, x.slot, x.value(), x.slot is CtxParent or CtxException ? null : Seq(Box, TypeSystem.Int32), Stelem_Ref)),
                        Ldloc, created, Stloc, context);
                }
            }
            List<Instruction> HandlerContext(Load exceptionValue, Load source, Load handler, int kind, Load targetCatch) => PushContext(ContextHandler,
                (CtxException, exceptionValue), (CtxSourceBlock, source), (CtxHandler, handler), (CtxTargetCatch, targetCatch), (CtxHandlerKind, () => Seq(Ldc_I4, kind)));

            // ---- control transfers
            List<Instruction> GoToSearch(Load exceptionValue, Load source, bool fromCatch) => Seq(exceptionValue, Stloc, exception, source, Stloc, sourceBlock, fromCatch ? Leave : Br, searchLabel);
            List<Instruction> GoToLeave(Load target) => Seq(target, Stloc, targetOffset, Br, leaveLabel);
            List<Instruction> ResumeAtTarget() => Seq(Ldloc, programBase, Ldloc, targetOffset, Add, Stloc, ip, Br, loopHead);
            List<Instruction> Rethrow(Load exceptionValue) => Seq(Ldc_I4, 1, Stloc, rethrowing, exceptionValue, Throw);
            // runs a handler (its filter for startField = HandlerFilter); catch and filter get the exception on the VM stack
            List<Instruction> EnterHandler(int startField, Load exceptionValue, Load handler, Load pushContext, bool fromCatch) =>
                Seq(exceptionValue != null ? Seq(SetStackDepth(1), StoreObject(1, exceptionValue())) : null,
                    pushContext, Ldloc, programBase, RecordField(handler, startField), Add, Stloc, ip, fromCatch ? Leave : Br, loopHead);
            // the handler chain from startHandler: the first catch whose type matches (or filter) is entered once the finally blocks
            // between the source block and it have run
            List<Instruction> SearchFrom(Load exceptionValue, Load source, Load startHandler, Load onNotFound, Func<int, Load, Load, List<Instruction>> pushContext, bool fromCatch)
            {
                using (var scope = temps.Open())
                {
                    var (catchHandler, catchBlock, currentBlock, finallyHandler, handlerType, catchTypeIndex, handler) = (scope.Allocate(TypeSystem.Int32), scope.Allocate(TypeSystem.Int32),
                        scope.Allocate(TypeSystem.Int32), scope.Allocate(TypeSystem.Int32), scope.Allocate(TypeSystem.Int32), scope.Allocate(TypeSystem.Int32), scope.Allocate(TypeSystem.Int32));
                    var (checkHandler, hasHandler, isCatch, walkBlocks, noFinally, notCatchBlock, isFilter, matched, resolved) = (Label(), Label(), Label(), Label(), Label(), Label(), Label(), Label(), Label());
                    var getTypeFromHandle = new MemberRefUser(session.Module, "GetTypeFromHandle", MethodSig.CreateStatic(typeType, handleType), typeType.ToTypeDefOrRef());
                    var isInstanceOfType = new MemberRefUser(session.Module, "IsInstanceOfType", MethodSig.CreateInstance(TypeSystem.Boolean, TypeSystem.Object), typeType.ToTypeDefOrRef());
                    return Seq(startHandler, Stloc, handler,
                        checkHandler, Ldloc, handler, Ldc_I4_M1, Bne_Un, hasHandler, onNotFound,
                        hasHandler, RecordField(Var(handler), HandlerType), Stloc, handlerType, Ldc_I4, (int)ExceptionHandlerType.Catch, Ldloc, handlerType, Beq, isCatch,
                        Ldc_I4, (int)ExceptionHandlerType.Filter, Ldloc, handlerType, Beq, isFilter, onNotFound,
                        isCatch, RecordField(Var(handler), HandlerCatchType), Stloc, catchTypeIndex, Ldloc, catchTypeIndex, Ldc_I4_M1, Beq, matched,
                        // the catch type, resolved from its handle on first use
                        Ldloc, catchTypeObjects, Ldloc, catchTypeIndex, Ldelem_Ref, Dup, Ldnull, Bne_Un, resolved, Pop,
                        Ldloc, catchTypeObjects, Ldloc, catchTypeIndex, Ldloc, catchTypeHandles, Ldloc, catchTypeIndex, Ldelem, handleType, Call, getTypeFromHandle, Stelem_Ref,
                        Ldloc, catchTypeObjects, Ldloc, catchTypeIndex, Ldelem_Ref,
                        resolved, exceptionValue, Call, isInstanceOfType, Brtrue, matched, RecordField(Var(handler), HandlerNext), Stloc, handler, Br, checkHandler,
                        matched, Ldloc, handler, Stloc, catchHandler, RecordField(() => RecordField(Var(catchHandler), HandlerBlock), BlockParent), Stloc, catchBlock,
                        source, Stloc, currentBlock,
                        walkBlocks, Ldloc, currentBlock, Ldloc, catchBlock, Bne_Un, notCatchBlock,
                        EnterHandler(HandlerStart, exceptionValue, Var(catchHandler), () => pushContext(KindCatch, Var(catchHandler), null), fromCatch),
                        notCatchBlock, RecordField(Var(currentBlock), BlockFinally), Stloc, finallyHandler, Ldloc, finallyHandler, Ldc_I4_M1, Beq, noFinally,
                        EnterHandler(HandlerStart, null, Var(finallyHandler), () => pushContext(KindFinally, Var(finallyHandler), Var(catchHandler)), fromCatch),
                        noFinally, RecordField(Var(currentBlock), BlockParent), Stloc, currentBlock, Br, walkBlocks,
                        isFilter, EnterHandler(HandlerFilter, exceptionValue, Var(handler), () => pushContext(KindFilter, Var(handler), null), fromCatch));
                }
            }
            // whether the block starts in the handler of the current context
            List<Instruction> IfInsideContextHandler(Load block, Load inside, Load outside)
            {
                var (hasBlock, compare, notInside) = (Label(), Label(), Label());
                return Seq(CurrentInt(CtxHandler), block, Ldc_I4_M1, Bne_Un, hasBlock, Ldc_I4_M1, Br, compare,
                    hasBlock, HandlerAt(() => RecordField(block, BlockStart)), compare, Bne_Un, notInside, inside, notInside, outside);
            }

            // ---- shared handlers: filter returned false, search for a handler, leave
            var code = new List<Instruction>();
            if (regions.HasRegions)
            {
                using (var scope = temps.Open())
                {
                    var saved = scope.Allocate(session.Import(contextType));
                    var notFound = Label();
                    Load exceptionValue = () => ContextException(Var(saved), false), source = () => ContextInt(Var(saved), CtxSourceBlock);
                    code.AddRange(Seq(filterDoneLabel, Ldloc, context, Stloc, saved,
                        SearchFrom(exceptionValue, source, () => RecordField(() => ContextInt(Var(saved), CtxHandler), HandlerNext), () => Seq(Br, notFound),
                            (kind, handler, targetCatch) => Seq(PopContext(), HandlerContext(exceptionValue, source, handler, kind, targetCatch)), false),
                        notFound, PopContext(), GoToSearch(exceptionValue, source, false)));
                }
                using (var scope = temps.Open())
                {
                    var (position, block, firstHandler, kind, faultBlock) = (scope.Allocate(TypeSystem.Int32), scope.Allocate(TypeSystem.Int32), scope.Allocate(TypeSystem.Int32),
                        scope.Allocate(TypeSystem.Int32), scope.Allocate(TypeSystem.Int32));
                    var (hasBlock, unwind, notNull, unwound, notLeave, catchOrFinally, notFilter) = (Label(), Label(), Label(), Label(), Label(), Label(), Label());
                    // unwind the contexts whose handler the faulting block is not in
                    List<Instruction> UnwindOrStop() => IfInsideContextHandler(Var(block), () => Seq(Br, unwound), () => Seq(PopContext(), Br, unwind));
                    code.AddRange(Seq(searchLabel, Ldloc, current, Ldloc, programBase, Sub, Stloc, position, BlockAt(Var(position)), Stloc, block, Ldloc, block, Stloc, faultBlock,
                        unwind, Ldloc, context, Ldnull, Bne_Un, notNull, Br, unwound,
                        notNull, CurrentInt(CtxType), Ldc_I4, ContextLeave, Bne_Un, notLeave, UnwindOrStop(),
                        notLeave, CurrentInt(CtxHandlerKind), Stloc, kind, Ldloc, kind, Ldc_I4, KindCatch, Beq, catchOrFinally, Ldloc, kind, Ldc_I4, KindFinally, Beq, catchOrFinally,
                        Ldloc, kind, Ldc_I4, KindFilter, Bne_Un, notFilter, Br, filterDoneLabel,
                        notFilter, catchOrFinally, UnwindOrStop(),
                        unwound, Ldc_I4, -1, Ldloc, block, Bne_Un, hasBlock));
                    // no protected block at the position: run the finally blocks of the blocks left, then rethrow
                    var (walk, finallyHandler) = (scope.Allocate(TypeSystem.Int32), scope.Allocate(TypeSystem.Int32));
                    var (loop, notTop, noFinally) = (Label(), Label(), Label());
                    code.AddRange(Seq(Ldloc, faultBlock, Stloc, walk, loop, Ldloc, walk, Ldc_I4_M1, Bne_Un, notTop, Rethrow(Var(exception)),
                        notTop, RecordField(Var(walk), BlockFinally), Stloc, finallyHandler, Ldloc, finallyHandler, Ldc_I4_M1, Beq, noFinally,
                        EnterHandler(HandlerStart, null, Var(finallyHandler), () => HandlerContext(Var(exception), Var(faultBlock), () => Seq(Ldc_I4_M1), KindCatch, () => Seq(Ldc_I4_M1)), true),
                        noFinally, RecordField(Var(walk), BlockParent), Stloc, walk, Br, loop,
                        hasBlock, RecordField(Var(block), BlockFirstHandler), Stloc, firstHandler,
                        SearchFrom(Var(exception), () => Seq(Ldloc, faultBlock, Ldloc, sourceBlock, Sub, Ldloc, sourceBlock, Ldc_I4, -1, Ceq, Mul, Ldloc, sourceBlock, Add), Var(firstHandler),
                            () => Seq(RecordField(Var(block), BlockParent), Stloc, block, Br, unwind),
                            (handlerKind, handler, targetCatch) => HandlerContext(Var(exception), Var(faultBlock), handler, handlerKind, targetCatch), false)));
                }
            }
            if (regions.HasRegions || ehLabels.ContainsKey(Code.Leave))
            {
                using (var scope = temps.Open())
                {
                    var position = scope.Allocate(TypeSystem.Int32);
                    code.AddRange(Seq(leaveLabel, Ldloc, current, Ldloc, programBase, Sub, Stloc, position));
                    if (!regions.HasRegions) code.AddRange(ResumeAtTarget());
                    else
                    {
                        var (block, targetBlock, targetHandler) = (scope.Allocate(TypeSystem.Int32), scope.Allocate(TypeSystem.Int32), scope.Allocate(TypeSystem.Int32));
                        var (loop, noContext) = (Label(), Label());
                        // resume at the target once the walk reaches its block, else run this block's finally and move up
                        List<Instruction> Step()
                        {
                            var (walk, finallyHandler) = (scope.Allocate(TypeSystem.Int32), scope.Allocate(TypeSystem.Int32));
                            var (walkLoop, reached, notReached, noFinally) = (Label(), Label(), Label(), Label());
                            return Seq(Ldloc, targetBlock, Stloc, walk, walkLoop, Ldloc, walk, Ldloc, block, Beq, reached, Ldloc, walk, Ldc_I4_M1, Beq, notReached,
                                RecordField(Var(walk), BlockParent), Stloc, walk, Br, walkLoop, reached, ResumeAtTarget(), notReached,
                                RecordField(Var(block), BlockFinally), Stloc, finallyHandler, Ldloc, finallyHandler, Ldc_I4_M1, Beq, noFinally,
                                EnterHandler(HandlerStart, null, Var(finallyHandler), () => PushContext(ContextLeave,
                                    (CtxTargetOffset, Var(targetOffset)), (CtxHandler, Var(finallyHandler)), (CtxHandlerKind, () => Seq(Ldc_I4, KindFinally))), false),
                                noFinally, RecordField(Var(block), BlockParent), Stloc, block, Br, loop);
                        }
                        var notSame = Label();
                        code.AddRange(Seq(BlockAt(Var(position)), Stloc, block, BlockAt(Var(targetOffset)), Stloc, targetBlock, HandlerAt(Var(targetOffset)), Stloc, targetHandler,
                            loop, Ldloc, context, Ldnull, Beq, noContext, CurrentInt(CtxType), Ldc_I4, ContextLeave, Beq, noContext,
                            IfInsideContextHandler(Var(block), Step, () => Seq(CurrentInt(CtxHandler), Ldloc, targetHandler, Bne_Un, notSame, ResumeAtTarget(), notSame, PopContext(), Br, loop)),
                            noContext, Step()));
                    }
                }
            }

            // ---- the blocks behind endfilter, endfinally, leave and rethrow (the VM stack is reset on the way)
            if (ehLabels.TryGetValue(Code.Endfilter, out var endFilter))
                using (var scope = temps.Open())
                {
                    var (handler, caught, rejected) = (scope.Allocate(TypeSystem.Int32), scope.Allocate(exceptionType), Label());
                    code.AddRange(Seq(endFilter, CurrentInt(CtxHandler), Stloc, handler, ContextException(Var(context), true), Stloc, caught,
                        LoadPrimitive(1, SlotKind.Int32), SetStackDepth(0), Brfalse, rejected,
                        EnterHandler(HandlerStart, Var(caught), Var(handler), () => SetSlot(CtxHandlerKind, Ldc_I4, KindCatch), false), rejected, Br, filterDoneLabel));
                }
            if (ehLabels.TryGetValue(Code.Endfinally, out var endFinally))
                using (var scope = temps.Open())
                {
                    // after a finally run by a search: on to the catch it was looking for (or the next finally); by a leave: on to the target
                    var (target, catchBlock, catchHandler, walk, finallyHandler, caught) = (scope.Allocate(TypeSystem.Int32), scope.Allocate(TypeSystem.Int32),
                        scope.Allocate(TypeSystem.Int32), scope.Allocate(TypeSystem.Int32), scope.Allocate(TypeSystem.Int32), scope.Allocate(exceptionType));
                    var (walkLoop, notCatchBlock, noFinally, leaving, hasCatch, catchKnown) = (Label(), Label(), Label(), Label(), Label(), Label());
                    code.AddRange(Seq(endFinally, SetStackDepth(0), CurrentInt(CtxType), Ldc_I4, ContextLeave, Beq, leaving,
                        CurrentInt(CtxTargetCatch), Stloc, catchHandler, Ldloc, catchHandler, Ldc_I4_M1, Bne_Un, hasCatch,
                        Ldc_I4_M1, Stloc, catchBlock, Ldc_I4_M1, Stloc, walk, Br, walkLoop,
                        hasCatch, RecordField(Var(catchHandler), HandlerBlock), Stloc, catchBlock,
                        RecordField(() => RecordField(() => CurrentInt(CtxHandler), HandlerBlock), BlockParent), Stloc, walk,
                        walkLoop, Ldloc, walk, Ldloc, catchBlock, Bne_Un, notCatchBlock, Ldloc, catchHandler, Ldc_I4_M1, Bne_Un, catchKnown, Rethrow(Var(exception)),
                        catchKnown, ContextException(Var(context), true), Stloc, caught,
                        EnterHandler(HandlerStart, Var(caught), Var(catchHandler), () => Seq(PopContext(), HandlerContext(Var(caught), null, Var(catchHandler), KindCatch, null)), false),
                        notCatchBlock, RecordField(Var(walk), BlockFinally), Stloc, finallyHandler, Ldloc, finallyHandler, Ldc_I4_M1, Beq, noFinally,
                        EnterHandler(HandlerStart, null, Var(finallyHandler), () => Seq(SetSlot(CtxHandler, Ldloc, finallyHandler), SetSlot(CtxHandlerKind, Ldc_I4, KindFinally)), false),
                        noFinally, RecordField(Var(walk), BlockParent), Stloc, walk, Br, walkLoop,
                        leaving, CurrentInt(CtxTargetOffset), Stloc, target, PopContext(), GoToLeave(Var(target))));
                }
            if (ehLabels.TryGetValue(Code.Leave, out var leave))
                using (var scope = temps.Open())
                {
                    var target = scope.Allocate(TypeSystem.Int32);
                    code.AddRange(Seq(leave, SetStackDepth(0), ReadOperand(0), Stloc, target, GoToLeave(Var(target))));
                }
            if (ehLabels.TryGetValue(Code.Rethrow, out var rethrow))
                using (var scope = temps.Open())
                {
                    var caught = scope.Allocate(exceptionType);
                    code.AddRange(Seq(rethrow, SetStackDepth(0), ContextException(Var(context), true), Stloc, caught, PopContext(), GoToSearch(Var(caught), () => Seq(Ldc_I4_M1), false)));
                }

            // ---- the real catch: a VM rethrow goes out as it is, any other exception starts a search
            if (regions.HasRegions)
            {
                var caught = body.AddLocal(exceptionType);
                var throwOut = Label();
                var catchBlock = Seq(SetStackDepth(0), Stloc, caught, Ldloc, rethrowing, Ldc_I4, 1, Beq, throwOut, GoToSearch(Var(caught), () => Seq(Ldc_I4_M1), true),
                    throwOut, Ldloc, caught, Throw);
                code.AddRange(catchBlock);
                body.ExceptionHandlers.Clear();
                body.ExceptionHandlers.Add(new ExceptionHandler(ExceptionHandlerType.Catch)
                {
                    CatchType = session.Import(exceptionType).ToTypeDefOrRef(),
                    TryStart = loopHead, TryEnd = catchBlock[0], HandlerStart = catchBlock[0], HandlerEnd = readyToReturn,
                });
            }
            return (prologue, code);
        }
    }
}
