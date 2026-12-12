using dnlib.DotNet;
using dnlib.DotNet.Emit;
using System;
using System.Collections.Generic;
using System.Linq;
using static dnlib.DotNet.Emit.OpCodes;
using static FreeDot.Protections.VirtualMachine.Il;

namespace FreeDot.Protections.VirtualMachine
{
    // One handler per supported opcode. Emit runs the instruction on the VM stack (the abstract state says what each entry holds);
    // operands live in the program and are read through ip.
    internal sealed partial class VmMethodConverter
    {
        private HandlerTable BuildHandlerTable()
        {
            var h = new HandlerTable();
            OpIdentity Plain(Instruction i, AbstractStack s) => new OpIdentity(i.OpCode.Code);
            StackSlot[] Top(AbstractStack s, int count) => s.Stack.Take(count).Reverse().ToArray();
            TypeSig OperandType(Instruction i) => ((ITypeDefOrRef)i.Operand).ToTypeSig();
            // the types of the top entries and of the operand type, if any
            OpIdentity Types(Instruction i, AbstractStack s, int count) =>
                new OpIdentity(i.OpCode.Code, Top(s, count).Select(e => TypeId(e.Type)).Concat(i.Operand is ITypeDefOrRef t ? new[] { TypeId(t.ToTypeSig()) } : new int[0]));
            IEnumerable<int> StackSignature(AbstractStack s) => s.Stack.SelectMany(e => new[] { (int)e.Kind, TypeId(e.Type) });
            // the instruction's result into the entry `offset` places from the top
            List<Instruction> Result(Instruction i, AbstractStack s, int offset, IEnumerable<Instruction> value) => StoreEntry(offset, Execute(s, i).Stack.Peek().Type, value);
            List<Instruction> Push(Instruction i, AbstractStack s, IEnumerable<Instruction> value, int operandBytes = 0) => Seq(Result(i, s, 0, value), PopStack(-1), AdvanceIp(operandBytes));
            List<Instruction> Jump(Instruction i, AbstractStack s) => Seq(Ldloc, programBase, ReadOperand(0), Add, Stloc, ip);
            void Set(OpHandler handler, params Code[] codes) => codes.ToList().ForEach(code => h[(int)code] = handler);
            var none = Enumerable.Empty<byte>();

            // ---- constants, stack, locals and arguments
            Set(new OpHandler(Plain, (i, s) => Seq(Nop)), Code.Nop, Code.Volatile, Code.Constrained);   // prefixes stay on the instruction they prefix
            Set(new OpHandler(Plain, (i, s) => Push(i, s, Seq(Ldnull))), Code.Ldnull);
            Set(new OpHandler(Plain, (i, s) => Push(i, s, ReadOperand(0), OperandSize), (i, s) => OperandSize, (i, s) => Encode((int)i.Operand, 4)), Code.Ldc_I4);
            Set(new OpHandler(Plain, (i, s) => Push(i, s, Seq(Ldloc, ip, Ldloc, operandOffset8, Add, Ldind_I8), Int64Size), (i, s) => Int64Size, (i, s) => Encode((long)i.Operand, 8)), Code.Ldc_I8);
            Set(new OpHandler(Plain, (i, s) => Push(i, s, Seq(Ldloc, ip, Ldloc, operandOffset, Add, Ldind_R4, Conv_R8), OperandSize), (i, s) => OperandSize,
                (i, s) => Encode(BitConverter.ToInt32(BitConverter.GetBytes((float)i.Operand), 0), 4)), Code.Ldc_R4);
            Set(new OpHandler(Plain, (i, s) => Push(i, s, Seq(Ldloc, ip, Ldloc, operandOffset8, Add, Ldind_R8), Int64Size), (i, s) => Int64Size,
                (i, s) => Encode(BitConverter.DoubleToInt64Bits((double)i.Operand), 8)), Code.Ldc_R8);
            Set(new OpHandler(Plain, (i, s) => Seq(StoreFunction(0, FunctionAt(1)),
                ValueAddress(0), ValueAddress(1), Ldind_I8, Stind_I8, StoreObject(0, ObjectAt(1)), PopStack(-1))), Code.Dup);
            Set(new OpHandler(Plain, (i, s) => PopStack(1)), Code.Pop);
            Set(new OpHandler(Plain, (i, s) => Seq(Nop)), Code.Ret);   // never emitted: ret's key is the dispatch exit

            StorageSlot ArgumentSlot(Instruction i) => argumentSlots[((Parameter)i.Operand).Index];
            StorageSlot LocalSlot(Instruction i) => localSlots[((Local)i.Operand).Index];
            Set(new OpHandler((i, s) => new OpIdentity(i.OpCode.Code, (int)ArgumentSlot(i).Kind, TypeId(TypeSystemView.ParameterType((Parameter)i.Operand, method))),
                (i, s) =>
                {
                    var slot = ArgumentSlot(i);
                    var type = TypeSystemView.ParameterType((Parameter)i.Operand, method);
                    // a ByRef argument pushes a reference: owner = the boxed pointer, function = the argument's ref thunk (second operand)
                    if (slot.Kind == StorageKind.ArgumentRef)
                        return Seq(StoreObject(0, Seq(Ldloc, objectsStorage, ReadOperand(0), Ldelem_Ref)),
                            StorePrimitive(0, ValueKind.Int32, Seq(Ldc_I4_0)), StoreFunction(0, ReadOperand(OperandSize)), PopStack(-1), AdvanceIp(2 * OperandSize));
                    return Push(i, s, slot.Kind switch
                    {
                        StorageKind.Object => Seq(Ldloc, objectsStorage, ReadOperand(0), Ldelem_Ref),
                        StorageKind.BoxedValueType => LoadBoxed(Seq(Ldloc, objectsStorage), ReadOperand(0), type),
                        _ when slot.Kind <= StorageKind.DoubleLane => LoadFromStorage(type, ReadOperand(0)),
                        _ => throw new VmException($"Unexpected parameterInfo.TypeAttributes: {slot.Kind}")
                    }, OperandSize);
                },
                (i, s) => ArgumentSlot(i).Kind == StorageKind.ArgumentRef ? 2 * OperandSize : OperandSize,
                (i, s) => Encode(ArgumentSlot(i).Index, 4).Concat(ArgumentSlot(i).Kind != StorageKind.ArgumentRef ? none : Encode(Cached(("argref", ArgumentSlot(i).Type.Next.FullName),
                    () => RefThunk(ArgumentSlot(i).Type.Next, p => Seq(Ldarg, p[RefOwner], Unbox_Any, TypeSystem.IntPtr))), 4))), Code.Ldarg);
            Set(new OpHandler((i, s) => new OpIdentity(i.OpCode.Code, (int)LocalSlot(i).Kind, TypeId(LocalSlot(i).Type)),
                (i, s) => Seq(LocalSlot(i).Kind switch
                {
                    StorageKind.BoxedValueType =>
                        StoreBoxed(Seq(Ldloc, stackObjects), At(0), LocalSlot(i).Type, LoadBoxed(Seq(Ldloc, objectsStorage), ReadOperand(0), LocalSlot(i).Type)),
                    StorageKind.Object => StoreObject(0, Seq(Ldloc, objectsStorage, ReadOperand(0), Ldelem_Ref)),
                    var kind when kind <= StorageKind.DoubleLane => Seq(StorePrimitive(0, new[] { ValueKind.Int32, ValueKind.Int32, ValueKind.Int32, ValueKind.Int64, ValueKind.NativeInt, ValueKind.Float, ValueKind.Float }[(int)kind], LoadFromStorage(LocalSlot(i).Type, ReadOperand(0))), StoreObject(0, Seq(Ldnull))),
                    _ => throw new VmException("not supported: reference-storage local loads")
                }, PopStack(-1), AdvanceIp(OperandSize)),
                (i, s) => OperandSize, (i, s) => Encode(LocalSlot(i).Index, 4)), Code.Ldloc);
            // stloc / starg: the top entry into the storage slot
            List<Instruction> Store(StackSlot entry, StorageSlot slot) => Seq(slot.Kind switch
            {
                var kind when kind <= StorageKind.DoubleLane && entry.Kind is not (SlotKind.ValueType or SlotKind.Object) =>
                    Seq(StorageAddress(ReadOperand(0)), entry.Kind == SlotKind.ByRef ? LoadReference(1, entry.Type) : LoadPrimitive(1, entry.Kind),
                        new[] { Stind_I1, Stind_I2, Stind_I4, Stind_I8, Stind_I, Stind_R4, Stind_R8 }[slot.Lane]),
                StorageKind.BoxedValueType when entry.Kind == SlotKind.ValueType =>
                    StoreBoxed(Seq(Ldloc, objectsStorage), ReadOperand(0), entry.Type, LoadBoxed(Seq(Ldloc, stackObjects), At(1), entry.Type)),
                StorageKind.Object when entry.Kind == SlotKind.Object => Seq(Ldloc, objectsStorage, ReadOperand(0), ObjectAt(1), Stelem_Ref),
                _ => throw new VmException($"Unexpected type on the stack: {entry.Kind}, but expected: {slot.Kind}")
            }, AdvanceIp(OperandSize), PopStack(1));
            Set(new OpHandler((i, s) => new OpIdentity(i.OpCode.Code, (int)LocalSlot(i).Kind, (int)Top(s, 1)[0].Kind, TypeId(Top(s, 1)[0].Type)),
                (i, s) => Store(Top(s, 1)[0], LocalSlot(i)), (i, s) => OperandSize, (i, s) => Encode(LocalSlot(i).Index, 4)), Code.Stloc);
            Set(new OpHandler((i, s) => ArgumentSlot(i).Kind == StorageKind.ArgumentRef
                    ? throw new VmException($"Can't virtualize method {method.FullName} because it reassigns the ByRef argument {((Parameter)i.Operand).Name}")
                    : new OpIdentity(i.OpCode.Code, TypeId(ArgumentSlot(i).Type), TypeId(Top(s, 1)[0].Type)),
                (i, s) => Store(Top(s, 1)[0], ArgumentSlot(i)), (i, s) => OperandSize, (i, s) => Encode(ArgumentSlot(i).Index, 4)), Code.Starg);
            // ldloca / ldarga: a reference whose index is the slot and whose thunk is the slot's (second operand)
            OpHandler AddressOf(Func<Instruction, StorageSlot> slotOf, Func<Instruction, OpIdentity> build) => new OpHandler((i, s) => build(i),
                (i, s) => (int)slotOf(i).Kind > 8 ? throw new VmException($"Unexpected variableInfo.TypeAttributes: {slotOf(i).Kind}")
                    : Seq(StorePrimitive(0, ValueKind.Int32, ReadOperand(0)), StoreFunction(0, ReadOperand(OperandSize)),
                        PopStack(-1), AdvanceIp(2 * OperandSize)),
                (i, s) => 2 * OperandSize,
                (i, s) =>
                {
                    var slot = slotOf(i);
                    // a storage slot's reference is the storage memory's address plus the offset (a pointer returned as a ref)
                    return Encode(slot.Index, 4).Concat(Encode(Cached(("slotref", slot.Type.FullName), () => RefThunk(slot.Type, p =>
                        slot.Kind <= StorageKind.DoubleLane ? Seq(Ldarg, p[RefStorage], Ldarg, p[RefIndex], Add)
                        : Seq(Ldarg, slot.Kind is StorageKind.BoxedValueType or StorageKind.Object ? p[RefObjects] : throw new VmException($"Unexpected type attributes {slot.Kind}"),
                            Ldarg, p[RefIndex],
                            slot.Kind == StorageKind.BoxedValueType && IsArrayBoxed(slot.Type) ? Seq(Ldelem_Ref, Castclass, session.Import(new SZArraySig(slot.Type)), Ldc_I4, 0, Ldelema, session.Import(slot.Type))
                            : slot.Kind == StorageKind.BoxedValueType ? Seq(Ldelem_Ref, Unbox, session.Import(slot.Type))
                            : Seq(Ldelema, TypeSystem.Object)))), 4));
                });
            Set(AddressOf(LocalSlot, i => new OpIdentity(i.OpCode.Code, (int)LocalSlot(i).Kind, TypeId(LocalSlot(i).Type))), Code.Ldloca);
            Set(AddressOf(ArgumentSlot, i => ArgumentSlot(i).Kind == StorageKind.ArgumentRef
                ? throw new VmException($"Can't virtualize method {method.FullName} because it takes the address of the ByRef argument {((Parameter)i.Operand).Name}")
                : new OpIdentity(i.OpCode.Code, (int)ArgumentSlot(i).Kind, TypeId(TypeSystemView.ParameterType((Parameter)i.Operand, method)))), Code.Ldarga);

            // ---- strings: key byte, 3 zero bytes, length, UTF-16 + NUL xored with the key, decoded into a pinned buffer
            Set(new OpHandler(Plain, (i, s) =>
            {
                using (var scope = temps.Open())
                {
                    var xor = scope.Allocate(TypeSystem.Byte);
                    var length = scope.Allocate(TypeSystem.Int32);
                    var end = scope.Allocate(new PtrSig(TypeSystem.Byte));
                    var destination = scope.Allocate(new PtrSig(TypeSystem.Byte));
                    var allocated = Label();
                    var loop = Label();
                    var done = Label();
                    var fromChars = Cached("string(char*)", () => new MemberRefUser(session.Module, ".ctor", MethodSig.CreateInstance(TypeSystem.Void, new PtrSig(TypeSystem.Char)), TypeSystem.String.ToTypeDefOrRef()));
                    return Push(i, s, Seq(Ldloc, stringBuffer, Ldnull, Bne_Un, allocated, Ldc_I4, largestString, Newarr, TypeSystem.Byte, Stloc, stringBuffer, allocated,
                        Ldloc, ip, Dup, Ldind_I1, Stloc, xor, Ldc_I4, 4, Add, Stloc, ip, ReadOperand(0), Stloc, length, Ldloc, ip, Ldc_I4, OperandSize, Add, Stloc, ip,
                        Ldloc, ip, Ldloc, length, Add, Stloc, end, Ldloc, stringBuffer, Ldc_I4, 0, Ldelema, TypeSystem.Byte, Stloc, destination,
                        loop, Ldloc, ip, Ldloc, end, Beq, done, Ldloc, destination, Ldloc, ip, Ldind_I1, Ldloc, xor, Xor, Stind_I1,
                        Ldloc, ip, Ldc_I4, 1, Add, Stloc, ip, Ldloc, destination, Ldc_I4, 1, Add, Stloc, destination, Br, loop,
                        done, Ldloc, stringBuffer, Ldc_I4, 0, Ldelema, TypeSystem.Byte, Newobj, fromChars));
                }
            }, (i, s) => 4 + OperandSize + 2 * (((string)i.Operand).Length + 1), (i, s) =>
            {
                var value = (string)i.Operand;
                byte xor = (byte)random.Next();
                // raw UTF-16 code units (an Encoding would replace lone surrogates); the trailing NUL stays zero
                var bytes = new byte[2 * (value.Length + 1)];
                Buffer.BlockCopy(value.ToCharArray(), 0, bytes, 0, value.Length * 2);
                largestString = Math.Max(largestString, bytes.Length);
                return new byte[] { xor, 0, 0, 0 }.Concat(Encode(bytes.Length, 4)).Concat(bytes.Select(b => (byte)(b ^ xor))).ToList();
            }), Code.Ldstr);

            // ---- calls: a thunk per callee (and stack state) called through the function table; arguments come off the VM stack
            List<Instruction> CallSequence(TypeSig[] parameters, TypeSig returnType, StackSlot[] entries, int extra, IEnumerable<Instruction> call, int operandBytes)
            {
                var type = returnType.StripModifiers();
                if (type is ByRefSig) throw new VmException("Can't virtualize the method because a call of a function that returns a reference is found");
                int depth = parameters.Length + extra;
                var invoke = Seq(Enumerable.Range(0, parameters.Length).SelectMany(n => LoadEntry(depth - n, entries[n])), call);
                return Seq(type.IsVoid() ? invoke : StoreEntry(depth, type, invoke), PopStack(depth - (type.IsVoid() ? 0 : 1)), AdvanceIp(operandBytes));
            }
            (TypeSig returnType, TypeSig[] parameters) CallShape(Instruction i, AbstractStack s)
            {
                var callee = (IMethod)i.Operand;
                var declaring = callee.DeclaringType.ToTypeSig();
                if (i.OpCode.Code == Code.Newobj)
                    return (declaring.IsValueTypeLike() ? TypeSystem.Object : declaring, callee.MethodSig.Params.Select(t => t.ResolveInScope(callee)).ToArray());
                var parameters = (callee.MethodSig.HasThis ? new[] { declaring.IsValueTypeLike() ? new ByRefSig(declaring) : declaring } : new TypeSig[0])
                    .Concat(callee.MethodSig.Params).Select(t => t.ResolveInScope(callee)).ToArray();
                if (ConstrainedType(i) != null) parameters[0] = Top(s, parameters.Length)[0].Type;
                return (callee.MethodSig.RetType.ResolveInScope(callee), parameters);
            }
            Set(new OpHandler(
                (i, s) => new OpIdentity(i.OpCode.Code, NameId(((IMethod)i.Operand).FullName))
                    .With(ConstrainedType(i) is ITypeDefOrRef constrained ? new[] { TypeId(constrained.ToTypeSig()) } : new int[0]).With(StackSignature(s)),
                (i, s) =>
                {
                    var (returnType, parameters) = CallShape(i, s);
                    return CallSequence(parameters, returnType, Top(s, parameters.Length), 0, CallThunk(() => ReadOperand(0), session.CallSite(returnType, parameters)), OperandSize);
                },
                (i, s) => OperandSize,
                (i, s) => Encode(Cached((i.OpCode.Code, s, ((IMethod)i.Operand).FullName, ConstrainedType(i)?.FullName), () =>
                {
                    var callee = (IMethod)i.Operand;
                    var constrained = ConstrainedType(i);
                    var (returnType, parameters) = CallShape(i, s);
                    return AddThunk(returnType, parameters, p =>
                    {
                        var loads = p.Select(parameter => Instruction.Create(Ldarg, parameter));
                        if (i.OpCode.Code != Code.Newobj)
                            return Seq(loads, constrained != null ? Seq(Constrained, session.Import(constrained.ToTypeSig())) : null, i.OpCode, session.Import(callee));
                        var construct = Seq(loads, Newobj, session.Import(callee));
                        return callee.DeclaringType.ToTypeSig().IsValueTypeLike() ? BoxValue(callee.DeclaringType.ToTypeSig(), construct) : construct;
                    });
                }), 4)), Code.Call, Code.Callvirt, Code.Newobj);
            Set(new OpHandler((i, s) => new OpIdentity(i.OpCode.Code, NameId(((MethodSig)i.Operand).ToString())).With(StackSignature(s)), (i, s) =>
            {
                var site = (MethodSig)i.Operand;
                var parameters = (site.HasThis ? new[] { TypeSystem.Object } : new TypeSig[0]).Concat(site.Params).ToArray();
                return CallSequence(parameters, site.RetType, Top(s, parameters.Length + 1), 1,
                    Seq(LoadPrimitive(1, SlotKind.NativeInt), Calli, new MethodSig(site.CallingConvention, 0, session.Import(site.RetType), site.Params.Select(session.Import).ToList())), 0);
            }), Code.Calli);

            // ---- objects, fields, arrays, tokens
            Set(new OpHandler((i, s) => Types(i, s, 1), (i, s) => Result(i, s, 1, Seq(LoadEntry(1, Top(s, 1)[0]), Box, session.Import(OperandType(i))))), Code.Box);
            Set(new OpHandler((i, s) => Types(i, s, 1), (i, s) => Result(i, s, 1, Seq(LoadEntry(1, Top(s, 1)[0]), Unbox_Any, (ITypeDefOrRef)i.Operand))), Code.Unbox_Any);
            Set(new OpHandler((i, s) => Types(i, s, 0), (i, s) => Seq(LoadEntry(1, Execute(s, i).Stack.Peek()), Castclass, session.Import(OperandType(i)), Pop)), Code.Castclass);
            Set(new OpHandler((i, s) => Types(i, s, 0), (i, s) => Result(i, s, 1, Seq(ObjectAt(1), Isinst, session.Import(OperandType(i))))), Code.Isinst);
            Set(new OpHandler((i, s) => Types(i, s, 0), (i, s) => Push(i, s, Seq(Sizeof, session.Import(OperandType(i))))), Code.Sizeof);
            Set(new OpHandler((i, s) => new OpIdentity(i.OpCode.Code, TypeId(OperandType(i)), (int)Top(s, 1)[0].Kind),
                (i, s) => Result(i, s, 1, Seq(LoadValue(1, Top(s, 1)[0].Kind), Newarr, session.Import(OperandType(i))))), Code.Newarr);
            Set(new OpHandler((i, s) => Types(i, s, 1), (i, s) => Result(i, s, 1, Seq(ObjectAt(1), Castclass, session.Import(Top(s, 1)[0].Type), Ldlen))), Code.Ldlen);
            Set(new OpHandler((i, s) => new OpIdentity(i.OpCode.Code, i.Operand switch
                {
                    IMethod m when m.IsMethod => NameId(m.FullName),
                    ITypeDefOrRef t => NameId(t.ToTypeSig().FullName),
                    IField f when f.IsField => NameId(f.FullName),
                    _ => throw new VmException($"Unexpected operand type {i.Operand.GetType()} of the instruction {i}")
                }),
                (i, s) => Push(i, s, Seq(Ldtoken, i.Operand switch
                {
                    IMethod m when m.IsMethod => session.Import(m),
                    ITypeDefOrRef t => session.Import(t.ToTypeSig()),
                    IField f when f.IsField => (object)session.Import(f),
                    _ => throw new VmException($"Unexpected operand type {i.Operand.GetType()} of the instruction {i}")
                }))), Code.Ldtoken);
            Set(new OpHandler((i, s) => new OpIdentity(i.OpCode.Code, NameId(((IMethod)i.Operand).FullName)),
                (i, s) => Push(i, s, Seq(Ldftn, session.Import((IMethod)i.Operand)))), Code.Ldftn);
            Set(new OpHandler((i, s) => new OpIdentity(i.OpCode.Code, TypeId(Top(s, 1)[0].Type), NameId(((IMethod)i.Operand).FullName)),
                (i, s) => Result(i, s, 1, Seq(LoadEntry(1, Top(s, 1)[0]), Ldvirtftn, session.Import((IMethod)i.Operand)))), Code.Ldvirtftn);
            // field loads go through a getter thunk; stores are inline
            int Getter(Instruction i, TypeSig[] owner) => Cached(("getter", owner.Select(t => t.FullName).FirstOrDefault(), ((IField)i.Operand).DeclaringType.FullName, ((IField)i.Operand).FullName, IsVolatile(i)),
                () => AddThunk(AbstractStack.FieldTypeInScope((IField)i.Operand), owner, p => Seq(p.Select(parameter => Instruction.Create(Ldarg, parameter)),
                    Access(i, new Instruction(owner.Any() ? Ldfld : Ldsfld, session.Import((IField)i.Operand))))));
            Set(new OpHandler((i, s) => new OpIdentity(i.OpCode.Code, TypeId(Top(s, 1)[0].Type), NameId(((IField)i.Operand).FullName)),
                (i, s) => Seq(Result(i, s, 1, Seq(LoadEntry(1, Top(s, 1)[0]), CallThunk(() => ReadOperand(0),
                    session.CallSite(AbstractStack.FieldTypeInScope((IField)i.Operand), new[] { Top(s, 1)[0].Type })))), AdvanceIp(OperandSize)),
                (i, s) => OperandSize, (i, s) => Encode(Getter(i, new[] { Top(s, 1)[0].Type }), 4)), Code.Ldfld);
            Set(new OpHandler((i, s) => new OpIdentity(i.OpCode.Code, NameId(((IField)i.Operand).FullName)),
                (i, s) => Push(i, s, CallThunk(() => ReadOperand(0), session.CallSite(AbstractStack.FieldTypeInScope((IField)i.Operand), new TypeSig[0])), OperandSize),
                (i, s) => OperandSize, (i, s) => Encode(Getter(i, new TypeSig[0]), 4)), Code.Ldsfld);
            Set(new OpHandler((i, s) => new OpIdentity(i.OpCode.Code, TypeId(Top(s, 2)[0].Type), TypeId(Top(s, 2)[1].Type), NameId(((IField)i.Operand).FullName)),
                (i, s) => Seq(LoadEntry(2, Top(s, 2)[0]), LoadEntry(1, Top(s, 2)[1]), Access(i, new Instruction(Stfld, session.Import((IField)i.Operand))), PopStack(2))), Code.Stfld);
            Set(new OpHandler((i, s) => new OpIdentity(i.OpCode.Code, TypeId(Top(s, 1)[0].Type), NameId(((IField)i.Operand).FullName)),
                (i, s) => Seq(LoadEntry(1, Top(s, 1)[0]), Access(i, new Instruction(Stsfld, session.Import((IField)i.Operand))), PopStack(1))), Code.Stsfld);
            Set(new OpHandler((i, s) => new OpIdentity(i.OpCode.Code, TypeId(Top(s, 2)[0].Type), (int)Top(s, 2)[1].Kind),
                (i, s) => Seq(Result(i, s, 2, Seq(LoadEntry(2, Top(s, 2)[0]), Castclass, session.Import(Top(s, 2)[0].Type), LoadValue(1, Top(s, 2)[1].Kind), i.OpCode)), PopStack(1))),
                Code.Ldelem_I1, Code.Ldelem_U1, Code.Ldelem_I2, Code.Ldelem_U2, Code.Ldelem_I4, Code.Ldelem_U4, Code.Ldelem_I8, Code.Ldelem_I, Code.Ldelem_R4, Code.Ldelem_R8);
            Set(new OpHandler((i, s) => Types(i, s, 2), (i, s) => Seq(Result(i, s, 2, Seq(LoadEntry(2, Top(s, 2)[0]), LoadEntry(1, Top(s, 2)[1]), Ldelem_Ref)), PopStack(1))), Code.Ldelem_Ref);
            Set(new OpHandler((i, s) => new OpIdentity(i.OpCode.Code, (int)Top(s, 2)[1].Kind, TypeId(Top(s, 2)[0].Type), TypeId(OperandType(i))),
                (i, s) => Seq(Result(i, s, 2, Seq(LoadValue(2, Top(s, 2)[0].Kind), LoadEntry(1, Top(s, 2)[1]), Ldelem, session.Import(OperandType(i)))), PopStack(1))), Code.Ldelem);
            Set(new OpHandler((i, s) => Types(i, s, 3), (i, s) => Seq(Top(s, 3).SelectMany((e, n) => LoadEntry(3 - n, e)), new Instruction(i.OpCode, i.Operand), PopStack(3))),
                Code.Stelem_I, Code.Stelem_I1, Code.Stelem_I2, Code.Stelem_I4, Code.Stelem_I8, Code.Stelem_R4, Code.Stelem_R8, Code.Stelem_Ref, Code.Stelem);

            // ---- references: (owner, index, thunk) entries; ldflda through a reference captures that reference in a closure
            List<Instruction> FieldReference(StackSlot owner) => Seq(owner?.Kind switch
            {
                SlotKind.NativeInt => StoreObject(1, Seq(LoadPrimitive(1, SlotKind.NativeInt), Box, TypeSystem.IntPtr)),
                SlotKind.Object => StoreObject(1, ObjectAt(1)),
                SlotKind.ByRef => StoreObject(1, Seq(ObjectAt(1), LoadPrimitive(1, SlotKind.Int32), Ldloc, objectsStorage, FunctionAt(1), Newobj, Closure().constructor)),
                _ => null
            }, StoreFunction(owner != null ? 1 : 0, ReadOperand(0)), AdvanceIp(OperandSize), owner == null ? PopStack(-1) : null);
            int FieldRefThunk(IField field, StackSlot owner) => Cached(("fieldref", field.DeclaringType.FullName, field.FullName, owner?.Type.FullName), () =>
                RefThunk(AbstractStack.FieldTypeInScope(field), p =>
                {
                    if (owner == null) return Seq(Ldsflda, session.Import(field));
                    if (owner.Kind == SlotKind.ByRef && GenericContext)
                        throw new VmException($"Can't virtualize method {method.FullName} because it takes a field address through a reference in a generic context");
                    var (closure, _, fields) = owner.Kind == SlotKind.ByRef ? Closure() : default;
                    var captured = owner.Kind == SlotKind.ByRef ? p[RefOwner].Method.Body.AddLocal(closure.ToTypeSig()) : null;
                    return Seq(Ldarg, p[RefOwner], owner.Kind switch
                    {
                        SlotKind.NativeInt => Seq(Unbox_Any, TypeSystem.IntPtr),
                        SlotKind.Object => Seq(field.DeclaringType is not TypeSpec && field.DeclaringType.IsValueType ? Unbox : Castclass, session.Import(field.DeclaringType.ToTypeSig())),
                        // the captured reference's own thunk gives the address of the owner
                        SlotKind.ByRef => Seq(Castclass, closure, Stloc, captured, new[] { 0, 1, 2 }.SelectMany(n => Seq(Ldloc, captured, Ldfld, fields[n])),
                            Ldarg, p[RefStorage], CallThunk(() => Seq(Ldloc, captured, Ldfld, fields[3]), session.CallSite(owner.Type, RefParameterTypes()))),
                        _ => throw new VmException($"Can't generate a field reference getter because of unexpected stack entry type {owner.Kind}")
                    }, Ldflda, session.Import(field));
                }));
            Set(new OpHandler((i, s) => Types(i, s, 1), (i, s) => FieldReference(Top(s, 1)[0]), (i, s) => OperandSize,
                (i, s) => Encode(FieldRefThunk((IField)i.Operand, Top(s, 1)[0]), 4)), Code.Ldflda);
            Set(new OpHandler((i, s) => new OpIdentity(i.OpCode.Code, NameId(((IField)i.Operand).FullName)), (i, s) => FieldReference(null), (i, s) => OperandSize,
                (i, s) => Encode(FieldRefThunk((IField)i.Operand, null), 4)), Code.Ldsflda);
            Set(new OpHandler((i, s) => new OpIdentity(i.OpCode.Code, (int)Top(s, 2)[1].Kind),
                (i, s) => Seq(StoreObject(2, ObjectAt(2)), StorePrimitive(2, ValueKind.Int32, LoadValue(1, Top(s, 2)[1].Kind)),
                    StoreFunction(2, ReadOperand(0)), AdvanceIp(OperandSize), PopStack(1)),
                (i, s) => OperandSize,
                (i, s) => Encode(Cached(("elementref", Top(s, 2)[0].Type.FullName, OperandType(i).FullName), () => RefThunk(OperandType(i), p =>
                    Seq(Ldarg, p[RefOwner], Castclass, session.Import(Top(s, 2)[0].Type), Ldarg, p[RefIndex], Ldelema, session.Import(OperandType(i))))), 4)), Code.Ldelema);
            Set(new OpHandler((i, s) => Types(i, s, 1), (i, s) => Result(i, s, 1, Seq(LoadEntry(1, Top(s, 1)[0]), Access(i, Instruction.Create(i.OpCode))))),
                Code.Ldind_I1, Code.Ldind_U1, Code.Ldind_I2, Code.Ldind_U2, Code.Ldind_I4, Code.Ldind_U4, Code.Ldind_I8, Code.Ldind_I, Code.Ldind_R4, Code.Ldind_R8, Code.Ldind_Ref);
            Set(new OpHandler((i, s) => Types(i, s, 2), (i, s) => Seq(LoadEntry(2, Top(s, 2)[0]), LoadEntry(1, Top(s, 2)[1]), Access(i, Instruction.Create(i.OpCode)), PopStack(2))),
                Code.Stind_Ref, Code.Stind_I1, Code.Stind_I2, Code.Stind_I4, Code.Stind_I8, Code.Stind_R4, Code.Stind_R8, Code.Stind_I);
            Set(new OpHandler((i, s) => Types(i, s, 1),
                (i, s) => Result(i, s, 1, Seq(LoadEntry(1, Top(s, 1)[0]), Access(i, new Instruction(Ldobj, session.Import(OperandType(i)).ToTypeDefOrRef()))))), Code.Ldobj);
            Set(new OpHandler((i, s) => Types(i, s, 2), (i, s) => Seq(LoadEntry(2, Top(s, 2)[0]), LoadEntry(1, Top(s, 2)[1]),
                Access(i, new Instruction(Stobj, session.Import(OperandType(i)).ToTypeDefOrRef())), PopStack(2))), Code.Stobj);
            Set(new OpHandler((i, s) => Types(i, s, 1), (i, s) => Seq(LoadEntry(1, Top(s, 1)[0]), Initobj, session.Import(OperandType(i)), PopStack(1))), Code.Initobj);

            // ---- arithmetic
            Set(new OpHandler((i, s) => new OpIdentity(i.OpCode.Code, (int)Top(s, 2)[0].Kind, (int)Top(s, 2)[1].Kind),
                (i, s) => Seq(Result(i, s, 2, Seq(LoadValue(2, Top(s, 2)[0].Kind), LoadValue(1, Top(s, 2)[1].Kind), i.OpCode)), PopStack(1))),
                Code.Add, Code.Sub, Code.Mul, Code.Div, Code.Div_Un, Code.Rem, Code.Rem_Un, Code.And, Code.Or, Code.Xor, Code.Shl, Code.Shr, Code.Shr_Un,
                Code.Add_Ovf, Code.Add_Ovf_Un, Code.Mul_Ovf, Code.Mul_Ovf_Un, Code.Sub_Ovf, Code.Sub_Ovf_Un);
            Set(new OpHandler((i, s) => new OpIdentity(i.OpCode.Code, (int)Top(s, 1)[0].Kind), (i, s) => Result(i, s, 1, Seq(LoadValue(1, Top(s, 1)[0].Kind), i.OpCode))),
                Code.Neg, Code.Not);
            Set(new OpHandler(Plain, (i, s) => Result(i, s, 1, Seq(LoadValue(1, Top(s, 1)[0].Kind), Ckfinite))), Code.Ckfinite);
            Set(new OpHandler((i, s) => Types(i, s, 1), (i, s) => Result(i, s, 1, Seq(LoadEntry(1, Top(s, 1)[0]), i.OpCode))),
                Code.Conv_I1, Code.Conv_I2, Code.Conv_I4, Code.Conv_I8, Code.Conv_R4, Code.Conv_R8, Code.Conv_U4, Code.Conv_U8, Code.Conv_R_Un, Code.Conv_Ovf_I1_Un,
                Code.Conv_Ovf_I2_Un, Code.Conv_Ovf_I4_Un, Code.Conv_Ovf_I8_Un, Code.Conv_Ovf_U1_Un, Code.Conv_Ovf_U2_Un, Code.Conv_Ovf_U4_Un, Code.Conv_Ovf_U8_Un,
                Code.Conv_Ovf_I_Un, Code.Conv_Ovf_U_Un, Code.Conv_Ovf_I1, Code.Conv_Ovf_U1, Code.Conv_Ovf_I2, Code.Conv_Ovf_U2, Code.Conv_Ovf_I4, Code.Conv_Ovf_U4,
                Code.Conv_Ovf_I8, Code.Conv_Ovf_U8, Code.Conv_U2, Code.Conv_U1, Code.Conv_I, Code.Conv_Ovf_I, Code.Conv_Ovf_U, Code.Conv_U);
            Set(new OpHandler((i, s) => Types(i, s, 2), (i, s) => Seq(Result(i, s, 2, Seq(LoadEntry(2, Top(s, 2)[0]), LoadEntry(1, Top(s, 2)[1]), i.OpCode)), PopStack(1))),
                Code.Ceq, Code.Cgt, Code.Cgt_Un, Code.Clt, Code.Clt_Un);

            // ---- branches: the target is (condition ? first : second) operand, both program indices
            IEnumerable<byte> Targets(Instruction i, AbstractStack s) =>
                Encode(ProgramIndex((Instruction)i.Operand, Execute(s, i)), 4).Concat(Encode(ProgramIndex(i.Next(), Execute(s, i)), 4)).ToList();
            OpHandler Branch(int arity, Func<StackSlot[], IEnumerable<Instruction>> condition) => new OpHandler(
                (i, s) => new OpIdentity(i.OpCode.Code, Top(s, arity).Select(e => (int)e.Kind)).With(Top(s, arity).Where(e => e.Kind == SlotKind.ByRef).Select(e => TypeId(e.Type))),
                (i, s) => Seq(Top(s, arity).SelectMany((e, n) => e.Kind == SlotKind.ByRef ? LoadEntry(arity - n, e) : LoadValue(arity - n, e.Kind)), condition(Top(s, arity)),
                    ReadOperand(0), ReadOperand(OperandSize), Sub, Mul, ReadOperand(OperandSize), Add, Ldloc, programBase, Add, Stloc, ip, PopStack(arity)),
                (i, s) => 2 * OperandSize, Targets);
            List<Instruction> Negation() => Seq(Ldc_I4, -1, Add, Ldc_I4, -1, Mul);
            List<Instruction> Zero(SlotKind kind) => kind switch
            {
                SlotKind.Int32 => Seq(Ldc_I4, 0),
                SlotKind.Int64 => Seq(Ldc_I8, 0L),
                SlotKind.NativeInt => Seq(Ldc_I4, 0, Conv_I),
                SlotKind.Float => Seq(Ldc_R8, 0.0),
                SlotKind.Object or SlotKind.ByRef => Seq(Ldnull),
                _ => throw new VmException($"Unexpected stack entry type {kind}")
            };
            Set(Branch(1, e => Seq(Zero(e[0].Kind), Ceq)), Code.Brfalse);
            Set(Branch(1, e => Seq(Zero(e[0].Kind), Ceq, Negation())), Code.Brtrue);
            foreach (var (code, compare, negate) in new[] { (Code.Beq, Ceq, false), (Code.Bge, Clt, true), (Code.Bgt, Cgt, false), (Code.Ble, Cgt, true), (Code.Blt, Clt, false),
                         (Code.Bne_Un, Ceq, true), (Code.Bge_Un, Clt_Un, true), (Code.Bgt_Un, Cgt_Un, false), (Code.Ble_Un, Cgt_Un, true), (Code.Blt_Un, Clt_Un, false) })
                Set(Branch(2, e => Seq(compare, negate ? Negation() : null)), code);
            Set(new OpHandler(Plain, Jump, (i, s) => OperandSize, (i, s) => Encode(ProgramIndex((Instruction)i.Operand, Execute(s, i)), 4)), Code.Br);
            h[JumpToTarget] = new OpHandler(Plain, Jump, (i, s) => OperandSize,
                (target, s) => Encode(programIndexAt.Keys.Any(k => k.Item1 == target) ? ProgramIndex(target, s) : -1, 4));
            // switch: count, targets, fall-through; an index outside the table takes the fall-through
            Set(new OpHandler((i, s) => new OpIdentity(i.OpCode.Code, (int)Top(s, 1)[0].Kind), (i, s) =>
                {
                    var kind = Top(s, 1)[0].Kind;
                    return Seq(Ldloc, programBase, Ldloc, ip, LoadPrimitive(1, kind), LoadPrimitive(1, kind), ReadOperand(0), Sub, LoadPrimitive(1, kind), ReadOperand(0), Ldc_I4, 1, Sub,
                        Cgt_Un, Mul, Sub, Ldc_I4, 1, Add, Ldc_I4, OperandSize, Mul, Add, Ldloc, operandOffset, Add, Ldind_I4, Add, Stloc, ip, PopStack(1));
                },
                (i, s) => OperandSize + OperandSize * (((IList<Instruction>)i.Operand).Count + 1),
                (i, s) => Encode(((IList<Instruction>)i.Operand).Count, 4).Concat(((IList<Instruction>)i.Operand).Append(i.Next()).SelectMany(t => Encode(ProgramIndex(t, Execute(s, i)), 4))).ToList()),
                Code.Switch);

            // ---- exceptions: throw is inline, the others jump to blocks the exception runtime fills in
            Set(new OpHandler(Plain, (i, s) => Seq(ObjectAt(1), Castclass, session.Import(TypeSystem.Import(typeof(Exception))), Throw)), Code.Throw);
            OpHandler ToExceptionRuntime(Code code, Func<Instruction, AbstractStack, int> length = null, Func<Instruction, AbstractStack, IEnumerable<byte>> write = null) =>
                new OpHandler(Plain, (i, s) => Seq(Br, ehLabels.TryGetValue(code, out var label) ? label : ehLabels[code] = Label()), length, write);
            Set(ToExceptionRuntime(Code.Endfilter), Code.Endfilter);
            Set(ToExceptionRuntime(Code.Endfinally), Code.Endfinally);
            Set(ToExceptionRuntime(Code.Rethrow), Code.Rethrow);
            Set(ToExceptionRuntime(Code.Leave, (i, s) => OperandSize, (i, s) => Encode(ProgramIndex((Instruction)i.Operand, Execute(s, i)), 4)), Code.Leave);

            // a volatile access is a different handler from a plain one
            foreach (var code in new[] { Code.Ldfld, Code.Stfld, Code.Ldsfld, Code.Stsfld, Code.Ldobj, Code.Stobj, Code.Ldind_I1, Code.Ldind_U1, Code.Ldind_I2, Code.Ldind_U2,
                         Code.Ldind_I4, Code.Ldind_U4, Code.Ldind_I8, Code.Ldind_I, Code.Ldind_R4, Code.Ldind_R8, Code.Ldind_Ref, Code.Stind_Ref, Code.Stind_I1, Code.Stind_I2,
                         Code.Stind_I4, Code.Stind_I8, Code.Stind_R4, Code.Stind_R8, Code.Stind_I })
            {
                var inner = h[(int)code];
                h[(int)code] = new OpHandler((i, s) => inner.Build(i, s).With(IsVolatile(i) ? new[] { -1 } : new int[0]), inner.Emit, inner.Length, inner.Write);
            }
            return h;
        }

        // The closure for ldflda through a reference: owner, index, object storage, ref thunk index (the storage memory is the thunk's own)
        private (TypeDef type, MethodDef constructor, FieldDef[] fields) Closure() => Cached("closure", () =>
        {
            var type = new TypeDefUser(null, Generator.RandomName(), TypeSystem.Object.ToTypeDefOrRef()) { Attributes = TypeAttributes.AutoClass };
            session.Module.Types.Add(type);
            var fields = new[] { TypeSystem.Object, TypeSystem.IntPtr, new SZArraySig(TypeSystem.Object), TypeSystem.Int32 }
                .Select(t => new FieldDefUser(Generator.RandomName(), new FieldSig(t), FieldAttributes.Public)).ToArray<FieldDef>();
            var constructor = session.CreateMethod(type, MethodAttributes.Public | MethodAttributes.HideBySig | MethodAttributes.SpecialName | MethodAttributes.RTSpecialName,
                TypeSystem.Void, ".ctor");
            var instructions = constructor.Body.Instructions;
            foreach (var field in fields)
            {
                type.Fields.Add(field);
                foreach (var instruction in Seq(Ldarg_0, Ldarg, constructor.AddParameter(field.FieldType), Stfld, field)) instructions.Add(instruction);
            }
            instructions.Add(Instruction.Create(Ret));
            return ((TypeDef)type, constructor, fields);
        });
    }
}
