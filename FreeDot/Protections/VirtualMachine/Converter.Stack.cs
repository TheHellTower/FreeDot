using dnlib.DotNet;
using dnlib.DotNet.Emit;
using System;
using System.Collections.Generic;
using System.Linq;
using static dnlib.DotNet.Emit.OpCodes;
using static FreeDot.Protections.VirtualMachine.Il;

namespace FreeDot.Protections.VirtualMachine
{
    // The VM stack, storage, operands and thunks as IL. A stack entry is an object slot (object[] under the index stackPointer)
    // and stackalloc'd memory under the pointer stackTop: a 64-bit value and a function index, laid out at random per method
    // (entry size, field positions, growth direction, pointer bias). "offset" counts entries from the top (1 = top, 0 = the
    // free entry above it).
    internal sealed partial class VmMethodConverter
    {
        // operands are written big-endian then little-endian, the prologue picks the copy that matches the machine
        private const int OperandSize = 8, Int64Size = 16;

        private readonly Dictionary<object, object> cache = new Dictionary<object, object>();
        private readonly Dictionary<string, int> nameIds = new Dictionary<string, int>();

        private T Cached<T>(object key, Func<T> create) => cache.TryGetValue(key, out var value) ? (T)value : (T)(cache[key] = create());

        private AbstractStack Execute(AbstractStack state, Instruction instruction) => state.Execute(TypeSystem, method, instruction);

        private int NameId(string name) => nameIds.TryGetValue(name, out int id) ? id : nameIds[name] = nameIds.Count;

        // An identity key only: within one method a generic parameter's name is as good as any other type's
        private int TypeId(TypeSig type) => NameId(CecilTypes.Unowned(type).FullName);

        private static IEnumerable<byte> Encode(long value, int size)
        {
            var bytes = Enumerable.Range(0, size).Select(i => (byte)(value >> 8 * (size - 1 - i))).ToList();
            return bytes.Concat(Enumerable.Reverse(bytes));
        }

        private int ProgramIndex(Instruction target, AbstractStack state) => programIndexAt[(target, state)];

        // Every access is written its own way, at no run-time cost (measured): a constant added to a pointer is split at random
        // in two (ptr + 7 - 12; the JIT folds them back into one, a decompiler prints both; not done on int indices and operand
        // offsets, where it is not folded), an int is loaded as int or uint, and independent updates come in a random order.
        private List<Instruction> Plus(int value, bool split = true)
        {
            int part = !split || random.Next(3) == 0 ? 0 : random.Next(-48, 49);
            return Seq(new[] { part, value - part }.Where(n => n != 0).SelectMany(n => Seq(Ldc_I4, Math.Abs(n), n > 0 ? Add : Sub)));
        }

        private OpCode LoadInt32() => random.Next(2) == 0 ? Ldind_I4 : Ldind_U4;

        private List<Instruction> At(int offset) => Seq(Ldloc, stackPointer, Plus(-offset, false));

        private List<Instruction> ObjectAt(int offset) => Seq(Ldloc, stackObjects, At(offset), Ldelem_Ref);

        // the address of a field of an entry: stackTop is the free entry's address plus the bias
        private List<Instruction> EntryField(int offset, int field) =>
            Seq(Ldloc, stackTop, Plus((stackGrowsDown ? offset : -offset) * entrySize - stackBias + field));

        private List<Instruction> FunctionAt(int offset) => Seq(EntryField(offset, functionField), LoadInt32());

        private List<Instruction> ValueAddress(int offset) => EntryField(offset, valueField);

        private List<Instruction> LoadPrimitive(int offset, SlotKind kind) => Seq(ValueAddress(offset), new[] { LoadInt32(), Ldind_I8, Ldind_I, Ldind_R8 }[(int)kind]);

        private List<Instruction> LoadValue(int offset, SlotKind kind) => kind == SlotKind.Object ? ObjectAt(offset) : LoadPrimitive(offset, kind);

        private List<Instruction> StoreObject(int offset, IEnumerable<Instruction> value) => Seq(Ldloc, stackObjects, At(offset), value, Stelem_Ref);

        private List<Instruction> StoreFunction(int offset, IEnumerable<Instruction> value) => Seq(EntryField(offset, functionField), value, Stind_I4);

        private List<Instruction> StorePrimitive(int offset, ValueKind kind, IEnumerable<Instruction> value) =>
            Seq(ValueAddress(offset), value, new[] { Stind_I4, Stind_I8, Stind_I, Stind_R8 }[(int)kind]);

        private List<Instruction> PopStack(int count)
        {
            if (count == 0) return Seq();
            var updates = new[] { Seq(Ldloc, stackPointer, Plus(-count, false), Stloc, stackPointer),
                Seq(Ldloc, stackTop, Plus((stackGrowsDown ? count : -count) * entrySize), Stloc, stackTop) };
            return random.Next(2) == 0 ? Seq(updates[0], updates[1]) : Seq(updates[1], updates[0]);
        }

        // a stack of `depth` entries (0 or the caught exception's 1), from the stack's start
        private List<Instruction> SetStackDepth(int depth) => Seq(Ldc_I4, depth, Stloc, stackPointer,
            Ldloc, stackBase, Plus((stackGrowsDown ? -depth : depth) * entrySize), Stloc, stackTop);

        private List<Instruction> AdvanceIp(int bytes) => bytes == 0 ? Seq() : Seq(Ldloc, ip, Plus(bytes), Stloc, ip);

        private List<Instruction> ReadOperand(int offset) => random.Next(2) == 0 ? Seq(Ldloc, ip, Plus(offset, false), Ldloc, operandOffset, Add, LoadInt32())
            : Seq(Ldloc, ip, Ldloc, operandOffset, Add, Plus(offset, false), LoadInt32());

        private List<Instruction> LoadEntry(int offset, StackSlot entry) => entry.Kind switch
        {
            SlotKind.Object => Seq(ObjectAt(offset), CecilTypeComparer.NameOnly.Equals(entry.Type, TypeSystem.Object) ? null : Seq(Castclass, session.Import(entry.Type))),
            SlotKind.ValueType => LoadBoxed(Seq(Ldloc, stackObjects), At(offset), entry.Type),
            SlotKind.ByRef => LoadReference(offset, entry.Type),
            _ => LoadPrimitive(offset, entry.Kind)
        };

        // a value of the type into the entry
        private List<Instruction> StoreEntry(int offset, TypeSig type, IEnumerable<Instruction> value) => KindOf(type) switch
        {
            ValueKind.Object => StoreObject(offset, value),
            ValueKind.ValueType => StoreBoxed(Seq(Ldloc, stackObjects), At(offset), type, value),
            var kind => StorePrimitive(offset, kind, value)
        };

        private static ValueKind KindOf(TypeSig type) => type.ElementType switch
        {
            ElementType.Boolean or ElementType.Char or ElementType.I1 or ElementType.U1 or ElementType.I2 or ElementType.U2 or ElementType.I4 or ElementType.U4 => ValueKind.Int32,
            ElementType.I8 or ElementType.U8 => ValueKind.Int64,
            ElementType.R4 or ElementType.R8 => ValueKind.Float,
            ElementType.String or ElementType.Class or ElementType.Array or ElementType.SZArray => ValueKind.Object,
            ElementType.Ptr or ElementType.I or ElementType.U or ElementType.FnPtr => ValueKind.NativeInt,
            ElementType.GenericInst => type.GetCecilElementType().ElementType == ElementType.ValueType ? ValueKind.ValueType : ValueKind.Object,
            ElementType.ValueType or ElementType.Object => type.IsEnumLike() ? KindOf(type.ResolveOrThrow().Fields[0].FieldType)
                : type.IsValueTypeLike() ? ValueKind.ValueType : ValueKind.Object,
            ElementType.CModReqd or ElementType.CModOpt or ElementType.Sentinel or ElementType.Pinned => KindOf(type.GetCecilElementType()),
            ElementType.Var or ElementType.MVar => ValueKind.ValueType,
            _ => throw new VmException($"Unexpected element type {type.ElementType} of type {type}")
        };

        // ------------------------------------------------------------ storage -------------------------------------------------

        private static int LaneOf(ElementType type) => type switch
        {
            ElementType.Boolean or ElementType.I1 or ElementType.U1 => SByteLane,
            ElementType.Char or ElementType.I2 or ElementType.U2 => Int16Lane,
            ElementType.I4 or ElementType.U4 => Int32Lane,
            ElementType.I8 or ElementType.U8 => Int64Lane,
            ElementType.R4 => SingleLane,
            ElementType.R8 => DoubleLane,
            ElementType.Ptr or ElementType.I or ElementType.U or ElementType.FnPtr => NativeIntLane,
            _ => -1
        };

        // primitive arguments and locals live in the stackalloc'd block too: storage (biased) plus the slot's offset
        private List<Instruction> StorageAddress(IEnumerable<Instruction> offset) => Seq(Ldloc, storage, offset, Add);

        private List<Instruction> LoadFromStorage(TypeSig type, IEnumerable<Instruction> offset)
        {
            var elementType = type.GetUnderlyingElementType();
            var load = elementType switch
            {
                ElementType.Boolean or ElementType.U1 => Ldind_U1, ElementType.I1 => Ldind_I1, ElementType.Char or ElementType.U2 => Ldind_U2, ElementType.I2 => Ldind_I2,
                ElementType.I4 or ElementType.U4 => LoadInt32(), ElementType.I8 or ElementType.U8 => Ldind_I8, ElementType.R4 => Ldind_R4, ElementType.R8 => Ldind_R8,
                ElementType.Ptr or ElementType.I or ElementType.U or ElementType.FnPtr => Ldind_I,
                _ => throw new VmException($"Unexpected element type {elementType}")
            };
            return Seq(StorageAddress(offset), load);
        }

        // Nullable<T> (boxing loses the wrapper) and generic parameters (unbox needs a value type) are kept in a one-element array
        private static bool IsArrayBoxed(TypeSig type) =>
            type is GenericInstSig generic && generic.GenericType.TypeName == "Nullable`1" && generic.GenericArguments.Count == 1 || type.StripModifiersAndPinned() is GenericSig;

        private List<Instruction> BoxValue(TypeSig type, IEnumerable<Instruction> value) =>
            type.IsByRefLike() ? throw new VmException($"Cannot virtualize method {method.FullName} because it uses the type {type}, which is a ref struct")
            : IsArrayBoxed(type) ? Seq(Ldc_I4, 1, Newarr, session.Import(type), Dup, Ldc_I4, 0, value, Stelem, session.Import(type))
            : Seq(value, Box, session.Import(type));

        private List<Instruction> StoreBoxed(IEnumerable<Instruction> array, IEnumerable<Instruction> index, TypeSig type, IEnumerable<Instruction> value) =>
            Seq(array, index, BoxValue(type, value), Stelem_Ref);

        private List<Instruction> LoadBoxed(IEnumerable<Instruction> array, IEnumerable<Instruction> index, TypeSig type) =>
            IsArrayBoxed(type) ? Seq(array, index, Ldelem_Ref, Castclass, session.Import(new SZArraySig(type)), Ldc_I4, 0, Ldelem, session.Import(type))
            : type.IsByRefLike() ? throw new VmException($"Cannot virtualize method {method.FullName} because it uses the type {type}, which is a ref struct")
            : Seq(array, index, Ldelem_Ref, Unbox_Any, session.Import(type));

        // ------------------------------------------------------------ thunks --------------------------------------------------

        // A static thunk in the method's type; in a generic method it takes the method's generic parameters (same numbers, so
        // the IL copied into it keeps meaning the same types). A null parameter type leaves a hole in makeBody's parameters.
        private int AddThunk(TypeSig returnType, IEnumerable<TypeSig> parameterTypes, Func<Parameter[], IEnumerable<Instruction>> makeBody)
        {
            var thunk = session.CreateMethod(method.DeclaringType, MethodAttributes.Private | MethodAttributes.Static, session.Import(returnType.StripModifiers()));
            if (method.HasGenericParameters)
            {
                thunk.MethodSig.Generic = true;
                thunk.MethodSig.GenParamCount = (uint)method.GenericParameters.Count;
                foreach (var parameter in method.GenericParameters)
                {
                    var copy = new GenericParamUser(parameter.Number, parameter.Flags, parameter.Name);
                    foreach (var constraint in parameter.GenericParamConstraints) copy.GenericParamConstraints.Add(new GenericParamConstraintUser(constraint.Constraint));
                    thunk.GenericParameters.Add(copy);
                }
            }
            var parameters = parameterTypes.Select(type => type == null ? null : thunk.AddParameter(session.Import(type))).ToArray();
            Seq(makeBody(parameters), Ret).ForEach(thunk.Body.Instructions.Add);
            thunks.Add(thunk);
            return thunks.Count - 1;
        }

        // A reference is (owner object, index, ref thunk); the thunk gets the owner, the index, the object storage and the storage memory
        private const int RefOwner = 0, RefIndex = 1, RefObjects = 2, RefStorage = 3;

        private TypeSig[] RefParameterTypes() => new[] { TypeSystem.Object, TypeSystem.IntPtr, new SZArraySig(TypeSystem.Object), TypeSystem.IntPtr };

        private int RefThunk(TypeSig type, Func<Parameter[], IEnumerable<Instruction>> makeBody) => AddThunk(new ByRefSig(type), RefParameterTypes(), makeBody);

        private List<Instruction> LoadReference(int offset, TypeSig referenceType) => Seq(ObjectAt(offset), ValueAddress(offset), LoadInt32(), Ldloc, objectsStorage,
            Ldloc, storage, CallThunk(() => FunctionAt(offset), session.CallSite(referenceType, RefParameterTypes())));

        // calli through the thunk table (the static one is created on first use)
        private List<Instruction> CallThunk(Func<IEnumerable<Instruction>> loadIndex, MethodSig callSite) => Seq(GenericContext ? Seq(Ldloc, thunkLocal)
            : Seq(Ldsfld, thunkField ??= session.CreateField(method.DeclaringType, FieldAttributes.Private | FieldAttributes.Static, new SZArraySig(TypeSystem.IntPtr))),
            loadIndex, Ldelem_I, Calli, callSite);

        // ------------------------------------------------------------ prefixes ------------------------------------------------

        private static bool IsVolatile(Instruction instruction) => instruction.Previous()?.OpCode.Code == Code.Volatile;

        // The memory access itself, behind volatile. when the original had it
        private static List<Instruction> Access(Instruction original, Instruction access) => Seq(IsVolatile(original) ? Instruction.Create(Volatile) : null, access);

        private static ITypeDefOrRef ConstrainedType(Instruction instruction) =>
            instruction.OpCode.Code is Code.Call or Code.Callvirt && instruction.Previous()?.OpCode.Code == Code.Constrained ? (ITypeDefOrRef)instruction.Previous().Operand : null;
    }
}
