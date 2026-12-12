using dnlib.DotNet;
using dnlib.DotNet.Emit;
using System;
using System.Collections.Generic;
using System.Linq;

namespace FreeDot.Protections.VirtualMachine
{
    internal enum SlotKind { Int32, Int64, NativeInt, Float, ValueType, Object, ByRef }

    // One evaluation stack entry: its CLI kind and its type, normalised so that equal stack shapes compare equal
    internal class StackSlot
    {
        public StackSlot(TypeSystemView ts, TypeSig type)
        {
            Kind = type.ElementType switch
            {
                ElementType.Boolean or ElementType.Char or ElementType.I1 or ElementType.U1 or ElementType.I2 or ElementType.U2
                    or ElementType.I4 or ElementType.U4 => SlotKind.Int32,
                ElementType.I8 or ElementType.U8 => SlotKind.Int64,
                ElementType.R4 or ElementType.R8 => SlotKind.Float,
                ElementType.Ptr or ElementType.I or ElementType.U or ElementType.FnPtr => SlotKind.NativeInt,
                ElementType.ByRef => SlotKind.ByRef,
                ElementType.ValueType => type.IsEnumLike() ? SlotKind.Int32 : SlotKind.ValueType,
                ElementType.Class or ElementType.GenericInst => type.IsValueTypeLike() ? SlotKind.ValueType : SlotKind.Object,
                ElementType.String or ElementType.Object or ElementType.Array or ElementType.SZArray => SlotKind.Object,
                ElementType.TypedByRef or ElementType.Var or ElementType.MVar => SlotKind.ValueType,
                _ => throw new VmException($"Unexpected stack entry's element type {type.ElementType}")
            };
            // generic parameters lose their owner, so the same T read from different signatures compares equal
            Type = type.ContainsGenericParameter() ? CecilTypes.Unowned(type.StripModifiers()) : type.FullName switch
            {
                "System.Int32" or "System.UInt32" or "System.Int16" or "System.UInt16" or "System.Byte" or "System.SByte"
                    or "System.Boolean" or "System.Char" => ts.Int32,
                "System.Int64" or "System.UInt64" => ts.Int64,
                "System.IntPtr" or "System.UIntPtr" => ts.IntPtr,
                "System.Double" or "System.Single" => ts.Double,
                _ => !(type is ByRefSig || type is PtrSig) && type.IsEnumLike() ? ts.Int32 : type
            };
        }

        public SlotKind Kind { get; }

        public TypeSig Type { get; }

        public override string ToString() => $"{Kind}<{Type.TypeName}>";
    }

    // The evaluation stack as seen by the verifier: Execute is the transfer function of the stack dataflow
    internal sealed class AbstractStack
    {
        // indexed by StackBehaviourPop as Cecil numbers it
        private static readonly int[] PopCounts = { 0, 1, 2, 1, 2, 2, 2, 3, 2, 2, 1, 2, 2, 3, 3, 3, 3, 3 };

        // result of a binary operation by operand class (Int32, Int64, NativeInt, Double, Pointer, Other, ByRef):
        // I/L/N/D = int32/int64/native int/F, a/b = type of the first/second operand, '.' = invalid
        private static readonly string[] BinaryResults = { "ILNDb.b", "ababb.b", "aaabb.b", "aaaa..b", "aaa.N..", ".......", "bbb...N" };

        public AbstractStack(Stack<StackSlot> stack = null) => Stack = stack ?? new Stack<StackSlot>();

        public Stack<StackSlot> Stack { get; }

        public override bool Equals(object obj) => obj is AbstractStack other && other.Stack.Count == Stack.Count &&
            Stack.Zip(other.Stack, (a, b) => a.Kind == b.Kind && CecilTypeComparer.Strict.Equals(a.Type, b.Type)).All(x => x);

        public override int GetHashCode() => Stack.Aggregate(17, (hash, slot) => (hash * 23 + (int)slot.Kind) * 23 + slot.Type.FullName.GetHashCode());

        // A field of a closed generic type (ValueTuple<int, string>::Item1 is declared as !0): its type with the type
        // arguments of the instance put in, at any depth (!0[], List<!0>, ...)
        internal static TypeSig FieldTypeInScope(IField field)
        {
            var type = field.FieldSig.Type.StripModifiers();
            var current = type.ContainsGenericParameter() ? field.DeclaringType.ToTypeSig() : null;
            while (current != null && !(current is GenericInstSig)) current = current.ResolveCecil()?.BaseType?.ToTypeSig();
            return current is GenericInstSig instance ? type.SubstituteGenerics(instance.GenericArguments, null) : type;
        }

        // Macros are simplified before the analysis runs, so only the long forms are handled
        public AbstractStack Execute(TypeSystemView ts, MethodDef method, Instruction instruction)
        {
            var s = new Stack<StackSlot>(Stack.Reverse());
            var code = instruction.OpCode.Code;
            var operand = instruction.Operand;
            if (code is Code.Throw or Code.Leave or Code.Rethrow or Code.Ret) return new AbstractStack();

            if (code is Code.Call or Code.Callvirt or Code.Calli or Code.Newobj)
            {
                var sig = operand as MethodSig ?? ((IMethod)operand).MethodSig;
                int pops = sig.Params.Count + (code == Code.Calli ? 1 : 0) + (sig.HasThis && code != Code.Newobj ? 1 : 0);
                if (s.Count < pops) throw new VmException($"Unexpected stack depth: {s.Count}, should be at least: {pops}");
                Enumerable.Range(0, pops).ToList().ForEach(_ => s.Pop());
                var returned = code == Code.Newobj ? ((IMethod)operand).DeclaringType.ToTypeSig() : sig.RetType.StripModifiers();
                if (!CecilTypeComparer.NameOnly.Equals(returned, ts.Void))
                    s.Push(new StackSlot(ts, code is Code.Call or Code.Callvirt ? returned.ResolveInScope((IMethod)operand) : returned));
                return new AbstractStack(s);
            }

            // StackBehaviour as Cecil numbers it: dnlib adds Popref_popi_pop1 and moves PopAll (endfinally, Cecil's Pop0)
            var behaviour = instruction.OpCode.StackBehaviourPop;
            int pop = behaviour == StackBehaviour.PopAll ? 0 : behaviour == StackBehaviour.Popref_popi_pop1 ? (int)StackBehaviour.Popref_popi_popref
                : behaviour <= StackBehaviour.Popref_popi_popref ? (int)behaviour : (int)behaviour + 1;
            if (pop >= PopCounts.Length) throw new VmException($"Unexpected value of StackBehaviourPop {instruction.OpCode.StackBehaviourPop} for instruction {instruction}");
            var popped = Enumerable.Range(0, PopCounts[pop]).Select(_ => s.Pop()).Reverse().ToArray();

            // these leave their operand as it is
            if (code is Code.Dup or Code.Neg or Code.Not or Code.Isinst or Code.Ckfinite)
            {
                if (code == Code.Dup) s.Push(popped[0]);
                s.Push(popped[0]);
                return new AbstractStack(s);
            }

            int Class(TypeSig t) => t.FullName switch
            {
                "System.Int32" => 0, "System.Int64" => 1, "System.IntPtr" => 2, "System.Double" => 3,
                _ => t is FnPtrSig || t is PtrSig ? 4 : t is ByRefSig ? 6 : t.IsEnumLike() ? 0 : 5
            };
            var typeOperand = (operand as ITypeDefOrRef)?.ToTypeSig();
            TypeSig pushed = code switch
            {
                Code.Ldarg => TypeSystemView.ParameterType((Parameter)operand, method).ResolveInScope(method),
                Code.Ldarga => new ByRefSig(TypeSystemView.ParameterType((Parameter)operand, method).ResolveInScope(method)),
                Code.Ldloc => ((Local)operand).Type.StripModifiersAndPinned(),
                Code.Ldloca => new ByRefSig(((Local)operand).Type.StripModifiersAndPinned()),
                Code.Ldfld or Code.Ldsfld => FieldTypeInScope((IField)operand),
                Code.Ldflda or Code.Ldsflda => new ByRefSig(FieldTypeInScope((IField)operand)),
                Code.Unbox_Any or Code.Ldobj or Code.Ldelem or Code.Castclass => typeOperand,
                Code.Unbox or Code.Ldelema or Code.Refanyval => new ByRefSig(typeOperand),
                Code.Newarr => new SZArraySig(typeOperand),
                Code.Ldelem_Ref => popped[0].Type is ArraySigBase ? popped[0].Type.Next
                    : throw new VmException($"Unexpectedly stack entry type {popped[0].Type} is not ArrayType"),
                Code.Ldind_Ref => popped[0].Type is PtrSig || popped[0].Type is ByRefSig ? popped[0].Type.Next
                    : throw new VmException($"Unexpected stack entry type {popped[0].Type}, expected Pointer or ByReference"),
                Code.Box or Code.Ldnull => ts.Object,
                Code.Ldstr => ts.String,
                Code.Mkrefany => ts.TypedReference,
                Code.Arglist => ts.Import(typeof(RuntimeArgumentHandle)),
                Code.Refanytype => ts.Import(typeof(Type)),
                Code.Ldtoken => operand switch
                {
                    IMethod m when m.IsMethod => ts.Import(typeof(RuntimeMethodHandle)),
                    ITypeDefOrRef _ => ts.Import(typeof(RuntimeTypeHandle)),
                    IField f when f.IsField => ts.Import(typeof(RuntimeFieldHandle)),
                    _ => throw new VmException($"Unexpected operand {operand} of instruction {instruction}")
                },
                Code.Add or Code.Add_Ovf or Code.Add_Ovf_Un or Code.Sub or Code.Sub_Ovf or Code.Sub_Ovf_Un or Code.Mul or Code.Mul_Ovf
                    or Code.Mul_Ovf_Un or Code.Div or Code.Div_Un or Code.Rem or Code.Rem_Un or Code.And or Code.Or or Code.Xor
                    or Code.Shl or Code.Shr or Code.Shr_Un =>
                    new[] { ts.Int32, ts.Int64, ts.IntPtr, ts.Double, popped[0].Type, popped[1].Type }
                        .ElementAtOrDefault("ILNDab".IndexOf(BinaryResults[Class(popped[0].Type)][Class(popped[1].Type)]))
                    ?? throw new VmException($"Unexpected operands in stack: first operand has type {popped[0].Type} and the second operand has type {popped[1].Type} while processing instruction {instruction}"),
                Code.Ldc_I4 or Code.Sizeof or Code.Ceq or Code.Cgt or Code.Cgt_Un or Code.Clt or Code.Clt_Un
                    or Code.Ldind_I1 or Code.Ldind_U1 or Code.Ldind_I2 or Code.Ldind_U2 or Code.Ldind_I4 or Code.Ldind_U4
                    or Code.Ldelem_I1 or Code.Ldelem_U1 or Code.Ldelem_I2 or Code.Ldelem_U2 or Code.Ldelem_I4 or Code.Ldelem_U4
                    or Code.Conv_I1 or Code.Conv_I2 or Code.Conv_I4 or Code.Conv_U1 or Code.Conv_U2 or Code.Conv_U4
                    or Code.Conv_Ovf_I1 or Code.Conv_Ovf_I2 or Code.Conv_Ovf_I4 or Code.Conv_Ovf_U1 or Code.Conv_Ovf_U2 or Code.Conv_Ovf_U4
                    or Code.Conv_Ovf_I1_Un or Code.Conv_Ovf_I2_Un or Code.Conv_Ovf_I4_Un or Code.Conv_Ovf_U1_Un or Code.Conv_Ovf_U2_Un
                    or Code.Conv_Ovf_U4_Un => ts.Int32,
                Code.Ldind_I or Code.Ldelem_I or Code.Ldlen or Code.Ldftn or Code.Ldvirtftn or Code.Localloc or Code.Conv_I or Code.Conv_U
                    or Code.Conv_Ovf_I or Code.Conv_Ovf_U or Code.Conv_Ovf_I_Un or Code.Conv_Ovf_U_Un => ts.IntPtr,
                _ => instruction.OpCode.StackBehaviourPush switch
                {
                    StackBehaviour.Push0 => null,
                    StackBehaviour.Pushi8 => ts.Int64,
                    StackBehaviour.Pushr4 or StackBehaviour.Pushr8 => ts.Double,
                    _ => throw new VmException($"Unexpected instruction {instruction}")
                }
            };
            if (pushed != null) s.Push(new StackSlot(ts, pushed));
            return new AbstractStack(s);
        }
    }
}
