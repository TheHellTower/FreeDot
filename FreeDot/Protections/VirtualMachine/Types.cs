using dnlib.DotNet;
using System.Collections.Generic;
using System.Linq;

namespace FreeDot.Protections.VirtualMachine
{
    // Type predicates and generic substitution on dnlib signatures, with the semantics of the Cecil-based reference engine
    internal static class CecilTypes
    {
        private static bool IsNumeric(ElementType e) => e >= ElementType.Boolean && e <= ElementType.R8;
        private static bool IsModifier(ElementType e) => e == ElementType.CModReqd || e == ElementType.CModOpt || e == ElementType.Sentinel || e == ElementType.Pinned;

        // The innermost type: through instantiations, arrays, pointers, references and modifiers
        public static TypeSig GetCecilElementType(this TypeSig type)
        {
            while (true)
                switch (type)
                {
                    case GenericInstSig generic: type = generic.GenericType; break;
                    case NonLeafSig nonLeaf: type = nonLeaf.Next; break;
                    default: return type;
                }
        }

        public static bool ContainsGenericParameter(this TypeSig type)
        {
            switch (type)
            {
                case GenericSig _: return true;
                case GenericInstSig generic: return generic.GenericArguments.Any(ContainsGenericParameter);
                case NonLeafSig nonLeaf: return nonLeaf.Next.ContainsGenericParameter();
                case FnPtrSig fnPtr: return fnPtr.MethodSig != null && (fnPtr.MethodSig.RetType.ContainsGenericParameter() || fnPtr.MethodSig.Params.Any(ContainsGenericParameter));
                default: return false;
            }
        }

        // The generic parameters without their owner, so the same !0 read from different signatures has one name
        public static TypeSig Unowned(TypeSig type)
        {
            switch (type)
            {
                case GenericVar v: return new GenericVar(v.Number);
                case GenericMVar mv: return new GenericMVar(mv.Number);
                case GenericInstSig gi: return new GenericInstSig(gi.GenericType, gi.GenericArguments.Select(Unowned).ToList());
                case SZArraySig sz: return new SZArraySig(Unowned(sz.Next));
                case ArraySig a: return new ArraySig(Unowned(a.Next), a.Rank, a.Sizes, a.LowerBounds);
                case ByRefSig r: return new ByRefSig(Unowned(r.Next));
                case PtrSig p: return new PtrSig(Unowned(p.Next));
                case PinnedSig pin: return new PinnedSig(Unowned(pin.Next));
                case CModReqdSig req: return new CModReqdSig(req.Modifier, Unowned(req.Next));
                case CModOptSig opt: return new CModOptSig(opt.Modifier, Unowned(opt.Next));
                default: return type;
            }
        }

        public static TypeSig StripModifiers(this TypeSig type)
        {
            while (type is ModifierSig modifier) type = modifier.Next;
            return type;
        }

        public static TypeSig StripModifiersAndPinned(this TypeSig type)
        {
            while (type is ModifierSig || type is PinnedSig) type = type.Next;
            return type;
        }

        public static bool IsVoid(this TypeSig type) => type.StripModifiers().ElementType == ElementType.Void;

        public static TypeDef ResolveCecil(this TypeSig type) => (type.GetCecilElementType() as TypeDefOrRefSig)?.TypeDefOrRef.ResolveTypeDef();

        public static TypeDef ResolveOrThrow(this TypeSig type)
        {
            TypeDef def;
            try { def = type.ResolveCecil(); }
            catch (System.Exception ex) { throw new VmException($"Can't resolve type {type}: {ex.Message}"); }
            return def ?? throw new VmException($"Can't resolve type {type}");
        }

        public static bool IsValueTypeLike(this TypeSig type)
        {
            var e = type.ElementType;
            switch (e)
            {
                case ElementType.Void: case ElementType.String: case ElementType.ByRef: case ElementType.Array: case ElementType.SZArray: return false;
                case ElementType.ValueType: case ElementType.Class: case ElementType.Object: return type.ResolveOrThrow().IsValueType;
                case ElementType.Var: case ElementType.MVar: throw new VmException($"unresolved generic parameter {type}");
                case ElementType.GenericInst: return type.GetCecilElementType().IsValueTypeLike();
                default:
                    if (IsModifier(e)) return type.GetCecilElementType().IsValueTypeLike();
                    if (IsNumeric(e) || e == ElementType.Ptr || e == ElementType.TypedByRef || e == ElementType.I || e == ElementType.U || e == ElementType.FnPtr) return true;
                    throw new VmException($"Unknown element type {e} of type {type}");
            }
        }

        // A generic parameter is handled as itself (boxed in a T[1]), never as an enum
        public static bool IsEnumLike(this TypeSig type) =>
            type.ElementType == ElementType.ValueType || type.ElementType == ElementType.Object ? type.ResolveOrThrow().IsEnum
            : IsModifier(type.ElementType) && type.GetCecilElementType().IsEnumLike();

        public static bool IsByRefLike(this TypeSig type)
        {
            if (type.FullName == "System.RuntimeArgumentHandle" || type.FullName == "System.ArgIterator") return true;
            var e = type.ElementType;
            if (e == ElementType.ValueType || e == ElementType.Class || e == ElementType.Object)
                return type.ResolveOrThrow().CustomAttributes.Any(a => a.AttributeType?.FullName == "System.Runtime.CompilerServices.IsByRefLikeAttribute");
            return (e == ElementType.GenericInst || IsModifier(e)) && type.GetCecilElementType().IsByRefLike();
        }

        public static bool IsScalarOrEnum(this TypeSig type) =>
            IsNumeric(type.ElementType) || new[] { ElementType.Ptr, ElementType.I, ElementType.U }.Contains(type.ElementType) || type.IsEnumLike();

        // The element type, an enum's being its underlying type's
        public static ElementType GetUnderlyingElementType(this TypeSig type)
        {
            var e = type.ElementType;
            if ((e == ElementType.ValueType || e == ElementType.Object) && type.ResolveOrThrow() is TypeDef def && def.IsEnum) return def.Fields[0].FieldType.ElementType;
            return IsModifier(e) ? type.GetCecilElementType().GetUnderlyingElementType() : e;
        }

        // Puts type arguments in place of !n (typeArguments) and !!n (methodArguments); a missing list leaves its parameters.
        public static TypeSig SubstituteGenerics(this TypeSig type, IList<TypeSig> typeArguments, IList<TypeSig> methodArguments)
        {
            TypeSig Sub(TypeSig t) => t.SubstituteGenerics(typeArguments, methodArguments);
            switch (type)
            {
                case GenericVar v: return typeArguments != null && v.Number < typeArguments.Count ? typeArguments[(int)v.Number] : type;
                case GenericMVar mv: return methodArguments != null && mv.Number < methodArguments.Count ? methodArguments[(int)mv.Number] : type;
                case GenericInstSig gi: return new GenericInstSig(gi.GenericType, gi.GenericArguments.Select(Sub).ToList());
                case SZArraySig sz: return new SZArraySig(Sub(sz.Next));
                case ArraySig a: return new ArraySig(Sub(a.Next), a.Rank, a.Sizes, a.LowerBounds);
                case ByRefSig r: return new ByRefSig(Sub(r.Next));
                case PtrSig p: return new PtrSig(Sub(p.Next));
                case PinnedSig pin: return new PinnedSig(Sub(pin.Next));
                case CModReqdSig req: return new CModReqdSig(req.Modifier, Sub(req.Next));
                case CModOptSig opt: return new CModOptSig(opt.Modifier, Sub(opt.Next));
                default: return type;
            }
        }

        // A member signature's type as the referencing instantiation sees it (List<int>::Add's !0 is int)
        public static TypeSig ResolveInScope(this TypeSig type, IMethod method) =>
            type.StripModifiers().SubstituteGenerics((method.DeclaringType?.ToTypeSig() as GenericInstSig)?.GenericArguments,
                                                     (method as MethodSpec)?.GenericInstMethodSig?.GenericArguments);
    }

    // Type equality by full name; Strict also wants the same defining assembly
    internal sealed class CecilTypeComparer : IEqualityComparer<TypeSig>
    {
        public static readonly CecilTypeComparer Strict = new CecilTypeComparer(true), NameOnly = new CecilTypeComparer(false);
        private readonly bool strict;

        private CecilTypeComparer(bool strict) => this.strict = strict;

        private static string Scope(TypeSig type) => (type.GetCecilElementType() as TypeDefOrRefSig)?.TypeDefOrRef.DefinitionAssembly?.FullName ?? "";

        public bool Equals(TypeSig x, TypeSig y) => x.FullName == y.FullName && (!strict || Scope(x) == Scope(y));

        public int GetHashCode(TypeSig type) => type.FullName.GetHashCode();
    }
}
