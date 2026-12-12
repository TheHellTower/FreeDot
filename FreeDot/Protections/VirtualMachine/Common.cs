using dnlib.DotNet;
using dnlib.DotNet.Emit;
using System;
using System.Collections.Generic;
using System.Linq;
using static dnlib.DotNet.Emit.OpCodes;
using static FreeDot.Protections.VirtualMachine.Il;

namespace FreeDot.Protections.VirtualMachine
{
    // The VM refuses a method it can't convert: the method keeps its original body and the build goes on
    internal sealed class VmException : Exception
    {
        public VmException(string message) : base(message) { }
    }

    internal static class Il
    {
        // IL as a flat list: an opcode takes the next item as its operand when it has one (a TypeSig operand becomes its
        // ITypeDefOrRef); instructions, sequences and sequence factories are spliced in; null is skipped.
        //   Seq(Ldloc, x, Ldc_I4, 1, Sub, Stloc, x)
        public static List<Instruction> Seq(params object[] items)
        {
            var list = new List<Instruction>();
            for (int i = 0; i < items.Length; i++)
                switch (items[i])
                {
                    case OpCode op when op.OperandType == OperandType.InlineNone: list.Add(Instruction.Create(op)); break;
                    case OpCode op: list.Add(new Instruction(op, items[++i] is TypeSig sig ? sig.ToTypeDefOrRef() : items[i])); break;
                    case Instruction instruction: list.Add(instruction); break;
                    case IEnumerable<Instruction> sequence: list.AddRange(sequence); break;
                    case Func<IEnumerable<Instruction>> make: list.AddRange(make()); break;
                    case null: break;
                    default: throw new ArgumentException("Unexpected IL item " + items[i]);
                }
            return list;
        }

        public static Instruction Label() => Instruction.Create(Nop);

        public static Local AddLocal(this CilBody body, TypeSig type)
        {
            var variable = new Local(type);
            body.Variables.Add(variable);
            return variable;
        }

        public static Parameter AddParameter(this MethodDef method, TypeSig type)
        {
            method.MethodSig.Params.Add(type);
            method.Parameters.UpdateParameterTypes();
            return method.Parameters.Last();
        }

        // Previous / next instruction of the body being converted (dnlib instructions don't link to each other)
        public static Dictionary<Instruction, (Instruction previous, Instruction next)> Neighbours = new Dictionary<Instruction, (Instruction, Instruction)>();

        public static Instruction Next(this Instruction instruction) => Neighbours.TryGetValue(instruction, out var n) ? n.next : null;

        public static Instruction Previous(this Instruction instruction) => Neighbours.TryGetValue(instruction, out var n) ? n.previous : null;
    }

    // The VM's own state for one module: type system view and importer
    internal sealed class ConversionSession
    {
        private readonly Importer importer;

        public ConversionSession(ModuleDef module)
        {
            Module = module;
            TypeSystem = new TypeSystemView(module);
            importer = new Importer(module, ImporterOptions.TryToUseDefs);
        }

        public ModuleDef Module { get; }
        public TypeSystemView TypeSystem { get; }

        public TypeSig Import(TypeSig type) => importer.Import(type);
        public IMethod Import(IMethod method) => method is MethodDef def && def.Module == Module ? def : (IMethod)importer.Import(method);
        public IField Import(IField field) => field is FieldDef def && def.Module == Module ? def : (IField)importer.Import(field);

        public MethodDef CreateMethod(TypeDef type, MethodAttributes attributes, TypeSig returnType, string name = null)
        {
            var signature = (attributes & MethodAttributes.Static) != 0 ? MethodSig.CreateStatic(returnType) : MethodSig.CreateInstance(returnType);
            var method = new MethodDefUser(name ?? Generator.RandomName(), signature, attributes) { Body = new CilBody() };
            VM.Protected.Add(method);
            type.Methods.Add(method);
            return method;
        }

        public FieldDef CreateField(TypeDef type, FieldAttributes attributes, TypeSig fieldType)
        {
            var field = new FieldDefUser(Generator.RandomName(), new FieldSig(fieldType), attributes);
            type.Fields.Add(field);
            return field;
        }

        public MethodSig CallSite(TypeSig returnType, IEnumerable<TypeSig> parameterTypes) =>
            MethodSig.CreateStatic(Import(returnType), parameterTypes.Select(Import).ToArray());
    }

    internal sealed class TypeSystemView
    {
        private readonly Dictionary<Type, TypeSig> imported = new Dictionary<Type, TypeSig>();
        private readonly ModuleDef module;

        public TypeSystemView(ModuleDef module) => this.module = module;

        private ICorLibTypes CorLib => module.CorLibTypes;
        public TypeSig Void => CorLib.Void;
        public TypeSig Boolean => CorLib.Boolean;
        public TypeSig Char => CorLib.Char;
        public TypeSig SByte => CorLib.SByte;
        public TypeSig Byte => CorLib.Byte;
        public TypeSig Int16 => CorLib.Int16;
        public TypeSig Int32 => CorLib.Int32;
        public TypeSig Int64 => CorLib.Int64;
        public TypeSig Single => CorLib.Single;
        public TypeSig Double => CorLib.Double;
        public TypeSig IntPtr => CorLib.IntPtr;
        public TypeSig String => CorLib.String;
        public TypeSig Object => CorLib.Object;
        public TypeSig TypedReference => CorLib.TypedReference;

        public TypeSig Import(Type type)
        {
            if (!imported.TryGetValue(type, out var sig))
                imported[type] = sig = CorLib.GetCorLibTypeSig(type.Namespace, type.Name, CorLib.AssemblyRef)
                    ?? (type.IsValueType ? (TypeSig)new ValueTypeSig(new TypeRefUser(module, type.Namespace, type.Name, CorLib.AssemblyRef))
                                         : new ClassSig(new TypeRefUser(module, type.Namespace, type.Name, CorLib.AssemblyRef)));
            return sig;
        }

        // this of a value type is a reference; of a generic type, the type instantiated over its own parameters
        public static TypeSig ParameterType(Parameter parameter, MethodDef method)
        {
            if (!parameter.IsHiddenThisParameter) return parameter.Type;
            var declaring = method.DeclaringType;
            var type = !declaring.HasGenericParameters ? declaring.ToTypeSig()
                : new GenericInstSig((ClassOrValueTypeSig)declaring.ToTypeSig(), declaring.GenericParameters.Select(gp => (TypeSig)new GenericVar(gp.Number, declaring)).ToList());
            return declaring.IsValueType || declaring.IsPrimitive ? new ByRefSig(type) : type;
        }
    }

    // Short-lived locals of the emitted code, reused once their scope is disposed
    internal sealed class TempLocals
    {
        private readonly ConversionSession session;
        private readonly CilBody body;
        private readonly Dictionary<TypeSig, Stack<Local>> available = new Dictionary<TypeSig, Stack<Local>>(CecilTypeComparer.Strict);

        public TempLocals(ConversionSession session, CilBody body)
        {
            this.session = session;
            this.body = body;
        }

        public Scope Open() => new Scope(this);

        internal sealed class Scope : IDisposable
        {
            private readonly TempLocals owner;
            private readonly List<Local> handedOut = new List<Local>();

            internal Scope(TempLocals owner) => this.owner = owner;

            public Local Allocate(TypeSig type)
            {
                var variable = owner.available.TryGetValue(type, out var pool) && pool.Any() ? pool.Pop() : owner.body.AddLocal(owner.session.Import(type));
                handedOut.Add(variable);
                return variable;
            }

            public void Dispose()
            {
                foreach (var variable in handedOut)
                {
                    if (!owner.available.TryGetValue(variable.Type, out var pool)) owner.available.Add(variable.Type, pool = new Stack<Local>());
                    pool.Push(variable);
                }
            }
        }
    }
}
