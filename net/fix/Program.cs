// netfix <refs.txt> <out dir> <assembly>...
// A .NET Framework program compiled against .NET 8: what moved is pointed at where it lives now, before ilc reads it.
//  1. A type reference .NET 8 cannot resolve where the program says (mscorlib's MutexSecurity, FileIOPermission;
//     WinForms' MenuItem) is pointed at the framework assembly that defines it now, DAISY.Compat included.
//  2. A call to a member .NET 8 lacks (Control.get_ContextMenu, File.GetAccessControl) becomes a call to DAISY.Compat's
//     replacement: a class marked [Redirect("Ns.Type")], a static method of the same name, the instance first.
//     [Redirect(..., Always = true)] replaces calls to members that exist but are wrong in a compiled program.
// Each rewritten assembly goes to <out dir> under its own file name; a line per rule says how many references moved.
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using Mono.Cecil;
using Mono.Cecil.Cil;

sealed class Resolver : IAssemblyResolver
{
    readonly Dictionary<string, string> _paths;
    readonly Dictionary<string, AssemblyDefinition> _loaded = new(StringComparer.OrdinalIgnoreCase);
    public Resolver(Dictionary<string, string> paths) { _paths = paths; }
    public AssemblyDefinition Load(string name)
    {
        if (_loaded.TryGetValue(name, out var a)) return a;
        a = null;
        if (_paths.TryGetValue(name, out var p))
            try { a = AssemblyDefinition.ReadAssembly(p, new ReaderParameters { AssemblyResolver = this, ReadingMode = ReadingMode.Deferred }); }
            catch (BadImageFormatException) { }
        return _loaded[name] = a;
    }
    public AssemblyDefinition Resolve(AssemblyNameReference n) => Load(n.Name);
    public AssemblyDefinition Resolve(AssemblyNameReference n, ReaderParameters p) => Load(n.Name);
    public void Dispose() { foreach (var a in _loaded.Values) a?.Dispose(); }
}

static class Program
{
    static int Main(string[] a)
    {
        if (a.Length < 3) { Console.Error.WriteLine("usage: netfix <refs.txt> <out dir> <assembly>..."); return 2; }
        var refs = File.ReadAllLines(a[0]).Where(l => l.Length > 0).ToList();
        string outd = a[1]; var mine = a.Skip(2).ToList();
        var paths = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var r in refs.Concat(mine)) paths[Path.GetFileNameWithoutExtension(r)] = r;
        using var res = new Resolver(paths);

        // where each public type is defined in the framework set (definitions, not forwarders); compat last
        var where = new Dictionary<string, AssemblyDefinition>();
        foreach (var r in refs.OrderBy(r => Path.GetFileNameWithoutExtension(r) == "DAISY.Compat" ? 1 : 0))
        {
            var ad = res.Load(Path.GetFileNameWithoutExtension(r));
            if (ad == null) continue;
            foreach (var t in ad.MainModule.Types) if (t.IsPublic && !where.ContainsKey(t.FullName)) where[t.FullName] = ad;
        }
        // DAISY.Compat's redirects: (type, member, parameters counting the instance) -> replacement
        var redir = new Dictionary<(string, string, int), (MethodDefinition m, bool always)>();
        var compat = res.Load("DAISY.Compat");
        if (compat != null)
            foreach (var t in compat.MainModule.Types)
            {
                var ca = t.CustomAttributes.FirstOrDefault(c => c.AttributeType.Name == "RedirectAttribute");
                if (ca == null) continue;
                string target = (string)ca.ConstructorArguments[0].Value;
                bool always = ca.Properties.Any(p => p.Name == "Always" && (bool)p.Argument.Value);
                foreach (var m in t.Methods.Where(m => m.IsPublic && m.IsStatic)) redir[(target, m.Name == "ctor" ? ".ctor" : m.Name, m.Parameters.Count)] = (m, always);   // "ctor" stands for a constructor: newobj becomes a call that returns the object
            }

        bool broken = false; int types = 0, calls = 0, auto = 0; var left = new SortedSet<string>(); var comWhy = new SortedSet<string>();
        Directory.CreateDirectory(outd);
        foreach (var path in mine)
        {
            var ad = res.Load(Path.GetFileNameWithoutExtension(path));
            if (ad == null) continue;
            var mod = ad.MainModule; bool changed = false;
            foreach (var tr in mod.GetTypeReferences().ToList())
            {
                if (tr.DeclaringType != null || Safe(() => tr.Resolve()) != null) continue;
                if (!where.TryGetValue(tr.FullName, out var home)) { left.Add($"{tr.Scope.Name}: {tr.FullName}"); continue; }
                var an = mod.AssemblyReferences.FirstOrDefault(x => x.Name == home.Name.Name);
                if (an == null) { an = new AssemblyNameReference(home.Name.Name, home.Name.Version) { PublicKeyToken = home.Name.PublicKeyToken }; mod.AssemblyReferences.Add(an); }
                tr.Scope = an; types++; changed = true;
            }
            // CharSet.Auto means Unicode on Windows, where the program was written: its P/Invokes send W messages and
            // W structures. On a Mac target the compiler would marshal Auto strings as UTF-8, so a TVITEM's text
            // reached the W tree control as UTF-8 bytes read as UTF-16. Auto becomes Unicode, and LPTStr LPWStr.
            foreach (var t in AllTypes(mod.Types))
            {
                if ((t.Attributes & TypeAttributes.StringFormatMask) == TypeAttributes.AutoClass) { t.Attributes = (t.Attributes & ~TypeAttributes.StringFormatMask) | TypeAttributes.UnicodeClass; auto++; changed = true; }
                foreach (var f in t.Fields)
                    if (f.MarshalInfo?.NativeType == NativeType.LPTStr) { f.MarshalInfo = new MarshalInfo(NativeType.LPWStr); auto++; changed = true; }
                    else if (f.MarshalInfo is FixedSysStringMarshalInfo) { }   // ByValTStr follows the type's CharSet, now Unicode
                foreach (var m in t.Methods)
                {
                    if (m.HasPInvokeInfo && (m.PInvokeInfo.Attributes & PInvokeAttributes.CharSetMask) == PInvokeAttributes.CharSetAuto)
                    { m.PInvokeInfo.Attributes = (m.PInvokeInfo.Attributes & ~PInvokeAttributes.CharSetMask) | PInvokeAttributes.CharSetUnicode; auto++; changed = true; }
                    foreach (var pr in m.Parameters.Where(pr => pr.MarshalInfo?.NativeType == NativeType.LPTStr)) { pr.MarshalInfo = new MarshalInfo(NativeType.LPWStr); auto++; changed = true; }
                    if (m.MethodReturnType.MarshalInfo?.NativeType == NativeType.LPTStr) { m.MethodReturnType.MarshalInfo = new MarshalInfo(NativeType.LPWStr); auto++; changed = true; }
                }
            }
            foreach (var t in AllTypes(mod.Types))
                foreach (var m in t.Methods.Where(m => m.HasBody))
                    foreach (var ins in m.Body.Instructions)
                    {
                        if (ins.OpCode == OpCodes.Ldsfld && ins.Operand is FieldReference fr && fr.Name == "SystemDefaultCharSize" && fr.DeclaringType.FullName == "System.Runtime.InteropServices.Marshal")
                        { ins.OpCode = OpCodes.Ldc_I4_2; ins.Operand = null; calls++; changed = true; continue; }   // 2, as on Windows
                        // the path characters, as on Windows: the program builds Windows paths (net/compat/WinPath.cs)
                        if (ins.OpCode == OpCodes.Ldsfld && ins.Operand is FieldReference pf && pf.DeclaringType.FullName == "System.IO.Path" && WinChar.TryGetValue(pf.Name, out int ch))
                        { ins.OpCode = OpCodes.Ldc_I4; ins.Operand = ch; calls++; changed = true; continue; }
                        if (ins.Operand is not MethodReference mr || mr is MethodDefinition || mr.DeclaringType.IsGenericInstance) continue;
                        if (mr.DeclaringType.Scope == mod) continue;
                        var key = (mr.DeclaringType.FullName, mr.Name, mr.Parameters.Count + (mr.HasThis ? 1 : 0));
                        if (mr.Name == ".ctor") key.Item3 = mr.Parameters.Count;
                        if (!redir.TryGetValue(key, out var to))
                        {
                            if (!mr.DeclaringType.IsArray && Safe(() => mr.Resolve()) == null && mr.DeclaringType.Scope != null) left.Add($"{mr.DeclaringType.Scope.Name}: {mr.FullName}");
                            continue;
                        }
                        if (!to.always && Safe(() => mr.Resolve()) != null) continue;
                        if (ins.OpCode != OpCodes.Call && ins.OpCode != OpCodes.Callvirt && ins.OpCode != OpCodes.Newobj) continue;
                        ins.OpCode = OpCodes.Call; ins.Operand = mod.ImportReference(to.m); calls++; changed = true;
                    }
            // COM: the wrappers .NET's runtime would make while running, written as IL (Com.cs)
            var comOnly = Environment.GetEnvironmentVariable("NETFIX_COM_ONLY");   // a test run: the COM pass on these assemblies only
            if (compat != null && (comOnly == null || comOnly.Split(',').Contains(ad.Name.Name)))
            {
                var cp = new ComPass(mod, n => where.TryGetValue(n, out var h) ? mod.ImportReference(h.MainModule.GetType(n)) : throw new InvalidOperationException("netfix: no " + n), compat);
                if (cp.Run())
                {
                    changed = true; comWhy.UnionWith(cp.Why);
                    Console.WriteLine($"netfix: com {ad.Name.Name}: {cp.Interfaces} interfaces, {cp.Classes} object creations, {cp.PInvokes} P/Invokes, {cp.Unsupported} methods unsupported");
                    if (cp.HasInit) Console.WriteLine($"netfix: init {ad.Name.Name}");
                }
            }
            if (changed)
            {
                // Microsoft's framework builds are ReadyToRun (precompiled code beside the IL): the copy is IL only,
                // which is all ilc reads; the strong-name signature no longer matches and nothing checks it
                mod.Attributes = (mod.Attributes | ModuleAttributes.ILOnly) & ~(ModuleAttributes.ILLibrary | ModuleAttributes.StrongNameSigned);
                mod.Write(Path.Combine(outd, Path.GetFileName(path)));
                if (Verify.Check(Path.Combine(outd, Path.GetFileName(path))) > 0) broken = true;
            }
        }
        Console.WriteLine($"netfix: {types} type references moved, {calls} calls redirected, {auto} CharSet.Auto made Unicode");
        foreach (var l in left) Console.WriteLine($"netfix: no home for {l}");
        foreach (var l in comWhy) Console.WriteLine($"netfix: com unsupported: {l}");
        return broken ? 3 : 0;
    }

    static readonly Dictionary<string, int> WinChar = new() { ["DirectorySeparatorChar"] = '\\', ["AltDirectorySeparatorChar"] = '/', ["VolumeSeparatorChar"] = ':', ["PathSeparator"] = ';' };
    public static IEnumerable<TypeDefinition> AllTypesOf(ModuleDefinition m) => AllTypes(m.Types);
    static T Safe<T>(Func<T> f) where T : class { try { return f(); } catch (AssemblyResolutionException) { return null; } }
    static IEnumerable<TypeDefinition> AllTypes(IEnumerable<TypeDefinition> ts)
    {
        foreach (var t in ts) { yield return t; foreach (var n in AllTypes(t.NestedTypes)) yield return n; }
    }
}
