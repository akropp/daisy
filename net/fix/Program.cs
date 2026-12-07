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

        int types = 0, calls = 0; var left = new SortedSet<string>();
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
            foreach (var t in AllTypes(mod.Types))
                foreach (var m in t.Methods.Where(m => m.HasBody))
                    foreach (var ins in m.Body.Instructions)
                    {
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
            if (changed) mod.Write(Path.Combine(outd, Path.GetFileName(path)));
        }
        Console.WriteLine($"netfix: {types} type references moved, {calls} calls redirected");
        foreach (var l in left) Console.WriteLine($"netfix: no home for {l}");
        return 0;
    }

    static T Safe<T>(Func<T> f) where T : class { try { return f(); } catch (AssemblyResolutionException) { return null; } }
    static IEnumerable<TypeDefinition> AllTypes(IEnumerable<TypeDefinition> ts)
    {
        foreach (var t in ts) { yield return t; foreach (var n in AllTypes(t.NestedTypes)) yield return n; }
    }
}
