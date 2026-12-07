// netfix's contract with this assembly. A class marked [Redirect("Ns.Type")] holds replacements for members of that
// Framework type: each public static method stands for the member of the same name; for an instance member its first
// parameter is the instance. Without Always, a call is redirected only when .NET 8 lacks the member; with Always,
// every call is (a member that exists but behaves wrongly in a compiled program, such as Assembly.Location).
using System;
using System.IO;
using System.Reflection;
using System.Security.AccessControl;

namespace DAISY.Compat
{
    [AttributeUsage(AttributeTargets.Class)]
    public sealed class RedirectAttribute : Attribute
    {
        public RedirectAttribute(string type) { Type = type; }
        public string Type { get; }
        public bool Always { get; set; }
    }

    // A compiled program has no assembly files, so Location is "" and programs that build paths from it (their
    // settings, languages and plug-in folders) looked in the current directory. The program's IL files sit beside the
    // Mac program (convert.sh), so the answer is the file a Windows run would have given.
    [Redirect("System.Reflection.Assembly", Always = true)]
    public static class AssemblyCompat
    {
        public static string get_Location(Assembly a)
        {
            string n = a.GetName().Name, d = AppContext.BaseDirectory;
            foreach (var e in new[] { ".exe", ".dll" })
                if (File.Exists(Path.Combine(d, n + e))) return Path.Combine(d, n + e);
            return Path.Combine(d, n + (a == Assembly.GetEntryAssembly() ? ".exe" : ".dll"));
        }
        public static string get_CodeBase(Assembly a) => new Uri(get_Location(a)).AbsoluteUri;
        public static string get_EscapedCodeBase(Assembly a) => new Uri(get_Location(a)).AbsoluteUri;
    }

    // A named mutex with Windows access rules: the rules have no meaning for a Mac user's own processes, the mutex does
    [Redirect("System.Threading.Mutex")]
    public static class MutexCompat
    {
        public static System.Threading.Mutex ctor(bool initiallyOwned, string name, out bool createdNew, MutexSecurity mutexSecurity)
            => new System.Threading.Mutex(initiallyOwned, name, out createdNew);
        public static MutexSecurity GetAccessControl(System.Threading.Mutex m) => new MutexSecurity();
        public static void SetAccessControl(System.Threading.Mutex m, MutexSecurity s) { }
    }

    // File/Directory access-control statics became extension methods on FileInfo/DirectoryInfo in .NET Core
    [Redirect("System.IO.File")]
    public static class FileCompat
    {
        public static FileSecurity GetAccessControl(string path) => new FileInfo(path).GetAccessControl();
        public static FileSecurity GetAccessControl(string path, AccessControlSections s) => new FileInfo(path).GetAccessControl(s);
        public static void SetAccessControl(string path, FileSecurity fs) => new FileInfo(path).SetAccessControl(fs);
    }

    [Redirect("System.IO.Directory")]
    public static class DirectoryCompat
    {
        public static DirectorySecurity GetAccessControl(string path) => new DirectoryInfo(path).GetAccessControl();
        public static DirectorySecurity GetAccessControl(string path, AccessControlSections s) => new DirectoryInfo(path).GetAccessControl(s);
        public static void SetAccessControl(string path, DirectorySecurity ds) => new DirectoryInfo(path).SetAccessControl(ds);
    }
}

namespace System.Security.Cryptography
{
    public enum MemoryProtectionScope { SameProcess = 0, CrossProcess = 1, SameLogon = 2 }

    // DPAPI's in-memory protection (CryptProtectMemory): the data is encrypted in place with a key that lives only in
    // this process, block size 16 as on Windows. SameProcess is all a key that dies with the process can give; the
    // wider scopes are accepted and given the same protection.
    public static class ProtectedMemory
    {
        static readonly byte[] s_key = RandomNumberGenerator.GetBytes(32);
        static void Run(byte[] d, bool enc)
        {
            if (d == null) throw new ArgumentNullException("userData");
            if (d.Length % 16 != 0) throw new CryptographicException("The length of the data should be a multiple of 16 bytes.");
            using var a = Aes.Create(); a.Key = s_key;
            byte[] r = enc ? a.EncryptEcb(d, PaddingMode.None) : a.DecryptEcb(d, PaddingMode.None);
            Buffer.BlockCopy(r, 0, d, 0, d.Length);
        }
        public static void Protect(byte[] userData, MemoryProtectionScope scope) => Run(userData, true);
        public static void Unprotect(byte[] encryptedData, MemoryProtectionScope scope) => Run(encryptedData, false);
    }
}
