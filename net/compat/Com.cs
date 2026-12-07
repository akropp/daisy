using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace DAISY.Compat
{
    // COM callable wrappers for managed objects. .NET's built-in COM interop is not part of a compiled program
    // (Marshal.GetIUnknownForObject throws), and WinForms still reaches for it: RichTextBox hands its OLE callback to
    // the control that way and, when that threw, never applied the text it was given before its window existed.
    // A wrapper here is {vtable, handle}: IUnknown answers the IIDs of the COM interfaces the object implements
    // (their [Guid]), and the interface methods answer E_NOTIMPL. DAISY's own Windows controls do not call back
    // through these interfaces.
    public static unsafe class ComCcw
    {
        const int E_NOINTERFACE = unchecked((int)0x80004002), E_NOTIMPL = unchecked((int)0x80004001), Slots = 256;
        static readonly Guid IUnknown = new Guid("00000000-0000-0000-C000-000000000046");
        static readonly ConcurrentDictionary<object, IntPtr> Live = new ConcurrentDictionary<object, IntPtr>(ReferenceEqualityComparer.Instance);
        static IntPtr* s_vtbl;

        struct Box { public IntPtr Vtbl; public IntPtr Handle; public int Refs; }

        static IntPtr* Vtbl()
        {
            if (s_vtbl != null) return s_vtbl;
            var v = (IntPtr*)NativeMemory.AllocZeroed((nuint)(Slots * sizeof(IntPtr)));
            v[0] = (IntPtr)(delegate* unmanaged<IntPtr, Guid*, IntPtr*, int>)&QueryInterface;
            v[1] = (IntPtr)(delegate* unmanaged<IntPtr, uint>)&AddRef;
            v[2] = (IntPtr)(delegate* unmanaged<IntPtr, uint>)&Release;
            for (int i = 3; i < Slots; i++) v[i] = (IntPtr)(delegate* unmanaged<IntPtr, int>)&NotImpl;
            s_vtbl = v;
            return v;
        }

        public static IntPtr For(object o)
        {
            if (o == null) return IntPtr.Zero;
            if (Live.TryGetValue(o, out var p)) { Ref(p); return p; }
            var b = (Box*)NativeMemory.AllocZeroed((nuint)sizeof(Box));
            b->Vtbl = (IntPtr)Vtbl(); b->Handle = GCHandle.ToIntPtr(GCHandle.Alloc(o)); b->Refs = 1;
            Live[o] = (IntPtr)b;
            return (IntPtr)b;
        }

        public static bool Implements(object o, Guid iid)
        {
            if (iid == IUnknown) return true;
            foreach (var t in o.GetType().GetInterfaces())
                if (t.IsImport && t.GUID == iid) return true;
            return false;
        }

        [UnmanagedCallersOnly]
        static int QueryInterface(IntPtr self, Guid* iid, IntPtr* ppv)
        {
            *ppv = IntPtr.Zero;
            var o = GCHandle.FromIntPtr(((Box*)self)->Handle).Target;
            if (o == null || !Implements(o, *iid)) return E_NOINTERFACE;
            Ref(self); *ppv = self; return 0;
        }

        [UnmanagedCallersOnly] static uint AddRef(IntPtr self) => (uint)System.Threading.Interlocked.Increment(ref ((Box*)self)->Refs);

        [UnmanagedCallersOnly]
        static uint Release(IntPtr self)
        {
            var b = (Box*)self; int n = System.Threading.Interlocked.Decrement(ref b->Refs);
            if (n == 0)
            {
                var h = GCHandle.FromIntPtr(b->Handle);
                if (h.Target != null) Live.TryRemove(h.Target, out _);
                h.Free(); NativeMemory.Free(b);
            }
            return (uint)n;
        }

        [UnmanagedCallersOnly] static int NotImpl(IntPtr self) => E_NOTIMPL;

        static void Ref(IntPtr p) => System.Threading.Interlocked.Increment(ref ((Box*)p)->Refs);
    }
}
