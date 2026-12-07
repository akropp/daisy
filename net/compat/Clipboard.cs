// The WinForms clipboard without built-in COM. WinForms puts data on the clipboard through OleSetClipboard with a COM
// IDataObject, which a compiled program cannot marshal (MarshalDirectiveException: KeePass could not copy a password).
// Here text goes through user32's own clipboard functions (DAISY's are the Mac pasteboard); other data stays in this
// process, as it would be read back by the same program.
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using DAISY.Compat;

namespace System.Windows.Forms
{
    [Redirect("System.Windows.Forms.Clipboard", Always = true)]
    public static class ClipboardCompat
    {
        const uint CF_UNICODETEXT = 13;
        [DllImport("user32.dll")] static extern bool OpenClipboard(IntPtr w);
        [DllImport("user32.dll")] static extern bool CloseClipboard();
        [DllImport("user32.dll")] static extern bool EmptyClipboard();
        [DllImport("user32.dll")] static extern IntPtr SetClipboardData(uint f, IntPtr h);
        [DllImport("user32.dll")] static extern IntPtr GetClipboardData(uint f);
        [DllImport("user32.dll")] static extern bool IsClipboardFormatAvailable(uint f);
        [DllImport("kernel32.dll")] static extern IntPtr GlobalAlloc(uint fl, UIntPtr n);
        [DllImport("kernel32.dll")] static extern IntPtr GlobalLock(IntPtr h);
        [DllImport("kernel32.dll")] static extern bool GlobalUnlock(IntPtr h);
        static readonly Dictionary<string, object> s_local = new Dictionary<string, object>();
        static bool IsText(string f) => f == DataFormats.UnicodeText || f == DataFormats.Text || f == DataFormats.StringFormat || f == DataFormats.OemText;

        static void PutText(string s)
        {
            if (!OpenClipboard(IntPtr.Zero)) throw new ExternalException("Requested Clipboard operation did not succeed.");
            try
            {
                EmptyClipboard();
                if (s == null) return;
                IntPtr h = GlobalAlloc(2, (UIntPtr)(uint)((s.Length + 1) * 2)), p = GlobalLock(h);
                Marshal.Copy(s.ToCharArray(), 0, p, s.Length); Marshal.WriteInt16(p, s.Length * 2, 0); GlobalUnlock(h);
                SetClipboardData(CF_UNICODETEXT, h);
            }
            finally { CloseClipboard(); }
        }
        static string TakeText()
        {
            if (!IsClipboardFormatAvailable(CF_UNICODETEXT) || !OpenClipboard(IntPtr.Zero)) return null;
            try { IntPtr h = GetClipboardData(CF_UNICODETEXT); if (h == IntPtr.Zero) return null; IntPtr p = GlobalLock(h); try { return Marshal.PtrToStringUni(p); } finally { GlobalUnlock(h); } }
            finally { CloseClipboard(); }
        }

        public static void SetText(string text) { if (string.IsNullOrEmpty(text)) throw new ArgumentNullException(nameof(text)); s_local.Clear(); PutText(text); }
        public static void SetText(string text, TextDataFormat format) => SetText(text);
        public static string GetText() => TakeText() ?? "";
        public static string GetText(TextDataFormat format) => GetText();
        public static bool ContainsText() => IsClipboardFormatAvailable(CF_UNICODETEXT);
        public static bool ContainsText(TextDataFormat format) => ContainsText();
        public static void Clear() { s_local.Clear(); PutText(null); }

        public static void SetDataObject(object data) => SetDataObject(data, false);
        public static void SetDataObject(object data, bool copy) => SetDataObject(data, copy, 10, 100);
        public static void SetDataObject(object data, bool copy, int retryTimes, int retryDelay)
        {
            if (data == null) throw new ArgumentNullException(nameof(data));
            s_local.Clear(); string text = data as string;
            if (data is IDataObject d)
            {
                foreach (var f in d.GetFormats()) { var v = d.GetData(f); if (v != null) s_local[f] = v; }
                text = (d.GetData(DataFormats.UnicodeText) ?? d.GetData(DataFormats.Text)) as string;
            }
            else if (text == null) s_local[data.GetType().FullName] = data;
            PutText(text);
        }
        public static IDataObject GetDataObject()
        {
            var o = new DataObject();
            foreach (var kv in s_local) o.SetData(kv.Key, kv.Value);
            var t = TakeText(); if (t != null) o.SetData(DataFormats.UnicodeText, t);
            return o;
        }
        public static bool ContainsData(string format) => IsText(format) ? ContainsText() : s_local.ContainsKey(format);
        public static object GetData(string format) => IsText(format) ? TakeText() : (s_local.TryGetValue(format, out var v) ? v : null);
        public static void SetData(string format, object data) { if (IsText(format) && data is string s) PutText(s); else s_local[format] = data; }
    }
}
