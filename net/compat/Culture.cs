using System.Globalization;
using DAISY.Compat;

namespace System
{
    // Windows 10 and later answer a well-formed language tag they hold no data for with a made-up culture that carries
    // the tag (LOCALE_CUSTOM_UNSPECIFIED, its native name naming the tag); the Mac's ICU refuses a private-use tag such
    // as "de-x-franconia" and .NET throws CultureNotFoundException. Greenshot ships language files named that way and
    // relies on the Windows answer: a native name that contains the tag tells it to read the name from the file.
    [Redirect("System.Globalization.CultureInfo", Always = true)]
    public static class CultureInfoCompat
    {
        // only this member: netfix matches a redirect by name and parameter count, and GetCultureInfo(string) would
        // also catch GetCultureInfo(int)
        public static CultureInfo GetCultureInfoByIetfLanguageTag(string name) => Tagged(name) ?? CultureInfo.GetCultureInfoByIetfLanguageTag(name);

        // a tag with a private-use part ("-x-") over a language the system knows; anything else goes to .NET unchanged
        static CultureInfo Tagged(string name)
        {
            if (string.IsNullOrEmpty(name)) return null;
            int x = name.IndexOf("-x-", StringComparison.OrdinalIgnoreCase);
            if (x <= 0) return null;
            string b = name.Substring(0, x);
            foreach (var c in CultureInfo.GetCultures(CultureTypes.AllCultures))
                if (string.Equals(c.Name, b, StringComparison.OrdinalIgnoreCase)) return new TaggedCulture(name, c.Name);
            return null;
        }
    }

    sealed class TaggedCulture : CultureInfo
    {
        readonly string _tag;
        public TaggedCulture(string tag, string known) : base(known, false) { _tag = tag; }
        public override string Name => _tag;
        public override int LCID => 0x1000;   // LOCALE_CUSTOM_UNSPECIFIED
        public override string NativeName => base.NativeName + " (" + _tag + ")";
        public override string EnglishName => base.EnglishName + " (" + _tag + ")";
        public override string DisplayName => base.DisplayName + " (" + _tag + ")";
    }
}
