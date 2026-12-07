/* Windows functions .NET Framework programs and WinForms reach (KeePass: DPI hosting, desktops, input state, theme
   text, metafiles, DPAPI's neighbours). Real answers where the Mac has one; clean Windows failures elsewhere, so a
   program's own error path runs instead of a missing-function exception. Neighbours in other files are reached through
   DAISY's export table (in a native build each file's functions are its own). */
#include "w64.h"
#include <string.h>
#include <CoreGraphics/CoreGraphics.h>
void *w64_module(const char *), *w64_proc(void *, const char *);
#define NB(dll, fn, T) static T fn##_p; if (!fn##_p) fn##_p = (T)w64_proc(w64_module(dll), #fn)
static void seterr(uint32_t e) { typedef WINAPI64 void (*F)(uint32_t); NB("kernel32.dll", SetLastError, F); if (SetLastError_p) SetLastError_p(e); }

/* ---- user32: desktops and window stations (one of each, always open) */
W64(user32, CreateDesktopW, void *, const uint16_t *n, const uint16_t *d, void *dm, uint32_t f, uint32_t a, void *sa) { return (void *)(uint64_t)0x5158; }
W64(user32, OpenInputDesktop, void *, uint32_t f, int inh, uint32_t a) { return (void *)(uint64_t)0x5158; }
W64(user32, CloseDesktop, int, void *h) { return 1; }
W64(user32, SwitchDesktop, int, void *h) { return 1; }
W64(user32, SetThreadDesktop, int, void *h) { return 1; }
W64(user32, CloseWindowStation, int, void *h) { return 1; }
/* input */
W64(user32, BlockInput, int, int b) { seterr(5); return 0; }   /* a program may not freeze the Mac's input */
W64(user32, GetLastInputInfo, int, uint32_t *li) {   /* LASTINPUTINFO: the tick of the user's last input, from the system's idle time */
    if (!li || li[0] < 8) { seterr(87); return 0; } typedef WINAPI64 uint32_t (*F)(void); NB("kernel32.dll", GetTickCount, F);
    double idle = CGEventSourceSecondsSinceLastEventType(kCGEventSourceStateCombinedSessionState, kCGAnyInputEventType);
    li[1] = (GetTickCount_p ? GetTickCount_p() : 0) - (uint32_t)(idle * 1000); return 1; }
W64(user32, GetPhysicalCursorPos, int, int32_t *p) { typedef WINAPI64 int (*F)(int32_t *); NB("user32.dll", GetCursorPos, F); return GetCursorPos_p ? GetCursorPos_p(p) : 0; }
W64(user32, SetKeyboardState, int, const uint8_t *k) { return 1; }
W64(user32, MapVirtualKeyExW, uint32_t, uint32_t c, uint32_t t, void *hkl) { typedef WINAPI64 uint32_t (*F)(uint32_t, uint32_t); NB("user32.dll", MapVirtualKeyW, F); return MapVirtualKeyW_p ? MapVirtualKeyW_p(c, t) : 0; }
W64(user32, MapVirtualKeyExA, uint32_t, uint32_t c, uint32_t t, void *hkl) { return w_user32_MapVirtualKeyExW(c, t, hkl); }
W64(user32, VkKeyScanExW, int16_t, uint16_t ch, void *hkl) { typedef WINAPI64 int16_t (*F)(uint16_t); NB("user32.dll", VkKeyScanW, F); return VkKeyScanW_p ? VkKeyScanW_p(ch) : -1; }
W64(user32, VkKeyScanExA, int16_t, char ch, void *hkl) { return w_user32_VkKeyScanExW((uint8_t)ch, hkl); }
W64(user32, ToUnicodeEx, int, uint32_t vk, uint32_t sc, const uint8_t *ks, uint16_t *o, int n, uint32_t f, void *hkl) { typedef WINAPI64 int (*F)(uint32_t, uint32_t, const uint8_t *, uint16_t *, int, uint32_t); NB("user32.dll", ToUnicode, F); return ToUnicode_p ? ToUnicode_p(vk, sc, ks, o, n, f) : 0; }
W64(user32, OemKeyScan, uint32_t, uint16_t c) { int16_t v = w_user32_VkKeyScanExW(c, 0); return v == -1 ? 0xffffffff : (uint32_t)(v & 0xff) | (uint32_t)(v & 0x700) << 8; }
/* DPI: the same answers as GetProcessDpiAwareness (system aware, 96 dpi) */
W64(user32, IsProcessDPIAware, int, void) { return 1; }
W64(user32, SetThreadDpiAwarenessContext, void *, void *c) { return (void *)(int64_t)-2; }   /* the previous context: system aware */
W64(user32, GetThreadDpiHostingBehavior, int, void) { return 0; }   /* DPI_HOSTING_BEHAVIOR_DEFAULT */
W64(user32, SetThreadDpiHostingBehavior, int, int b) { return 0; }
/* messages */
W64(user32, SendMessageTimeoutA, int64_t, void *h, uint32_t m, uint64_t w, int64_t l, uint32_t f, uint32_t t, uint64_t *r) { typedef WINAPI64 int64_t (*F)(void *, uint32_t, uint64_t, int64_t); NB("user32.dll", SendMessageA, F); int64_t v = SendMessageA_p ? SendMessageA_p(h, m, w, l) : 0; if (r) *r = (uint64_t)v; return 1; }
/* accessibility event hooks: none fire on the Mac side; the hook is accepted */
W64(user32, SetWinEventHook, void *, uint32_t a, uint32_t b, void *m, void *p, uint32_t pid, uint32_t tid, uint32_t f) { return (void *)(uint64_t)0x5159; }
W64(user32, UnhookWinEvent, int, void *h) { return 1; }
W64(user32, ShutdownBlockReasonCreate, int, void *w, const uint16_t *r) { return 1; }
W64(user32, ShutdownBlockReasonDestroy, int, void *w) { return 1; }
W64(user32, DrawAnimatedRects, int, void *w, int a, const void *f, const void *t) { return 1; }
W64(user32, GetGuiResources, uint32_t, void *p, uint32_t f) { return 32; }

/* ---- uxtheme: themes are off here (OpenThemeData returns no theme), so these see no theme and say so; the two that
   draw or measure text do it with GDI, as Windows does for an unthemed part */
#define E_FAIL_ 0x80004005u
W64(uxtheme, DrawThemeText, uint32_t, void *t, void *dc, int p, int s, const uint16_t *x, int n, uint32_t f, uint32_t f2, const int32_t *r) {
    typedef WINAPI64 int (*F)(void *, const uint16_t *, int, int32_t *, uint32_t); NB("user32.dll", DrawTextW, F); if (!DrawTextW_p || !r) return E_FAIL_; int32_t q[4] = {r[0], r[1], r[2], r[3]}; DrawTextW_p(dc, x, n, q, f); return 0; }
W64(uxtheme, GetThemeTextExtent, uint32_t, void *t, void *dc, int p, int s, const uint16_t *x, int n, uint32_t f, const int32_t *b, int32_t *o) {
    typedef WINAPI64 int (*F)(void *, const uint16_t *, int, int32_t *, uint32_t); NB("user32.dll", DrawTextW, F); if (!DrawTextW_p || !o) return E_FAIL_;
    o[0] = b ? b[0] : 0; o[1] = b ? b[1] : 0; o[2] = b ? b[2] : 0; o[3] = b ? b[3] : 0; DrawTextW_p(dc, x, n, o, f | 0x400); return 0; }   /* DT_CALCRECT */
W64(uxtheme, GetThemeTextMetrics, uint32_t, void *t, void *dc, int p, int s, void *tm) { typedef WINAPI64 int (*F)(void *, void *); NB("gdi32.dll", GetTextMetricsW, F); return GetTextMetricsW_p && GetTextMetricsW_p(dc, tm) ? 0 : E_FAIL_; }
W64(uxtheme, GetCurrentThemeName, uint32_t, uint16_t *f, int nf, uint16_t *c, int nc, uint16_t *s, int ns) { if (f && nf) f[0] = 0; if (c && nc) c[0] = 0; if (s && ns) s[0] = 0; return E_FAIL_; }
W64(uxtheme, GetThemeAppProperties, uint32_t, void) { return 0; }
W64(uxtheme, SetThemeAppProperties, void, uint32_t f) {}
W64(uxtheme, IsThemePartDefined, int, void *t, int p, int s) { return 0; }
W64(uxtheme, IsThemeBackgroundPartiallyTransparent, int, void *t, int p, int s) { return 0; }
W64(uxtheme, GetThemeSysBool, int, void *t, int id) { return 0; }
W64(uxtheme, GetThemeSysInt, uint32_t, void *t, int id, int *v) { if (v) *v = 0; return E_FAIL_; }
#define TFAIL(n) W64(uxtheme, n, uint32_t, void *t) { return E_FAIL_; }
TFAIL(DrawThemeEdge) TFAIL(GetThemeBackgroundExtent) TFAIL(GetThemeBackgroundRegion) TFAIL(GetThemeBool) TFAIL(GetThemeDocumentationProperty)
TFAIL(GetThemeEnumValue) TFAIL(GetThemeFilename) TFAIL(GetThemeInt) TFAIL(GetThemeMargins) TFAIL(GetThemePosition) TFAIL(GetThemeString) TFAIL(HitTestThemeBackground)

/* ---- gdi32: brush origin and world transform as a plain DC has them; enhanced metafiles are not recorded here */
W64(gdi32, GetBrushOrgEx, int, void *dc, int32_t *p) { if (p) p[0] = p[1] = 0; return 1; }
W64(gdi32, GetWorldTransform, int, void *dc, float *x) { if (!x) return 0; x[0] = 1; x[1] = 0; x[2] = 0; x[3] = 1; x[4] = 0; x[5] = 0; return 1; }
W64(gdi32, ResetDCW, void *, void *dc, const void *dm) { return dc; }
W64(gdi32, CreateHalftonePalette, void *, void *dc) { typedef WINAPI64 void *(*F)(int); NB("gdi32.dll", GetStockObject, F); return GetStockObject_p ? GetStockObject_p(15) : 0; }   /* DEFAULT_PALETTE */
W64(gdi32, GetPaletteEntries, uint32_t, void *p, uint32_t s, uint32_t n, void *o) { return 0; }
W64(gdi32, GetSystemPaletteEntries, uint32_t, void *dc, uint32_t s, uint32_t n, void *o) { return 0; }
W64(gdi32, CreateEnhMetaFileW, void *, void *dc, const uint16_t *f, const void *r, const uint16_t *d) { seterr(120); return 0; }
W64(gdi32, CloseEnhMetaFile, void *, void *dc) { return 0; }
W64(gdi32, DeleteEnhMetaFile, int, void *h) { return h != 0; }
W64(gdi32, DeleteMetaFile, int, void *h) { return h != 0; }
W64(gdi32, EnumEnhMetaFile, int, void *dc, void *h, void *p, void *d, const void *r) { return 0; }

/* ---- the rest a Framework program may touch, answered as Windows answers when the service is not there */
W64(kernel32, MoveFileTransactedW, int, const uint16_t *a, const uint16_t *b, void *p, void *d, uint32_t f, void *t) { seterr(50); return 0; }   /* ERROR_NOT_SUPPORTED */
W64(imm32, ImmDisableIME, int, uint32_t t) { return 1; }
W64(shell32, SHChangeNotify, void, int e, uint32_t f, const void *a, const void *b) {}
W64(shlwapi, PathRelativePathToW, int, uint16_t *o, const uint16_t *f, uint32_t fa, const uint16_t *t, uint32_t ta) { return 0; }
W64(dwmapi, DwmInvalidateIconicBitmaps, uint32_t, void *w) { return 0; }
W64(dwmapi, DwmSetIconicThumbnail, uint32_t, void *w, void *b, uint32_t f) { return 0; }
W64(dwmapi, DwmSetIconicLivePreviewBitmap, uint32_t, void *w, void *b, void *p, uint32_t f) { return 0; }
W64(advapi32, OpenEventLogW, void *, const uint16_t *s, const uint16_t *n) { seterr(1722); return 0; }   /* the event log service is not available */
W64(advapi32, CloseEventLog, int, void *h) { return 1; }
W64(advapi32, ClearEventLogW, int, void *h, const uint16_t *b) { seterr(6); return 0; }
W64(advapi32, ReadEventLogW, int, void *h, uint32_t f, uint32_t o, void *b, uint32_t n, uint32_t *r, uint32_t *m) { seterr(6); return 0; }
W64(advapi32, GetNumberOfEventLogRecords, int, void *h, uint32_t *n) { if (n) *n = 0; return 1; }
W64(advapi32, GetOldestEventLogRecord, int, void *h, uint32_t *n) { if (n) *n = 0; return 1; }
W64(advapi32, NotifyChangeEventLog, int, void *h, void *e) { return 1; }
W64(advapi32, RegLoadMUIStringW, int32_t, void *k, const uint16_t *v, uint16_t *o, uint32_t n, uint32_t *u, uint32_t f, const uint16_t *d) { return 2; }   /* ERROR_FILE_NOT_FOUND: the caller reads the plain value */
W64(advapi32, PerfStartProvider, uint32_t, void *g, void *c, void **h) { if (h) *h = 0; return 0; }
W64(advapi32, PerfStopProvider, uint32_t, void *h) { return 0; }
W64(advapi32, PerfSetCounterSetInfo, uint32_t, void *h, void *t, uint32_t n) { return 0; }
W64(advapi32, PerfCreateInstance, void *, void *h, const void *g, const uint16_t *n, uint32_t i) { return 0; }
W64(advapi32, PerfDeleteInstance, uint32_t, void *h, void *i) { return 0; }
W64(advapi32, PerfSetCounterRefValue, uint32_t, void *h, void *i, uint32_t c, void *a) { return 0; }
W64(uiautomationcore, UiaDisconnectProvider, uint32_t, void *p) { return 0; }
W64(uiautomationcore, UiaRaiseNotificationEvent, uint32_t, void *p, int k, int pr, void *d, void *a) { return 0; }
W64(uiautomationcore, UiaRaiseStructureChangedEvent, uint32_t, void *p, int t, int *r, int n) { return 0; }
W64(uiautomationcore, UiaGetReservedNotSupportedValue, uint32_t, void **v) { if (v) *v = 0; return 0; }
W64(oleacc, LresultFromObject, int64_t, const void *r, uint64_t w, void *u) { return 0x80004002; }   /* E_NOINTERFACE */
W64(oleacc, CreateStdAccessibleObject, uint32_t, void *w, int32_t id, const void *r, void **o) { if (o) *o = 0; return 0x80004002; }

/* ---- wer: Windows Error Reporting. The Mac has its own crash reporter; a program's exclusion request is accepted. */
W64(wer, WerAddExcludedApplication, uint32_t, const uint16_t *exe, int all) { return 0; }
W64(wer, WerRemoveExcludedApplication, uint32_t, const uint16_t *exe, int all) { return 0; }
