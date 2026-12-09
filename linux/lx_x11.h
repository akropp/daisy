/* The two halves of the X11 layer (docs/LINUX.md section 6) and what they say to each other. Xlib's headers and
   AppKit's cannot share a file (both define Cursor, Picture, Region, ...), so linux/lx_x11.c speaks Xlib to the
   program with Debian's own X11 headers, and linux/lx_x11mac.m speaks AppKit, CoreText and CGL to the Mac; this header
   uses neither's types. Pixels are 32-bit 0x00RRGGBB (X's TrueColor at depth 24), rows top to bottom. */
#pragma once
#include <stdint.h>

typedef struct mx_win mx_win;

/* AppKit (lx_x11mac.m): the application, windows, events. hidden: windows are made but never shown (tests) */
void mx_init(int hidden, int *screen_w, int *screen_h, int *screen_mm_w, int *screen_mm_h);
mx_win *mx_window_new(uint64_t xid, int x, int y, int w, int h);
void mx_window_show(mx_win *m, int show);
void mx_window_title(mx_win *m, const char *utf8);
void mx_window_frame(mx_win *m, int x, int y, int w, int h);
void mx_window_destroy(mx_win *m);
void mx_window_present(mx_win *m, const uint32_t *px, int w, int h);   /* what the window shows */
void mx_pump(double seconds);          /* run the Mac's events for up to seconds (0: what is waiting) */
/* the Mac's pasteboard as UTF-8 text (mx_paste_get: malloc'd, or 0 when it holds none), and its change count */
char *mx_paste_get(void);
void mx_paste_set(const char *utf8, int n);
long mx_paste_count(void);

/* text with the Mac's fixed-pitch font (CoreText), for X's core fonts: metrics, and drawing into a pixel buffer */
void mx_font_metrics(int px_size, int *ascent, int *descent, int *advance);
void mx_draw_text(uint32_t *px, int w, int h, int x, int baseline, const char *s, int n, uint32_t rgb, int px_size);

/* GLX on CGL: a legacy (2.1) context; making it current on a drawable binds a framebuffer object of the drawable's
   size, which SwapBuffers reads back into the drawable's pixels */
typedef struct mx_gl mx_gl;
mx_gl *mx_gl_new(mx_gl *share);
void mx_gl_free(mx_gl *g);
int mx_gl_make_current(mx_gl *g, uint64_t drawable, int w, int h);   /* g 0: none current */
void mx_gl_swap(mx_gl *g, uint32_t *px, int w, int h);                /* the drawable's framebuffer into px */
unsigned mx_gl_default_fbo(void);      /* the current drawable's framebuffer: what "framebuffer 0" means */
void *mx_gl_override(const char *name);   /* GL entry points the layer answers itself (framebuffer 0) */

/* the Xlib half (lx_x11.c) hears about input and window changes, on the main thread inside mx_pump */
void x11_key(uint64_t win, int press, unsigned keycode, unsigned state, int x, int y);
void x11_button(uint64_t win, int press, unsigned button, unsigned state, int x, int y);
void x11_motion(uint64_t win, unsigned state, int x, int y);
void x11_crossing(uint64_t win, int enter, int x, int y);
void x11_focus(uint64_t win, int in);
void x11_configure(uint64_t win, int x, int y, int w, int h);
void x11_close(uint64_t win);
