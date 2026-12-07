/* An SDL2 program built for Linux against Debian's libsdl2-dev, run with its SDL calls answered by the Mac's SDL2
   (docs/LINUX.md section 6, linux/lx_bridge.c). It opens a window (hidden unless run with "show"), makes a renderer,
   clears to a colour, fills a rectangle, and reads pixels back with SDL_RenderReadPixels: the colour proves the
   narrow (Uint8) arguments arrived, the scale proves float arguments and float results through pointers, and an event
   watch proves a callback from the Mac's SDL into lifted code. With "variadic" it calls SDL_SetError, which the bridge
   cannot carry: the program must stop and name it (the negative control). BAD on a wrong value; "done", status 42. */
#include <SDL.h>
#include <stdio.h>
#include <string.h>

static int watched;
static int SDLCALL watch(void *userdata, SDL_Event *ev) {
    if (ev->type == SDL_USEREVENT && ev->user.code == 1234) (*(int *)userdata)++;
    return 0;
}

int main(int argc, char **argv) {
    int show = argc > 1 && !strcmp(argv[1], "show");
    if (argc > 1 && !strcmp(argv[1], "variadic")) { SDL_SetError("x %d", 5); printf("BAD variadic call returned\n"); return 1; }
    if (SDL_Init(SDL_INIT_VIDEO | SDL_INIT_EVENTS)) { printf("BAD SDL_Init: %s\n", SDL_GetError()); return 1; }
    SDL_version v; SDL_GetVersion(&v);
    printf("SDL %d.%d.%d\n", v.major, v.minor, v.patch);
    SDL_Window *w = SDL_CreateWindow("DAISY Linux SDL2", SDL_WINDOWPOS_CENTERED, SDL_WINDOWPOS_CENTERED, 320, 200,
                                     show ? SDL_WINDOW_SHOWN : SDL_WINDOW_HIDDEN);
    if (!w) { printf("BAD SDL_CreateWindow: %s\n", SDL_GetError()); return 1; }
    int ww = 0, wh = 0; SDL_GetWindowSize(w, &ww, &wh);
    if (ww != 320 || wh != 200) printf("BAD window size %dx%d\n", ww, wh);
    SDL_Renderer *r = SDL_CreateRenderer(w, -1, 0);
    if (!r) { printf("BAD SDL_CreateRenderer: %s\n", SDL_GetError()); return 1; }
    SDL_RendererInfo ri; SDL_GetRendererInfo(r, &ri);
    printf("renderer %s\n", ri.name);
    SDL_RenderSetScale(r, 2.0f, 0.5f);
    float sx = 0, sy = 0; SDL_RenderGetScale(r, &sx, &sy);
    if (sx != 2.0f || sy != 0.5f) printf("BAD scale %g %g\n", sx, sy);
    SDL_RenderSetScale(r, 1.0f, 1.0f);
    SDL_SetRenderDrawColor(r, 0x20, 0x80, 0xc0, 0xff);
    SDL_RenderClear(r);
    SDL_SetRenderDrawColor(r, 0xff, 0x10, 0x00, 0xff);
    SDL_Rect box = {100, 50, 40, 30}; SDL_RenderFillRect(r, &box);
    Uint32 bg = 0, fg = 0; SDL_Rect p0 = {5, 5, 1, 1}, p1 = {110, 60, 1, 1};
    if (SDL_RenderReadPixels(r, &p0, SDL_PIXELFORMAT_ARGB8888, &bg, 4)) printf("BAD read: %s\n", SDL_GetError());
    SDL_RenderReadPixels(r, &p1, SDL_PIXELFORMAT_ARGB8888, &fg, 4);
    printf("pixel (5,5) %08x, pixel (110,60) %08x\n", bg, fg);
    if (bg != 0xff2080c0u) printf("BAD clear colour\n");
    if (fg != 0xffff1000u) printf("BAD rectangle colour\n");
    SDL_RenderPresent(r);
    SDL_AddEventWatch(watch, &watched);
    SDL_Event ev; memset(&ev, 0, sizeof ev); ev.type = SDL_USEREVENT; ev.user.code = 1234;
    SDL_PushEvent(&ev);
    while (SDL_PollEvent(&ev)) {}
    if (watched != 1) printf("BAD event watch ran %d times\n", watched);
    printf("event watch ran %d time(s)\n", watched);
    if (show) SDL_Delay(1500);
    SDL_DelEventWatch(watch, &watched);
    SDL_DestroyRenderer(r); SDL_DestroyWindow(w); SDL_Quit();
    printf("done\n");
    return 42;
}
