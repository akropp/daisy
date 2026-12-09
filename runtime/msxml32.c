/* MSXML's DOM for 32-bit programs: the document object CoCreateInstance(CLSID_DOMDocument...) gives, read-only.
   MFC reads a ribbon from an XML resource this way (CMFCRibbonBar::LoadFromResource makes a DOMDocument60, loads the
   resource through an IStream, then walks it with selectSingleNode, selectNodes and get_text); with no document the
   ribbon came up without the tabs and buttons the resource holds, and nothing said so.

   What is here: load (a stream or a file) and loadXML; elements, attributes, text and CDATA; the tree walk
   (childNodes, firstChild, nextSibling, parentNode, attributes, ...); get_text, get_nodeName, get_nodeValue,
   getAttribute; selectNodes and selectSingleNode for paths of names ("a/b", "*", ".", "..", "//a", "@a"). A method
   that is not here (everything that changes a document, XSLT, schemas, predicates in a path) answers E_NOTIMPL and
   names itself once. Comments, processing instructions and the DOCTYPE are read past, not kept as nodes.

   One tree is one allocation unit: it is freed when the program has released every object it was handed from it. */
#include "pe2.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { N_ELEM = 1, N_ATTR = 2, N_TEXT = 3, N_CDATA = 4, N_DOC = 9 };
typedef struct xtree { int refs; struct xnode *doc; } xtree;
typedef struct xnode { uint32_t vtbl, ref; int type; xtree *tree; struct xnode *parent, *kid, *last, *next, *prev, *attr, *lastattr;
                       uint16_t *name, *text; int keepws; } xnode;
typedef struct { uint32_t vtbl, ref; xtree *tree; xnode **v; uint32_t n, at; } xlist;   /* a node list or an attribute map */

static uint32_t g_vt_doc, g_vt_elem, g_vt_node, g_vt_list, g_vt_map;

#define E_NOTIMPL32 0x80004001u
#define E_NOINTERFACE32 0x80004002u
#define E_POINTER32 0x80004003u
#define E_FAIL32 0x80004005u
#define E_INVALIDARG32 0x80070057u
/* a method that is not implemented: E_NOTIMPL, named once */
#define XSTUB(iface, m, n) COM(iface, m, n) { static int said; if (!said) { said = 1; fprintf(stderr, "pe2: msxml: " #iface "::" #m " is not implemented yet (E_NOTIMPL)\n"); } return E_NOTIMPL32; }

/* ---- strings ---- */
static uint32_t xlen(const uint16_t *s) { uint32_t n = 0; if (s) while (s[n]) n++; return n; }
static uint16_t *xdup(const uint16_t *s, uint32_t n) { uint16_t *d = malloc(2 * (n + 1)); memcpy(d, s, 2 * n); d[n] = 0; return d; }
static int xeq(const uint16_t *a, const uint16_t *b, uint32_t nb) { uint32_t i = 0; for (; i < nb; i++) if (!a[i] || a[i] != b[i]) return 0; return !a[i]; }
static uint32_t xbstr(const uint16_t *s, uint32_t n) {   /* a BSTR as oleaut32 makes them (SysFreeString frees it) */
    uint8_t *b = lo_alloc(4 + 2 * n + 2, 0); if (!b) return 0;
    uint32_t bytes = 2 * n; memcpy(b, &bytes, 4); if (n) memcpy(b + 4, s, 2 * n); b[4 + 2 * n] = b[5 + 2 * n] = 0; return A32(b) + 4;
}
typedef struct { uint16_t *p; uint32_t n, cap; } xbuf;
static void xput(xbuf *b, const uint16_t *s, uint32_t n) {
    if (b->n + n + 1 > b->cap) { b->cap = (b->n + n + 1) * 2 + 32; b->p = realloc(b->p, 2 * b->cap); }
    if (n) memcpy(b->p + b->n, s, 2 * n); b->n += n; b->p[b->n] = 0;
}
static void xputc(xbuf *b, uint32_t c) {
    uint16_t u[2]; if (c >= 0x10000 && c < 0x110000) { c -= 0x10000; u[0] = 0xd800 | (c >> 10); u[1] = 0xdc00 | (c & 0x3ff); xput(b, u, 2); } else { u[0] = (uint16_t)c; xput(b, u, 1); }
}

/* ---- the tree ---- */
static xnode *xnew(xtree *t, int type, const uint16_t *name, uint32_t nn) {
    uint32_t vt = type == N_DOC ? g_vt_doc : type == N_ELEM ? g_vt_elem : g_vt_node;
    xnode *x = com_new(vt, sizeof *x); if (!x) return 0;
    x->ref = 0; x->type = type; x->tree = t; if (name) x->name = xdup(name, nn); return x;
}
static void xlink(xnode *p, xnode *k) { k->parent = p; k->prev = p->last; if (p->last) p->last->next = k; else p->kid = k; p->last = k; }
static void xlinkattr(xnode *p, xnode *k) { k->parent = p; k->prev = p->lastattr; if (p->lastattr) p->lastattr->next = k; else p->attr = k; p->lastattr = k; }
static void xfree(xnode *x) {
    for (xnode *k = x->kid, *n; k; k = n) { n = k->next; xfree(k); }
    for (xnode *k = x->attr, *n; k; k = n) { n = k->next; xfree(k); }
    free(x->name); free(x->text); lo_free(x);
}
static void xdrop(xtree *t) { if (--t->refs > 0) return; if (t->doc) xfree(t->doc); free(t); }
/* an object handed to the program: one more reference on it and on its tree */
static uint32_t xout(xnode *x) { if (!x) return 0; x->ref++; x->tree->refs++; return A32(x); }
static uint32_t xret(uint32_t out, xnode *x) { if (!out) return E_POINTER32; PUTOBJ(out, xout(x)); return x ? 0 : 1; }   /* S_FALSE and NULL when there is none */

/* ---- the parser: UTF-16 in, a tree out; 0 when the text is not well formed ---- */
typedef struct { const uint16_t *s; uint32_t i, n; xtree *t; int keepws; } xparse;
static int xsp(uint16_t c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }
static int xnamec(uint16_t c) { return c && !xsp(c) && c != '<' && c != '>' && c != '/' && c != '=' && c != '"' && c != '\'' && c != '&'; }
static int xat(xparse *p, const char *lit) { uint32_t k = 0; for (; lit[k]; k++) if (p->i + k >= p->n || p->s[p->i + k] != (uint8_t)lit[k]) return 0; return 1; }
static int xskipto(xparse *p, const char *lit) { for (; p->i < p->n; p->i++) if (xat(p, lit)) { p->i += (uint32_t)strlen(lit); return 1; } return 0; }
/* character data up to `end` with the references replaced (&lt; &amp; &#65; ...); line ends become \n as XML says */
static uint16_t *xchars(const uint16_t *s, uint32_t n, int refs) {
    xbuf b = {0}; xput(&b, 0, 0);
    for (uint32_t i = 0; i < n; i++) {
        uint16_t c = s[i];
        if (c == '\r') { if (i + 1 < n && s[i + 1] == '\n') continue; xputc(&b, '\n'); continue; }
        if (c != '&' || !refs) { xput(&b, &c, 1); continue; }
        uint32_t j = i + 1; while (j < n && s[j] != ';' && j - i < 12) j++;
        if (j >= n || s[j] != ';') { xput(&b, &c, 1); continue; }
        char e[12]; uint32_t k = 0; for (uint32_t q = i + 1; q < j; q++) e[k++] = s[q] < 128 ? (char)s[q] : '?'; e[k] = 0;
        uint32_t v = 0;
        if (!strcmp(e, "lt")) v = '<'; else if (!strcmp(e, "gt")) v = '>'; else if (!strcmp(e, "amp")) v = '&'; else if (!strcmp(e, "quot")) v = '"'; else if (!strcmp(e, "apos")) v = '\'';
        else if (e[0] == '#') v = (uint32_t)strtoul(e + ((e[1] | 32) == 'x' ? 2 : 1), 0, (e[1] | 32) == 'x' ? 16 : 10);
        if (!v) { xput(&b, &c, 1); continue; }
        xputc(&b, v); i = j;
    }
    return b.p;
}
static int xallsp(const uint16_t *s, uint32_t n) { for (uint32_t i = 0; i < n; i++) if (!xsp(s[i])) return 0; return 1; }
static int xelement(xparse *p, xnode *parent, int depth) {
    if (depth > 2000) return 0;
    p->i++;                                                   /* '<' */
    uint32_t a = p->i; while (p->i < p->n && xnamec(p->s[p->i])) p->i++;
    if (p->i == a) return 0;
    xnode *e = xnew(p->t, N_ELEM, p->s + a, p->i - a); if (!e) return 0; e->keepws = p->keepws; xlink(parent, e);
    for (;;) {                                                /* attributes */
        while (p->i < p->n && xsp(p->s[p->i])) p->i++;
        if (p->i >= p->n) return 0;
        if (p->s[p->i] == '>') { p->i++; break; }
        if (p->s[p->i] == '/') { if (p->i + 1 >= p->n || p->s[p->i + 1] != '>') return 0; p->i += 2; return 1; }
        uint32_t na = p->i; while (p->i < p->n && xnamec(p->s[p->i])) p->i++;
        uint32_t nz = p->i; if (nz == na) return 0;
        while (p->i < p->n && xsp(p->s[p->i])) p->i++;
        if (p->i >= p->n || p->s[p->i] != '=') return 0; p->i++;
        while (p->i < p->n && xsp(p->s[p->i])) p->i++;
        if (p->i >= p->n || (p->s[p->i] != '"' && p->s[p->i] != '\'')) return 0;
        uint16_t q = p->s[p->i++]; uint32_t va = p->i; while (p->i < p->n && p->s[p->i] != q) p->i++;
        if (p->i >= p->n) return 0;
        xnode *at = xnew(p->t, N_ATTR, p->s + na, nz - na); if (!at) return 0; at->text = xchars(p->s + va, p->i - va, 1); xlinkattr(e, at); p->i++;
    }
    for (;;) {                                                /* content, up to the end tag */
        uint32_t ta = p->i; while (p->i < p->n && p->s[p->i] != '<') p->i++;
        if (p->i > ta && (p->keepws || !xallsp(p->s + ta, p->i - ta))) { xnode *t = xnew(p->t, N_TEXT, 0, 0); if (!t) return 0; t->text = xchars(p->s + ta, p->i - ta, 1); xlink(e, t); }
        if (p->i >= p->n) return 0;
        if (xat(p, "<!--")) { if (!xskipto(p, "-->")) return 0; continue; }
        if (xat(p, "<![CDATA[")) { p->i += 9; uint32_t ca = p->i; if (!xskipto(p, "]]>")) return 0; xnode *t = xnew(p->t, N_CDATA, 0, 0); if (!t) return 0; t->text = xchars(p->s + ca, p->i - 3 - ca, 0); xlink(e, t); continue; }
        if (xat(p, "<?")) { if (!xskipto(p, "?>")) return 0; continue; }
        if (xat(p, "</")) {
            p->i += 2; uint32_t ea = p->i; while (p->i < p->n && xnamec(p->s[p->i])) p->i++;
            if (!xeq(e->name, p->s + ea, p->i - ea)) return 0;
            while (p->i < p->n && xsp(p->s[p->i])) p->i++;
            if (p->i >= p->n || p->s[p->i] != '>') return 0; p->i++; return 1;
        }
        if (!xelement(p, e, depth + 1)) return 0;
    }
}
/* the document's children from `s`; 1 when it held exactly one well-formed root element */
static int xparse_doc(xnode *doc, const uint16_t *s, uint32_t n) {
    xparse p = {s, 0, n, doc->tree, doc->keepws}; int roots = 0;
    if (n && s[0] == 0xfeff) p.i = 1;
    for (;;) {
        while (p.i < p.n && xsp(p.s[p.i])) p.i++;
        if (p.i >= p.n) break;
        if (p.s[p.i] != '<') return 0;
        if (xat(&p, "<?")) { if (!xskipto(&p, "?>")) return 0; continue; }
        if (xat(&p, "<!--")) { if (!xskipto(&p, "-->")) return 0; continue; }
        if (xat(&p, "<!")) {                                  /* DOCTYPE, with an internal subset in [ ] */
            int sq = 0; for (; p.i < p.n; p.i++) { if (p.s[p.i] == '[') sq++; else if (p.s[p.i] == ']') sq--; else if (p.s[p.i] == '>' && sq <= 0) break; }
            if (p.i >= p.n) return 0; p.i++; continue;
        }
        if (roots++ || !xelement(&p, doc, 0)) return 0;
    }
    return roots == 1;
}
/* the bytes of an XML file as UTF-16: a byte order mark or the encoding the declaration names decides; UTF-8 otherwise */
static uint16_t *xdecode(const uint8_t *b, uint32_t n, uint32_t *out) {
    xbuf o = {0}; xput(&o, 0, 0);
    if (n >= 2 && ((b[0] == 0xff && b[1] == 0xfe) || (b[0] == 0xfe && b[1] == 0xff) || (b[0] == '<' && !b[1]) || (!b[0] && b[1] == '<'))) {
        int be = b[0] == 0xfe || !b[0]; uint32_t i = (b[0] == 0xff || b[0] == 0xfe) ? 2 : 0;
        for (; i + 1 < n; i += 2) { uint16_t c = be ? (uint16_t)(b[i] << 8 | b[i + 1]) : (uint16_t)(b[i] | b[i + 1] << 8); xput(&o, &c, 1); }
        *out = o.n; return o.p;
    }
    uint32_t i = (n >= 3 && b[0] == 0xef && b[1] == 0xbb && b[2] == 0xbf) ? 3 : 0; int latin = 0;
    if (!i && n > 5 && !memcmp(b, "<?xml", 5)) {             /* <?xml ... encoding="..." ?> */
        char h[200]; uint32_t k = 0; while (k < n && k < sizeof h - 1 && b[k] != '>') { h[k] = (char)(b[k] | (b[k] >= 'A' && b[k] <= 'Z' ? 32 : 0)); k++; } h[k] = 0;
        const char *e = strstr(h, "encoding"); if (e && (strstr(e, "8859-1") || strstr(e, "1252") || strstr(e, "ascii"))) latin = 1;
    }
    while (i < n) {
        uint32_t c = b[i++];
        if (c >= 0x80 && !latin) {
            int more = c >= 0xf0 ? 3 : c >= 0xe0 ? 2 : c >= 0xc0 ? 1 : -1;
            if (more < 0 || i + more > n) c = 0xfffd;
            else { c &= 0x3f >> more; for (int k = 0; k < more; k++) c = c << 6 | (b[i++] & 0x3f); }
        }
        xputc(&o, c);
    }
    *out = o.n; return o.p;
}
/* load new contents into a document; the old ones go (a program holding a node of them keeps a tree that is never freed) */
static int xload(xnode *doc, const uint16_t *s, uint32_t n) {
    for (xnode *k = doc->kid, *nx; k; k = nx) { nx = k->next; if (doc->tree->refs == (int)doc->ref) xfree(k); }
    doc->kid = doc->last = 0;
    if (xparse_doc(doc, s, n)) return 1;
    for (xnode *k = doc->kid, *nx; k; k = nx) { nx = k->next; xfree(k); }
    doc->kid = doc->last = 0; return 0;
}

/* ---- lists ---- */
static uint32_t xlist_out(xtree *t, uint32_t vt, xnode **v, uint32_t n) {
    xlist *l = com_new(vt, sizeof *l); if (!l) { free(v); return 0; }
    l->tree = t; t->refs++; l->v = v; l->n = n; return A32(l);
}
typedef struct { xnode **v; uint32_t n, cap; } xvec;
static void xpush(xvec *v, xnode *x) { for (uint32_t i = 0; i < v->n; i++) if (v->v[i] == x) return; if (v->n == v->cap) { v->cap = v->cap * 2 + 8; v->v = realloc(v->v, v->cap * sizeof *v->v); } v->v[v->n++] = x; }
static void xdesc(xvec *v, xnode *x) { xpush(v, x); for (xnode *k = x->kid; k; k = k->next) xdesc(v, k); }
/* a path of names from `from`: steps "name", "*", ".", "..", "@name", "text()", after "/" (children) or "//"
   (descendants); a leading "/" starts at the document. 0 when the path uses something else (a predicate, an axis) */
static int xselect(xnode *from, const uint16_t *q, xvec *res) {
    xvec cur = {0}; uint32_t i = 0, n = xlen(q); int deep = 0;
    if (n && q[0] == '/') { xpush(&cur, from->tree->doc); i = 1; if (n > 1 && q[1] == '/') { deep = 1; i = 2; } } else xpush(&cur, from);
    while (i <= n) {
        uint32_t a = i; while (i < n && q[i] != '/') i++;
        const uint16_t *st = q + a; uint32_t sn = i - a;
        for (uint32_t k = 0; k < sn; k++) if (st[k] == '[' || st[k] == ':' || st[k] == '|' || (st[k] == '(' && !(sn == 6 && st[0] == 't'))) { free(cur.v); return 0; }
        if (!sn) { free(cur.v); return 0; }
        xvec nx = {0};
        for (uint32_t c = 0; c < cur.n; c++) {
            xvec base = {0}; if (deep) xdesc(&base, cur.v[c]); else xpush(&base, cur.v[c]);
            for (uint32_t b = 0; b < base.n; b++) {
                xnode *x = base.v[b];
                if (sn == 1 && st[0] == '.') xpush(&nx, x);
                else if (sn == 2 && st[0] == '.' && st[1] == '.') { if (x->parent) xpush(&nx, x->parent); }
                else if (st[0] == '@') { for (xnode *k = x->attr; k; k = k->next) if ((sn == 2 && st[1] == '*') || xeq(k->name, st + 1, sn - 1)) xpush(&nx, k); }
                else if (st[sn - 1] == ')') { for (xnode *k = x->kid; k; k = k->next) if (k->type == N_TEXT || k->type == N_CDATA) xpush(&nx, k); }
                else for (xnode *k = x->kid; k; k = k->next) if (k->type == N_ELEM && ((sn == 1 && st[0] == '*') || xeq(k->name, st, sn))) xpush(&nx, k);
            }
            free(base.v);
        }
        free(cur.v); cur = nx; deep = 0;
        if (i >= n) break;
        i++; if (i < n && q[i] == '/') { deep = 1; i++; }
    }
    *res = cur; return 1;
}
static void xunknown_path(const uint16_t *q) { char *u = w2u(q); fprintf(stderr, "pe2: msxml: the path \"%s\" uses XPath this reader does not have; it matched nothing\n", u ? u : "?"); free(u); }

static void xtext(xnode *x, xbuf *b) { if (x->type != N_ELEM && x->type != N_DOC) { xput(b, x->text, xlen(x->text)); return; } for (xnode *k = x->kid; k; k = k->next) xtext(k, b); }
static const uint16_t *xname(xnode *x, uint32_t *n) {
    static const uint16_t tx[] = {'#','t','e','x','t',0}, cd[] = {'#','c','d','a','t','a','-','s','e','c','t','i','o','n',0}, dc[] = {'#','d','o','c','u','m','e','n','t',0};
    const uint16_t *s = x->type == N_TEXT ? tx : x->type == N_CDATA ? cd : x->type == N_DOC ? dc : x->name; *n = xlen(s); return s;
}
static void xvariant_str(uint32_t out, const uint16_t *s) {   /* VARIANT: VT_BSTR, or VT_NULL when there is no value */
    uint8_t *v = P(out); memset(v, 0, 16); if (!s) { v[0] = 1; return; } v[0] = 8; *(uint32_t *)(v + 8) = xbstr(s, xlen(s));
}

/* ---- IXMLDOMNode: every node's first 43 methods (a document and an element have these same ones) ---- */
static int xiid(const uint32_t *g, xnode *x) {
    static const uint32_t tail[3] = {0x11d27b36, 0xc0000eb2, 0x603e984f};
    if ((g[0] == 0 || g[0] == 0x00020400) && g[1] == 0 && g[2] == 0xc0 && g[3] == 0x46000000) return 1;   /* IUnknown, IDispatch */
    if (memcmp(g + 1, tail, 12)) return 0;
    if (g[0] == 0x2933bf80) return 1;                                                                     /* IXMLDOMNode */
    if (x->type == N_ELEM) return g[0] == 0x2933bf86;                                                     /* IXMLDOMElement */
    if (x->type == N_DOC) return g[0] == 0x2933bf81 || g[0] == 0x2933bf95 || g[0] == 0x2933bf96;          /* IXMLDOMDocument, 2, 3 */
    return 0;
}
COM(IXMLDOMNode, QueryInterface, 3) { xnode *x = P(a[0]); if (!a[2]) return E_POINTER32; if (xiid(P(a[1]), x)) { PUTOBJ(a[2], xout(x)); return 0; } PUTOBJ(a[2], 0); return E_NOINTERFACE32; }
COM(IXMLDOMNode, AddRef, 1) { xnode *x = P(a[0]); x->tree->refs++; return ++x->ref; }
COM(IXMLDOMNode, Release, 1) { xnode *x = P(a[0]); uint32_t r = x->ref ? --x->ref : 0; xdrop(x->tree); return r; }
COM(IXMLDOMNode, GetTypeInfoCount, 2) { if (a[1]) PUTOBJ(a[1], 0); return 0; }
XSTUB(IXMLDOMNode, GetTypeInfo, 4)
XSTUB(IXMLDOMNode, GetIDsOfNames, 6)
XSTUB(IXMLDOMNode, Invoke, 9)
COM(IXMLDOMNode, get_nodeName, 2) { xnode *x = P(a[0]); if (!a[1]) return E_POINTER32; uint32_t n; const uint16_t *s = xname(x, &n); PUTOBJ(a[1], xbstr(s, n)); return 0; }
COM(IXMLDOMNode, get_nodeValue, 2) { xnode *x = P(a[0]); if (!a[1]) return E_POINTER32; int has = x->type != N_ELEM && x->type != N_DOC; xvariant_str(a[1], has ? x->text : 0); return has ? 0 : 1; }
XSTUB(IXMLDOMNode, put_nodeValue, 5)
COM(IXMLDOMNode, get_nodeType, 2) { xnode *x = P(a[0]); if (!a[1]) return E_POINTER32; PUTOBJ(a[1], x->type); return 0; }
COM(IXMLDOMNode, get_parentNode, 2) { xnode *x = P(a[0]); return xret(a[1], x->type == N_ATTR ? 0 : x->parent); }
COM(IXMLDOMNode, get_childNodes, 2) {
    xnode *x = P(a[0]); if (!a[1]) return E_POINTER32; uint32_t n = 0; for (xnode *k = x->kid; k; k = k->next) n++;
    xnode **v = malloc((n + 1) * sizeof *v); n = 0; for (xnode *k = x->kid; k; k = k->next) v[n++] = k;
    PUTOBJ(a[1], xlist_out(x->tree, g_vt_list, v, n)); return 0;
}
COM(IXMLDOMNode, get_firstChild, 2) { return xret(a[1], ((xnode *)P(a[0]))->kid); }
COM(IXMLDOMNode, get_lastChild, 2) { return xret(a[1], ((xnode *)P(a[0]))->last); }
COM(IXMLDOMNode, get_previousSibling, 2) { xnode *x = P(a[0]); return xret(a[1], x->type == N_ATTR ? 0 : x->prev); }
COM(IXMLDOMNode, get_nextSibling, 2) { xnode *x = P(a[0]); return xret(a[1], x->type == N_ATTR ? 0 : x->next); }
COM(IXMLDOMNode, get_attributes, 2) {
    xnode *x = P(a[0]); if (!a[1]) return E_POINTER32; if (x->type != N_ELEM) { PUTOBJ(a[1], 0); return 1; }
    uint32_t n = 0; for (xnode *k = x->attr; k; k = k->next) n++;
    xnode **v = malloc((n + 1) * sizeof *v); n = 0; for (xnode *k = x->attr; k; k = k->next) v[n++] = k;
    PUTOBJ(a[1], xlist_out(x->tree, g_vt_map, v, n)); return 0;
}
XSTUB(IXMLDOMNode, insertBefore, 7)
XSTUB(IXMLDOMNode, replaceChild, 4)
XSTUB(IXMLDOMNode, removeChild, 3)
XSTUB(IXMLDOMNode, appendChild, 3)
COM(IXMLDOMNode, hasChildNodes, 2) { xnode *x = P(a[0]); if (!a[1]) return E_POINTER32; *(int16_t *)P(a[1]) = x->kid ? -1 : 0; return x->kid ? 0 : 1; }
COM(IXMLDOMNode, get_ownerDocument, 2) { xnode *x = P(a[0]); return xret(a[1], x->type == N_DOC ? 0 : x->tree->doc); }
XSTUB(IXMLDOMNode, cloneNode, 3)
COM(IXMLDOMNode, get_nodeTypeString, 2) {
    xnode *x = P(a[0]); if (!a[1]) return E_POINTER32; const char *s = x->type == N_ELEM ? "element" : x->type == N_ATTR ? "attribute" : x->type == N_TEXT ? "text" : x->type == N_CDATA ? "cdatasection" : "document";
    uint16_t w[16]; uint32_t n = 0; for (; s[n]; n++) w[n] = (uint8_t)s[n]; PUTOBJ(a[1], xbstr(w, n)); return 0;
}
COM(IXMLDOMNode, get_text, 2) {
    /* the text below the node; with white space not preserved, MSXML trims the ends */
    xnode *x = P(a[0]); if (!a[1]) return E_POINTER32; xbuf b = {0}; xput(&b, 0, 0); xtext(x, &b);
    uint32_t s = 0, e = b.n; if (!x->tree->doc->keepws && x->type != N_ATTR) { while (s < e && xsp(b.p[s])) s++; while (e > s && xsp(b.p[e - 1])) e--; }
    PUTOBJ(a[1], xbstr(b.p + s, e - s)); free(b.p); return 0;
}
XSTUB(IXMLDOMNode, put_text, 2)
COM(IXMLDOMNode, get_specified, 2) { if (!a[1]) return E_POINTER32; *(int16_t *)P(a[1]) = -1; return 0; }
COM(IXMLDOMNode, get_definition, 2) { if (!a[1]) return E_POINTER32; PUTOBJ(a[1], 0); return 1; }
COM(IXMLDOMNode, get_nodeTypedValue, 2) {
    xnode *x = P(a[0]); if (!a[1]) return E_POINTER32; xbuf b = {0}; xput(&b, 0, 0); xtext(x, &b); xvariant_str(a[1], x->type == N_DOC ? 0 : b.p); free(b.p); return x->type == N_DOC ? 1 : 0;
}
XSTUB(IXMLDOMNode, put_nodeTypedValue, 5)
COM(IXMLDOMNode, get_dataType, 2) { if (!a[1]) return E_POINTER32; uint8_t *v = P(a[1]); memset(v, 0, 16); v[0] = 1; return 1; }
XSTUB(IXMLDOMNode, put_dataType, 2)
XSTUB(IXMLDOMNode, get_xml, 2)
XSTUB(IXMLDOMNode, transformNode, 3)
COM(IXMLDOMNode, selectNodes, 3) {
    xnode *x = P(a[0]); if (!a[2]) return E_POINTER32; xvec r = {0};
    if (!a[1] || !xselect(x, P(a[1]), &r)) { if (a[1]) xunknown_path(P(a[1])); r.v = 0; r.n = 0; }
    PUTOBJ(a[2], xlist_out(x->tree, g_vt_list, r.v, r.n)); return 0;
}
COM(IXMLDOMNode, selectSingleNode, 3) {
    xnode *x = P(a[0]); if (!a[2]) return E_POINTER32; xvec r = {0};
    if (!a[1] || !xselect(x, P(a[1]), &r)) { if (a[1]) xunknown_path(P(a[1])); r.v = 0; r.n = 0; }
    xnode *f = r.n ? r.v[0] : 0; free(r.v); return xret(a[2], f);
}
COM(IXMLDOMNode, get_parsed, 2) { if (!a[1]) return E_POINTER32; *(int16_t *)P(a[1]) = -1; return 0; }
COM(IXMLDOMNode, get_namespaceURI, 2) { if (!a[1]) return E_POINTER32; PUTOBJ(a[1], 0); return 1; }
COM(IXMLDOMNode, get_prefix, 2) { if (!a[1]) return E_POINTER32; PUTOBJ(a[1], 0); return 1; }
COM(IXMLDOMNode, get_baseName, 2) {   /* the name after its prefix */
    xnode *x = P(a[0]); if (!a[1]) return E_POINTER32; if (x->type != N_ELEM && x->type != N_ATTR) { PUTOBJ(a[1], 0); return 1; }
    const uint16_t *s = x->name; uint32_t n = xlen(s); for (uint32_t i = 0; i < n; i++) if (s[i] == ':') { s += i + 1; n -= i + 1; break; }
    PUTOBJ(a[1], xbstr(s, n)); return 0;
}
XSTUB(IXMLDOMNode, transformNodeToObject, 6)
static const char *NODE_M[43] = {"QueryInterface", "AddRef", "Release", "GetTypeInfoCount", "GetTypeInfo", "GetIDsOfNames", "Invoke",
    "get_nodeName", "get_nodeValue", "put_nodeValue", "get_nodeType", "get_parentNode", "get_childNodes", "get_firstChild", "get_lastChild",
    "get_previousSibling", "get_nextSibling", "get_attributes", "insertBefore", "replaceChild", "removeChild", "appendChild", "hasChildNodes",
    "get_ownerDocument", "cloneNode", "get_nodeTypeString", "get_text", "put_text", "get_specified", "get_definition", "get_nodeTypedValue",
    "put_nodeTypedValue", "get_dataType", "put_dataType", "get_xml", "transformNode", "selectNodes", "selectSingleNode", "get_parsed",
    "get_namespaceURI", "get_prefix", "get_baseName", "transformNodeToObject"};

/* ---- IXMLDOMElement: the node methods, then these ---- */
static xnode *xattr(xnode *x, const uint16_t *name) { if (name) for (xnode *k = x->attr; k; k = k->next) if (xeq(k->name, name, xlen(name))) return k; return 0; }
COM(IXMLDOMElement, get_tagName, 2) { xnode *x = P(a[0]); if (!a[1]) return E_POINTER32; PUTOBJ(a[1], xbstr(x->name, xlen(x->name))); return 0; }
COM(IXMLDOMElement, getAttribute, 3) { xnode *x = P(a[0]); if (!a[2]) return E_POINTER32; xnode *k = xattr(x, a[1] ? P(a[1]) : 0); xvariant_str(a[2], k ? k->text : 0); return k ? 0 : 1; }
XSTUB(IXMLDOMElement, setAttribute, 6)
XSTUB(IXMLDOMElement, removeAttribute, 2)
COM(IXMLDOMElement, getAttributeNode, 3) { xnode *x = P(a[0]); return xret(a[2], xattr(x, a[1] ? P(a[1]) : 0)); }
XSTUB(IXMLDOMElement, setAttributeNode, 3)
XSTUB(IXMLDOMElement, removeAttributeNode, 3)
static uint32_t xbytag(xnode *x, uint32_t name, uint32_t out) {   /* every element below with this name ("*": all), in document order */
    if (!out) return E_POINTER32; xvec all = {0}, r = {0}; const uint16_t *q = name ? P(name) : 0; uint32_t qn = xlen(q);
    for (xnode *k = x->kid; k; k = k->next) xdesc(&all, k);
    for (uint32_t i = 0; i < all.n; i++) if (all.v[i]->type == N_ELEM && ((qn == 1 && q[0] == '*') || (q && xeq(all.v[i]->name, q, qn)))) xpush(&r, all.v[i]);
    free(all.v); PUTOBJ(out, xlist_out(x->tree, g_vt_list, r.v, r.n)); return 0;
}
COM(IXMLDOMElement, getElementsByTagName, 3) { return xbytag(P(a[0]), a[1], a[2]); }
COM(IXMLDOMElement, normalize, 1) { return 0; }
static const char *ELEM_M[9] = {"get_tagName", "getAttribute", "setAttribute", "removeAttribute", "getAttributeNode", "setAttributeNode",
    "removeAttributeNode", "getElementsByTagName", "normalize"};

/* ---- IXMLDOMDocument (and 2, 3): the node methods, then these ---- */
static int xread_stream(uint32_t s, xbuf *raw, uint32_t *n) {   /* all of an IStream, through its Read */
    uint8_t *tmp = lo_alloc(4096 + 4, 1); if (!tmp) return 0; uint8_t *bytes = 0; uint32_t len = 0, cap = 0;
    uint32_t read = ((uint32_t *)P(*(uint32_t *)P(s)))[3];
    for (;;) {
        uint32_t args[4] = {s, A32(tmp), 4096, A32(tmp + 4096)}; *(uint32_t *)(tmp + 4096) = 0;
        uint32_t hr = (uint32_t)pe2_callback(read, args, 4), got = *(uint32_t *)(tmp + 4096);
        if ((int32_t)hr < 0 || !got || got > 4096) break;
        if (len + got > cap) { cap = (len + got) * 2; bytes = realloc(bytes, cap); }
        memcpy(bytes + len, tmp, got); len += got;
        if (len > (64u << 20)) break;
    }
    lo_free(tmp); raw->p = (uint16_t *)bytes; *n = len; return len > 0;
}
COM(IXMLDOMDocument, get_doctype, 2) { if (!a[1]) return E_POINTER32; PUTOBJ(a[1], 0); return 1; }
XSTUB(IXMLDOMDocument, get_implementation, 2)
COM(IXMLDOMDocument, get_documentElement, 2) { xnode *d = P(a[0]); xnode *k = d->kid; while (k && k->type != N_ELEM) k = k->next; return xret(a[1], k); }
XSTUB(IXMLDOMDocument, putref_documentElement, 2)
XSTUB(IXMLDOMDocument, createElement, 3)
XSTUB(IXMLDOMDocument, createDocumentFragment, 2)
XSTUB(IXMLDOMDocument, createTextNode, 3)
XSTUB(IXMLDOMDocument, createComment, 3)
XSTUB(IXMLDOMDocument, createCDATASection, 3)
XSTUB(IXMLDOMDocument, createProcessingInstruction, 4)
XSTUB(IXMLDOMDocument, createAttribute, 3)
XSTUB(IXMLDOMDocument, createEntityReference, 3)
COM(IXMLDOMDocument, getElementsByTagName, 3) { return xbytag(P(a[0]), a[1], a[2]); }
XSTUB(IXMLDOMDocument, createNode, 8)
XSTUB(IXMLDOMDocument, nodeFromID, 3)
COM(IXMLDOMDocument, load, 6) {
    /* load(VARIANT source, VARIANT_BOOL *ok): a stream (VT_UNKNOWN or VT_DISPATCH) or a file's path (VT_BSTR) */
    xnode *d = P(a[0]); uint16_t vt = (uint16_t)a[1]; uint32_t v = a[3], ok = 0; xbuf raw = {0}; uint32_t n = 0;
    if (a[5]) *(int16_t *)P(a[5]) = 0;
    if ((vt == 13 || vt == 9) && v) ok = xread_stream(v, &raw, &n);
    else if (vt == 8 && v) {
        char *u = w2u(P(v)), *h = u ? win2host(u) : 0; FILE *f = h ? fopen(h, "rb") : 0;
        if (f) { fseek(f, 0, SEEK_END); long sz = ftell(f); fseek(f, 0, SEEK_SET); if (sz > 0 && sz < (64l << 20)) { raw.p = malloc(sz); n = (uint32_t)fread(raw.p, 1, sz, f); ok = n > 0; } fclose(f); }
        else fprintf(stderr, "pe2: msxml: load: cannot open %s\n", u ? u : "?");
        free(u); free(h);
    } else { fprintf(stderr, "pe2: msxml: load from a VARIANT of type %u is not implemented yet\n", vt); return E_INVALIDARG32; }
    if (ok) { uint32_t wn; uint16_t *w = xdecode((const uint8_t *)raw.p, n, &wn); ok = xload(d, w, wn); free(w); }
    free(raw.p); if (a[5]) *(int16_t *)P(a[5]) = ok ? -1 : 0; return ok ? 0 : 1;
}
COM(IXMLDOMDocument, get_readyState, 2) { if (!a[1]) return E_POINTER32; PUTOBJ(a[1], 4); return 0; }   /* READYSTATE_COMPLETE: loading is never asynchronous here */
XSTUB(IXMLDOMDocument, get_parseError, 2)
COM(IXMLDOMDocument, get_url, 2) { if (!a[1]) return E_POINTER32; PUTOBJ(a[1], 0); return 1; }
COM(IXMLDOMDocument, get_async, 2) { if (!a[1]) return E_POINTER32; *(int16_t *)P(a[1]) = 0; return 0; }
COM(IXMLDOMDocument, put_async, 2) { return 0; }
COM(IXMLDOMDocument, abort, 1) { return 0; }
COM(IXMLDOMDocument, loadXML, 3) {
    xnode *d = P(a[0]); int ok = a[1] ? xload(d, P(a[1]), xlen(P(a[1]))) : 0;
    if (a[2]) *(int16_t *)P(a[2]) = ok ? -1 : 0; return ok ? 0 : 1;
}
XSTUB(IXMLDOMDocument, save, 5)
COM(IXMLDOMDocument, get_validateOnParse, 2) { if (!a[1]) return E_POINTER32; *(int16_t *)P(a[1]) = 0; return 0; }
COM(IXMLDOMDocument, put_validateOnParse, 2) { return 0; }
COM(IXMLDOMDocument, get_resolveExternals, 2) { if (!a[1]) return E_POINTER32; *(int16_t *)P(a[1]) = 0; return 0; }
COM(IXMLDOMDocument, put_resolveExternals, 2) { return 0; }
COM(IXMLDOMDocument, get_preserveWhiteSpace, 2) { xnode *d = P(a[0]); if (!a[1]) return E_POINTER32; *(int16_t *)P(a[1]) = d->keepws ? -1 : 0; return 0; }
COM(IXMLDOMDocument, put_preserveWhiteSpace, 2) { xnode *d = P(a[0]); d->keepws = (int16_t)a[1] != 0; return 0; }
XSTUB(IXMLDOMDocument, put_onreadystatechange, 5)
XSTUB(IXMLDOMDocument, put_ondataavailable, 5)
XSTUB(IXMLDOMDocument, put_ontransformnode, 5)
XSTUB(IXMLDOMDocument, get_namespaces, 2)
XSTUB(IXMLDOMDocument, get_schemas, 2)
XSTUB(IXMLDOMDocument, putref_schemas, 5)
XSTUB(IXMLDOMDocument, validate, 2)
COM(IXMLDOMDocument, setProperty, 6) { return 0; }       /* SelectionLanguage, ProhibitDTD, ...: nothing here depends on them */
XSTUB(IXMLDOMDocument, getProperty, 3)
XSTUB(IXMLDOMDocument, validateNode, 3)
XSTUB(IXMLDOMDocument, importNode, 4)
static const char *DOC_M[41] = {"get_doctype", "get_implementation", "get_documentElement", "putref_documentElement", "createElement",
    "createDocumentFragment", "createTextNode", "createComment", "createCDATASection", "createProcessingInstruction", "createAttribute",
    "createEntityReference", "getElementsByTagName", "createNode", "nodeFromID", "load", "get_readyState", "get_parseError", "get_url",
    "get_async", "put_async", "abort", "loadXML", "save", "get_validateOnParse", "put_validateOnParse", "get_resolveExternals",
    "put_resolveExternals", "get_preserveWhiteSpace", "put_preserveWhiteSpace", "put_onreadystatechange", "put_ondataavailable",
    "put_ontransformnode", "get_namespaces", "get_schemas", "putref_schemas", "validate", "setProperty", "getProperty", "validateNode", "importNode"};

/* ---- IXMLDOMNodeList and IXMLDOMNamedNodeMap ---- */
static uint32_t xl_qi(uint32_t *a, uint32_t iid) {
    const uint32_t *g = P(a[1]); xlist *l = P(a[0]); if (!a[2]) return E_POINTER32;
    int ok = ((g[0] == 0 || g[0] == 0x00020400) && g[1] == 0 && g[2] == 0xc0 && g[3] == 0x46000000) || (g[0] == iid && g[1] == 0x11d27b36);
    if (ok) l->ref++; PUTOBJ(a[2], ok ? a[0] : 0); return ok ? 0 : E_NOINTERFACE32;
}
static uint32_t xl_release(xlist *l) { if (--l->ref) return l->ref; xtree *t = l->tree; free(l->v); lo_free(l); xdrop(t); return 0; }
static uint32_t xl_item(xlist *l, uint32_t i, uint32_t out) { return xret(out, i < l->n ? l->v[i] : 0); }
static uint32_t xl_next(xlist *l, uint32_t out) { return xret(out, l->at < l->n ? l->v[l->at++] : 0); }
COM(IXMLDOMNodeList, QueryInterface, 3) { return xl_qi(a, 0x2933bf82); }
COM(IXMLDOMNodeList, AddRef, 1) { return ++((xlist *)P(a[0]))->ref; }
COM(IXMLDOMNodeList, Release, 1) { return xl_release(P(a[0])); }
COM(IXMLDOMNodeList, GetTypeInfoCount, 2) { if (a[1]) PUTOBJ(a[1], 0); return 0; }
XSTUB(IXMLDOMNodeList, GetTypeInfo, 4)
XSTUB(IXMLDOMNodeList, GetIDsOfNames, 6)
XSTUB(IXMLDOMNodeList, Invoke, 9)
COM(IXMLDOMNodeList, get_item, 3) { return xl_item(P(a[0]), a[1], a[2]); }
COM(IXMLDOMNodeList, get_length, 2) { if (!a[1]) return E_POINTER32; PUTOBJ(a[1], ((xlist *)P(a[0]))->n); return 0; }
COM(IXMLDOMNodeList, nextNode, 2) { return xl_next(P(a[0]), a[1]); }
COM(IXMLDOMNodeList, reset, 1) { ((xlist *)P(a[0]))->at = 0; return 0; }
XSTUB(IXMLDOMNodeList, get__newEnum, 2)
static const char *LIST_M[12] = {"QueryInterface", "AddRef", "Release", "GetTypeInfoCount", "GetTypeInfo", "GetIDsOfNames", "Invoke",
    "get_item", "get_length", "nextNode", "reset", "get__newEnum"};
COM(IXMLDOMNamedNodeMap, QueryInterface, 3) { return xl_qi(a, 0x2933bf83); }
COM(IXMLDOMNamedNodeMap, AddRef, 1) { return ++((xlist *)P(a[0]))->ref; }
COM(IXMLDOMNamedNodeMap, Release, 1) { return xl_release(P(a[0])); }
COM(IXMLDOMNamedNodeMap, GetTypeInfoCount, 2) { if (a[1]) PUTOBJ(a[1], 0); return 0; }
XSTUB(IXMLDOMNamedNodeMap, GetTypeInfo, 4)
XSTUB(IXMLDOMNamedNodeMap, GetIDsOfNames, 6)
XSTUB(IXMLDOMNamedNodeMap, Invoke, 9)
COM(IXMLDOMNamedNodeMap, getNamedItem, 3) {
    xlist *l = P(a[0]); const uint16_t *q = a[1] ? P(a[1]) : 0; xnode *f = 0;
    if (q) for (uint32_t i = 0; i < l->n && !f; i++) if (xeq(l->v[i]->name, q, xlen(q))) f = l->v[i];
    return xret(a[2], f);
}
XSTUB(IXMLDOMNamedNodeMap, setNamedItem, 3)
XSTUB(IXMLDOMNamedNodeMap, removeNamedItem, 3)
COM(IXMLDOMNamedNodeMap, get_item, 3) { return xl_item(P(a[0]), a[1], a[2]); }
COM(IXMLDOMNamedNodeMap, get_length, 2) { if (!a[1]) return E_POINTER32; PUTOBJ(a[1], ((xlist *)P(a[0]))->n); return 0; }
XSTUB(IXMLDOMNamedNodeMap, getQualifiedItem, 4)
XSTUB(IXMLDOMNamedNodeMap, removeQualifiedItem, 4)
COM(IXMLDOMNamedNodeMap, nextNode, 2) { return xl_next(P(a[0]), a[1]); }
COM(IXMLDOMNamedNodeMap, reset, 1) { ((xlist *)P(a[0]))->at = 0; return 0; }
XSTUB(IXMLDOMNamedNodeMap, get__newEnum, 2)
static const char *MAP_M[17] = {"QueryInterface", "AddRef", "Release", "GetTypeInfoCount", "GetTypeInfo", "GetIDsOfNames", "Invoke",
    "getNamedItem", "setNamedItem", "removeNamedItem", "get_item", "get_length", "getQualifiedItem", "removeQualifiedItem", "nextNode",
    "reset", "get__newEnum"};

/* a vtable of the node methods followed by an interface's own */
static uint32_t xvtable(const char *iface, const char *const *more, uint32_t n) {
    uint32_t *vt = lo_alloc(4 * (43 + n), 1);
    for (uint32_t i = 0; i < 43; i++) vt[i] = pe2_native_addr("IXMLDOMNode.dll", NODE_M[i]);
    char dll[64]; snprintf(dll, sizeof dll, "%s.dll", iface);
    for (uint32_t i = 0; i < n; i++) vt[43 + i] = pe2_native_addr(dll, more[i]);
    return A32(vt);
}
/* CoCreateInstance: the DOMDocument classes of MSXML 2.0 to 6.0 (and their free-threaded forms); 0 for any other class */
uint32_t pe2_msxml_object(const uint32_t *clsid, const uint32_t *iid) {
    static const uint32_t ids[] = {0x2933bf90, 0x2933bf91, 0xf6d90f11, 0xf6d90f12, 0xf5078f1b, 0xf5078f1c, 0xf5078f32, 0xf5078f33,
                                   0x88d969c0, 0x88d969c1, 0x88d96a05, 0x88d96a06};
    int hit = 0; for (unsigned i = 0; i < sizeof ids / sizeof *ids; i++) if (clsid[0] == ids[i]) hit = 1;
    if (!hit) return 0;
    if (!g_vt_doc) {
        g_vt_doc = xvtable("IXMLDOMDocument", DOC_M, 41); g_vt_elem = xvtable("IXMLDOMElement", ELEM_M, 9); g_vt_node = xvtable("IXMLDOMNode", 0, 0);
        g_vt_list = com_vtable("IXMLDOMNodeList", LIST_M, 12); g_vt_map = com_vtable("IXMLDOMNamedNodeMap", MAP_M, 17);
    }
    xtree *t = calloc(1, sizeof *t); xnode *d = t ? xnew(t, N_DOC, 0, 0) : 0; if (!d) { free(t); return 0; }
    t->doc = d;
    if (iid && !xiid(iid, d)) { xfree(d); free(t); return 0; }
    return xout(d);
}
