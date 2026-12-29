pub const KURO_GOOGLE_MONOCHROME_CSS: &str = r#"
:root, html, body {
  color-scheme: dark !important;
  background: #050507 !important;
  background-color: #050507 !important;
  color: #F5F5F7 !important;
  --xhUGwc: #050507 !important;
  --EpFNW: #050507 !important;
  --COEmY: #F5F5F7 !important;
  --YLNNHc: #F5F5F7 !important;
  --JKqx2: #F5F5F7 !important;
  --pEa0xc: #F5F5F7 !important;
  --TMYS9: #F5F5F7 !important;
  --jINu6c: #F5F5F7 !important;
  --bbQxAb: #A1A1AA !important;
  --IXoxUe: #A1A1AA !important;
  --SGNhVe: #A1A1AA !important;
  --rrJJUc: #A1A1AA !important;
  --mXZkqc: rgba(255, 255, 255, 0.1) !important;
  --gS5jXb: rgba(255, 255, 255, 0.12) !important;
  --TSWZIb: #101014 !important;
  --uLz37c: #101014 !important;
  --Lm570b: #101014 !important;
  --nv6nVe: #101014 !important;
  --gVUKcd: #101014 !important;
  --BRLwE: #101014 !important;
  --vZe0jb: #101014 !important;
  --cIehld: #101014 !important;
  --Yi4Nb: #101014 !important;
  --aYn2S: #101014 !important;
  --XKMDxc: #101014 !important;
  --PaS4fc: #101014 !important;
  --m3b8bd: #101014 !important;
  --fY2Z0d: #18181F !important;
}

/* Main canvas, header, sticky search bar wrapper, left AI rail, tabs, footers */
html, body, #main, #cnt, #rcnt, #center_col, #searchform, #sfcnt, #search, #rso,
#topstuff, #botstuff, .sfbg, .sfbgg, .yg51vc, .hdtb-mitem, .appbar, #appbar,
#hdtb, #hdtb-msb, #extabar, #top_nav, #before-appbar, footer, #fbar, .f6F9Be,
.c93Gbe, .o3j99, .L3eUgb, .MUFPAc, .KxwPGc, .SSwjIe, .rfiSsc, .T47uwc,
.s8GCU, .minidiv .sfbg, #gb, header, nav, aside, [role="navigation"], [role="banner"],
.tsf, .A8SBwf, .LHJvCe, .s6JM6d, .dURPMd, .N54PNb, .MjjYud, .hlcw0c,
.CvDJxb, .pD4qTd, .qcTKEe, .nfdoRb, .crJ18e, [data-kuro-bg="1"], [data-kuro-rail="1"] {
  background: #050507 !important;
  background-color: #050507 !important;
  background-image: none !important;
  color: #F5F5F7 !important;
  border-color: rgba(255, 255, 255, 0.1) !important;
}

[data-kuro-rail="1"] {
  background: #09090D !important;
  background-color: #09090D !important;
  border-right: 1px solid rgba(255, 255, 255, 0.09) !important;
  box-shadow: none !important;
}

[data-kuro-darktext="1"],
nav, aside, [data-kuro-rail="1"], [data-kuro-rail="1"] *,
[role="navigation"] span, [role="navigation"] div, [role="navigation"] a,
[role="complementary"] span, [role="complementary"] div, [role="complementary"] a,
[role="listitem"], [role="listitem"] span, [role="listitem"] div,
.google-symbols, .material-icons, .material-symbols-outlined, .material-symbols-rounded,
[data-kuro-card="1"] button, [data-kuro-card="1"] [role="button"] {
  color: #E4E4E7 !important;
}

[data-kuro-rail="1"] [role="button"]:hover,
[data-kuro-rail="1"] [role="listitem"]:hover,
[data-kuro-rail="1"] a:hover,
[data-kuro-rail="1"] button:hover {
  background: rgba(255, 255, 255, 0.08) !important;
  border-radius: 12px !important;
  color: #FFFFFF !important;
}

[data-kuro-fade="1"] {
  background: transparent !important;
  background-color: transparent !important;
  background-image: none !important;
}

[data-kuro-kill-pseudo="1"]::before,
[data-kuro-kill-pseudo="1"]::after {
  background: transparent !important;
  background-color: transparent !important;
  background-image: none !important;
  box-shadow: none !important;
}

[data-kuro-btn="1"] {
  background: #181820 !important;
  background-color: #181820 !important;
  background-image: none !important;
  color: #F5F5F7 !important;
  border: 1px solid rgba(255, 255, 255, 0.15) !important;
  box-shadow: none !important;
}

[data-kuro-btn="1"]:hover {
  background: #24242E !important;
  border-color: rgba(255, 255, 255, 0.28) !important;
}

[data-kuro-icon="1"],
[data-kuro-btn="1"] svg,
[data-kuro-rail="1"] svg {
  color: #E4E4E7 !important;
  filter: brightness(0) invert(0.88) !important;
}

/* Keep Google G mark in left rail crisp grayscale without breaking its silhouette */
[data-kuro-rail="1"] a[href*="/search"] svg,
[data-kuro-rail="1"] a[aria-label*="Google"] svg,
[data-kuro-rail="1"] img[alt="Google"] {
  filter: grayscale(1) brightness(1.4) !important;
}

[data-kuro-card="1"] button svg,
[data-kuro-card="1"] [role="button"] svg {
  color: #E4E4E7 !important;
}

[data-kuro-card="1"] textarea,
[data-kuro-card="1"] input,
[data-kuro-card="1"] [contenteditable="true"],
textarea, input[type="text"], input[type="search"] {
  background: transparent !important;
  background-color: transparent !important;
  color: #F5F5F7 !important;
  caret-color: #F5F5F7 !important;
}

textarea::placeholder, input::placeholder {
  color: #A1A1AA !important;
}

/* Search input pill & dropdown menus */
form[role="search"] .RNNXgb, .RNNXgb, .A8SBwf .RNNXgb, .SDkEP {
  background: #101014 !important;
  background-color: #101014 !important;
  border: 1px solid rgba(255, 255, 255, 0.14) !important;
  border-radius: 9999px !important;
  box-shadow: 0 10px 28px rgba(0, 0, 0, 0.45) !important;
  color: #F5F5F7 !important;
}

form[role="search"] .RNNXgb:hover,
form[role="search"] .RNNXgb:focus-within,
.emcav .RNNXgb {
  background: #14141A !important;
  border-color: rgba(255, 255, 255, 0.28) !important;
}

.emcav .RNNXgb {
  border-radius: 24px 24px 0 0 !important;
}

textarea[name="q"], input[name="q"], textarea.gLFyf, input.gLFyf, .gLFyf {
  background: transparent !important;
  background-color: transparent !important;
  color: #F5F5F7 !important;
  caret-color: #F5F5F7 !important;
}

.aajZCb, .UUbT9, .OBMEnb, .mkHrUc, [role="listbox"], [role="menu"], .gTMtLb {
  background: #101014 !important;
  background-color: #101014 !important;
  border: 1px solid rgba(255, 255, 255, 0.12) !important;
  color: #F5F5F7 !important;
}

.aajZCb, .UUbT9 {
  border-top: none !important;
  border-radius: 0 0 22px 22px !important;
}

.sbhl, .G43f7e li:hover, [role="option"]:hover {
  background: rgba(255, 255, 255, 0.08) !important;
  border-radius: 12px !important;
}

/* AI Overview, cards, knowledge panels, People Also Ask, consent & dynamically caught light containers */
[data-attrid="SGE"], [data-mcpr], .M8OgIe, .YzCcne, .p8Jhnd, .WaaZC, .LT6XE,
.mZJni, .yp1CPe, .k8XOCe, .hdzaWe, .LGOjhe, .r2fjmd, .ILfuVd, .Fzsovc,
.dnXCYb, .wDYxhc, .sATSHe, #rhs .kp-wholepage, .osrp-blk, .I6TXqe, .xpdopen,
.V3FYCf, .c2xzTb, .wQiwMc, .related-question-pair, .EyBRub, .kno-rdesc,
.kp-blk, .g-blk, .Wvv5ke, .VjDLd, .MjjYud .g, .Ww4FFb, .vt6azd, .tF2Cxc,
.cUnQKe, .uVMCKf, .rPeykc, .Y3BBE, .VtwTSb, .jw8mI, .lssxud, [role="dialog"],
[data-kuro-card="1"] {
  background: #101014 !important;
  background-color: #101014 !important;
  background-image: none !important;
  border-color: rgba(255, 255, 255, 0.12) !important;
  color: #F5F5F7 !important;
}

.MjjYud .g, .Ww4FFb, .vt6azd, #rhs .kp-wholepage, .osrp-blk, .xpdopen, .V3FYCf, .c2xzTb,
[data-attrid="SGE"], .M8OgIe, .YzCcne, [data-kuro-card="1"] {
  border: 1px solid rgba(255, 255, 255, 0.09) !important;
  border-radius: 18px !important;
}

/* Prevent ugly nested double-borders inside AI Overview & search result cards */
[data-kuro-card="1"] [data-kuro-card="1"],
.MjjYud .g [data-kuro-card="1"],
.MjjYud .g .Ww4FFb,
.Ww4FFb [data-kuro-card="1"],
.Ww4FFb .MjjYud .g,
[data-attrid="SGE"] [data-kuro-card="1"],
.YzCcne [data-kuro-card="1"],
.M8OgIe [data-kuro-card="1"],
.M8OgIe .YzCcne,
.YzCcne .M8OgIe {
  border: none !important;
  box-shadow: none !important;
}

/* Give the AI Overview follow-up input box ("Поставте запитання") a sleek elevated monochrome glass frame */
[data-kuro-card="1"]:has(textarea),
[data-kuro-card="1"]:has(input[type="text"]),
[data-kuro-card="1"]:has([contenteditable="true"]) {
  background: #16161D !important;
  background-color: #16161D !important;
  border: 1px solid rgba(255, 255, 255, 0.14) !important;
  border-radius: 20px !important;
}

.MjjYud .g, .Ww4FFb {
  padding: 14px 16px !important;
  margin-bottom: 12px !important;
}

/* Headings & links */
h1, h2, h3, h4, a, a:link, a h3, .LC20lb, .DKV0Md, .MBeuO, .zBAuLc, .BNeawe, .q0vRI {
  color: #F5F5F7 !important;
}

a:visited, a:visited h3, a:visited .LC20lb {
  color: #A1A1AA !important;
}

a:hover h3, a:hover .LC20lb {
  color: #FFFFFF !important;
  text-decoration-color: rgba(245, 245, 247, 0.6) !important;
}

/* Muted descriptions, snippets, breadcrumbs & URLs */
cite, .tjvcx, .qLRx3b, .VuuXrf, .ylgVCe, .byrV5b, .apx8Vc,
.VwiC3b, .IsZvec, .st, .yXK7lf, .MUxGbd, .lEBKkf, .aCOpRe,
.kno-rdesc span, .LrzXr, .w8qArf, .fl, #result-stats, p, li {
  color: #A1A1AA !important;
}

.VwiC3b em, .IsZvec em, .yXK7lf em, b, strong, .p8Jhnd span, .WaaZC span, .YzCcne span {
  color: #E4E4E7 !important;
}

/* Buttons, filter chips, tabs, CTA pills & pagination */
.gNO89b, .RNmpXc, input[type="submit"], button.Tg7LZd, .hdtb-tl,
.KTBKoe, .cF4V5c, .T3FoJb, .sjVJQd, .Q3DXx, .GKS7s, .NFQFxe,
a.nPDzT, [role="tab"], .nPDzT,
a.gb_Aa, a.gb_Ba, a.gb_Ua, a.gb_Va, a.gb_Wa, a.gb_Xa, a.gb_Ya, a.gb_Za,
a[href*="accounts.google.com/ServiceLogin"], button.tHlp8d, .M6CB1c.rr4y5c {
  background: #101014 !important;
  background-color: #101014 !important;
  background-image: none !important;
  border: 1px solid rgba(255, 255, 255, 0.14) !important;
  color: #F5F5F7 !important;
  border-radius: 9999px !important;
}

.hdtb-mitem.hdtb-msel, a.nPDzT[aria-current="page"], .YyVfkd, .rQEFy, [aria-selected="true"] {
  color: #F5F5F7 !important;
  border-color: rgba(255, 255, 255, 0.35) !important;
}

table.AaVjTc td a, table.AaVjTc td {
  color: #D4D4D8 !important;
}

/* Google logo & search bar icons -> subtle monochrome matching Kuro B&W aesthetic */
img.lnXdpd, svg.lnXdpd, img[alt="Google"], a[aria-label*="Google"] svg,
a[title*="Google"] svg, a[title*="Google"] img, .jfN4p, .k1zIA svg,
.logo img, .logo svg, #logo img, #logo svg, a#logo img, a#logo svg {
  filter: grayscale(1) brightness(1.15) !important;
}

.RNNXgb svg, button.Tg7LZd svg, .BKRPef svg, .XDyW0e svg, .nDcEnd svg, .goxjub, .Gdd5U {
  filter: grayscale(1) brightness(1.4) !important;
}

/* Keep actual search result photos, thumbnails, videos, maps & canvases untouched */
#rso img, #rhs img, g-img img, .uhHOwf img, .rg_i, .Q4LuWd,
video, canvas, iframe, [role="img"] img, .lu-fs, .lu-fs img,
[data-hveid] img:not(.lnXdpd):not([alt="Google"]):not(#logo img) {
  filter: none !important;
}

/* Subtle Kuro monochrome scrollbar */
::-webkit-scrollbar {
  width: 8px;
  height: 8px;
}
::-webkit-scrollbar-track {
  background: #050507;
}
::-webkit-scrollbar-thumb {
  background: rgba(255, 255, 255, 0.16);
  border-radius: 9999px;
}
::-webkit-scrollbar-thumb:hover {
  background: rgba(255, 255, 255, 0.28);
}
"#;

pub const KURO_FORCE_DARK_CSS: &str = r#"
html.kuro-force-dark {
  color-scheme: dark !important;
  background-color: #050507 !important;
  filter: invert(0.93) hue-rotate(180deg) contrast(0.96) !important;
}
html.kuro-force-dark img,
html.kuro-force-dark picture,
html.kuro-force-dark video,
html.kuro-force-dark canvas,
html.kuro-force-dark iframe,
html.kuro-force-dark embed,
html.kuro-force-dark object,
html.kuro-force-dark svg image,
html.kuro-force-dark [style*="background-image"] {
  filter: invert(1) hue-rotate(180deg) !important;
}
"#;

/// Generates the document-created initialization script injected into every child site WebView2.
/// Safe even when `document.head` and `document.documentElement` are `null` at T=0ms!
pub fn build_theme_init_script(mono_google: bool, force_dark: bool) -> String {
    let google_css_json =
        serde_json::to_string(KURO_GOOGLE_MONOCHROME_CSS).unwrap_or_else(|_| "\"\"".into());
    let force_css_json =
        serde_json::to_string(KURO_FORCE_DARK_CSS).unwrap_or_else(|_| "\"\"".into());

    format!(
        r#"(function () {{
  const GOOGLE_CSS = {google_css};
  const FORCE_CSS = {force_css};
  const GOOGLE_STYLE_ID = 'kuro-google-mono';
  const FORCE_STYLE_ID = 'kuro-force-dark-css';

  const cfg = window.__kuroThemeCfg || {{
    monoGoogle: {mono_google},
    forceDark: {force_dark}
  }};
  window.__kuroThemeCfg = cfg;

  function isGoogleSearchPage() {{
    const host = (window.location.hostname || '').toLowerCase();
    const path = (window.location.pathname || '/').toLowerCase();
    if (!/(^|\.)google\.[a-z.]+$/i.test(host)) return false;
    if (host.startsWith('consent.')) return true;
    if (/^(docs|drive|mail|maps|meet|calendar|accounts|play|photos|translate|cloud|console|recaptcha)\./i.test(host)) {{
      return false;
    }}
    // Also theme Google Search sub-iframes (e.g. AI Overview follow-up widgets / side panels)
    if (window !== window.top) {{
      return true;
    }}
    return path === '/' || path.startsWith('/search') || path.startsWith('/webhp') || path.startsWith('/imghp') || path.startsWith('/videohp') || path.startsWith('/sorry') || path.startsWith('/aimode');
  }}

  function parseLuminance(bg) {{
    if (!bg || bg === 'transparent' || bg === 'rgba(0, 0, 0, 0)') return null;
    const m = bg.match(/rgba?\((\d+),\s*(\d+),\s*(\d+)(?:,\s*([\d.]+))?\)/);
    if (!m) return null;
    const a = m[4] !== undefined ? parseFloat(m[4]) : 1;
    if (a < 0.12) return null;
    return (0.299 * Number(m[1]) + 0.587 * Number(m[2]) + 0.114 * Number(m[3])) / 255;
  }}

  function hasLightGradient(bgImg) {{
    if (!bgImg || !bgImg.includes('gradient(')) return false;
    const matches = bgImg.match(/rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)(?:\s*,\s*([\d.]+))?\s*\)/g);
    if (!matches) return false;
    for (let i = 0; i < matches.length; i++) {{
      const lum = parseLuminance(matches[i]);
      if (lum !== null && lum > 0.62) return true;
    }}
    return false;
  }}

  function ensureStyle(id, cssText, moveToEnd, container) {{
    const root = container || document.head || document.documentElement;
    if (!root) return false;
    let el = container ? container.querySelector('#' + id) : document.getElementById(id);
    if (!el) {{
      el = document.createElement('style');
      el.id = id;
      el.textContent = cssText;
      root.appendChild(el);
    }} else if (moveToEnd && el.parentNode === root && root.lastElementChild !== el) {{
      root.appendChild(el);
    }}
    return true;
  }}

  function removeStyle(id) {{
    const el = document.getElementById(id);
    if (el) el.remove();
  }}

  const SWEEP_SELECTOR = 'div, nav, aside, section, main, header, footer, form, article, c-wiz, button, textarea, input, a, span, ul, li, [role="button"], [role="navigation"], [role="complementary"], [role="region"], [role="dialog"], [role="menu"], [role="listbox"]';
  const PSEUDO_TAGS = new Set(['DIV', 'SECTION', 'MAIN', 'ASIDE', 'NAV', 'FORM', 'C-WIZ', 'FOOTER', 'HEADER', 'ARTICLE']);
  let checkedEls = new WeakSet();
  let checkedSvgs = new WeakSet();
  const pendingRoots = new Set();
  let googleObs = null;

  function sweepRoot(rootNode) {{
    if (!rootNode || !rootNode.querySelectorAll) return;

    // Two-phase Read -> Write pass eliminates layout thrashing on large Google DOMs
    const fadeEls = [];
    const pseudoEls = [];
    const railEls = [];
    const btnEls = [];
    const bgEls = [];
    const cardEls = [];
    const darkTextEls = [];
    const iconSvgs = [];
    const shadowRoots = [];

    const nodes = rootNode.querySelectorAll(SWEEP_SELECTOR);
    const limit = Math.min(nodes.length, 1400);
    for (let i = 0; i < limit; i++) {{
      const el = nodes[i];
      if (checkedEls.has(el)) continue;
      checkedEls.add(el);

      const tag = el.tagName;
      if (tag === 'IMG' || tag === 'VIDEO' || tag === 'CANVAS' || tag === 'IFRAME' || tag === 'PICTURE') continue;

      if (el.shadowRoot) {{
        shadowRoots.push(el.shadowRoot);
      }}

      const cs = getComputedStyle(el);
      if (cs.display === 'none' || cs.visibility === 'hidden') continue;

      if (hasLightGradient(cs.backgroundImage)) {{
        fadeEls.push(el);
      }}
      if (PSEUDO_TAGS.has(tag) && el.dataset.kuroKillPseudo !== '1') {{
        const bf = getComputedStyle(el, '::before');
        const af = getComputedStyle(el, '::after');
        if (hasLightGradient(bf.backgroundImage) || hasLightGradient(af.backgroundImage) ||
            (parseLuminance(bf.backgroundColor) || 0) > 0.62 || (parseLuminance(af.backgroundColor) || 0) > 0.62) {{
          pseudoEls.push(el);
        }}
      }}

      if (!(cs.backgroundImage && cs.backgroundImage.includes('url('))) {{
        if (!el.dataset.kuroCard && !el.dataset.kuroBg && !el.dataset.kuroBtn && !el.dataset.kuroRail) {{
          const lum = parseLuminance(cs.backgroundColor);
          if (lum !== null && lum > 0.52) {{
            const rect = el.getBoundingClientRect();
            if (rect.width > 0 && rect.height > 0) {{
              const isButton = tag === 'BUTTON' || el.getAttribute('role') === 'button' || (rect.width <= 58 && rect.height <= 58 && parseFloat(cs.borderRadius) >= 14);
              const isLeftRail = (tag === 'NAV' || tag === 'ASIDE' || cs.position === 'fixed' || cs.position === 'sticky' || el.getAttribute('role') === 'navigation' || el.getAttribute('role') === 'complementary') && rect.left <= 16 && rect.width <= 360 && rect.height >= 220;
              const isHeaderOrChrome = Boolean(el.closest('header, #searchform, #top_nav, #appbar, #fbar, footer')) && !el.closest('.RNNXgb');

              if (isLeftRail) railEls.push(el);
              else if (isButton) btnEls.push(el);
              else if (isHeaderOrChrome) bgEls.push(el);
              else cardEls.push(el);
            }}
          }}
        }}
      }}

      if (el.dataset.kuroDarktext !== '1') {{
        const textLum = parseLuminance(cs.color);
        if (textLum !== null && textLum < 0.44) {{
          darkTextEls.push(el);
        }}
      }}
    }}

    const allSvgs = rootNode.querySelectorAll('svg');
    const svgLimit = Math.min(allSvgs.length, 240);
    for (let s = 0; s < svgLimit; s++) {{
      const svg = allSvgs[s];
      if (checkedSvgs.has(svg) || svg.dataset.kuroIcon === '1' || svg.classList.contains('lnXdpd')) continue;
      checkedSvgs.add(svg);
      const r = svg.getBoundingClientRect();
      if (r.width === 0 || r.height === 0 || r.width > 42 || r.height > 42) continue;
      const scs = getComputedStyle(svg);
      const colLum = parseLuminance(scs.color);
      const fillLum = parseLuminance(scs.fill);
      const firstShape = svg.querySelector('path, circle, line, polyline, rect, polygon');
      const pFillLum = firstShape ? parseLuminance(getComputedStyle(firstShape).fill) : null;
      const pStrokeLum = firstShape ? parseLuminance(getComputedStyle(firstShape).stroke) : null;
      if ((colLum !== null && colLum < 0.48) || (fillLum !== null && fillLum < 0.48) ||
          (pFillLum !== null && pFillLum < 0.48) || (pStrokeLum !== null && pStrokeLum < 0.48)) {{
        iconSvgs.push(svg);
      }}
    }}

    // Phase 2: Batched DOM writes (single style recalculation)
    for (let i = 0; i < fadeEls.length; i++) fadeEls[i].dataset.kuroFade = '1';
    for (let i = 0; i < pseudoEls.length; i++) pseudoEls[i].dataset.kuroKillPseudo = '1';
    for (let i = 0; i < railEls.length; i++) railEls[i].dataset.kuroRail = '1';
    for (let i = 0; i < btnEls.length; i++) btnEls[i].dataset.kuroBtn = '1';
    for (let i = 0; i < bgEls.length; i++) bgEls[i].dataset.kuroBg = '1';
    for (let i = 0; i < cardEls.length; i++) cardEls[i].dataset.kuroCard = '1';
    for (let i = 0; i < darkTextEls.length; i++) darkTextEls[i].dataset.kuroDarktext = '1';
    for (let i = 0; i < iconSvgs.length; i++) iconSvgs[i].dataset.kuroIcon = '1';
    for (let i = 0; i < shadowRoots.length; i++) {{
      ensureStyle('kuro-google-mono-shadow', GOOGLE_CSS, false, shadowRoots[i]);
      sweepRoot(shadowRoots[i]);
    }}
  }}

  function flushPendingGoogleSweeps() {{
    if (!cfg.monoGoogle || !isGoogleSearchPage() || !document.body) {{
      pendingRoots.clear();
      return;
    }}
    if (pendingRoots.size === 0) {{
      sweepRoot(document.body);
      return;
    }}
    const batch = Array.from(pendingRoots);
    pendingRoots.clear();
    for (let i = 0; i < batch.length; i++) {{
      const node = batch[i];
      if (node && node.isConnected) sweepRoot(node);
    }}
  }}

  function sweepLightGoogleCards() {{
    if (!cfg.monoGoogle || !isGoogleSearchPage() || !document.body) return;
    pendingRoots.clear();
    sweepRoot(document.body);
  }}

  function clearGoogleCards() {{
    ['kuroCard', 'kuroBg', 'kuroBtn', 'kuroRail', 'kuroFade', 'kuroKillPseudo', 'kuroIcon', 'kuroDarktext'].forEach((attr) => {{
      const k = attr.replace(/[A-Z]/g, (m) => '-' + m.toLowerCase());
      document.querySelectorAll('[data-' + k + '="1"]').forEach((el) => {{
        delete el.dataset[attr];
      }});
    }});
  }}

  function isPageLight() {{
    if (!document.body || !document.documentElement) return false;
    const bodyLum = parseLuminance(getComputedStyle(document.body).backgroundColor);
    const htmlLum = parseLuminance(getComputedStyle(document.documentElement).backgroundColor);
    const effective = bodyLum !== null ? bodyLum : (htmlLum !== null ? htmlLum : 1.0);
    return effective > 0.62;
  }}

  let sweepTimer = null;
  function scheduleGoogleSweep(targetRoot) {{
    if (targetRoot && targetRoot.nodeType === 1) {{
      pendingRoots.add(targetRoot);
    }}
    if (sweepTimer !== null) return;
    sweepTimer = setTimeout(() => {{
      sweepTimer = null;
      if (typeof window.requestIdleCallback === 'function') {{
        window.requestIdleCallback(() => flushPendingGoogleSweeps(), {{ timeout: 280 }});
      }} else {{
        flushPendingGoogleSweeps();
      }}
    }}, 220);
  }}

  function syncGoogleObserver() {{
    const shouldObserve = window === window.top && cfg.monoGoogle && isGoogleSearchPage();
    if (shouldObserve) {{
      if (!googleObs) {{
        try {{
          googleObs = new MutationObserver((mutations) => {{
            if (!cfg.monoGoogle || !isGoogleSearchPage()) return;
            ensureStyle(GOOGLE_STYLE_ID, GOOGLE_CSS, false);
            for (let i = 0; i < mutations.length; i++) {{
              const added = mutations[i].addedNodes;
              for (let j = 0; j < added.length; j++) {{
                if (added[j] && added[j].nodeType === 1) {{
                  scheduleGoogleSweep(added[j]);
                }}
              }}
            }}
          }});
          googleObs.observe(document, {{ childList: true, subtree: true }});
        }} catch (_) {{}}
      }}
    }} else if (googleObs) {{
      googleObs.disconnect();
      googleObs = null;
    }}
  }}

  function applyThemeNow(moveToEnd) {{
    const docEl = document.documentElement;
    const onGoogle = isGoogleSearchPage();

    if (onGoogle && cfg.monoGoogle) {{
      if (docEl) {{
        docEl.style.setProperty('background', '#050507', 'important');
        docEl.style.setProperty('background-color', '#050507', 'important');
        docEl.style.setProperty('color-scheme', 'dark', 'important');
        docEl.classList.remove('kuro-force-dark');
      }}
      ensureStyle(GOOGLE_STYLE_ID, GOOGLE_CSS, Boolean(moveToEnd));
      removeStyle(FORCE_STYLE_ID);
      syncGoogleObserver();
      if (window === window.top) {{
        scheduleGoogleSweep();
      }}
      return;
    }}

    syncGoogleObserver();
    removeStyle(GOOGLE_STYLE_ID);
    clearGoogleCards();
    if (docEl && onGoogle) {{
      docEl.style.removeProperty('background');
      docEl.style.removeProperty('background-color');
    }}

    if (!onGoogle && cfg.forceDark) {{
      ensureStyle(FORCE_STYLE_ID, FORCE_CSS, Boolean(moveToEnd));
      if (docEl) {{
        if (isPageLight()) docEl.classList.add('kuro-force-dark');
        else docEl.classList.remove('kuro-force-dark');
      }}
    }} else {{
      if (docEl) docEl.classList.remove('kuro-force-dark');
      removeStyle(FORCE_STYLE_ID);
    }}
  }}

  window.__kuroApplyTheme = function (next) {{
    const prevMono = cfg.monoGoogle;
    if (next && typeof next.monoGoogle === 'boolean') cfg.monoGoogle = next.monoGoogle;
    if (next && typeof next.forceDark === 'boolean') cfg.forceDark = next.forceDark;
    if (cfg.monoGoogle && !prevMono) {{
      checkedEls = new WeakSet();
      checkedSvgs = new WeakSet();
      pendingRoots.clear();
    }}
    applyThemeNow(true);
  }};

  // Track user's last click / clicked Download button so Kuro smoothly flies the app icon on a true 60/120fps Bezier arc!
  if (!window.__kuroDownloadFlyInit) {{
    window.__kuroDownloadFlyInit = true;
    document.addEventListener('pointerdown', (e) => {{
      if (!e || typeof e.clientX !== 'number') return;
      let cx = e.clientX;
      let cy = e.clientY;
      let iconSrc = '';
      try {{
        const el = e.target && e.target.closest ? e.target.closest('a, button, [role="button"]') : null;
        if (el) {{
          const r = el.getBoundingClientRect();
          if (r.width > 0 && r.height > 0 && r.width < 420) {{
            cx = r.left + r.width / 2;
            cy = r.top + r.height / 2;
          }}
          const img = el.querySelector('img');
          if (img && img.src) iconSrc = img.src;
        }}
      }} catch (_) {{}}
      window.__kuroLastClick = {{ x: cx, y: cy, icon: iconSrc, t: Date.now() }};
    }}, true);

    window.__kuroFlyDownloadIcon = function (faviconUrl, filename) {{
      try {{
        if (!document.body) return;
        const click = window.__kuroLastClick;
        const fresh = click && (Date.now() - click.t < 7000);
        const x0 = fresh ? click.x : window.innerWidth * 0.5;
        const y0 = fresh ? click.y : window.innerHeight * 0.45;
        const x2 = Math.max(40, window.innerWidth - 154);
        const y2 = 4;
        // Control point creates a natural upward arc toward the top-right Downloads button
        const x1 = x0 + (x2 - x0) * 0.35;
        const y1 = Math.max(16, Math.min(y0, y2) - Math.min(140, Math.abs(y0 - y2) * 0.35 + 50));

        const ext = String(filename || '').split('.').pop().toUpperCase().slice(0, 4);
        const badge = document.createElement('div');
        badge.style.cssText = [
          'position:fixed',
          'left:0',
          'top:0',
          'width:44px',
          'height:44px',
          'margin-left:-22px',
          'margin-top:-22px',
          'border-radius:14px',
          'background:rgba(16,16,20,0.94)',
          'border:1px solid rgba(255,255,255,0.38)',
          'box-shadow:0 12px 32px rgba(0,0,0,0.62),0 0 18px rgba(245,245,247,0.16)',
          'display:flex',
          'align-items:center',
          'justify-content:center',
          'z-index:2147483647',
          'pointer-events:none',
          'will-change:transform,opacity',
          'overflow:hidden',
          'color:#F5F5F7',
          'font-family:Segoe UI,sans-serif',
          'font-size:10px',
          'font-weight:700',
          'letter-spacing:0.04em'
        ].join(';');

        const chosenIcon = (fresh && click.icon && /^https?:\/\//i.test(click.icon))
          ? click.icon
          : (faviconUrl && /^https?:\/\//i.test(faviconUrl) ? faviconUrl : '');

        if (chosenIcon) {{
          const img = document.createElement('img');
          img.src = chosenIcon;
          img.style.cssText = 'width:24px;height:24px;border-radius:6px;object-fit:contain;';
          img.onerror = () => {{
            img.remove();
            badge.textContent = ext || 'APP';
          }};
          badge.appendChild(img);
        }} else {{
          badge.textContent = ext || 'APP';
        }}

        document.body.appendChild(badge);
        const duration = 520;
        const startTs = performance.now();

        function step(now) {{
          const raw = Math.min(1, (now - startTs) / duration);
          // Smooth quintic ease-out curve for silk-like deceleration into the Downloads icon
          const t = 1 - Math.pow(1 - raw, 3);
          const u = 1 - t;
          const bx = u * u * x0 + 2 * u * t * x1 + t * t * x2;
          const by = u * u * y0 + 2 * u * t * y1 + t * t * y2;
          const scale = raw < 0.18
            ? 0.72 + (raw / 0.18) * 0.42
            : 1.14 - ((raw - 0.18) / 0.82) * 0.72;
          const opacity = raw < 0.12
            ? raw / 0.12
            : (raw > 0.84 ? Math.max(0, 1 - (raw - 0.84) / 0.16) : 1);
          badge.style.transform = `translate3d(${{bx.toFixed(1)}}px, ${{by.toFixed(1)}}px, 0) scale(${{scale.toFixed(3)}})`;
          badge.style.opacity = opacity.toFixed(3);
          if (raw < 1) {{
            requestAnimationFrame(step);
          }} else {{
            badge.remove();
          }}
        }}
        requestAnimationFrame(step);
      }} catch (_) {{}}
    }};
  }}

  if (window.__kuroThemeEngineInit) {{
    applyThemeNow(true);
    return;
  }}
  window.__kuroThemeEngineInit = true;

  // Immediate pre-paint attempt + safe observer on top-level Google Search pages only
  applyThemeNow(false);

  // Only attach scroll sweep in top-level Google Search window (zero overhead in iframes & other sites)
  if (window === window.top && isGoogleSearchPage()) {{
    let scrollSweepTimer = null;
    window.addEventListener('scroll', () => {{
      if (!cfg.monoGoogle || !isGoogleSearchPage()) return;
      clearTimeout(scrollSweepTimer);
      scrollSweepTimer = setTimeout(sweepLightGoogleCards, 320);
    }}, {{ passive: true }});
  }}

  document.addEventListener('readystatechange', () => applyThemeNow(true));
  document.addEventListener('DOMContentLoaded', () => {{
    applyThemeNow(true);
    if (isGoogleSearchPage() && cfg.monoGoogle) {{
      setTimeout(sweepLightGoogleCards, 350);
      setTimeout(sweepLightGoogleCards, 1300);
    }}
  }}, {{ once: true }});
  window.addEventListener('load', () => {{
    applyThemeNow(true);
    if (isGoogleSearchPage() && cfg.monoGoogle) {{
      setTimeout(sweepLightGoogleCards, 500);
    }}
  }}, {{ once: true }});

  // Minimize Paused-Media & Shorts Freeze Guard:
  // If all videos on the tab were PAUSED when the user minimized Kuro, prevent page scripts
  // (e.g. YouTube / Shorts visibility or resize listeners) from unpausing or advancing reels
  // while minimized. Videos that were actively playing continue playing in the background.
  if (!window.__kuroMinGuardInstalled) {{
    window.__kuroMinGuardInstalled = true;
    window.__kuroMinimized = false;
    window.__kuroBlockAutoPlayWhileMin = false;
    let savedShortsScroll = null;

    window.__kuroSetMinimized = function (min) {{
      const nextMin = Boolean(min);
      if (nextMin && !window.__kuroMinimized) {{
        const media = Array.from(document.querySelectorAll('video, audio'));
        const anyPlaying = media.some(m => !m.paused && !m.ended && m.readyState > 0);
        window.__kuroMinimized = true;
        window.__kuroBlockAutoPlayWhileMin = !anyPlaying;
        const sc = document.querySelector('#shorts-inner-container, ytd-shorts');
        savedShortsScroll = sc ? sc.scrollTop : null;
      }} else if (!nextMin && window.__kuroMinimized) {{
        const shouldRestoreScroll = window.__kuroBlockAutoPlayWhileMin && savedShortsScroll !== null;
        window.__kuroMinimized = false;
        window.__kuroBlockAutoPlayWhileMin = false;
        if (shouldRestoreScroll) {{
          const sc = document.querySelector('#shorts-inner-container, ytd-shorts');
          if (sc) sc.scrollTop = savedShortsScroll;
        }}
        savedShortsScroll = null;
      }}
    }};

    window.addEventListener('pointerdown', (ev) => {{
      if (ev && ev.isTrusted && window.__kuroMinimized) {{
        window.__kuroMinimized = false;
        window.__kuroBlockAutoPlayWhileMin = false;
      }}
    }}, true);
    window.addEventListener('keydown', (ev) => {{
      if (ev && ev.isTrusted && window.__kuroMinimized) {{
        window.__kuroMinimized = false;
        window.__kuroBlockAutoPlayWhileMin = false;
      }}
    }}, true);

    document.addEventListener('play', (ev) => {{
      if (window.__kuroMinimized && window.__kuroBlockAutoPlayWhileMin) {{
        const t = ev.target;
        if (t && typeof t.pause === 'function') {{
          try {{ t.pause(); }} catch (_) {{}}
        }}
      }}
    }}, true);

    try {{
      const origPlay = HTMLMediaElement.prototype.play;
      if (typeof origPlay === 'function') {{
        HTMLMediaElement.prototype.play = function () {{
          if (window.__kuroMinimized && window.__kuroBlockAutoPlayWhileMin) {{
            try {{ this.pause(); }} catch (_) {{}}
            return Promise.resolve();
          }}
          return origPlay.apply(this, arguments);
        }};
      }}
    }} catch (_) {{}}
  }}
}})();"#,
        google_css = google_css_json,
        force_css = force_css_json,
        mono_google = mono_google,
        force_dark = force_dark,
    )
}

/// Fast Rust check so `on_page_load` never allocates or evaluates theme JS on unrelated sites.
pub fn is_google_search_url(raw: &str) -> bool {
    let Ok(parsed) = url::Url::parse(raw) else {
        return false;
    };
    let Some(host_raw) = parsed.host_str() else {
        return false;
    };
    let host = host_raw.to_lowercase();
    let is_google_dom = host.starts_with("google.") || host.contains(".google.");
    if !is_google_dom {
        return false;
    }
    if host.starts_with("consent.") {
        return true;
    }
    const EXCLUDED: &[&str] = &[
        "docs.",
        "drive.",
        "mail.",
        "maps.",
        "meet.",
        "calendar.",
        "accounts.",
        "play.",
        "photos.",
        "translate.",
        "cloud.",
        "console.",
        "recaptcha.",
        "gemini.",
    ];
    if EXCLUDED.iter().any(|p| host.starts_with(p)) {
        return false;
    }
    let path = parsed.path().to_lowercase();
    path == "/"
        || path.starts_with("/search")
        || path.starts_with("/webhp")
        || path.starts_with("/imghp")
        || path.starts_with("/videohp")
        || path.starts_with("/sorry")
        || path.starts_with("/aimode")
}

/// Safe, sanitized Monochrome Distraction-Free Reader Mode overlay toggled directly in the
/// active tab WebView2 (uses pure DOM construction without copying untrusted scripts/event handlers).
pub const READER_MODE_TOGGLE_SCRIPT: &str = r#"(function () {
  const OVERLAY_ID = 'kuro-reader-overlay';
  const STYLE_ID = 'kuro-reader-style';

  function closeReader() {
    const ov = document.getElementById(OVERLAY_ID);
    if (ov) ov.remove();
    const st = document.getElementById(STYLE_ID);
    if (st) st.remove();
    if (window.__kuroReaderPrevOverflow !== undefined) {
      document.documentElement.style.overflow = window.__kuroReaderPrevOverflow;
      delete window.__kuroReaderPrevOverflow;
    }
    if (window.__kuroReaderKeyHandler) {
      window.removeEventListener('keydown', window.__kuroReaderKeyHandler, true);
      delete window.__kuroReaderKeyHandler;
    }
  }

  if (document.getElementById(OVERLAY_ID)) {
    closeReader();
    return false;
  }

  const ALLOWED_TAGS = new Set([
    'H1', 'H2', 'H3', 'H4', 'P', 'UL', 'OL', 'LI', 'BLOCKQUOTE',
    'PRE', 'CODE', 'FIGURE', 'FIGCAPTION', 'IMG', 'A', 'STRONG', 'EM', 'B', 'I', 'HR'
  ]);
  const SKIP_TAGS = new Set([
    'SCRIPT', 'STYLE', 'NOSCRIPT', 'IFRAME', 'NAV', 'HEADER', 'FOOTER',
    'ASIDE', 'FORM', 'BUTTON', 'INPUT', 'SELECT', 'TEXTAREA', 'SVG', 'CANVAS', 'VIDEO', 'AUDIO'
  ]);

  function safeHttpUrl(raw) {
    try {
      const u = new URL(String(raw || ''), window.location.href);
      return (u.protocol === 'https:' || u.protocol === 'http:') ? u.href : '';
    } catch (_) {
      return '';
    }
  }

  function scoreElement(el) {
    if (!el || SKIP_TAGS.has(el.tagName)) return 0;
    const cls = ((el.className || '') + ' ' + (el.id || '')).toLowerCase();
    if (/(sidebar|comment|footer|header|nav|menu|cookie|banner|advert|promo|modal|popup)/.test(cls)) return 0;
    const paragraphs = el.querySelectorAll('p');
    let textLen = 0;
    for (let i = 0; i < paragraphs.length; i++) {
      const t = (paragraphs[i].textContent || '').trim();
      if (t.length >= 25) textLen += t.length;
    }
    const bonus = (el.tagName === 'ARTICLE' || el.tagName === 'MAIN') ? 450 : 0;
    return textLen + bonus;
  }

  function pickSourceRoot() {
    const candidates = Array.from(document.querySelectorAll('article, main, [role="main"], .article, .post, .content, .entry-content, section, div'));
    let best = null;
    let bestScore = 180;
    for (let i = 0; i < candidates.length && i < 240; i++) {
      const sc = scoreElement(candidates[i]);
      if (sc > bestScore) {
        bestScore = sc;
        best = candidates[i];
      }
    }
    return best || document.body;
  }

  function sanitizeNode(src, depth) {
    if (!src || depth > 14) return null;
    if (src.nodeType === 3) {
      const txt = src.nodeValue || '';
      if (!txt.trim()) return document.createTextNode(' ');
      return document.createTextNode(txt);
    }
    if (src.nodeType !== 1) return null;
    const tag = src.tagName;
    if (SKIP_TAGS.has(tag)) return null;
    const cls = ((src.className || '') + ' ' + (src.id || '')).toLowerCase();
    if (/(advert|promo|cookie|share-bar|social-share|newsletter|related-posts)/.test(cls)) return null;

    if (tag === 'IMG') {
      const href = safeHttpUrl(src.getAttribute('src') || src.getAttribute('data-src'));
      if (!href) return null;
      const w = src.naturalWidth || parseInt(src.getAttribute('width') || '0', 10) || 0;
      const h = src.naturalHeight || parseInt(src.getAttribute('height') || '0', 10) || 0;
      if ((w > 0 && w < 80) || (h > 0 && h < 80)) return null;
      const img = document.createElement('img');
      img.src = href;
      img.alt = (src.getAttribute('alt') || '').slice(0, 200);
      img.loading = 'lazy';
      return img;
    }

    if (ALLOWED_TAGS.has(tag)) {
      const out = document.createElement(tag.toLowerCase());
      if (tag === 'A') {
        const href = safeHttpUrl(src.getAttribute('href'));
        if (href) {
          out.setAttribute('href', href);
          out.setAttribute('target', '_blank');
          out.setAttribute('rel', 'noopener noreferrer');
        }
      }
      const kids = src.childNodes;
      for (let i = 0; i < kids.length; i++) {
        const c = sanitizeNode(kids[i], depth + 1);
        if (c) out.appendChild(c);
      }
      if (tag !== 'HR' && tag !== 'IMG' && !(out.textContent || '').trim() && !out.querySelector('img')) {
        return null;
      }
      return out;
    }

    const frag = document.createDocumentFragment();
    const kids = src.childNodes;
    for (let i = 0; i < kids.length; i++) {
      const c = sanitizeNode(kids[i], depth + 1);
      if (c) frag.appendChild(c);
    }
    return frag.childNodes.length ? frag : null;
  }

  const root = pickSourceRoot();
  const titleEl = document.querySelector('article h1, main h1, h1');
  const titleText = ((titleEl && titleEl.textContent) || document.title || window.location.hostname || 'Статья').trim();
  const hostText = (window.location.hostname || '').replace(/^www\./, '');

  const bodyFrag = document.createDocumentFragment();
  const sanitized = sanitizeNode(root, 0);
  if (sanitized) bodyFrag.appendChild(sanitized);

  const probe = document.createElement('div');
  probe.appendChild(bodyFrag.cloneNode(true));
  const plain = (probe.textContent || '').replace(/\s+/g, ' ').trim();
  const wordCount = plain ? plain.split(' ').length : 0;
  const readMins = Math.max(1, Math.round(wordCount / 210));

  const style = document.createElement('style');
  style.id = STYLE_ID;
  style.textContent = `
    #${OVERLAY_ID} {
      position: fixed; inset: 0; z-index: 2147483646;
      background: #050507; color: #E8E8ED;
      overflow-y: auto; overflow-x: hidden;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
      -webkit-font-smoothing: antialiased;
    }
    #${OVERLAY_ID} * { box-sizing: border-box; }
    #${OVERLAY_ID} .kr-bar {
      position: sticky; top: 0; z-index: 2;
      display: flex; align-items: center; justify-content: space-between; gap: 12px;
      padding: 12px 24px;
      background: rgba(10, 10, 14, 0.92);
      border-bottom: 1px solid rgba(255, 255, 255, 0.08);
      backdrop-filter: blur(12px);
    }
    #${OVERLAY_ID} .kr-meta {
      font-size: 12px; color: #8E8E98; letter-spacing: 0.02em;
      white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
    }
    #${OVERLAY_ID} .kr-actions { display: flex; align-items: center; gap: 6px; flex-shrink: 0; }
    #${OVERLAY_ID} .kr-btn {
      background: rgba(255, 255, 255, 0.06); color: #E8E8ED;
      border: 1px solid rgba(255, 255, 255, 0.12); border-radius: 8px;
      padding: 5px 11px; font-size: 12px; cursor: pointer;
      transition: background 140ms ease, border-color 140ms ease;
    }
    #${OVERLAY_ID} .kr-btn:hover { background: rgba(255, 255, 255, 0.14); border-color: rgba(255, 255, 255, 0.28); }
    #${OVERLAY_ID} .kr-article {
      width: 100%; max-width: var(--kr-width, 720px);
      margin: 0 auto; padding: 42px 24px 96px;
      font-size: var(--kr-size, 18px); line-height: 1.78;
      color: #E2E2EA;
    }
    #${OVERLAY_ID} .kr-title {
      margin: 0 0 12px; font-size: 1.85em; line-height: 1.24;
      font-weight: 700; color: #FFFFFF; letter-spacing: -0.02em;
    }
    #${OVERLAY_ID} .kr-sub {
      margin: 0 0 28px; padding-bottom: 18px;
      border-bottom: 1px solid rgba(255, 255, 255, 0.09);
      font-size: 13px; color: #8E8E98;
    }
    #${OVERLAY_ID} h1, #${OVERLAY_ID} h2, #${OVERLAY_ID} h3, #${OVERLAY_ID} h4 {
      color: #FFFFFF; line-height: 1.32; margin: 1.4em 0 0.55em; font-weight: 600;
    }
    #${OVERLAY_ID} p { margin: 0 0 1.05em; }
    #${OVERLAY_ID} a { color: #FFFFFF; text-decoration: underline; text-underline-offset: 3px; }
    #${OVERLAY_ID} blockquote {
      margin: 1.2em 0; padding: 10px 18px;
      border-left: 3px solid rgba(255, 255, 255, 0.35);
      background: rgba(255, 255, 255, 0.03); color: #C8C8D4;
    }
    #${OVERLAY_ID} pre, #${OVERLAY_ID} code {
      font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
      background: rgba(255, 255, 255, 0.06); border-radius: 6px;
    }
    #${OVERLAY_ID} pre { padding: 14px 16px; overflow-x: auto; font-size: 0.86em; line-height: 1.55; }
    #${OVERLAY_ID} code { padding: 2px 5px; font-size: 0.9em; }
    #${OVERLAY_ID} pre code { background: transparent; padding: 0; }
    #${OVERLAY_ID} img {
      display: block; max-width: 100%; height: auto; margin: 1.4em auto;
      border-radius: 10px; border: 1px solid rgba(255, 255, 255, 0.08);
    }
    #${OVERLAY_ID} ul, #${OVERLAY_ID} ol { margin: 0 0 1.1em; padding-left: 1.5em; }
    #${OVERLAY_ID} li { margin: 0.35em 0; }
    #${OVERLAY_ID} hr { border: 0; border-top: 1px solid rgba(255, 255, 255, 0.1); margin: 1.8em 0; }
  `;
  (document.head || document.documentElement).appendChild(style);

  let fontSize = 18;
  let wide = false;

  const overlay = document.createElement('div');
  overlay.id = OVERLAY_ID;

  const bar = document.createElement('div');
  bar.className = 'kr-bar';

  const meta = document.createElement('div');
  meta.className = 'kr-meta';
  meta.textContent = 'Kuro · Режим чтения · ' + (hostText || 'Страница') + ' · ~' + readMins + ' мин чтения';

  const actions = document.createElement('div');
  actions.className = 'kr-actions';

  const article = document.createElement('article');
  article.className = 'kr-article';

  const mkBtn = (label, onClick) => {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'kr-btn';
    b.textContent = label;
    b.addEventListener('click', onClick);
    return b;
  };

  actions.appendChild(mkBtn('A−', () => {
    fontSize = Math.max(14, fontSize - 2);
    article.style.setProperty('--kr-size', fontSize + 'px');
  }));
  actions.appendChild(mkBtn('A+', () => {
    fontSize = Math.min(28, fontSize + 2);
    article.style.setProperty('--kr-size', fontSize + 'px');
  }));
  actions.appendChild(mkBtn('Ширина', () => {
    wide = !wide;
    article.style.setProperty('--kr-width', wide ? '920px' : '720px');
  }));
  actions.appendChild(mkBtn('Закрыть (Esc)', () => closeReader()));

  bar.appendChild(meta);
  bar.appendChild(actions);
  overlay.appendChild(bar);

  const h1 = document.createElement('h1');
  h1.className = 'kr-title';
  h1.textContent = titleText;
  article.appendChild(h1);

  const sub = document.createElement('div');
  sub.className = 'kr-sub';
  sub.textContent = (hostText ? hostText + ' · ' : '') + wordCount + ' слов · ~' + readMins + ' мин чтения';
  article.appendChild(sub);

  if (plain.length < 40) {
    const fallbackP = document.createElement('p');
    fallbackP.textContent = 'На этой странице недостаточно текстового содержимого для режима чтения.';
    article.appendChild(fallbackP);
  } else {
    article.appendChild(bodyFrag);
  }

  overlay.appendChild(article);
  window.__kuroReaderPrevOverflow = document.documentElement.style.overflow || '';
  document.documentElement.style.overflow = 'hidden';
  document.body.appendChild(overlay);

  window.__kuroReaderKeyHandler = function (ev) {
    if (ev && ev.key === 'Escape') {
      ev.preventDefault();
      ev.stopPropagation();
      closeReader();
    }
  };
  window.addEventListener('keydown', window.__kuroReaderKeyHandler, true);
  return true;
})()"#;

/// Tiny ~75-byte sync call for `PageLoadEvent::Finished` when init script is already installed.
pub fn build_fast_theme_sync_js(mono_google: bool, force_dark: bool) -> String {
    format!(
        "if (window.__kuroApplyTheme) window.__kuroApplyTheme({{ monoGoogle: {}, forceDark: {} }});",
        mono_google, force_dark
    )
}

/// Live JS snippet evaluated on already-open tabs when the user flips a toggle in "Вид".
pub fn build_live_theme_toggle_js(mono_google: bool, force_dark: bool) -> String {
    format!(
        "if (window.__kuroApplyTheme) {{ window.__kuroApplyTheme({{ monoGoogle: {}, forceDark: {} }}); }} else {{ {} }}",
        mono_google,
        force_dark,
        build_theme_init_script(mono_google, force_dark)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn theme_init_script_contains_obsidian_google_and_force_dark_rules() {
        let script = build_theme_init_script(true, false);
        assert!(script.contains("#050507"));
        assert!(script.contains("#101014"));
        assert!(script.contains("kuro-google-mono"));
        assert!(script.contains("monoGoogle: true"));
        assert!(script.contains("forceDark: false"));
        assert!(script.contains("googleObs.observe(document"));
        assert!(script.contains("googleObs.disconnect()"));
    }

    #[test]
    fn detects_google_search_urls_without_matching_other_sites() {
        assert!(is_google_search_url("https://www.google.com/search?q=kuro"));
        assert!(is_google_search_url("https://www.google.com.ua/"));
        assert!(is_google_search_url("https://consent.google.com/m"));
        assert!(!is_google_search_url("https://gemini.google.com/app"));
        assert!(!is_google_search_url("https://docs.google.com/document/u/0/"));
        assert!(!is_google_search_url("https://www.youtube.com/watch?v=123"));
        assert!(!is_google_search_url("https://github.com/fallen-ov/kuro-browser"));
    }
}
