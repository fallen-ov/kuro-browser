#!/usr/bin/env node
/**
 * Kuro Browser Automated QA & Release Verification Test Suite
 *
 * Usage:
 *   D:\пр\node.exe D:\projects\kuro-browser\scripts\kuro-test-suite.mjs
 *
 * Exit code: 0 on full pass, 1 on any failure.
 */

import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '..');
const EXPECTED_VERSION = '2.1.0';

const CANONICAL_INTRO_STYLES = [
  'yinyang',
  'eclipse',
  'curtain',
  'iris',
  'wave',
  'slice',
  'singularity',
  'rift',
  'cyberpulse',
  'sakura',
  'shatter',
  'origami',
  'aurora',
  'clockwork',
  'phoenix',
  'vortex',
  'inkdrop',
];

const results = [];
let currentSuite = '';

function beginSuite(title) {
  currentSuite = title;
  console.log(`\n=== ${title} ===`);
}

function pass(name, detail = '') {
  results.push({ suite: currentSuite, name, ok: true, detail });
  console.log(`  [PASS] ${name}${detail ? ` — ${detail}` : ''}`);
}

function fail(name, detail = '') {
  results.push({ suite: currentSuite, name, ok: false, detail });
  console.error(`  [FAIL] ${name}${detail ? ` — ${detail}` : ''}`);
}

function readUtf8(relPath) {
  const abs = path.join(ROOT, relPath);
  return fs.readFileSync(abs, 'utf8');
}

function walkFiles(dirAbs, { excludeDirs = new Set(), includeExts = null } = {}) {
  const out = [];
  if (!fs.existsSync(dirAbs)) return out;
  for (const entry of fs.readdirSync(dirAbs, { withFileTypes: true })) {
    const full = path.join(dirAbs, entry.name);
    if (entry.isDirectory()) {
      if (excludeDirs.has(entry.name)) continue;
      out.push(...walkFiles(full, { excludeDirs, includeExts }));
    } else if (entry.isFile()) {
      if (includeExts) {
        const ext = path.extname(entry.name).toLowerCase();
        if (!includeExts.has(ext)) continue;
      }
      out.push(full);
    }
  }
  return out;
}

function extractScriptBlocks(html) {
  const blocks = [];
  const rx = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
  let m;
  let idx = 0;
  while ((m = rx.exec(html)) !== null) {
    idx += 1;
    const attrs = m[1] || '';
    if (/\bsrc\s*=/i.test(attrs)) continue;
    const before = html.slice(0, m.index);
    const startLine = before.split('\n').length;
    blocks.push({ index: idx, startLine, code: m[2] });
  }
  return blocks;
}

function stripRustComments(src) {
  // Preserve string literals while removing // and /* */ comments
  let out = '';
  let i = 0;
  let inStr = false;
  let inLine = false;
  let inBlock = false;
  while (i < src.length) {
    const c = src[i];
    const n = src[i + 1];
    if (inLine) {
      if (c === '\n') {
        inLine = false;
        out += '\n';
      }
      i += 1;
      continue;
    }
    if (inBlock) {
      if (c === '*' && n === '/') {
        inBlock = false;
        i += 2;
      } else {
        if (c === '\n') out += '\n';
        i += 1;
      }
      continue;
    }
    if (inStr) {
      out += c;
      if (c === '\\' && i + 1 < src.length) {
        out += src[i + 1];
        i += 2;
        continue;
      }
      if (c === '"') inStr = false;
      i += 1;
      continue;
    }
    if (c === '"') {
      inStr = true;
      out += c;
      i += 1;
      continue;
    }
    if (c === '/' && n === '/') {
      inLine = true;
      i += 2;
      continue;
    }
    if (c === '/' && n === '*') {
      inBlock = true;
      i += 2;
      continue;
    }
    out += c;
    i += 1;
  }
  return out;
}

/* ============================================================================
 * SUITE 1: UI JS SYNTAX CHECK
 * ========================================================================== */
function runSuite1UiSyntax() {
  beginSuite('1. UI JS Syntax Check');
  const htmlFiles = ['ui/index.html', 'ui/intro.html', 'ui/downloads-popup.html'];
  for (const rel of htmlFiles) {
    const html = readUtf8(rel);
    const blocks = extractScriptBlocks(html);
    if (blocks.length === 0) {
      fail(`${rel} script extraction`, 'No inline <script> blocks found');
      continue;
    }
    let allOk = true;
    const errors = [];
    for (const blk of blocks) {
      try {
        new vm.Script(blk.code, {
          filename: `${rel}:script#${blk.index}`,
          lineOffset: blk.startLine - 1,
        });
      } catch (err) {
        allOk = false;
        errors.push(`block #${blk.index} (line ${blk.startLine}): ${err.message}`);
      }
    }
    if (allOk) {
      pass(`${rel}`, `${blocks.length} <script> block(s) parsed cleanly with vm.Script`);
    } else {
      fail(`${rel}`, errors.join('; '));
    }
  }
}

/* ============================================================================
 * SUITE 2: 1:1 IPC CONTRACT AUDIT
 * ========================================================================== */
function runSuite2IpcAudit() {
  beginSuite('2. 1:1 IPC Contract Audit');
  const libRs = readUtf8('src-tauri/src/lib.rs');
  const libClean = stripRustComments(libRs);

  const handlerMatch = libClean.match(/tauri::generate_handler!\s*\[([\s\S]*?)\]/);
  if (!handlerMatch) {
    fail('Parse tauri::generate_handler!', 'Macro block not found in src-tauri/src/lib.rs');
    return;
  }

  const rawCmds = handlerMatch[1]
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
    .map((s) => s.split('::').pop().trim());

  const registered = new Set();
  const duplicates = [];
  for (const cmd of rawCmds) {
    if (registered.has(cmd)) duplicates.push(cmd);
    registered.add(cmd);
  }

  if (duplicates.length === 0) {
    pass('Rust generate_handler! registry', `${registered.size} unique commands registered`);
  } else {
    fail('Rust generate_handler! duplicates', `Duplicate commands: ${duplicates.join(', ')}`);
  }

  const uiFiles = ['ui/index.html', 'ui/intro.html', 'ui/downloads-popup.html'];
  const invoked = new Map(); // cmd -> [{ file, line }]
  const invokeRx = /(?:tauriInvoke|window\.__TAURI__\.core\.invoke|(?<![A-Za-z0-9_.$])invoke)\s*\(\s*(['"])([a-zA-Z0-9_]+)\1/g;

  for (const rel of uiFiles) {
    const html = readUtf8(rel);
    const blocks = extractScriptBlocks(html);
    for (const blk of blocks) {
      let m;
      while ((m = invokeRx.exec(blk.code)) !== null) {
        const cmd = m[2];
        const lineOffset = blk.code.slice(0, m.index).split('\n').length - 1;
        const line = blk.startLine + lineOffset;
        if (!invoked.has(cmd)) invoked.set(cmd, []);
        invoked.get(cmd).push({ file: rel, line });
      }
    }
  }

  let totalCallSites = 0;
  const missingInRust = [];
  for (const [cmd, locs] of invoked.entries()) {
    totalCallSites += locs.length;
    if (!registered.has(cmd)) {
      missingInRust.push(`${cmd} (${locs.map((l) => `${l.file}:${l.line}`).join(', ')})`);
    }
  }

  if (totalCallSites === 0) {
    fail('UI IPC call extraction', 'Found 0 invoke/tauriInvoke calls across ui/*.html');
  } else if (missingInRust.length === 0) {
    pass(
      '1:1 UI -> Rust IPC contract',
      `All ${invoked.size} distinct commands (${totalCallSites} call sites) exist in generate_handler!`
    );
  } else {
    fail('Missing Rust IPC handlers', missingInRust.join('; '));
  }

  // Verify dead media-pill commands are NOT invoked in UI and NOT registered in Rust
  const deadCmds = ['get_media_tabs', 'toggle_tab_media_play'];
  const deadInvoked = deadCmds.filter((c) => invoked.has(c));
  const deadRegistered = deadCmds.filter((c) => registered.has(c));
  const tabsRs = readUtf8('src-tauri/src/tabs.rs');
  const prodLibRs = libClean.split('#[cfg(test)]')[0];
  const prodTabsRs = stripRustComments(tabsRs).split('#[cfg(test)]')[0];
  const deadRustSymbols = [];
  if (/\bMEDIA_TOGGLE_PLAY_SCRIPT\b/.test(prodTabsRs) || /\bMEDIA_TOGGLE_PLAY_SCRIPT\b/.test(prodLibRs)) {
    deadRustSymbols.push('MEDIA_TOGGLE_PLAY_SCRIPT');
  }
  if (/\bMediaTabInfo\b/.test(prodTabsRs) || /\bMediaTabInfo\b/.test(prodLibRs)) {
    deadRustSymbols.push('MediaTabInfo');
  }

  if (deadInvoked.length === 0 && deadRegistered.length === 0 && deadRustSymbols.length === 0) {
    pass('Dead media-pill IPC cleanup', 'get_media_tabs, toggle_tab_media_play, MEDIA_TOGGLE_PLAY_SCRIPT & MediaTabInfo removed');
  } else {
    const parts = [];
    if (deadInvoked.length) parts.push(`UI still invokes: ${deadInvoked.join(', ')}`);
    if (deadRegistered.length) parts.push(`Rust generate_handler! still registers: ${deadRegistered.join(', ')}`);
    if (deadRustSymbols.length) parts.push(`Dead Rust symbols remain: ${deadRustSymbols.join(', ')}`);
    fail('Dead media-pill IPC cleanup', parts.join(' | '));
  }

  // Verify PiP IPC command stays registered and invoked
  if (registered.has('toggle_tab_pip') && invoked.has('toggle_tab_pip')) {
    pass('toggle_tab_pip IPC contract intact', `Invoked at ${invoked.get('toggle_tab_pip').map((l) => `${l.file}:${l.line}`).join(', ')}`);
  } else {
    fail('toggle_tab_pip IPC contract intact', `registered=${registered.has('toggle_tab_pip')}, invoked=${invoked.has('toggle_tab_pip')}`);
  }
}

/* ============================================================================
 * SUITE 3: MEDIA PILL REMOVAL & PiP REGRESSION CHECK
 * ========================================================================== */
function runSuite3MediaPillAndPip() {
  beginSuite('3. Media Pill Removal & PiP Regression Check');
  const indexHtml = readUtf8('ui/index.html');
  const tabsRs = readUtf8('src-tauri/src/tabs.rs');
  const libRs = readUtf8('src-tauri/src/lib.rs');

  const forbiddenTokens = [
    '#mediaTopPill',
    'id="mediaTopPill"',
    "id='mediaTopPill'",
    '.media-top-pill',
    '.media-eq',
    '.media-title-btn',
    '.media-mini-btn',
    'renderMediaTopPill',
    'refreshMediaTabs',
    'toggleMediaTabPlayback',
    'lastMediaTab',
    'lastMediaUntil',
    'mediaTabs',
  ];

  const foundForbidden = forbiddenTokens.filter((tok) => indexHtml.includes(tok));
  if (foundForbidden.length === 0) {
    pass('Media top pill fully removed from ui/index.html', `${forbiddenTokens.length} forbidden tokens absent`);
  } else {
    fail('Media top pill remnants in ui/index.html', `Found: ${foundForbidden.join(', ')}`);
  }

  const requiredChecks = [
    {
      label: 'Top bar #btnPip button',
      ok: /<button\b[^>]*\bid=["']btnPip["']/i.test(indexHtml) && /getElementById\(['"]btnPip['"]\)/.test(indexHtml),
    },
    {
      label: 'PiP IPC invocation (toggle_tab_pip)',
      ok: /tauriInvoke\(\s*['"]toggle_tab_pip['"]/.test(indexHtml),
    },
    {
      label: 'Tab context menu PiP action',
      ok: /label:\s*['"]Картинка в картинке \(PiP\)['"][\s\S]{0,200}?togglePictureInPicture\(tab\.id\)/.test(indexHtml),
    },
    {
      label: 'Command Palette PiP action',
      ok: /id:\s*['"]act-pip['"][\s\S]{0,650}?Картинка в картинке \(PiP\)[\s\S]{0,650}?togglePictureInPicture/.test(indexHtml),
    },
    {
      label: 'Per-tab mute toggle (toggle_tab_mute)',
      ok: /tauriInvoke\(\s*['"]toggle_tab_mute['"]/.test(indexHtml),
    },
    {
      label: 'Rust PIP_TOGGLE_SCRIPT & toggle_tab_pip',
      ok: /pub const PIP_TOGGLE_SCRIPT\s*:\s*&str/.test(tabsRs) && /async fn toggle_tab_pip\b/.test(libRs),
    },
  ];

  for (const chk of requiredChecks) {
    if (chk.ok) pass(chk.label);
    else fail(chk.label, 'Expected implementation missing');
  }
}

/* ============================================================================
 * SUITE 4: ALL 17 DESKTOP INTRO ANIMATIONS HEADLESS CANVAS2D STRESS TEST
 * ========================================================================== */
function createStrictCanvas2DMock(onError) {
  let stateStack = [];
  let state = {
    globalAlpha: 1,
    lineWidth: 1,
    shadowBlur: 0,
    lineDashOffset: 0,
    fillStyle: '#000000',
    strokeStyle: '#000000',
    shadowColor: 'rgba(0,0,0,0)',
    font: '10px sans-serif',
    textAlign: 'start',
    textBaseline: 'alphabetic',
    lineCap: 'butt',
    lineJoin: 'miter',
    miterLimit: 10,
    globalCompositeOperation: 'source-over',
    lineDash: [],
  };

  let drawCalls = 0;

  function checkFinite(method, argName, val) {
    if (typeof val !== 'number' || !Number.isFinite(val)) {
      onError(`${method}: ${argName} is non-finite (${val})`);
      return false;
    }
    return true;
  }

  function checkNonNegative(method, argName, val) {
    if (!checkFinite(method, argName, val)) return false;
    if (val < 0) {
      onError(`${method}: ${argName} is negative (${val})`);
      return false;
    }
    return true;
  }

  function checkColorValue(prop, val) {
    if (typeof val === 'string') {
      if (val.includes('NaN') || val.includes('Infinity')) {
        onError(`${prop}: invalid color string "${val}"`);
      }
    }
  }

  function makeGradient(kind) {
    return {
      __kind: kind,
      addColorStop(offset, color) {
        if (checkFinite(`${kind}.addColorStop`, 'offset', offset)) {
          if (offset < 0 || offset > 1) {
            onError(`${kind}.addColorStop: offset out of [0,1] (${offset})`);
          }
        }
        if (typeof color !== 'string' || !color.trim()) {
          onError(`${kind}.addColorStop: invalid color (${String(color)})`);
        } else if (color.includes('NaN') || color.includes('Infinity')) {
          onError(`${kind}.addColorStop: color contains NaN/Infinity ("${color}")`);
        }
      },
    };
  }

  const ctx = {
    get globalAlpha() { return state.globalAlpha; },
    set globalAlpha(v) {
      if (typeof v !== 'number' || !Number.isFinite(v)) {
        onError(`globalAlpha set to non-finite (${v})`);
        return;
      }
      if (v < -1e-6 || v > 1 + 1e-6) {
        onError(`globalAlpha out of [0,1] (${v})`);
      }
      state.globalAlpha = v;
    },

    get lineWidth() { return state.lineWidth; },
    set lineWidth(v) {
      if (checkNonNegative('lineWidth', 'value', v)) state.lineWidth = v;
    },

    get shadowBlur() { return state.shadowBlur; },
    set shadowBlur(v) {
      if (checkNonNegative('shadowBlur', 'value', v)) state.shadowBlur = v;
    },

    get lineDashOffset() { return state.lineDashOffset; },
    set lineDashOffset(v) {
      if (checkFinite('lineDashOffset', 'value', v)) state.lineDashOffset = v;
    },

    get fillStyle() { return state.fillStyle; },
    set fillStyle(v) {
      checkColorValue('fillStyle', v);
      state.fillStyle = v;
    },

    get strokeStyle() { return state.strokeStyle; },
    set strokeStyle(v) {
      checkColorValue('strokeStyle', v);
      state.strokeStyle = v;
    },

    get shadowColor() { return state.shadowColor; },
    set shadowColor(v) {
      checkColorValue('shadowColor', v);
      state.shadowColor = v;
    },

    get font() { return state.font; },
    set font(v) { state.font = String(v); },

    get textAlign() { return state.textAlign; },
    set textAlign(v) { state.textAlign = String(v); },

    get textBaseline() { return state.textBaseline; },
    set textBaseline(v) { state.textBaseline = String(v); },

    get lineCap() { return state.lineCap; },
    set lineCap(v) { state.lineCap = String(v); },

    get lineJoin() { return state.lineJoin; },
    set lineJoin(v) { state.lineJoin = String(v); },

    get miterLimit() { return state.miterLimit; },
    set miterLimit(v) {
      if (checkNonNegative('miterLimit', 'value', v)) state.miterLimit = v;
    },

    get globalCompositeOperation() { return state.globalCompositeOperation; },
    set globalCompositeOperation(v) { state.globalCompositeOperation = String(v); },

    save() {
      stateStack.push({ ...state, lineDash: [...state.lineDash] });
    },
    restore() {
      if (stateStack.length === 0) {
        onError('restore(): unmatched ctx.restore() with empty stack');
        return;
      }
      state = stateStack.pop();
    },

    setTransform(a, b, c, d, e, f) {
      checkFinite('setTransform', 'a', a);
      checkFinite('setTransform', 'b', b);
      checkFinite('setTransform', 'c', c);
      checkFinite('setTransform', 'd', d);
      checkFinite('setTransform', 'e', e);
      checkFinite('setTransform', 'f', f);
    },
    transform(a, b, c, d, e, f) {
      checkFinite('transform', 'a', a);
      checkFinite('transform', 'b', b);
      checkFinite('transform', 'c', c);
      checkFinite('transform', 'd', d);
      checkFinite('transform', 'e', e);
      checkFinite('transform', 'f', f);
    },
    resetTransform() {},
    translate(x, y) {
      checkFinite('translate', 'x', x);
      checkFinite('translate', 'y', y);
    },
    rotate(angle) {
      checkFinite('rotate', 'angle', angle);
    },
    scale(x, y) {
      checkFinite('scale', 'x', x);
      checkFinite('scale', 'y', y);
    },

    clearRect(x, y, w, h) {
      checkFinite('clearRect', 'x', x);
      checkFinite('clearRect', 'y', y);
      checkFinite('clearRect', 'w', w);
      checkFinite('clearRect', 'h', h);
    },
    fillRect(x, y, w, h) {
      checkFinite('fillRect', 'x', x);
      checkFinite('fillRect', 'y', y);
      checkFinite('fillRect', 'w', w);
      checkFinite('fillRect', 'h', h);
      drawCalls += 1;
    },
    strokeRect(x, y, w, h) {
      checkFinite('strokeRect', 'x', x);
      checkFinite('strokeRect', 'y', y);
      checkFinite('strokeRect', 'w', w);
      checkFinite('strokeRect', 'h', h);
      drawCalls += 1;
    },

    beginPath() {},
    closePath() {},
    clip() {},
    fill() { drawCalls += 1; },
    stroke() { drawCalls += 1; },

    moveTo(x, y) {
      checkFinite('moveTo', 'x', x);
      checkFinite('moveTo', 'y', y);
    },
    lineTo(x, y) {
      checkFinite('lineTo', 'x', x);
      checkFinite('lineTo', 'y', y);
    },
    quadraticCurveTo(cpx, cpy, x, y) {
      checkFinite('quadraticCurveTo', 'cpx', cpx);
      checkFinite('quadraticCurveTo', 'cpy', cpy);
      checkFinite('quadraticCurveTo', 'x', x);
      checkFinite('quadraticCurveTo', 'y', y);
    },
    bezierCurveTo(cp1x, cp1y, cp2x, cp2y, x, y) {
      checkFinite('bezierCurveTo', 'cp1x', cp1x);
      checkFinite('bezierCurveTo', 'cp1y', cp1y);
      checkFinite('bezierCurveTo', 'cp2x', cp2x);
      checkFinite('bezierCurveTo', 'cp2y', cp2y);
      checkFinite('bezierCurveTo', 'x', x);
      checkFinite('bezierCurveTo', 'y', y);
    },
    arc(x, y, r, startAngle, endAngle, _ccw) {
      checkFinite('arc', 'x', x);
      checkFinite('arc', 'y', y);
      checkNonNegative('arc', 'radius', r);
      checkFinite('arc', 'startAngle', startAngle);
      checkFinite('arc', 'endAngle', endAngle);
      drawCalls += 1;
    },
    arcTo(x1, y1, x2, y2, r) {
      checkFinite('arcTo', 'x1', x1);
      checkFinite('arcTo', 'y1', y1);
      checkFinite('arcTo', 'x2', x2);
      checkFinite('arcTo', 'y2', y2);
      checkNonNegative('arcTo', 'radius', r);
    },
    ellipse(x, y, rx, ry, rot, startAngle, endAngle, _ccw) {
      checkFinite('ellipse', 'x', x);
      checkFinite('ellipse', 'y', y);
      checkNonNegative('ellipse', 'radiusX', rx);
      checkNonNegative('ellipse', 'radiusY', ry);
      checkFinite('ellipse', 'rotation', rot);
      checkFinite('ellipse', 'startAngle', startAngle);
      checkFinite('ellipse', 'endAngle', endAngle);
      drawCalls += 1;
    },
    rect(x, y, w, h) {
      checkFinite('rect', 'x', x);
      checkFinite('rect', 'y', y);
      checkFinite('rect', 'w', w);
      checkFinite('rect', 'h', h);
    },
    roundRect(x, y, w, h, radii = 0) {
      checkFinite('roundRect', 'x', x);
      checkFinite('roundRect', 'y', y);
      checkFinite('roundRect', 'w', w);
      checkFinite('roundRect', 'h', h);
      if (Array.isArray(radii)) {
        radii.forEach((rv, idx) => {
          if (typeof rv === 'object' && rv !== null) {
            checkNonNegative('roundRect', `radii[${idx}].x`, rv.x);
            checkNonNegative('roundRect', `radii[${idx}].y`, rv.y);
          } else {
            checkNonNegative('roundRect', `radii[${idx}]`, rv);
          }
        });
      } else if (typeof radii === 'object' && radii !== null) {
        checkNonNegative('roundRect', 'radii.x', radii.x);
        checkNonNegative('roundRect', 'radii.y', radii.y);
      } else {
        checkNonNegative('roundRect', 'radii', radii);
      }
      drawCalls += 1;
    },

    fillText(_text, x, y, maxWidth) {
      checkFinite('fillText', 'x', x);
      checkFinite('fillText', 'y', y);
      if (maxWidth !== undefined) checkNonNegative('fillText', 'maxWidth', maxWidth);
      drawCalls += 1;
    },
    strokeText(_text, x, y, maxWidth) {
      checkFinite('strokeText', 'x', x);
      checkFinite('strokeText', 'y', y);
      if (maxWidth !== undefined) checkNonNegative('strokeText', 'maxWidth', maxWidth);
      drawCalls += 1;
    },
    measureText(text) {
      return { width: String(text || '').length * 8 };
    },

    setLineDash(segments) {
      if (!Array.isArray(segments)) {
        onError('setLineDash: argument is not an array');
        return;
      }
      for (let i = 0; i < segments.length; i++) {
        checkNonNegative('setLineDash', `segments[${i}]`, segments[i]);
      }
      state.lineDash = [...segments];
    },
    getLineDash() {
      return [...state.lineDash];
    },

    createLinearGradient(x0, y0, x1, y1) {
      checkFinite('createLinearGradient', 'x0', x0);
      checkFinite('createLinearGradient', 'y0', y0);
      checkFinite('createLinearGradient', 'x1', x1);
      checkFinite('createLinearGradient', 'y1', y1);
      return makeGradient('createLinearGradient');
    },
    createRadialGradient(x0, y0, r0, x1, y1, r1) {
      checkFinite('createRadialGradient', 'x0', x0);
      checkFinite('createRadialGradient', 'y0', y0);
      checkNonNegative('createRadialGradient', 'r0', r0);
      checkFinite('createRadialGradient', 'x1', x1);
      checkFinite('createRadialGradient', 'y1', y1);
      checkNonNegative('createRadialGradient', 'r1', r1);
      return makeGradient('createRadialGradient');
    },

    __getStackDepth() { return stateStack.length; },
    __getDrawCalls() { return drawCalls; },
  };

  return ctx;
}

function runIntroSimulation(introScript, style, viewport) {
  const { width, height, dpr } = viewport;
  const errors = [];
  let currentT = -1;

  const recordError = (msg) => {
    if (errors.length < 15) {
      errors.push(`[${style}@${width}x${height} t=${currentT.toFixed(3)}s] ${msg}`);
    }
  };

  const ctx = createStrictCanvas2DMock(recordError);
  const canvas = {
    width: 0,
    height: 0,
    getContext(kind) {
      if (kind !== '2d') throw new Error(`Unexpected context kind: ${kind}`);
      return ctx;
    },
  };

  const invokedCmds = [];
  const winListeners = new Map();
  const docListeners = new Map();
  let nextRafId = 1;
  const rafQueue = new Map();
  let nextTimerId = 1;
  const timers = new Map();

  const addListener = (map, ev, fn) => {
    if (!map.has(ev)) map.set(ev, new Set());
    map.get(ev).add(fn);
  };
  const removeListener = (map, ev, fn) => {
    if (map.has(ev)) map.get(ev).delete(fn);
  };

  const windowObj = {
    location: { search: `?style=${encodeURIComponent(style)}` },
    innerWidth: width,
    innerHeight: height,
    devicePixelRatio: dpr,
    addEventListener: (ev, fn) => addListener(winListeners, ev, fn),
    removeEventListener: (ev, fn) => removeListener(winListeners, ev, fn),
    __TAURI__: {
      core: {
        invoke(cmd, args) {
          invokedCmds.push({ cmd, args, t: currentT });
          return Promise.resolve(null);
        },
      },
    },
  };

  const documentObj = {
    getElementById(id) {
      return id === 'c' ? canvas : null;
    },
    addEventListener: (ev, fn) => addListener(docListeners, ev, fn),
    removeEventListener: (ev, fn) => removeListener(docListeners, ev, fn),
  };

  const sandbox = {
    window: windowObj,
    document: documentObj,
    URLSearchParams,
    Math,
    Number,
    Array,
    Object,
    String,
    Boolean,
    Promise,
    console,
    requestAnimationFrame(cb) {
      const id = nextRafId++;
      rafQueue.set(id, cb);
      return id;
    },
    cancelAnimationFrame(id) {
      rafQueue.delete(id);
    },
    setTimeout(cb, ms) {
      const id = nextTimerId++;
      timers.set(id, { cb, ms });
      return id;
    },
    clearTimeout(id) {
      timers.delete(id);
    },
  };
  windowObj.window = windowObj;
  windowObj.document = documentObj;
  windowObj.requestAnimationFrame = sandbox.requestAnimationFrame;
  windowObj.cancelAnimationFrame = sandbox.cancelAnimationFrame;

  const context = vm.createContext(sandbox);
  try {
    introScript.runInContext(context, { timeout: 2000 });
  } catch (err) {
    recordError(`Init threw: ${err.stack || err.message}`);
    return { errors, framesRun: 0, invokedCmds, drawCalls: ctx.__getDrawCalls() };
  }

  // Step through 51 time steps from t=0.00 to t=2.00 (40ms increments)
  // Trigger a mid-animation resize at step 12 to stress viewport resize handling too.
  const STEPS = 50; // 0..50 inclusive = 51 timestamps from 0.00 to 2.00
  let framesRun = 0;
  for (let s = 0; s <= STEPS; s++) {
    const t = (s / STEPS) * 2.0;
    currentT = t;
    if (s === 12 && winListeners.has('resize')) {
      for (const fn of [...winListeners.get('resize')]) {
        try {
          fn();
        } catch (err) {
          recordError(`resize listener threw: ${err.message}`);
        }
      }
    }
    if (rafQueue.size === 0) break;
    const entries = [...rafQueue.entries()];
    rafQueue.clear();
    for (const [, cb] of entries) {
      try {
        cb(1000 + t * 1000);
        framesRun += 1;
      } catch (err) {
        recordError(`Frame threw: ${err.stack || err.message}`);
      }
      const depth = ctx.__getStackDepth();
      if (depth !== 0) {
        recordError(`Unbalanced ctx.save()/restore() stack at end of frame (depth=${depth})`);
      }
    }
  }

  // Verify lifecycle invocations
  const cmds = invokedCmds.map((c) => c.cmd);
  if (!cmds.includes('intro_splash_ready')) {
    recordError('Never invoked intro_splash_ready');
  }
  if (!cmds.includes('intro_reveal_main')) {
    recordError('Never invoked intro_reveal_main');
  }
  if (!cmds.includes('intro_finished')) {
    recordError('Never invoked intro_finished by t=2.0s');
  }
  if (canvas.width !== 1 || canvas.height !== 1) {
    recordError(`Canvas backing store was not released on finish (${canvas.width}x${canvas.height})`);
  }
  if (framesRun < 40) {
    recordError(`Expected >= 40 rendered frames across t=0..2.0, got ${framesRun}`);
  }
  if (ctx.__getDrawCalls() === 0) {
    recordError('Zero Canvas2D draw calls recorded');
  }

  return { errors, framesRun, invokedCmds, drawCalls: ctx.__getDrawCalls() };
}

function runSuite4IntroAnimations() {
  beginSuite('4. All 17 Desktop Intro Animations Headless Canvas2D Stress Test');

  const introHtml = readUtf8('ui/intro.html');
  const indexHtml = readUtf8('ui/index.html');
  const libRs = readUtf8('src-tauri/src/lib.rs');

  // 4A. Verify exact 17 styles + 'off' match across ui/intro.html, ui/index.html, src-tauri/src/lib.rs
  const renderersMatch = introHtml.match(/const\s+RENDERERS\s*=\s*\{([\s\S]*?)\};/);
  const introStylesMatch = indexHtml.match(/const\s+INTRO_STYLES\s*=\s*\[([\s\S]*?)\];/);
  const rustNormMatch = libRs.match(/fn\s+normalize_intro_style\s*\([^)]*\)\s*->\s*&'static str\s*\{([\s\S]*?)\n\}/);

  if (!renderersMatch || !introStylesMatch || !rustNormMatch) {
    fail(
      'Intro style registry extraction',
      `intro.html=${Boolean(renderersMatch)}, index.html=${Boolean(introStylesMatch)}, lib.rs=${Boolean(rustNormMatch)}`
    );
  } else {
    const introRendererKeys = [...renderersMatch[1].matchAll(/^\s*([a-z0-9_]+)\s*:/gm)].map((m) => m[1]);
    const indexStyleIds = [...introStylesMatch[1].matchAll(/id:\s*['"]([a-z0-9_]+)['"]/g)].map((m) => m[1]);
    const rustStyleArms = [...rustNormMatch[1].matchAll(/"([a-z0-9_]+)"\s*=>\s*"([a-z0-9_]+)"/g)].map((m) => {
      if (m[1] !== m[2]) fail('normalize_intro_style mapping', `"${m[1]}" mapped to "${m[2]}"`);
      return m[1];
    });

    const expected17 = [...CANONICAL_INTRO_STYLES].sort();
    const expected18 = [...CANONICAL_INTRO_STYLES, 'off'].sort();

    const sameList = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);

    const okIntro = sameList([...introRendererKeys].sort(), expected17);
    const okIndex = sameList([...indexStyleIds].sort(), expected18);
    const okRust = sameList([...rustStyleArms].sort(), expected18);

    if (okIntro && okIndex && okRust) {
      pass(
        'Intro style parity (ui/intro.html, ui/index.html, src-tauri/src/lib.rs)',
        `All 17 animations + 'off' match 1:1`
      );
    } else {
      const diffs = [];
      if (!okIntro) diffs.push(`intro.html RENDERERS (${introRendererKeys.length}): [${introRendererKeys.join(',')}]`);
      if (!okIndex) diffs.push(`index.html INTRO_STYLES (${indexStyleIds.length}): [${indexStyleIds.join(',')}]`);
      if (!okRust) diffs.push(`lib.rs normalize_intro_style (${rustStyleArms.length}): [${rustStyleArms.join(',')}]`);
      fail('Intro style parity mismatch', diffs.join(' | '));
    }
  }

  // 4B. Headless Canvas2D stress test across all 17 styles x 3 viewports x 51 time steps (t=0..2.0)
  const blocks = extractScriptBlocks(introHtml);
  if (blocks.length === 0) {
    fail('Intro script execution', 'No <script> block in ui/intro.html');
    return;
  }

  let introScript;
  try {
    introScript = new vm.Script(blocks[0].code, {
      filename: 'ui/intro.html:script#1',
      lineOffset: blocks[0].startLine - 1,
    });
  } catch (err) {
    fail('Compile ui/intro.html script', err.message);
    return;
  }

  const viewports = [
    { width: 0, height: 0, dpr: 1 },
    { width: 320, height: 240, dpr: 1 },
    { width: 800, height: 600, dpr: 1 },
    { width: 1920, height: 1080, dpr: 1.25 },
    { width: 2560, height: 1440, dpr: 2 },
  ];

  let totalRuns = 0;
  let totalFrames = 0;
  let totalDraws = 0;
  let failedStyles = 0;

  for (const style of CANONICAL_INTRO_STYLES) {
    const styleErrors = [];
    let styleFrames = 0;
    let styleDraws = 0;
    for (const vp of viewports) {
      totalRuns += 1;
      const res = runIntroSimulation(introScript, style, vp);
      styleFrames += res.framesRun;
      styleDraws += res.drawCalls;
      if (res.errors.length > 0) {
        styleErrors.push(...res.errors);
      }
    }
    totalFrames += styleFrames;
    totalDraws += styleDraws;
    if (styleErrors.length === 0) {
      pass(`Intro '${style}'`, `${viewports.length} viewports (0x0..2560x1440), ${styleFrames} frames, ${styleDraws} draw ops, 0 Canvas2D errors`);
    } else {
      failedStyles += 1;
      fail(`Intro '${style}'`, styleErrors.slice(0, 5).join(' ; '));
    }
  }

  if (failedStyles === 0) {
    pass(
      'All 17 intro animations stress summary',
      `${totalRuns} simulations (17x${viewports.length} viewports), ${totalFrames} frames, ${totalDraws} validated Canvas2D ops`
    );
  }

  // 4C. Verify Escape key early-skip & cleanup contract
  {
    const skipErrors = [];
    const ctx = createStrictCanvas2DMock((msg) => skipErrors.push(msg));
    const canvas = { width: 0, height: 0, getContext: () => ctx };
    const invokedCmds = [];
    const winListeners = new Map();
    const docListeners = new Map();
    const rafQueue = new Map();
    const timers = new Map();
    let nextRaf = 1;
    let nextTimer = 1;
    const addL = (m, ev, fn) => { if (!m.has(ev)) m.set(ev, new Set()); m.get(ev).add(fn); };
    const remL = (m, ev, fn) => { if (m.has(ev)) m.get(ev).delete(fn); };
    const windowObj = {
      location: { search: '?style=singularity' },
      innerWidth: 1920,
      innerHeight: 1080,
      devicePixelRatio: 1,
      addEventListener: (ev, fn) => addL(winListeners, ev, fn),
      removeEventListener: (ev, fn) => remL(winListeners, ev, fn),
      __TAURI__: { core: { invoke: (cmd) => { invokedCmds.push(cmd); return Promise.resolve(null); } } },
    };
    const documentObj = {
      getElementById: (id) => (id === 'c' ? canvas : null),
      addEventListener: (ev, fn) => addL(docListeners, ev, fn),
      removeEventListener: (ev, fn) => remL(docListeners, ev, fn),
    };
    const sandbox = {
      window: windowObj,
      document: documentObj,
      URLSearchParams,
      Math,
      Number,
      Array,
      Object,
      String,
      Boolean,
      Promise,
      console,
      requestAnimationFrame: (cb) => { const id = nextRaf++; rafQueue.set(id, cb); return id; },
      cancelAnimationFrame: (id) => rafQueue.delete(id),
      setTimeout: (cb, ms) => { const id = nextTimer++; timers.set(id, { cb, ms }); return id; },
      clearTimeout: (id) => timers.delete(id),
    };
    windowObj.window = windowObj;
    windowObj.document = documentObj;
    introScript.runInContext(vm.createContext(sandbox), { timeout: 2000 });
    // Run 1 frame then press Escape
    const first = [...rafQueue.entries()][0];
    rafQueue.clear();
    if (first) first[1](1000);
    for (const fn of [...(docListeners.get('keydown') || [])]) fn({ key: 'Escape' });

    const remainingListeners =
      [...winListeners.values()].reduce((s, set) => s + set.size, 0) +
      [...docListeners.values()].reduce((s, set) => s + set.size, 0);
    if (
      skipErrors.length === 0 &&
      invokedCmds.includes('intro_splash_ready') &&
      invokedCmds.includes('intro_reveal_main') &&
      invokedCmds.includes('intro_finished') &&
      rafQueue.size === 0 &&
      timers.size === 0 &&
      remainingListeners === 0 &&
      canvas.width === 1 &&
      canvas.height === 1
    ) {
      pass('Intro Escape early-skip & cleanup', 'IPC reveal+finish fired, RAF/timers/listeners cleared, canvas 1x1');
    } else {
      fail(
        'Intro Escape early-skip & cleanup',
        `errors=${skipErrors.join('; ')}, cmds=[${invokedCmds.join(',')}], raf=${rafQueue.size}, timers=${timers.size}, listeners=${remainingListeners}, canvas=${canvas.width}x${canvas.height}`
      );
    }
  }
}

/* ============================================================================
 * SUITE 5: VERSION, INVARIANTS, UTF-8 BOM & SECRET HYGIENE AUDIT
 * ========================================================================== */
function runSuite5InvariantsAndHygiene() {
  beginSuite('5. Version, Invariants, UTF-8 BOM & Secret Hygiene Audit');

  // 5A. Version 1.3.2 consistency
  const cargoToml = readUtf8('src-tauri/Cargo.toml');
  const tauriConfRaw = readUtf8('src-tauri/tauri.conf.json');
  const indexHtml = readUtf8('ui/index.html');
  const libRs = readUtf8('src-tauri/src/lib.rs');
  const tabsRs = readUtf8('src-tauri/src/tabs.rs');
  const downloadsPopupHtml = readUtf8('ui/downloads-popup.html');

  const cargoVerMatch = cargoToml.match(/^version\s*=\s*"([^"]+)"/m);
  const cargoVer = cargoVerMatch ? cargoVerMatch[1] : null;
  let tauriConf = null;
  try {
    tauriConf = JSON.parse(tauriConfRaw);
  } catch (err) {
    fail('Parse src-tauri/tauri.conf.json', err.message);
  }
  const tauriVer = tauriConf ? tauriConf.version : null;
  const uiVerMatch = indexHtml.match(/\bappVersion\s*:\s*['"]([^'"]+)['"]/);
  const uiVer = uiVerMatch ? uiVerMatch[1] : null;

  if (cargoVer === EXPECTED_VERSION && tauriVer === EXPECTED_VERSION && uiVer === EXPECTED_VERSION) {
    pass('Version consistency', `Cargo.toml=${cargoVer}, tauri.conf.json=${tauriVer}, ui/index.html=${uiVer}`);
  } else {
    fail(
      'Version consistency',
      `Expected ${EXPECTED_VERSION}, got Cargo.toml=${cargoVer}, tauri.conf.json=${tauriVer}, ui/index.html=${uiVer}`
    );
  }

  // 5B. Zero UTF-8 BOM across src-tauri/, ui/, scripts/
  const textExts = new Set(['.rs', '.toml', '.json', '.html', '.css', '.js', '.mjs', '.ps1', '.md', '.txt']);
  const bomCheckFiles = [
    ...walkFiles(path.join(ROOT, 'src-tauri'), { excludeDirs: new Set(['target', 'gen']), includeExts: textExts }),
    ...walkFiles(path.join(ROOT, 'ui'), { includeExts: textExts }),
    ...walkFiles(path.join(ROOT, 'scripts'), { includeExts: textExts }),
  ];

  const bomHits = [];
  for (const abs of bomCheckFiles) {
    const buf = fs.readFileSync(abs);
    if (buf.length >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf) {
      bomHits.push(path.relative(ROOT, abs));
    }
  }
  if (bomHits.length === 0) {
    pass('Zero UTF-8 BOM check', `Checked ${bomCheckFiles.length} text files across src-tauri/, ui/, scripts/`);
  } else {
    fail('UTF-8 BOM detected', bomHits.join(', '));
  }

  // 5C. Zero Yandex search engine option
  const searchEnginesMatch = indexHtml.match(/const\s+SEARCH_ENGINES\s*=\s*\{([\s\S]*?)\};/);
  const hasYandexEngine = searchEnginesMatch ? /yandex/i.test(searchEnginesMatch[1]) : true;
  const hasYandexSearchUrl = /https?:\/\/(?:www\.)?(?:yandex\.|ya\.ru\/search)/i.test(indexHtml);
  if (!hasYandexEngine && !hasYandexSearchUrl) {
    pass('Zero Yandex search engine option', 'SEARCH_ENGINES clean; no Yandex search URLs');
  } else {
    fail('Yandex search engine invariant violated', `inSearchEngines=${hasYandexEngine}, yandexSearchUrl=${hasYandexSearchUrl}`);
  }

  // 5D. Kuro browser name locked
  const productNameOk = tauriConf && tauriConf.productName === 'Kuro';
  const editableBrandInput = /id=["']brandText|data-brand-edit|placeholder=["'][^"']*название браузера/i.test(indexHtml);
  if (productNameOk && !editableBrandInput) {
    pass('Kuro name locked', `productName="${tauriConf.productName}", no editable brand input`);
  } else {
    fail('Kuro name locked invariant', `productName=${tauriConf && tauriConf.productName}, editableBrandInput=${editableBrandInput}`);
  }

  // 5E. deactivate_all_proxies called on startup in .setup()
  const setupIdx = libRs.indexOf('.setup(|app|');
  const invokeIdx = libRs.indexOf('.invoke_handler(');
  const setupSlice = setupIdx >= 0 && invokeIdx > setupIdx ? libRs.slice(setupIdx, invokeIdx) : '';
  if (/storage::deactivate_all_proxies\s*\(\s*&conn\s*\)/.test(setupSlice)) {
    pass('Proxy/VPN never auto-connects on startup', 'storage::deactivate_all_proxies(&conn) verified inside .setup()');
  } else {
    fail('Proxy/VPN startup guard', 'storage::deactivate_all_proxies(&conn) not found inside .setup()');
  }

  // 5F. Every WebviewBuilder / WebviewWindowBuilder passes KURO_WEBVIEW2_ARGS and .disable_drag_drop_handler()
  const rustFiles = walkFiles(path.join(ROOT, 'src-tauri/src'), { includeExts: new Set(['.rs']) });
  let totalBuilders = 0;
  const builderViolations = [];
  for (const abs of rustFiles) {
    const rel = path.relative(ROOT, abs);
    const clean = stripRustComments(fs.readFileSync(abs, 'utf8'));
    const rx = /\b(?:tauri::)?(?:WebviewBuilder|WebviewWindowBuilder)::new\s*\(/g;
    let m;
    while ((m = rx.exec(clean)) !== null) {
      // Skip string literals inside Rust source/tests (e.g. `"WebviewBuilder::new("`)
      if (m.index > 0 && clean[m.index - 1] === '"') continue;
      totalBuilders += 1;
      const startLine = clean.slice(0, m.index).split('\n').length;
      // Inspect builder chain up to next semicolon or `.add_child(` / `.build(`
      const tail = clean.slice(m.index, m.index + 1200);
      const endMatch = tail.match(/;|\.build\s*\(/);
      const chain = endMatch ? tail.slice(0, endMatch.index + endMatch[0].length) : tail;
      const hasArgs = /\.additional_browser_args\s*\([^)]*KURO_WEBVIEW2_ARGS\s*\)/.test(chain);
      const hasDnd = /\.disable_drag_drop_handler\s*\(\s*\)/.test(chain);
      if (!hasArgs || !hasDnd) {
        builderViolations.push(`${rel}:${startLine} (KURO_WEBVIEW2_ARGS=${hasArgs}, disable_drag_drop_handler=${hasDnd})`);
      }
    }
  }
  const hasExternalDrop = /SetAllowExternalDrop\s*\(\s*true\s*\)/.test(tabsRs);
  if (totalBuilders > 0 && builderViolations.length === 0 && hasExternalDrop) {
    pass(
      'WebView2 builder invariants',
      `All ${totalBuilders} Webview(Window)Builders pass KURO_WEBVIEW2_ARGS + .disable_drag_drop_handler(); SetAllowExternalDrop(true) intact`
    );
  } else {
    fail(
      'WebView2 builder invariants',
      `builders=${totalBuilders}, SetAllowExternalDrop(true)=${hasExternalDrop}, violations=[${builderViolations.join('; ')}]`
    );
  }

  // 5G. Flagged download warning invariant ("Возможная угроза", never auto-delete)
  const hasThreatWarnUi = indexHtml.includes('Возможная угроза') && downloadsPopupHtml.includes('Возможная угроза');
  if (hasThreatWarnUi) {
    pass('Flagged downloads warn «Возможная угроза»', 'Present in both ui/index.html and ui/downloads-popup.html');
  } else {
    fail('Flagged downloads warning invariant', 'Missing «Возможная угроза» warning text in UI');
  }

  // 5H. Secret hygiene scan (no hardcoded API keys, tokens, private keys, or password hashes)
  const secretPatterns = [
    { label: 'GitHub PAT', rx: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{24,}\b|\bgithub_pat_[A-Za-z0-9_]{24,}\b/g },
    { label: 'OpenAI/Anthropic/Groq API key', rx: /\b(?:sk-proj-|sk-ant-|sk-(?!test-)|gsk_)[A-Za-z0-9_-]{24,}\b/g },
    { label: 'Google API key', rx: /\bAIza[0-9A-Za-z_-]{35}\b/g },
    { label: 'AWS Access Key', rx: /\bAKIA[0-9A-Z]{16}\b/g },
    { label: 'Private Key PEM', rx: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g },
    { label: 'Hardcoded Bearer token', rx: /Bearer\s+[A-Za-z0-9._-]{28,}/g },
    { label: 'Hardcoded VT/AI/Sync secret literal', rx: /\b(?:vt_api_key|ai_api_key|sync_token|KURO_ADMIN_PW_HASH_HEX)\s*[:=]\s*['"][A-Za-z0-9_\-]{24,}['"]/gi },
  ];

  const secretScanFiles = [
    ...walkFiles(path.join(ROOT, 'src-tauri/src'), { includeExts: new Set(['.rs']) }),
    path.join(ROOT, 'src-tauri/build.rs'),
    path.join(ROOT, 'src-tauri/tauri.conf.json'),
    ...walkFiles(path.join(ROOT, 'ui'), { includeExts: new Set(['.html', '.css', '.js']) }),
    ...walkFiles(path.join(ROOT, 'scripts'), { includeExts: new Set(['.mjs', '.js', '.ps1']) }),
  ].filter((p) => fs.existsSync(p) && path.resolve(p) !== path.resolve(__filename));

  const secretFindings = [];
  for (const abs of secretScanFiles) {
    const content = fs.readFileSync(abs, 'utf8');
    for (const pat of secretPatterns) {
      pat.rx.lastIndex = 0;
      const m = pat.rx.exec(content);
      if (m) {
        const line = content.slice(0, m.index).split('\n').length;
        secretFindings.push(`${path.relative(ROOT, abs)}:${line} (${pat.label})`);
      }
    }
  }

  if (secretFindings.length === 0) {
    pass('Secret hygiene audit', `0 hardcoded keys/tokens/secrets across ${secretScanFiles.length} source files`);
  } else {
    fail('Hardcoded secrets detected', secretFindings.join('; '));
  }
}

/* ============================================================================
 * SUITE 6: v1.3.2 BUG-HUNTER REGRESSION ASSERTIONS
 * ========================================================================== */
function runSuite6Regressions() {
  beginSuite('6. v1.3.2 Bug-Hunter Regression Assertions');

  const downloadsPopupHtml = readUtf8('ui/downloads-popup.html');
  const indexHtml = readUtf8('ui/index.html');
  const libRs = readUtf8('src-tauri/src/lib.rs');
  const tabsRs = readUtf8('src-tauri/src/tabs.rs');

  // 6A. Lazy downloads popup adds .visible on initial load (after initial refresh())
  const popupTailIdx = downloadsPopupHtml.lastIndexOf('refresh();');
  const popupTail = popupTailIdx >= 0 ? downloadsPopupHtml.slice(popupTailIdx) : '';
  if (popupTail.includes("classList.add('visible')") || popupTail.includes('classList.add("visible")')) {
    pass('Lazy downloads-popup initial visibility', 'Adds .visible after initial refresh()');
  } else {
    fail('Lazy downloads-popup initial visibility', 'Missing .visible activation after initial refresh() in ui/downloads-popup.html');
  }

  // 6B. cancelTabDrag registered on pointercancel, blur, and Escape
  const hasCancelFn = /function\s+cancelTabDrag\s*\(/.test(indexHtml);
  const hasPointerCancel = /addEventListener\s*\(\s*['"]pointercancel['"]\s*,\s*[^)]*cancelTabDrag/.test(indexHtml);
  const hasBlurCancel = /addEventListener\s*\(\s*['"]blur['"]\s*,\s*[^)]*cancelTabDrag/.test(indexHtml);
  const hasEscCancel = /Escape[\s\S]{0,220}?cancelTabDrag|cancelTabDrag[\s\S]{0,220}?Escape/.test(indexHtml);
  if (hasCancelFn && hasPointerCancel && hasBlurCancel && hasEscCancel) {
    pass('Tab drag cancelTabDrag cleanup', 'Bound to pointercancel, window blur, and Escape');
  } else {
    fail(
      'Tab drag cancelTabDrag cleanup',
      `fn=${hasCancelFn}, pointercancel=${hasPointerCancel}, blur=${hasBlurCancel}, escape=${hasEscCancel}`
    );
  }

  // 6C. handleChromeSideMouse triggers navigation on mouseup (not mousedown)
  const sideMouseMatch = indexHtml.match(/(?:function\s+handleChromeSideMouse\s*\([^)]*\)|(?:const|let|var)\s+handleChromeSideMouse\s*=\s*\([^)]*\)\s*=>)\s*\{([\s\S]{0,900}?)\n\s*\};?/);
  const sideMouseBody = sideMouseMatch ? sideMouseMatch[1] : '';
  const firesOnMouseUp = /ev\.type\s*===\s*['"]mouseup['"]/.test(sideMouseBody) &&
    !/ev\.type\s*===\s*['"]mousedown['"][\s\S]{0,120}?runShortcutAction/.test(sideMouseBody);
  if (firesOnMouseUp) {
    pass('Mouse4/Mouse5 chrome mouseup alignment', 'handleChromeSideMouse dispatches navigation on mouseup');
  } else {
    fail('Mouse4/Mouse5 chrome mouseup alignment', 'handleChromeSideMouse does not trigger cleanly on mouseup');
  }

  // 6D. No stale "7 стилей" UI string
  const hasStale7 = /(?<!\d)7 стилей/.test(indexHtml);
  const has17 = indexHtml.includes('17 стилей');
  if (!hasStale7 && has17) {
    pass('Intro picker copy updated', 'No stale "7 стилей"; displays "17 стилей"');
  } else {
    fail('Intro picker copy updated', `hasStale7=${hasStale7}, has17=${has17}`);
  }

  // 6E. detach_tab_to_new_window preserves .incognito(incognito) & KURO_WEBVIEW2_ARGS
  const detachMatch = libRs.match(/async fn detach_tab_to_new_window\b[\s\S]*?(?=\n#\[tauri::command\]|\nfn |\nasync fn )/);
  const detachBody = detachMatch ? detachMatch[0] : '';
  const detachIncognitoOk = /\.incognito\s*\(\s*incognito\s*\)/.test(detachBody);
  const detachArgsOk = /\.additional_browser_args\s*\(\s*tabs::KURO_WEBVIEW2_ARGS\s*\)/.test(detachBody);
  if (detachIncognitoOk && detachArgsOk) {
    pass('detach_tab_to_new_window incognito & WebView2 args', '.incognito(incognito) + KURO_WEBVIEW2_ARGS verified');
  } else {
    fail('detach_tab_to_new_window incognito & WebView2 args', `incognito=${detachIncognitoOk}, args=${detachArgsOk}`);
  }

  // 6F. toggle_tab_mute accepts explicit muted: Option<bool>
  const muteSigMatch = libRs.match(/async fn toggle_tab_mute\s*\(([\s\S]*?)\)\s*->/);
  const muteSig = muteSigMatch ? muteSigMatch[1] : '';
  if (/\bmuted\s*:\s*Option<\s*bool\s*>/.test(muteSig)) {
    pass('toggle_tab_mute explicit muted parameter', 'Accepts muted: Option<bool>');
  } else {
    fail('toggle_tab_mute explicit muted parameter', 'Missing muted: Option<bool> in toggle_tab_mute signature');
  }

  // 6G. decode_raw_mouse_side_action uses UP flags (0x0080 / 0x0200) and unit tests check UP/DOWN
  const hasUpConstants = /0x0080/.test(tabsRs) && /0x0200/.test(tabsRs);
  const hasDecodeTest = /decode_raw_mouse_side_action\s*\(\s*0x0080\s*\)/.test(tabsRs) &&
    /decode_raw_mouse_side_action\s*\(\s*0x0200\s*\)/.test(tabsRs);
  if (hasUpConstants && hasDecodeTest) {
    pass('Raw mouse Mouse4/Mouse5 UP-edge decode & unit tests', '0x0080/0x0200 UP flags and Rust test assertions present');
  } else {
    fail('Raw mouse Mouse4/Mouse5 UP-edge decode & unit tests', `upFlags=${hasUpConstants}, decodeTests=${hasDecodeTest}`);
  }
}

/* ============================================================================
 * MAIN
 * ========================================================================== */
function main() {
  const t0 = Date.now();
  console.log(`Kuro Browser Automated QA Suite (target version ${EXPECTED_VERSION})`);
  console.log(`Root: ${ROOT}`);

  runSuite1UiSyntax();
  runSuite2IpcAudit();
  runSuite3MediaPillAndPip();
  runSuite4IntroAnimations();
  runSuite5InvariantsAndHygiene();
  runSuite6Regressions();

  const passed = results.filter((r) => r.ok).length;
  const failed = results.filter((r) => !r.ok).length;
  const elapsedMs = Date.now() - t0;

  console.log('\n========================================');
  console.log(`SUMMARY: ${passed} passed, ${failed} failed, ${results.length} total (${elapsedMs} ms)`);
  console.log('========================================');

  process.exit(failed === 0 ? 0 : 1);
}

main();
