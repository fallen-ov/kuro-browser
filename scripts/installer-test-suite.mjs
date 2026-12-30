#!/usr/bin/env node
/**
 * Kuro Setup Installer (Kuro-<version>-Setup.exe) Automated QA Suite
 *
 * Usage:
 *   D:\пр\node.exe D:\projects\kuro-browser\scripts\installer-test-suite.mjs
 *
 * Suites:
 *   1. UI JS syntax check (vm.Script on every inline <script> + inline on* handlers)
 *   2. 1:1 IPC contract audit (UI invoke() <-> tauri::generate_handler![...] <-> #[tauri::command]
 *      + argument names + serde camelCase struct contracts)
 *   3. Headless Canvas2D stress test (mini DOM + strict validating Canvas2D mock, welcome /
 *      installing 0..100% / complete / uninstall, 900x580 @1x, 900x580 @2x, 0x0)
 *   4. Payload & artifact verification (gzip payload, payload-meta.json, dist exe, Setup.exe,
 *      SHA256SUMS.txt, PE GUI subsystem, embedded payload)
 *   5. Hygiene & invariants (BOM, secrets, version, CDN URLs, Yandex, config invariants)
 *
 * Exit code: 0 on full pass, 1 on any failure.
 */

import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import zlib from 'node:zlib';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '..');
const INSTALLER = path.join(ROOT, 'installer');
const EXPECTED_VERSION = '1.4.0';
const UI_REL = 'installer/ui/index.html';
const MAIN_RS_REL = 'installer/src/main.rs';

const EXPECTED_COMMANDS = [
  'get_installer_info',
  'check_install_path',
  'browse_install_dir',
  'start_install',
  'start_uninstall',
  'launch_kuro',
  'open_install_folder',
  'open_default_apps_settings',
  'window_minimize',
  'window_close',
  'window_start_drag',
  'window_ready',
];

// Command -> [rust snake_case param, UI camelCase arg key]
const EXPECTED_ARGS = {
  check_install_path: [['path', 'path']],
  browse_install_dir: [['current_path', 'currentPath']],
  start_install: [['options', 'options']],
  start_uninstall: [['options', 'options']],
  launch_kuro: [['exe_path', 'exePath']],
  open_install_folder: [['dir_path', 'dirPath']],
};

const STRUCT_CONTRACTS = [
  {
    label: 'InstallerInfo',
    find: (s) => s.name === 'InstallerInfo',
    fields: ['version', 'mode', 'default_install_dir', 'existing_install_dir', 'is_update', 'payload_size_bytes',
      'payload_sha256', 'webview2_version', 'free_space_bytes', 'is_kuro_running', 'has_taskbar_pin'],
  },
  {
    label: 'check_install_path result',
    find: (s) => s.fields.includes('normalized_path'),
    fields: ['valid', 'normalized_path', 'free_space_bytes', 'is_update', 'error'],
  },
  {
    label: 'InstallOptions',
    find: (s) => s.name === 'InstallOptions',
    fields: ['install_dir', 'create_desktop_shortcut', 'create_start_menu_shortcut', 'enable_autostart',
      'update_taskbar_pin', 'register_windows_apps'],
    uiMustSend: true,
  },
  {
    label: 'InstallResult',
    find: (s) => s.name === 'InstallResult',
    fields: ['install_dir', 'exe_path', 'version', 'is_update', 'shortcuts_created', 'sha256_verified'],
  },
  {
    label: 'UninstallOptions',
    find: (s) => s.name === 'UninstallOptions',
    fields: ['install_dir', 'keep_user_data'],
    uiMustSend: true,
  },
  {
    label: 'UninstallResult',
    find: (s) => s.name === 'UninstallResult',
    fields: ['removed_dir', 'kept_user_data'],
  },
  {
    label: 'install-progress payload',
    find: (s) => s.fields.includes('bytes_written') && s.fields.includes('stage'),
    fields: ['step', 'total_steps', 'stage', 'percent', 'bytes_written', 'total_bytes', 'message'],
  },
];

/* ============================================================================
 * Reporting helpers
 * ========================================================================== */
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
function check(cond, name, okDetail = '', failDetail = '') {
  if (cond) pass(name, okDetail);
  else fail(name, failDetail || okDetail);
  return !!cond;
}

function abs(rel) {
  return path.join(ROOT, rel);
}
function exists(rel) {
  return fs.existsSync(abs(rel));
}
function readUtf8(rel) {
  return fs.readFileSync(abs(rel), 'utf8');
}
function sha256Hex(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}
function camel(snake) {
  return snake.replace(/_([a-z0-9])/g, (_, c) => c.toUpperCase());
}
function fmtBytes(n) {
  return `${n.toLocaleString('en-US')} B (${(n / 1048576).toFixed(2)} MiB)`;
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
      if (includeExts && !includeExts.has(path.extname(entry.name).toLowerCase())) continue;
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
    if (/\btype\s*=\s*["']?(?!text\/javascript|module|application\/javascript)[^"'\s>]+/i.test(attrs)) continue; // JSON/templates
    const startLine = html.slice(0, m.index).split('\n').length;
    blocks.push({ index: idx, startLine, code: m[2], attrs });
  }
  return blocks;
}

function stripRustComments(src) {
  let out = '';
  let i = 0;
  let inStr = false;
  let inLine = false;
  let blockDepth = 0;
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
    if (blockDepth > 0) {
      if (c === '*' && n === '/') {
        blockDepth -= 1;
        i += 2;
      } else if (c === '/' && n === '*') {
        blockDepth += 1;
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
    // char literal like '"' must not open a string
    if (c === '\'' && src[i + 2] === '\'' && src[i + 1] !== '\\') {
      out += src.slice(i, i + 3);
      i += 3;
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
      blockDepth = 1;
      i += 2;
      continue;
    }
    out += c;
    i += 1;
  }
  return out;
}

function stripTestModules(rs) {
  // Remove `#[cfg(test)] mod xxx { ... }` blocks (brace-balanced) so tests don't skew contracts.
  let out = rs;
  const rx = /#\[cfg\(test\)\]\s*mod\s+\w+\s*\{/g;
  let m;
  while ((m = rx.exec(out)) !== null) {
    let depth = 1;
    let j = m.index + m[0].length;
    while (j < out.length && depth > 0) {
      if (out[j] === '{') depth += 1;
      else if (out[j] === '}') depth -= 1;
      j += 1;
    }
    out = out.slice(0, m.index) + out.slice(j);
    rx.lastIndex = m.index;
  }
  return out;
}

/* ============================================================================
 * SUITE 1: UI JS SYNTAX CHECK
 * ========================================================================== */
function runSuite1UiSyntax() {
  beginSuite('1. Installer UI JS Syntax Check (vm.Script)');
  if (!exists(UI_REL)) {
    fail(UI_REL, 'File missing');
    return;
  }
  const html = readUtf8(UI_REL);
  const blocks = extractScriptBlocks(html);
  check(blocks.length > 0, 'Inline <script> blocks present', `${blocks.length} block(s)`, 'No inline <script> found');
  let okCount = 0;
  for (const blk of blocks) {
    try {
      new vm.Script(blk.code, { filename: `${UI_REL}#script${blk.index}`, lineOffset: blk.startLine - 1 });
      okCount += 1;
    } catch (err) {
      fail(`<script> #${blk.index} (line ${blk.startLine})`, err.message);
    }
  }
  if (blocks.length) check(okCount === blocks.length, 'All <script> blocks parse cleanly', `${okCount}/${blocks.length}`);

  // Inline on* attribute handlers (outside <script>/<style>)
  const markup = html.replace(/<script\b[\s\S]*?<\/script>/gi, '').replace(/<style\b[\s\S]*?<\/style>/gi, '');
  const handlerRx = /\s(on[a-z]+)\s*=\s*("([^"]*)"|'([^']*)')/gi;
  let hm;
  let handlers = 0;
  const bad = [];
  while ((hm = handlerRx.exec(markup)) !== null) {
    handlers += 1;
    const code = hm[3] ?? hm[4] ?? '';
    try {
      new vm.Script(`(function(event){${code}\n})`);
    } catch (err) {
      bad.push(`${hm[1]}="${code.slice(0, 60)}": ${err.message}`);
    }
  }
  check(bad.length === 0, 'Inline on* handler attributes parse cleanly', `${handlers} handler(s)`, bad.join(' | '));
}

/* ============================================================================
 * SUITE 2: 1:1 IPC CONTRACT AUDIT
 * ========================================================================== */
let HANDLER_SET = new Set(EXPECTED_COMMANDS);

function parseRustStructs(rs) {
  const structs = [];
  const rx = /(?:pub(?:\([^)]*\))?\s+)?struct\s+(\w+)\s*(?:<[^>{]*>)?\s*\{([\s\S]*?)\n\s*\}/g;
  let m;
  while ((m = rx.exec(rs)) !== null) {
    const name = m[1];
    const body = m[2];
    const fields = [];
    for (const line of body.split('\n')) {
      const fm = line.match(/^\s*(?:pub(?:\([^)]*\))?\s+)?([a-z_][a-z0-9_]*)\s*:/);
      if (fm) fields.push(fm[1]);
    }
    // attribute window: from previous '}' or ';' up to struct keyword
    const before = rs.slice(0, m.index);
    const cut = Math.max(before.lastIndexOf('}'), before.lastIndexOf(';'));
    const attrWindow = before.slice(cut + 1);
    structs.push({
      name,
      fields,
      serde: /derive\([^)]*\b(Serialize|Deserialize)\b/.test(attrWindow),
      camelCase: /rename_all\s*=\s*"camelCase"/.test(attrWindow),
    });
  }
  return structs;
}

function parseRustFnParams(rs, fnName) {
  const rx = new RegExp(`fn\\s+${fnName}\\s*(?:<[^>]*>)?\\s*\\(`);
  const m = rx.exec(rs);
  if (!m) return null;
  let depth = 1;
  let j = m.index + m[0].length;
  const start = j;
  while (j < rs.length && depth > 0) {
    if (rs[j] === '(') depth += 1;
    else if (rs[j] === ')') depth -= 1;
    j += 1;
  }
  const inner = rs.slice(start, j - 1);
  // split on commas at angle/paren depth 0
  const parts = [];
  let d = 0;
  let cur = '';
  for (const ch of inner) {
    if (ch === '<' || ch === '(' || ch === '[') d += 1;
    if (ch === '>' || ch === ')' || ch === ']') d -= 1;
    if (ch === ',' && d === 0) {
      parts.push(cur);
      cur = '';
    } else cur += ch;
  }
  if (cur.trim()) parts.push(cur);
  return parts
    .map((p) => p.trim().match(/^(?:mut\s+)?([a-z_][a-z0-9_]*)\s*:/))
    .filter(Boolean)
    .map((pm) => pm[1]);
}

function extractUiInvokes(html) {
  const rx = /\b\w*[iI]nvoke\s*\(\s*(['"`])([a-z][a-z0-9_]*)\1/g;
  const calls = [];
  let m;
  while ((m = rx.exec(html)) !== null) {
    // capture balanced argument text
    let depth = 1;
    let j = html.indexOf('(', m.index) + 1;
    const start = j;
    while (j < html.length && depth > 0 && j - start < 2000) {
      if (html[j] === '(') depth += 1;
      else if (html[j] === ')') depth -= 1;
      j += 1;
    }
    calls.push({ cmd: m[2], argText: html.slice(start, j - 1), line: html.slice(0, m.index).split('\n').length });
  }
  return calls;
}

function runSuite2IpcAudit() {
  beginSuite('2. 1:1 IPC Contract Audit (UI <-> generate_handler! <-> #[tauri::command])');
  if (!exists(UI_REL) || !exists(MAIN_RS_REL)) {
    fail('Source files present', `${UI_REL}: ${exists(UI_REL)}, ${MAIN_RS_REL}: ${exists(MAIN_RS_REL)}`);
    return;
  }
  const html = readUtf8(UI_REL);
  const rsRaw = readUtf8(MAIN_RS_REL);
  const rs = stripTestModules(stripRustComments(rsRaw));

  const gh = rs.match(/generate_handler!\s*\[([\s\S]*?)\]/);
  if (!gh) {
    fail('tauri::generate_handler![...] found in main.rs', 'Not found');
    return;
  }
  const handlers = gh[1].split(',').map((s) => s.trim()).filter(Boolean).map((s) => s.split('::').pop());
  HANDLER_SET = new Set(handlers);
  pass('tauri::generate_handler![...] parsed', `${handlers.length} command(s): ${handlers.join(', ')}`);

  const dupes = handlers.filter((h, i) => handlers.indexOf(h) !== i);
  check(dupes.length === 0, 'No duplicate handler registrations', '', `Duplicates: ${dupes.join(', ')}`);

  const cmdFnRx = /#\[tauri::command(?:\([^)]*\))?\]\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+(\w+)/g;
  const cmdFns = new Set();
  let cm;
  while ((cm = cmdFnRx.exec(rs)) !== null) cmdFns.add(cm[1]);
  const notAnnotated = handlers.filter((h) => !cmdFns.has(h));
  check(notAnnotated.length === 0, 'Every registered handler is a #[tauri::command] fn',
    `${cmdFns.size} #[tauri::command] fn(s)`, `Missing #[tauri::command] fn: ${notAnnotated.join(', ')}`);
  const unregistered = [...cmdFns].filter((f) => !HANDLER_SET.has(f));
  check(unregistered.length === 0, 'Every #[tauri::command] fn is registered', '', `Unregistered: ${unregistered.join(', ')}`);

  const missingExpected = EXPECTED_COMMANDS.filter((c) => !HANDLER_SET.has(c));
  check(missingExpected.length === 0, `All ${EXPECTED_COMMANDS.length} contract commands registered in Rust`, '',
    `Missing: ${missingExpected.join(', ')}`);
  const extraHandlers = handlers.filter((h) => !EXPECTED_COMMANDS.includes(h));
  check(extraHandlers.length === 0, 'No undocumented extra Rust commands (exact 1:1 set)', '', `Extra: ${extraHandlers.join(', ')}`);

  const calls = extractUiInvokes(html);
  const uiCmds = [...new Set(calls.map((c) => c.cmd))];
  pass('UI invoke() call sites extracted', `${calls.length} call site(s), ${uiCmds.length} distinct command(s)`);
  const uiUnknown = uiCmds.filter((c) => !HANDLER_SET.has(c));
  check(uiUnknown.length === 0, 'Every UI-invoked command exists in generate_handler!', '', `Unknown: ${uiUnknown.join(', ')}`);
  const uiMissing = EXPECTED_COMMANDS.filter((c) => !uiCmds.includes(c));
  check(uiMissing.length === 0, `UI uses all ${EXPECTED_COMMANDS.length} contract commands`, '', `Never invoked by UI: ${uiMissing.join(', ')}`);

  // Argument names: Rust snake_case params <-> UI camelCase keys
  for (const [cmd, pairs] of Object.entries(EXPECTED_ARGS)) {
    const params = parseRustFnParams(rs, cmd);
    for (const [rustName, uiKey] of pairs) {
      check(Array.isArray(params) && params.includes(rustName), `Rust ${cmd}(${rustName}) param`,
        params ? `params: ${params.join(', ')}` : '', params ? `params: ${params.join(', ')}` : 'fn not found');
      const sites = calls.filter((c) => c.cmd === cmd);
      const badSites = sites.filter((c) => !new RegExp(`\\b${uiKey}\\b`).test(c.argText));
      check(sites.length > 0 && badSites.length === 0, `UI ${cmd} passes { ${uiKey} }`,
        `${sites.length} call site(s)`,
        sites.length ? `Missing key at line(s) ${badSites.map((b) => b.line).join(', ')}` : 'No call site');
    }
  }

  // Serde struct contracts
  const structs = parseRustStructs(rs);
  const serdeStructs = structs.filter((s) => s.serde);
  const nonCamel = serdeStructs.filter((s) => !s.camelCase && s.fields.some((f) => f.includes('_')));
  check(nonCamel.length === 0, 'All serde IPC structs use #[serde(rename_all = "camelCase")]',
    `${serdeStructs.length} serde struct(s)`, `Missing on: ${nonCamel.map((s) => s.name).join(', ')}`);
  for (const sc of STRUCT_CONTRACTS) {
    const s = structs.find(sc.find);
    if (!s) {
      fail(`Struct contract: ${sc.label}`, 'Struct not found in main.rs');
      continue;
    }
    const missing = sc.fields.filter((f) => !s.fields.includes(f));
    check(missing.length === 0, `Struct contract: ${sc.label} (${s.name})`, `${sc.fields.length} field(s)`, `Missing: ${missing.join(', ')}`);
    if (sc.uiMustSend) {
      const missingUi = sc.fields.map(camel).filter((k) => !new RegExp(`\\b${k}\\b`).test(html));
      check(missingUi.length === 0, `UI sends ${s.name} camelCase keys`, sc.fields.map(camel).join(', '), `Missing in UI: ${missingUi.join(', ')}`);
    }
  }
  const info = structs.find((s) => s.name === 'InstallerInfo');
  if (info) {
    const unreadInfo = ['version', 'mode', 'default_install_dir', 'is_update'].map(camel).filter((k) => !new RegExp(`\\b${k}\\b`).test(html));
    check(unreadInfo.length === 0, 'UI consumes core InstallerInfo fields', '', `Unused in UI: ${unreadInfo.join(', ')}`);
  }
  check(/['"]install-progress['"]/.test(html) && /['"]install-progress['"]/.test(rs), "'install-progress' event wired on both sides");
}

/* ============================================================================
 * SUITE 3: HEADLESS CANVAS2D STRESS TEST
 * ========================================================================== */
function createStrict2D(canvas, onError) {
  const stack = [];
  const st = {
    globalAlpha: 1, lineWidth: 1, shadowBlur: 0, shadowOffsetX: 0, shadowOffsetY: 0, lineDashOffset: 0, miterLimit: 10,
    fillStyle: '#000000', strokeStyle: '#000000', shadowColor: 'rgba(0, 0, 0, 0)', filter: 'none',
    font: '10px sans-serif', textAlign: 'start', textBaseline: 'alphabetic', direction: 'inherit', lineCap: 'butt',
    lineJoin: 'miter', globalCompositeOperation: 'source-over', imageSmoothingEnabled: true, imageSmoothingQuality: 'low',
    letterSpacing: '0px', fontKerning: 'auto', lineDash: [],
  };
  let draws = 0;
  const fin = (m, a, v) => {
    if (typeof v !== 'number' || !Number.isFinite(v)) {
      onError(`${m}: ${a} is non-finite (${v})`);
      return false;
    }
    return true;
  };
  const nonneg = (m, a, v) => {
    if (!fin(m, a, v)) return false;
    if (v < 0) {
      onError(`${m}: ${a} is negative (${v}) — real Canvas2D throws IndexSizeError`);
      return false;
    }
    return true;
  };
  const colorOk = (p, v) => {
    if (typeof v === 'string' && /NaN|undefined|Infinity|null|\[object/.test(v)) onError(`${p}: invalid color "${v}"`);
    else if (v === undefined || v === null || (typeof v === 'number')) onError(`${p}: invalid value (${v})`);
  };
  const sourceOk = (m, img) => {
    if (!img) {
      onError(`${m}: null/undefined image source`);
      return false;
    }
    if (img.__isCanvas && (img.width === 0 || img.height === 0)) {
      onError(`${m}: 0-size canvas source (${img.width}x${img.height}) — real Canvas2D throws InvalidStateError`);
      return false;
    }
    return true;
  };
  const makeGradient = (kind) => ({
    __kind: kind,
    addColorStop(offset, color) {
      if (fin(`${kind}.addColorStop`, 'offset', offset) && (offset < 0 || offset > 1)) {
        onError(`${kind}.addColorStop: offset out of [0,1] (${offset}) — real Canvas2D throws IndexSizeError`);
      }
      if (typeof color !== 'string' || !color.trim()) onError(`${kind}.addColorStop: invalid color (${String(color)})`);
      else if (/NaN|undefined|Infinity|null/.test(color)) onError(`${kind}.addColorStop: color contains NaN/undefined ("${color}")`);
    },
  });

  const pathApi = (prefix, countDraw) => ({
    moveTo(x, y) { fin(`${prefix}moveTo`, 'x', x); fin(`${prefix}moveTo`, 'y', y); },
    lineTo(x, y) { fin(`${prefix}lineTo`, 'x', x); fin(`${prefix}lineTo`, 'y', y); },
    quadraticCurveTo(a, b, c, d) { [a, b, c, d].forEach((v, i) => fin(`${prefix}quadraticCurveTo`, `arg${i}`, v)); },
    bezierCurveTo(a, b, c, d, e, f) { [a, b, c, d, e, f].forEach((v, i) => fin(`${prefix}bezierCurveTo`, `arg${i}`, v)); },
    arc(x, y, r, s, e) {
      fin(`${prefix}arc`, 'x', x); fin(`${prefix}arc`, 'y', y); nonneg(`${prefix}arc`, 'radius', r);
      fin(`${prefix}arc`, 'startAngle', s); fin(`${prefix}arc`, 'endAngle', e);
      countDraw();
    },
    arcTo(x1, y1, x2, y2, r) {
      [x1, y1, x2, y2].forEach((v, i) => fin(`${prefix}arcTo`, `arg${i}`, v)); nonneg(`${prefix}arcTo`, 'radius', r);
    },
    ellipse(x, y, rx, ry, rot, s, e) {
      fin(`${prefix}ellipse`, 'x', x); fin(`${prefix}ellipse`, 'y', y);
      nonneg(`${prefix}ellipse`, 'radiusX', rx); nonneg(`${prefix}ellipse`, 'radiusY', ry);
      fin(`${prefix}ellipse`, 'rotation', rot); fin(`${prefix}ellipse`, 'startAngle', s); fin(`${prefix}ellipse`, 'endAngle', e);
      countDraw();
    },
    rect(x, y, w, h) { [x, y, w, h].forEach((v, i) => fin(`${prefix}rect`, `arg${i}`, v)); },
    roundRect(x, y, w, h, radii = 0) {
      [x, y, w, h].forEach((v, i) => fin(`${prefix}roundRect`, `arg${i}`, v));
      const list = Array.isArray(radii) ? radii : [radii];
      list.forEach((rv, i) => {
        if (rv && typeof rv === 'object') { nonneg(`${prefix}roundRect`, `radii[${i}].x`, rv.x); nonneg(`${prefix}roundRect`, `radii[${i}].y`, rv.y); }
        else nonneg(`${prefix}roundRect`, `radii[${i}]`, rv);
      });
      countDraw();
    },
    closePath() {},
  });

  const ctx = {
    canvas,
    save() { stack.push({ ...st, lineDash: [...st.lineDash] }); },
    restore() {
      if (!stack.length) {
        onError('restore(): unmatched ctx.restore() on empty stack');
        return;
      }
      Object.assign(st, stack.pop());
    },
    reset() { stack.length = 0; },
    setTransform(...a) {
      if (a.length === 1 && a[0] && typeof a[0] === 'object') return;
      a.slice(0, 6).forEach((v, i) => fin('setTransform', `arg${i}`, v));
    },
    transform(...a) { a.slice(0, 6).forEach((v, i) => fin('transform', `arg${i}`, v)); },
    getTransform() { return { a: 1, b: 0, c: 0, d: 1, e: 0, f: 0, is2D: true, isIdentity: true, inverse() { return this; } }; },
    resetTransform() {},
    translate(x, y) { fin('translate', 'x', x); fin('translate', 'y', y); },
    rotate(a) { fin('rotate', 'angle', a); },
    scale(x, y) { fin('scale', 'x', x); fin('scale', 'y', y); },
    clearRect(x, y, w, h) { [x, y, w, h].forEach((v, i) => fin('clearRect', `arg${i}`, v)); },
    fillRect(x, y, w, h) { [x, y, w, h].forEach((v, i) => fin('fillRect', `arg${i}`, v)); draws += 1; },
    strokeRect(x, y, w, h) { [x, y, w, h].forEach((v, i) => fin('strokeRect', `arg${i}`, v)); draws += 1; },
    beginPath() {},
    fill() { draws += 1; },
    stroke() { draws += 1; },
    clip() {},
    isPointInPath() { return false; },
    isPointInStroke() { return false; },
    ...pathApi('', () => { draws += 1; }),
    fillText(_t, x, y, mw) { fin('fillText', 'x', x); fin('fillText', 'y', y); if (mw !== undefined) nonneg('fillText', 'maxWidth', mw); draws += 1; },
    strokeText(_t, x, y, mw) { fin('strokeText', 'x', x); fin('strokeText', 'y', y); if (mw !== undefined) nonneg('strokeText', 'maxWidth', mw); draws += 1; },
    measureText(t) {
      const w = String(t ?? '').length * 7;
      return { width: w, actualBoundingBoxAscent: 8, actualBoundingBoxDescent: 2, actualBoundingBoxLeft: 0, actualBoundingBoxRight: w, fontBoundingBoxAscent: 9, fontBoundingBoxDescent: 3 };
    },
    setLineDash(seg) {
      if (!Array.isArray(seg)) {
        onError('setLineDash: argument is not an array');
        return;
      }
      seg.forEach((v, i) => nonneg('setLineDash', `segments[${i}]`, v));
      st.lineDash = [...seg];
    },
    getLineDash() { return [...st.lineDash]; },
    createLinearGradient(x0, y0, x1, y1) {
      [x0, y0, x1, y1].forEach((v, i) => fin('createLinearGradient', `arg${i}`, v));
      return makeGradient('linearGradient');
    },
    createRadialGradient(x0, y0, r0, x1, y1, r1) {
      fin('createRadialGradient', 'x0', x0); fin('createRadialGradient', 'y0', y0); nonneg('createRadialGradient', 'r0', r0);
      fin('createRadialGradient', 'x1', x1); fin('createRadialGradient', 'y1', y1); nonneg('createRadialGradient', 'r1', r1);
      return makeGradient('radialGradient');
    },
    createConicGradient(a, x, y) {
      fin('createConicGradient', 'angle', a); fin('createConicGradient', 'x', x); fin('createConicGradient', 'y', y);
      return makeGradient('conicGradient');
    },
    createPattern(img, _rep) { sourceOk('createPattern', img); return { setTransform() {} }; },
    drawImage(img, ...n) { sourceOk('drawImage', img); n.forEach((v, i) => fin('drawImage', `arg${i}`, v)); draws += 1; },
    createImageData(w, h) {
      if (w && typeof w === 'object') return { width: w.width, height: w.height, data: new Uint8ClampedArray(w.width * w.height * 4) };
      if (!fin('createImageData', 'w', w) || !fin('createImageData', 'h', h) || Math.abs(w) < 1 || Math.abs(h) < 1) {
        onError(`createImageData(${w}, ${h}): zero/invalid size — real Canvas2D throws IndexSizeError`);
        return { width: 1, height: 1, data: new Uint8ClampedArray(4) };
      }
      return { width: Math.abs(w | 0), height: Math.abs(h | 0), data: new Uint8ClampedArray(Math.abs((w | 0) * (h | 0)) * 4) };
    },
    getImageData(x, y, w, h) {
      [x, y].forEach((v, i) => fin('getImageData', `arg${i}`, v));
      if (!fin('getImageData', 'w', w) || !fin('getImageData', 'h', h) || Math.abs(w) < 1 || Math.abs(h) < 1) {
        onError(`getImageData(${w}x${h}): zero/invalid size — real Canvas2D throws IndexSizeError`);
        return { width: 1, height: 1, data: new Uint8ClampedArray(4) };
      }
      return { width: Math.abs(w | 0), height: Math.abs(h | 0), data: new Uint8ClampedArray(Math.abs((w | 0) * (h | 0)) * 4) };
    },
    putImageData(img, x, y) { if (!img) onError('putImageData: null image'); fin('putImageData', 'x', x); fin('putImageData', 'y', y); draws += 1; },
    getContextAttributes() { return { alpha: true, desynchronized: false }; },
    __depth() { return stack.length; },
    __resetDepth() { stack.length = 0; },
    __draws() { return draws; },
  };

  const validated = {
    globalAlpha: (v) => {
      if (!fin('globalAlpha', 'value', v)) return false;
      if (v < -1e-9 || v > 1 + 1e-9) onError(`globalAlpha out of [0,1] (${v}) — Canvas2D silently ignores it`);
      return true;
    },
    lineWidth: (v) => nonneg('lineWidth', 'value', v),
    shadowBlur: (v) => nonneg('shadowBlur', 'value', v),
    shadowOffsetX: (v) => fin('shadowOffsetX', 'value', v),
    shadowOffsetY: (v) => fin('shadowOffsetY', 'value', v),
    lineDashOffset: (v) => fin('lineDashOffset', 'value', v),
    miterLimit: (v) => nonneg('miterLimit', 'value', v),
    fillStyle: (v) => { if (typeof v === 'string') colorOk('fillStyle', v); else if (!v || typeof v !== 'object') colorOk('fillStyle', v); return true; },
    strokeStyle: (v) => { if (typeof v === 'string') colorOk('strokeStyle', v); else if (!v || typeof v !== 'object') colorOk('strokeStyle', v); return true; },
    shadowColor: (v) => { colorOk('shadowColor', v); return true; },
    filter: (v) => { if (/NaN|undefined|Infinity/.test(String(v))) onError(`filter: invalid "${v}"`); return true; },
    font: (v) => { if (/NaN|undefined|Infinity/.test(String(v))) onError(`font: invalid "${v}"`); return true; },
  };
  for (const key of Object.keys(st)) {
    if (key === 'lineDash') continue;
    Object.defineProperty(ctx, key, {
      enumerable: true,
      get() { return st[key]; },
      set(v) {
        const validator = validated[key];
        if (!validator || validator(v)) st[key] = v;
      },
    });
  }
  return ctx;
}

function createPath2DClass(onError) {
  const dummy = createStrict2D({ width: 1, height: 1 }, onError);
  return class Path2D {
    constructor(_init) {
      for (const k of ['moveTo', 'lineTo', 'quadraticCurveTo', 'bezierCurveTo', 'arc', 'arcTo', 'ellipse', 'rect', 'roundRect', 'closePath']) {
        this[k] = (...a) => dummy[k](...a);
      }
    }
    addPath() {}
  };
}

/* ---------------- Mini DOM (HTML-parsed tree, simple selector engine) ---------------- */
const VOID_TAGS = new Set(['area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'param', 'source', 'track', 'wbr']);
const RAW_TAGS = new Set(['script', 'style', 'textarea', 'title']);

function parseCompound(s) {
  const c = { tag: null, id: null, classes: [], attrs: [] };
  let str = s.replace(/::?[\w-]+(\((?:[^()]|\([^()]*\))*\))?/g, ''); // drop pseudo-classes/elements (superset match)
  str = str.replace(/\[([^\]=~|^$*\s]+)\s*(?:([~|^$*]?=)\s*(?:"([^"]*)"|'([^']*)'|([^\]\s]+)))?\s*\]/g, (_, name, op, v1, v2, v3) => {
    c.attrs.push({ name: name.toLowerCase(), op: op || null, value: v1 ?? v2 ?? v3 ?? null });
    return '';
  });
  const tm = str.match(/^[a-zA-Z][\w-]*|^\*/);
  if (tm) {
    if (tm[0] !== '*') c.tag = tm[0].toLowerCase();
    str = str.slice(tm[0].length);
  }
  for (const m of str.matchAll(/([#.])([\w-]+)/g)) {
    if (m[1] === '#') c.id = m[2];
    else c.classes.push(m[2]);
  }
  return c;
}

function getAttr(el, name) {
  if (name === 'id') return el.id || null;
  if (name === 'class') return el.className || null;
  if (name.startsWith('data-')) {
    const k = camel(name.slice(5).replace(/-/g, '_'));
    if (el.dataset && k in el.dataset) return String(el.dataset[k]);
  }
  return el.__attrs.has(name) ? el.__attrs.get(name) : null;
}

function matchCompound(el, c) {
  if (!el || el.nodeType !== 1) return false;
  if (c.tag && el.localName !== c.tag) return false;
  if (c.id && el.id !== c.id) return false;
  for (const cl of c.classes) if (!el.classList.contains(cl)) return false;
  for (const a of c.attrs) {
    const v = getAttr(el, a.name);
    if (v === null) return false;
    if (!a.op) continue;
    const want = a.value ?? '';
    if (a.op === '=' && v !== want) return false;
    if (a.op === '~=' && !v.split(/\s+/).includes(want)) return false;
    if (a.op === '^=' && !v.startsWith(want)) return false;
    if (a.op === '$=' && !v.endsWith(want)) return false;
    if (a.op === '*=' && !v.includes(want)) return false;
    if (a.op === '|=' && !(v === want || v.startsWith(`${want}-`))) return false;
  }
  return true;
}

function splitSelectorList(sel) {
  const out = [];
  let depth = 0;
  let cur = '';
  for (const ch of String(sel)) {
    if (ch === '(' || ch === '[') depth += 1;
    if (ch === ')' || ch === ']') depth -= 1;
    if (ch === ',' && depth === 0) {
      out.push(cur.trim());
      cur = '';
    } else cur += ch;
  }
  if (cur.trim()) out.push(cur.trim());
  return out;
}

function matchesSelector(el, selector) {
  return splitSelectorList(selector).some((part) => {
    // tokenise on combinators; sibling combinators drop the left side (superset), others = descendant
    const normalized = part.replace(/\s*([>+~])\s*/g, ' $1 ').trim();
    const tokens = normalized.split(/\s+/);
    let chain = [];
    for (let i = 0; i < tokens.length; i++) {
      const t = tokens[i];
      if (t === '+' || t === '~') { chain = []; continue; }
      if (t === '>') continue;
      chain.push(parseCompound(t));
    }
    if (!chain.length) return false;
    if (!matchCompound(el, chain[chain.length - 1])) return false;
    let node = el.parentNode;
    for (let i = chain.length - 2; i >= 0; i--) {
      while (node && !matchCompound(node, chain[i])) node = node.parentNode;
      if (!node) return false;
      node = node.parentNode;
    }
    return true;
  });
}

function createDom(env) {
  const { rec, getViewport, onCanvasCtx, dispatchToWindow } = env;

  function makeNodeList(arr) {
    const list = [...arr];
    list.item = (i) => list[i] ?? null;
    return list;
  }

  function makeClassList(el) {
    const set = new Set();
    const api = {
      add: (...c) => c.forEach((x) => set.add(String(x))),
      remove: (...c) => c.forEach((x) => set.delete(String(x))),
      toggle: (c, force) => {
        const want = force === undefined ? !set.has(c) : !!force;
        if (want) set.add(c); else set.delete(c);
        return want;
      },
      contains: (c) => set.has(c),
      replace: (a, b) => { if (!set.has(a)) return false; set.delete(a); set.add(b); return true; },
      item: (i) => [...set][i] ?? null,
      forEach: (fn) => [...set].forEach(fn),
      entries: () => [...set].entries(),
      values: () => set.values(),
      toString: () => [...set].join(' '),
      [Symbol.iterator]: () => set.values(),
      __set: set,
    };
    Object.defineProperty(api, 'length', { get: () => set.size });
    Object.defineProperty(api, 'value', { get: () => [...set].join(' ') });
    void el;
    return api;
  }

  function makeEvent(type, init = {}) {
    const ev = {
      type,
      bubbles: init.bubbles !== false,
      cancelable: true,
      defaultPrevented: false,
      timeStamp: env.now(),
      isTrusted: true,
      target: null,
      currentTarget: null,
      clientX: 0, clientY: 0, pageX: 0, pageY: 0, screenX: 0, screenY: 0, offsetX: 0, offsetY: 0, movementX: 0, movementY: 0,
      button: 0, buttons: 0, pointerId: 1, pointerType: 'mouse', isPrimary: true, detail: 1,
      key: '', code: '', altKey: false, ctrlKey: false, shiftKey: false, metaKey: false, repeat: false,
      deltaX: 0, deltaY: 0, deltaMode: 0,
      __stop: false, __stopImm: false,
      preventDefault() { this.defaultPrevented = true; },
      stopPropagation() { this.__stop = true; },
      stopImmediatePropagation() { this.__stop = true; this.__stopImm = true; },
      composedPath() { return []; },
      getModifierState() { return false; },
      ...init,
    };
    return ev;
  }

  function fireOn(node, ev) {
    const map = node.__listeners;
    ev.currentTarget = node;
    if (map && map.has(ev.type)) {
      for (const entry of [...map.get(ev.type)]) {
        if (entry.once) map.get(ev.type).delete(entry);
        try {
          if (typeof entry.fn === 'function') entry.fn.call(node, ev);
          else if (entry.fn && typeof entry.fn.handleEvent === 'function') entry.fn.handleEvent(ev);
        } catch (err) {
          rec(`'${ev.type}' listener threw: ${err && (err.stack || err.message) ? (err.stack || err.message).split('\n').slice(0, 3).join(' | ') : err}`);
        }
        if (ev.__stopImm) break;
      }
    }
    const prop = node[`on${ev.type}`];
    if (typeof prop === 'function') {
      try { prop.call(node, ev); } catch (err) { rec(`on${ev.type} threw: ${err && err.message}`); }
    }
  }

  function dispatch(target, ev) {
    ev.target = ev.target || target;
    fireOn(target, ev);
    if (ev.bubbles && !ev.__stop) {
      let node = target.parentNode;
      while (node && !ev.__stop) {
        fireOn(node, ev);
        node = node.parentNode;
      }
      if (!ev.__stop && target !== doc && target.__isWindow !== true) dispatchToWindow(ev);
    }
    return !ev.defaultPrevented;
  }

  function eventTargetApi(node) {
    node.__listeners = new Map();
    node.addEventListener = (type, fn, opts) => {
      if (!fn) return;
      if (!node.__listeners.has(type)) node.__listeners.set(type, new Set());
      const set = node.__listeners.get(type);
      for (const e of set) if (e.fn === fn) return;
      set.add({ fn, once: !!(opts && typeof opts === 'object' && opts.once) });
    };
    node.removeEventListener = (type, fn) => {
      const set = node.__listeners.get(type);
      if (!set) return;
      for (const e of [...set]) if (e.fn === fn) set.delete(e);
    };
    node.dispatchEvent = (ev) => dispatch(node, ev && ev.type ? ev : makeEvent(String(ev)));
  }

  function walk(root, fn) {
    const stack = [...(root.childNodes || [])].reverse();
    while (stack.length) {
      const n = stack.pop();
      if (n.nodeType === 1) {
        if (fn(n) === true) return n;
        for (let i = n.childNodes.length - 1; i >= 0; i--) stack.push(n.childNodes[i]);
      }
    }
    return null;
  }

  function detach(child) {
    const p = child.parentNode;
    if (p && p.childNodes) {
      const i = p.childNodes.indexOf(child);
      if (i >= 0) p.childNodes.splice(i, 1);
    }
    child.parentNode = null;
  }

  function insert(parent, child, index) {
    if (!child || typeof child !== 'object') {
      child = makeText(String(child ?? ''));
    }
    if (child.nodeName === '#document-fragment') {
      const kids = [...child.childNodes];
      kids.forEach((k, i) => insert(parent, k, index === undefined ? undefined : index + i));
      return child;
    }
    detach(child);
    child.parentNode = parent;
    if (index === undefined || index < 0 || index > parent.childNodes.length) parent.childNodes.push(child);
    else parent.childNodes.splice(index, 0, child);
    return child;
  }

  function makeText(text) {
    const t = {
      nodeType: 3, nodeName: '#text', textContent: text, data: text, nodeValue: text, parentNode: null,
      remove() { detach(t); },
      get parentElement() { return t.parentNode; },
    };
    return t;
  }

  function rect() {
    const { width, height } = getViewport();
    return { x: 0, y: 0, left: 0, top: 0, right: width, bottom: height, width, height, toJSON() { return this; } };
  }

  function makeEl(tagIn = 'div', attrs = []) {
    const tag = String(tagIn).toLowerCase();
    const el = {
      nodeType: tag.startsWith('#') ? (tag === '#document-fragment' ? 11 : 9) : 1,
      nodeName: tag.startsWith('#') ? tag : tag.toUpperCase(),
      tagName: tag.toUpperCase(),
      localName: tag,
      namespaceURI: 'http://www.w3.org/1999/xhtml',
      id: '',
      childNodes: [],
      parentNode: null,
      dataset: {},
      __attrs: new Map(),
      __text: '',
      __html: '',
      value: '', checked: false, disabled: false, hidden: false, selected: false, type: '', name: '',
      tabIndex: 0, title: '', href: '', src: '', placeholder: '', scrollTop: 0, scrollLeft: 0, open: false,
      isConnected: true,
    };
    el.classList = makeClassList(el);
    eventTargetApi(el);
    const style = {
      setProperty(k, v) { style[k] = String(v); },
      removeProperty(k) { const o = style[k]; delete style[k]; return o ?? ''; },
      getPropertyValue(k) { return style[k] ?? ''; },
      cssText: '',
    };
    el.style = style;

    Object.defineProperties(el, {
      className: {
        get: () => el.classList.toString(),
        set: (v) => { el.classList.__set.clear(); String(v ?? '').split(/\s+/).filter(Boolean).forEach((c) => el.classList.__set.add(c)); },
      },
      children: { get: () => makeNodeList(el.childNodes.filter((n) => n.nodeType === 1)) },
      childElementCount: { get: () => el.childNodes.filter((n) => n.nodeType === 1).length },
      firstChild: { get: () => el.childNodes[0] ?? null },
      lastChild: { get: () => el.childNodes[el.childNodes.length - 1] ?? null },
      firstElementChild: { get: () => el.childNodes.find((n) => n.nodeType === 1) ?? null },
      lastElementChild: { get: () => [...el.childNodes].reverse().find((n) => n.nodeType === 1) ?? null },
      parentElement: { get: () => (el.parentNode && el.parentNode.nodeType === 1 ? el.parentNode : null) },
      nextSibling: { get: () => { const p = el.parentNode; return p ? p.childNodes[p.childNodes.indexOf(el) + 1] ?? null : null; } },
      previousSibling: { get: () => { const p = el.parentNode; return p ? p.childNodes[p.childNodes.indexOf(el) - 1] ?? null : null; } },
      nextElementSibling: { get: () => { const p = el.parentNode; if (!p) return null; const s = p.childNodes.filter((n) => n.nodeType === 1); return s[s.indexOf(el) + 1] ?? null; } },
      previousElementSibling: { get: () => { const p = el.parentNode; if (!p) return null; const s = p.childNodes.filter((n) => n.nodeType === 1); return s[s.indexOf(el) - 1] ?? null; } },
      textContent: {
        get: () => el.__text + el.childNodes.map((n) => n.textContent ?? '').join(''),
        set: (v) => { el.childNodes.length = 0; el.__text = String(v ?? ''); el.__html = ''; },
      },
      innerText: { get: () => el.textContent, set: (v) => { el.textContent = v; } },
      innerHTML: {
        get: () => el.__html,
        set: (v) => {
          el.childNodes.length = 0;
          el.__text = '';
          el.__html = String(v ?? '');
          parseHtmlInto(el, el.__html);
        },
      },
      outerHTML: { get: () => `<${tag}>${el.__html}</${tag}>`, set: () => {} },
      offsetWidth: { get: () => rect().width },
      offsetHeight: { get: () => rect().height },
      clientWidth: { get: () => rect().width },
      clientHeight: { get: () => rect().height },
      scrollWidth: { get: () => rect().width },
      scrollHeight: { get: () => rect().height },
      offsetLeft: { get: () => 0 },
      offsetTop: { get: () => 0 },
      offsetParent: { get: () => el.parentNode },
      ownerDocument: { get: () => doc },
    });

    Object.assign(el, {
      setAttribute(k, v) {
        const key = String(k).toLowerCase();
        const val = String(v);
        if (key === 'id') el.id = val;
        else if (key === 'class') el.className = val;
        else if (key.startsWith('data-')) el.dataset[camel(key.slice(5).replace(/-/g, '_'))] = val;
        else if (key === 'style') style.cssText = val;
        else if (['disabled', 'checked', 'hidden', 'selected', 'open'].includes(key)) el[key] = true;
        else if (['value', 'type', 'name', 'title', 'href', 'src', 'placeholder'].includes(key)) el[key] = val;
        el.__attrs.set(key, val);
      },
      getAttribute(k) { return getAttr(el, String(k).toLowerCase()); },
      hasAttribute(k) { return getAttr(el, String(k).toLowerCase()) !== null; },
      removeAttribute(k) {
        const key = String(k).toLowerCase();
        el.__attrs.delete(key);
        if (key.startsWith('data-')) delete el.dataset[camel(key.slice(5).replace(/-/g, '_'))];
        if (['disabled', 'checked', 'hidden', 'selected', 'open'].includes(key)) el[key] = false;
        if (key === 'class') el.className = '';
      },
      toggleAttribute(k, force) {
        const has = el.hasAttribute(k);
        const want = force === undefined ? !has : !!force;
        if (want) el.setAttribute(k, ''); else el.removeAttribute(k);
        return want;
      },
      getAttributeNames() { return [...el.__attrs.keys()]; },
      click() { dispatch(el, makeEvent('click')); },
      focus() { doc.activeElement = el; },
      blur() { if (doc.activeElement === el) doc.activeElement = doc.body; },
      select() {},
      scrollIntoView() {},
      scrollTo() {},
      scrollBy() {},
      showModal() { el.open = true; },
      show() { el.open = true; },
      close() { el.open = false; },
      appendChild(c) { return insert(el, c); },
      append(...cs) { cs.forEach((c) => insert(el, c)); },
      prepend(...cs) { cs.reverse().forEach((c) => insert(el, c, 0)); },
      insertBefore(c, ref) { const i = ref ? el.childNodes.indexOf(ref) : -1; return insert(el, c, i >= 0 ? i : undefined); },
      removeChild(c) { detach(c); return c; },
      replaceChild(n, o) { const i = el.childNodes.indexOf(o); detach(o); insert(el, n, i >= 0 ? i : undefined); return o; },
      replaceChildren(...cs) { el.childNodes.length = 0; el.__text = ''; cs.forEach((c) => insert(el, c)); },
      remove() { detach(el); },
      replaceWith(...ns) { const p = el.parentNode; if (!p) return; const i = p.childNodes.indexOf(el); detach(el); ns.forEach((n, k) => insert(p, n, i + k)); },
      before(...ns) { const p = el.parentNode; if (!p) return; const i = p.childNodes.indexOf(el); ns.forEach((n, k) => insert(p, n, i + k)); },
      after(...ns) { const p = el.parentNode; if (!p) return; const i = p.childNodes.indexOf(el) + 1; ns.forEach((n, k) => insert(p, n, i + k)); },
      insertAdjacentHTML(pos, html) {
        const frag = makeEl('#document-fragment');
        parseHtmlInto(frag, String(html));
        const p = String(pos).toLowerCase();
        if (p === 'beforeend') insert(el, frag);
        else if (p === 'afterbegin') insert(el, frag, 0);
        else if (p === 'beforebegin' && el.parentNode) insert(el.parentNode, frag, el.parentNode.childNodes.indexOf(el));
        else if (p === 'afterend' && el.parentNode) insert(el.parentNode, frag, el.parentNode.childNodes.indexOf(el) + 1);
      },
      insertAdjacentElement(pos, c) { const p = String(pos).toLowerCase(); if (p === 'afterbegin') insert(el, c, 0); else if (p === 'beforeend') insert(el, c); else el.after(c); return c; },
      insertAdjacentText(_pos, t) { insert(el, makeText(String(t))); },
      cloneNode(deep) {
        const c = makeEl(tag, [...el.__attrs.entries()]);
        if (deep && el.__html) c.innerHTML = el.__html;
        return c;
      },
      contains(o) { let n = o; while (n) { if (n === el) return true; n = n.parentNode; } return false; },
      matches(sel) { return matchesSelector(el, sel); },
      closest(sel) { let n = el; while (n && n.nodeType === 1) { if (matchesSelector(n, sel)) return n; n = n.parentNode; } return null; },
      querySelector(sel) { return walk(el, (n) => matchesSelector(n, sel)) ?? null; },
      querySelectorAll(sel) { const out = []; walk(el, (n) => { if (matchesSelector(n, sel)) out.push(n); }); return makeNodeList(out); },
      getElementsByTagName(t) { return el.querySelectorAll(t); },
      getElementsByClassName(c) { return el.querySelectorAll(String(c).split(/\s+/).filter(Boolean).map((x) => `.${x}`).join('')); },
      getBoundingClientRect: rect,
      getClientRects() { return [rect()]; },
      animate() {
        const a = {
          finished: Promise.resolve(), ready: Promise.resolve(), onfinish: null, oncancel: null, playState: 'finished',
          currentTime: 0, effect: null, cancel() {}, finish() {}, play() {}, pause() {}, reverse() {}, commitStyles() {}, persist() {},
          addEventListener() {}, removeEventListener() {},
        };
        return a;
      },
      getAnimations() { return []; },
      setPointerCapture() {},
      releasePointerCapture() {},
      hasPointerCapture() { return false; },
      attachShadow() { return makeEl('#document-fragment'); },
      checkVisibility() { return true; },
    });

    if (tag === 'canvas') {
      let w = 300;
      let h = 150;
      let ctx2d = null;
      el.__isCanvas = true;
      Object.defineProperty(el, 'width', {
        get: () => w,
        set: (v) => {
          if (typeof v !== 'number' || !Number.isFinite(v) || v < 0) rec(`canvas.width set to invalid value (${v})`);
          w = Math.max(0, Math.floor(Number(v) || 0));
          if (w > 16384) rec(`canvas.width exceeds 16384 (${w})`);
          if (ctx2d) ctx2d.__resetDepth();
        },
      });
      Object.defineProperty(el, 'height', {
        get: () => h,
        set: (v) => {
          if (typeof v !== 'number' || !Number.isFinite(v) || v < 0) rec(`canvas.height set to invalid value (${v})`);
          h = Math.max(0, Math.floor(Number(v) || 0));
          if (h > 16384) rec(`canvas.height exceeds 16384 (${h})`);
          if (ctx2d) ctx2d.__resetDepth();
        },
      });
      el.getContext = (kind) => {
        if (kind !== '2d') return null;
        if (!ctx2d) {
          ctx2d = createStrict2D(el, (m) => rec(`[${el.id ? `#${el.id}` : 'canvas'}] ${m}`));
          onCanvasCtx(ctx2d, el);
        }
        return ctx2d;
      };
      el.toDataURL = () => 'data:image/png;base64,';
      el.toBlob = (cb) => cb && cb(null);
      el.transferControlToOffscreen = undefined;
    }

    for (const [k, v] of attrs) el.setAttribute(k, v);
    return el;
  }

  function parseHtmlInto(parent, html) {
    const src = String(html).replace(/<!--[\s\S]*?-->/g, '').replace(/<!doctype[^>]*>/gi, '');
    const tagRx = /<\/?([a-zA-Z][\w:-]*)((?:\s+[^\s"'>/=]+(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s"'=<>`]+))?)*)\s*(\/?)>/g;
    const attrRx = /([^\s"'>/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
    const stack = [parent];
    let last = 0;
    let m;
    while ((m = tagRx.exec(src)) !== null) {
      const text = src.slice(last, m.index);
      if (text.trim()) stack[stack.length - 1].__text += text.replace(/\s+/g, ' ');
      last = tagRx.lastIndex;
      const name = m[1].toLowerCase();
      if (m[0][1] === '/') {
        const idx = stack.map((n) => n.localName).lastIndexOf(name);
        if (idx > 0) stack.length = idx;
        continue;
      }
      const attrs = [];
      let am;
      attrRx.lastIndex = 0;
      while ((am = attrRx.exec(m[2] || '')) !== null) attrs.push([am[1], am[2] ?? am[3] ?? am[4] ?? '']);
      const el = makeEl(name, attrs);
      insert(stack[stack.length - 1], el);
      if (RAW_TAGS.has(name)) {
        const close = src.toLowerCase().indexOf(`</${name}`, tagRx.lastIndex);
        const end = close < 0 ? src.length : close;
        const raw = src.slice(tagRx.lastIndex, end);
        if (name !== 'script' && name !== 'style') el.__text = raw;
        if (name === 'textarea') el.value = raw;
        const gt = close < 0 ? src.length : src.indexOf('>', close) + 1;
        tagRx.lastIndex = gt;
        last = gt;
        continue;
      }
      if (!VOID_TAGS.has(name) && !m[3]) stack.push(el);
    }
  }

  const doc = makeEl('#document');
  doc.nodeType = 9;
  doc.nodeName = '#document';

  function finishDocument(html) {
    parseHtmlInto(doc, html);
    let htmlEl = doc.childNodes.find((n) => n.localName === 'html');
    if (!htmlEl) { htmlEl = makeEl('html'); insert(doc, htmlEl); }
    let head = walk(doc, (n) => n.localName === 'head');
    if (!head) { head = makeEl('head'); insert(htmlEl, head, 0); }
    let body = walk(doc, (n) => n.localName === 'body');
    if (!body) { body = makeEl('body'); insert(htmlEl, body); }
    Object.assign(doc, {
      documentElement: htmlEl,
      head,
      body,
      activeElement: body,
      readyState: 'loading',
      hidden: false,
      visibilityState: 'visible',
      title: 'Kuro Setup',
      cookie: '',
      referrer: '',
      fonts: { ready: Promise.resolve(), status: 'loaded', load: () => Promise.resolve([]), check: () => true, add() {}, addEventListener() {}, forEach() {} },
      hasFocus: () => true,
      getElementById: (id) => walk(doc, (n) => n.id === String(id)) ?? null,
      createElement: (t) => makeEl(t),
      createElementNS: (_ns, t) => makeEl(t),
      createTextNode: (t) => makeText(String(t)),
      createComment: () => makeText(''),
      createDocumentFragment: () => makeEl('#document-fragment'),
      createRange: () => ({ selectNodeContents() {}, setStart() {}, setEnd() {}, collapse() {}, createContextualFragment: (h) => { const f = makeEl('#document-fragment'); parseHtmlInto(f, h); return f; }, getBoundingClientRect: rect }),
      getSelection: () => ({ removeAllRanges() {}, addRange() {}, toString: () => '' }),
      elementFromPoint: () => body,
      elementsFromPoint: () => [body],
      execCommand: () => false,
      startViewTransition: undefined,
    });
    doc.parentNode = null;
  }

  return { doc, makeEl, makeEvent, dispatch, fireOn, finishDocument, rect };
}

/* ---------------- Simulation harness ---------------- */
const DEFAULT_DIR = 'C:\\Users\\qa\\AppData\\Local\\Programs\\Kuro';
let activeRec = null;
process.on('unhandledRejection', (reason) => {
  const msg = `Unhandled promise rejection: ${reason && (reason.stack || reason.message) ? (reason.stack || reason.message).split('\n').slice(0, 3).join(' | ') : String(reason)}`;
  if (activeRec) activeRec(msg);
  else console.error(`  [WARN] ${msg}`);
});

const flush = () => new Promise((r) => setImmediate(r));

async function simulateUi(scripts, html, scenario) {
  const { label, mode, width, height, dpr } = scenario;
  const errors = [];
  const warnings = [];
  let phase = 'init';
  let frame = 0;
  const rec = (m) => {
    if (errors.length < 25) errors.push(`[${label} | ${phase} | frame ${frame}] ${m}`);
    else if (errors.length === 25) errors.push('… (further errors truncated)');
  };
  activeRec = rec;

  let clock = 1000;
  const ctxs = [];
  const winListeners = new Map();
  const raf = new Map();
  let rafId = 1;
  const timers = new Map();
  let timerId = 1;
  const invoked = [];
  const progressListeners = [];
  const resizeObservers = new Set();
  let framesRun = 0;
  let pendingInstall = null;
  let pendingUninstall = null;

  const win = {};
  const dom = createDom({
    rec,
    now: () => clock,
    getViewport: () => ({ width: win.innerWidth, height: win.innerHeight }),
    onCanvasCtx: (ctx) => ctxs.push(ctx),
    dispatchToWindow: (ev) => {
      if (ev.__stop) return;
      dom.fireOn(win, ev);
    },
  });
  const { doc } = dom;

  const info = {
    version: EXPECTED_VERSION,
    mode,
    defaultInstallDir: DEFAULT_DIR,
    existingInstallDir: mode === 'uninstall' ? DEFAULT_DIR : null,
    isUpdate: mode === 'uninstall',
    payloadSizeBytes: 23653376,
    payloadSha256: 'c2ec825ac73464d1f740285560f0a97ae21e2188c40737e8d41608b9b3713acc',
    webview2Version: '131.0.2903.70',
    freeSpaceBytes: 128 * 1024 ** 3,
    isKuroRunning: false,
    hasTaskbarPin: true,
  };

  const invoke = (cmd, args) => {
    invoked.push({ cmd, args, phase });
    if (!HANDLER_SET.has(cmd)) rec(`invoke('${cmd}') — command not registered in generate_handler!`);
    if (args !== undefined && args !== null && (typeof args !== 'object' || Array.isArray(args))) rec(`invoke('${cmd}') args is not an object (${typeof args})`);
    if (args && typeof args === 'object') {
      for (const k of Object.keys(args)) if (k.includes('_')) rec(`invoke('${cmd}') uses snake_case arg key '${k}' (Tauri expects camelCase)`);
    }
    switch (cmd) {
      case 'get_installer_info': return Promise.resolve({ ...info });
      case 'check_install_path':
        return Promise.resolve({ valid: true, normalizedPath: (args && args.path) || DEFAULT_DIR, freeSpaceBytes: info.freeSpaceBytes, isUpdate: false, error: null });
      case 'browse_install_dir': return Promise.resolve(null);
      case 'start_install':
        return new Promise((res) => {
          pendingInstall = () => res({ installDir: DEFAULT_DIR, exePath: `${DEFAULT_DIR}\\Kuro.exe`, version: EXPECTED_VERSION, isUpdate: false, shortcutsCreated: ['desktop', 'startMenu'], sha256Verified: true });
        });
      case 'start_uninstall':
        return new Promise((res) => { pendingUninstall = () => res({ removedDir: DEFAULT_DIR, keptUserData: true }); });
      default: return Promise.resolve(null);
    }
  };

  const listen = (name, cb) => {
    if (name === 'install-progress') progressListeners.push(cb);
    return Promise.resolve(() => {
      const i = progressListeners.indexOf(cb);
      if (i >= 0) progressListeners.splice(i, 1);
    });
  };

  const storage = () => {
    const m = new Map();
    return {
      getItem: (k) => (m.has(String(k)) ? m.get(String(k)) : null),
      setItem: (k, v) => m.set(String(k), String(v)),
      removeItem: (k) => m.delete(String(k)),
      clear: () => m.clear(),
      key: (i) => [...m.keys()][i] ?? null,
      get length() { return m.size; },
    };
  };

  const mql = (q) => ({
    matches: /prefers-color-scheme:\s*dark/.test(q), media: q, onchange: null,
    addEventListener() {}, removeEventListener() {}, addListener() {}, removeListener() {}, dispatchEvent() { return true; },
  });

  class FakeResizeObserver {
    constructor(cb) { this.cb = cb; this.targets = new Set(); resizeObservers.add(this); }
    observe(t) { this.targets.add(t); this.pending = true; }
    unobserve(t) { this.targets.delete(t); }
    disconnect() { this.targets.clear(); resizeObservers.delete(this); }
  }
  class FakeObserver {
    constructor() {}
    observe() {}
    unobserve() {}
    disconnect() {}
    takeRecords() { return []; }
  }
  class FakeEvent {
    constructor(type, init = {}) { Object.assign(this, dom.makeEvent(type, init)); this.isTrusted = false; }
  }
  class FakeImage {
    constructor() { this.onload = null; this.onerror = null; this.complete = true; this.naturalWidth = 1; this.naturalHeight = 1; this.width = 1; this.height = 1; }
    decode() { return Promise.resolve(); }
  }
  const instanceGuard = (pred) => {
    const F = function () {};
    Object.defineProperty(F, Symbol.hasInstance, { value: (o) => !!o && typeof o === 'object' && pred(o) });
    return F;
  };

  const consoleMock = {
    log() {}, info() {}, debug() {}, trace() {}, group() {}, groupCollapsed() {}, groupEnd() {}, table() {}, time() {}, timeEnd() {}, count() {}, dir() {},
    assert(cond, ...a) { if (!cond) rec(`console.assert failed: ${a.map(String).join(' ')}`); },
    warn(...a) { warnings.push(a.map((x) => (x && x.message) || String(x)).join(' ')); },
    error(...a) { rec(`console.error: ${a.map((x) => (x && (x.stack || x.message)) || String(x)).join(' ').split('\n').slice(0, 3).join(' | ')}`); },
  };

  Object.assign(win, {
    __isWindow: true,
    innerWidth: width,
    innerHeight: height,
    outerWidth: width,
    outerHeight: height,
    devicePixelRatio: dpr,
    screen: { width: 1920, height: 1080, availWidth: 1920, availHeight: 1040, colorDepth: 24 },
    screenX: 0, screenY: 0, scrollX: 0, scrollY: 0, pageXOffset: 0, pageYOffset: 0,
    document: doc,
    navigator: { userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Edg/131.0', language: 'ru-RU', languages: ['ru-RU', 'ru', 'en'], platform: 'Win32', hardwareConcurrency: 8, deviceMemory: 8, onLine: true, clipboard: { writeText: () => Promise.resolve() }, maxTouchPoints: 0 },
    location: { href: 'http://tauri.localhost/index.html', origin: 'http://tauri.localhost', protocol: 'http:', host: 'tauri.localhost', hostname: 'tauri.localhost', pathname: '/index.html', search: '', hash: '', reload() {}, assign() {}, replace() {} },
    history: { pushState() {}, replaceState() {}, back() {}, state: null },
    localStorage: storage(),
    sessionStorage: storage(),
    console: consoleMock,
    performance: { now: () => clock, timeOrigin: Date.now(), mark() {}, measure() {}, getEntriesByName: () => [] },
    requestAnimationFrame: (cb) => { const id = rafId++; raf.set(id, cb); return id; },
    cancelAnimationFrame: (id) => { raf.delete(id); },
    requestIdleCallback: (cb) => { const id = timerId++; timers.set(id, { cb: () => cb({ didTimeout: false, timeRemaining: () => 10 }), at: clock + 1, interval: 0, args: [] }); return id; },
    cancelIdleCallback: (id) => timers.delete(id),
    setTimeout: (cb, ms = 0, ...args) => { const id = timerId++; timers.set(id, { cb, at: clock + Math.max(0, Number(ms) || 0), interval: 0, args }); return id; },
    clearTimeout: (id) => { timers.delete(id); },
    setInterval: (cb, ms = 0, ...args) => { const id = timerId++; const iv = Math.max(4, Number(ms) || 0); timers.set(id, { cb, at: clock + iv, interval: iv, args }); return id; },
    clearInterval: (id) => { timers.delete(id); },
    queueMicrotask: (cb) => queueMicrotask(() => { try { cb(); } catch (err) { rec(`microtask threw: ${err && err.message}`); } }),
    matchMedia: mql,
    getComputedStyle: (el) => {
      const s = (el && el.style) || {};
      return new Proxy({}, { get: (_t, k) => (k === 'getPropertyValue' ? (p) => s[p] ?? '' : (s[k] ?? '')) });
    },
    ResizeObserver: FakeResizeObserver,
    IntersectionObserver: FakeObserver,
    MutationObserver: FakeObserver,
    PerformanceObserver: FakeObserver,
    Event: FakeEvent,
    CustomEvent: FakeEvent,
    KeyboardEvent: FakeEvent,
    MouseEvent: FakeEvent,
    PointerEvent: FakeEvent,
    FocusEvent: FakeEvent,
    Image: FakeImage,
    Path2D: createPath2DClass(rec),
    Node: Object.assign(instanceGuard((o) => typeof o.nodeType === 'number'), { ELEMENT_NODE: 1, TEXT_NODE: 3, DOCUMENT_NODE: 9 }),
    Element: instanceGuard((o) => o.nodeType === 1),
    HTMLElement: instanceGuard((o) => o.nodeType === 1),
    SVGElement: instanceGuard((o) => o.nodeType === 1),
    HTMLCanvasElement: instanceGuard((o) => o.localName === 'canvas'),
    HTMLInputElement: instanceGuard((o) => o.localName === 'input'),
    HTMLButtonElement: instanceGuard((o) => o.localName === 'button'),
    CSS: { supports: () => true, escape: (s) => String(s).replace(/[^\w-]/g, (c) => `\\${c}`) },
    URL, URLSearchParams, TextEncoder, TextDecoder, AbortController, structuredClone,
    atob: (s) => Buffer.from(String(s), 'base64').toString('binary'),
    btoa: (s) => Buffer.from(String(s), 'binary').toString('base64'),
    fetch: () => Promise.reject(new Error('fetch is not available in the offline installer sandbox')),
    alert() {}, confirm: () => true, prompt: () => null, open: () => null, close() {}, focus() {}, blur() {}, print() {},
    scrollTo() {}, scrollBy() {}, getSelection: () => ({ removeAllRanges() {}, toString: () => '' }),
    __TAURI__: {
      core: { invoke },
      event: { listen, once: listen, emit: () => Promise.resolve() },
      window: {
        getCurrentWindow: () => ({ label: 'main', minimize: () => Promise.resolve(), close: () => Promise.resolve(), startDragging: () => Promise.resolve(), show: () => Promise.resolve(), setFocus: () => Promise.resolve(), listen }),
      },
    },
  });
  win.__listeners = winListeners;
  win.addEventListener = (type, fn, opts) => {
    if (!fn) return;
    if (!winListeners.has(type)) winListeners.set(type, new Set());
    const set = winListeners.get(type);
    for (const e of set) if (e.fn === fn) return;
    set.add({ fn, once: !!(opts && typeof opts === 'object' && opts.once) });
  };
  win.removeEventListener = (type, fn) => {
    const set = winListeners.get(type);
    if (set) for (const e of [...set]) if (e.fn === fn) set.delete(e);
  };
  win.dispatchEvent = (ev) => { dom.fireOn(win, ev); return !ev.defaultPrevented; };
  win.window = win;
  win.self = win;
  win.top = win;
  win.parent = win;
  win.frames = win;

  dom.finishDocument(html);
  doc.defaultView = win;

  const context = vm.createContext(win);

  function runTimers() {
    for (let guard = 0; guard < 5000; guard++) {
      let next = null;
      for (const [id, t] of timers) if (t.at <= clock && (!next || t.at < next[1].at)) next = [id, t];
      if (!next) return;
      const [id, t] = next;
      if (t.interval) t.at += t.interval; else timers.delete(id);
      try {
        if (typeof t.cb === 'function') t.cb(...t.args);
      } catch (err) {
        rec(`timer callback threw: ${err && (err.stack || err.message) ? (err.stack || err.message).split('\n').slice(0, 3).join(' | ') : err}`);
      }
    }
    rec('timer storm: >5000 timer callbacks in a single frame');
  }

  function fireResizeObservers() {
    for (const ro of resizeObservers) {
      if (!ro.targets.size) continue;
      const entries = [...ro.targets].map((t) => ({
        target: t,
        contentRect: dom.rect(),
        borderBoxSize: [{ inlineSize: win.innerWidth, blockSize: win.innerHeight }],
        contentBoxSize: [{ inlineSize: win.innerWidth, blockSize: win.innerHeight }],
        devicePixelContentBoxSize: [{ inlineSize: win.innerWidth * dpr, blockSize: win.innerHeight * dpr }],
      }));
      try { ro.cb(entries, ro); } catch (err) { rec(`ResizeObserver callback threw: ${err && err.message}`); }
    }
  }

  async function step(n) {
    for (let i = 0; i < n; i++) {
      frame += 1;
      clock += 1000 / 60;
      runTimers();
      for (const ro of resizeObservers) {
        if (ro.pending) { ro.pending = false; fireResizeObservers(); break; }
      }
      const cbs = [...raf.values()];
      raf.clear();
      for (const cb of cbs) {
        try {
          cb(clock);
          framesRun += 1;
        } catch (err) {
          rec(`requestAnimationFrame callback threw: ${err && (err.stack || err.message) ? (err.stack || err.message).split('\n').slice(0, 3).join(' | ') : err}`);
        }
      }
      for (const c of ctxs) {
        const d = c.__depth();
        if (d !== 0) {
          rec(`unbalanced ctx.save()/restore() at end of frame (depth=${d})`);
          c.__resetDepth();
        }
      }
      await flush();
    }
  }

  function resize(w, h) {
    win.innerWidth = w;
    win.innerHeight = h;
    win.outerWidth = w;
    win.outerHeight = h;
    dom.fireOn(win, dom.makeEvent('resize', { bubbles: false }));
    fireResizeObservers();
  }

  function pointer(x, y) {
    for (const type of ['pointermove', 'mousemove']) {
      dom.dispatch(doc.body, dom.makeEvent(type, { clientX: x, clientY: y, pageX: x, pageY: y, screenX: x, screenY: y }));
    }
  }

  function emitProgress(payload) {
    for (const cb of [...progressListeners]) {
      try {
        const r = cb({ event: 'install-progress', id: 1, windowLabel: 'main', payload });
        if (r && typeof r.catch === 'function') r.catch((err) => rec(`install-progress handler rejected: ${err && err.message}`));
      } catch (err) {
        rec(`install-progress handler threw: ${err && (err.stack || err.message)}`);
      }
    }
  }

  const hook = () => win.__KURO_SETUP_TEST__;
  function callHook(method, ...a) {
    const h = hook();
    if (!h || typeof h[method] !== 'function') return false;
    try {
      const r = h[method](...a);
      if (r && typeof r.catch === 'function') r.catch((err) => rec(`__KURO_SETUP_TEST__.${method} rejected: ${err && err.message}`));
    } catch (err) {
      rec(`__KURO_SETUP_TEST__.${method}(${a.join(', ')}) threw: ${err && (err.stack || err.message)}`);
    }
    return true;
  }

  // ---- Boot
  for (const s of scripts) {
    try {
      s.runInContext(context, { timeout: 4000 });
    } catch (err) {
      rec(`Script init threw: ${err && (err.stack || err.message) ? (err.stack || err.message).split('\n').slice(0, 4).join(' | ') : err}`);
    }
  }
  doc.readyState = 'interactive';
  dom.fireOn(doc, dom.makeEvent('readystatechange', { bubbles: false }));
  dom.fireOn(doc, dom.makeEvent('DOMContentLoaded', { bubbles: false }));
  doc.readyState = 'complete';
  dom.fireOn(doc, dom.makeEvent('readystatechange', { bubbles: false }));
  dom.fireOn(win, dom.makeEvent('load', { bubbles: false }));
  await flush();
  await flush();

  const hasHook = !!(hook() && typeof hook().setView === 'function' && typeof hook().setProgress === 'function');
  const drawsAt = () => ctxs.reduce((a, c) => a + c.__draws(), 0);
  const phaseDraws = {};

  // ---- Choreography
  const stages = [
    ['check', 0, 12, 1], ['extract', 12, 72, 2], ['verify', 72, 82, 3], ['shortcuts', 82, 94, 4], ['finalize', 94, 100, 5],
  ];
  const stageFor = (p) => stages.find(([, a, b]) => p >= a && p <= b) || stages[4];

  async function runProgress(viewName) {
    for (let p = 0; p <= 100; p += 2) {
      const [stage, , , stepNo] = stageFor(p);
      callHook('setProgress', p);
      emitProgress({
        step: stepNo, totalSteps: 5, stage, percent: p,
        bytesWritten: Math.round(23653376 * Math.min(1, Math.max(0, (p - 12) / 60))), totalBytes: 23653376,
        message: viewName === 'uninstall' ? 'Удаление Kuro…' : 'Распаковка ядра Kuro…',
      });
      pointer((p / 100) * width, height * 0.5 + Math.sin(p) * 40);
      await step(3);
    }
  }

  if (mode === 'install') {
    phase = 'welcome';
    let d0 = drawsAt();
    callHook('setView', 'welcome');
    for (let i = 0; i < 6; i++) {
      pointer((i / 5) * width, (1 - i / 5) * height);
      await step(10);
    }
    pointer(-200, -200); // cursor leaves window
    await step(5);
    phaseDraws.welcome = drawsAt() - d0;

    phase = 'installing';
    d0 = drawsAt();
    callHook('setView', 'installing');
    await runProgress('installing');
    // mid-install resize jitter (window DPI change / restore)
    resize(Math.max(0, width - 1), height);
    await step(3);
    resize(width, height);
    await step(3);
    phaseDraws.installing = drawsAt() - d0;

    phase = 'complete';
    d0 = drawsAt();
    emitProgress({ step: 5, totalSteps: 5, stage: 'done', percent: 100, bytesWritten: 23653376, totalBytes: 23653376, message: 'Готово' });
    if (pendingInstall) pendingInstall();
    callHook('setView', 'complete');
    await step(180); // 3s: shockwave bloom + auto-launch countdown
    phaseDraws.complete = drawsAt() - d0;
  } else {
    phase = 'uninstall';
    let d0 = drawsAt();
    callHook('setView', 'uninstall');
    for (let i = 0; i < 6; i++) {
      pointer(width - (i / 5) * width, (i / 5) * height);
      await step(10);
    }
    phaseDraws.uninstall = drawsAt() - d0;

    phase = 'uninstall-progress';
    d0 = drawsAt();
    await runProgress('uninstall');
    emitProgress({ step: 5, totalSteps: 5, stage: 'done', percent: 100, bytesWritten: 0, totalBytes: 0, message: 'Kuro удалён' });
    if (pendingUninstall) pendingUninstall();
    await step(60);
    phaseDraws['uninstall-progress'] = drawsAt() - d0;
  }

  // ---- 0x0 recovery: a pre-show 0x0 frame must recover once the real size arrives
  let recoveredDraws = null;
  if (width === 0 || height === 0) {
    phase = 'resize-0x0->900x580';
    const d0 = drawsAt();
    resize(900, 580);
    await step(30);
    recoveredDraws = drawsAt() - d0;
  }

  phase = 'final';
  await flush();
  activeRec = null;

  return {
    errors,
    warnings,
    framesRun,
    invoked,
    hasHook,
    ctxCount: ctxs.length,
    totalDraws: drawsAt(),
    phaseDraws,
    recoveredDraws,
    rafAlive: raf.size > 0,
    progressListenerCount: progressListeners.length,
    hookState: (() => { try { return hook() && typeof hook().getState === 'function' ? hook().getState() : null; } catch { return null; } })(),
  };
}

async function runSuite3CanvasStress() {
  beginSuite('3. Headless Canvas2D Stress Test (welcome / installing 0..100% / complete / uninstall)');
  if (!exists(UI_REL)) {
    fail(UI_REL, 'File missing');
    return;
  }
  const html = readUtf8(UI_REL);
  check(/<canvas\b[^>]*\bid\s*=\s*["']bgCanvas["']/i.test(html), '#bgCanvas element present');
  const blocks = extractScriptBlocks(html);
  let scripts;
  try {
    scripts = blocks.map((b) => new vm.Script(b.code, { filename: `${UI_REL}#script${b.index}`, lineOffset: b.startLine - 1 }));
  } catch (err) {
    fail('Compile UI scripts', err.message);
    return;
  }

  const scenarios = [
    { label: 'install 900x580@1x', mode: 'install', width: 900, height: 580, dpr: 1 },
    { label: 'install 900x580@2x', mode: 'install', width: 900, height: 580, dpr: 2 },
    { label: 'install 0x0', mode: 'install', width: 0, height: 0, dpr: 1 },
    { label: 'uninstall 900x580@1x', mode: 'uninstall', width: 900, height: 580, dpr: 1 },
    { label: 'uninstall 900x580@1.5x', mode: 'uninstall', width: 900, height: 580, dpr: 1.5 },
    { label: 'uninstall 0x0', mode: 'uninstall', width: 0, height: 0, dpr: 1 },
  ];

  let hookChecked = false;
  for (const sc of scenarios) {
    let r;
    try {
      r = await simulateUi(scripts, html, sc);
    } catch (err) {
      fail(`[${sc.label}] simulation harness`, err.stack || err.message);
      continue;
    }
    if (!hookChecked) {
      hookChecked = true;
      check(r.hasHook, 'window.__KURO_SETUP_TEST__ { setView, setProgress, getState } test hook exposed', '',
        'Hook missing — cannot drive views deterministically (see board request to @installer-ui)');
    }
    const cmds = r.invoked.map((c) => c.cmd);
    const zero = sc.width === 0 || sc.height === 0;
    const phases = Object.entries(r.phaseDraws).map(([k, v]) => `${k}:${v}`).join(' ');
    check(r.errors.length === 0, `[${sc.label}] zero Canvas2D violations / uncaught exceptions`,
      `${r.framesRun} rAF frames, ${r.ctxCount} ctx, ${r.totalDraws} draw calls (${phases})`, r.errors.join('\n      '));
    check(r.ctxCount > 0, `[${sc.label}] Canvas2D context acquired`, `${r.ctxCount} context(s)`);
    check(r.framesRun >= 200, `[${sc.label}] render loop ran continuously`, `${r.framesRun} frames`);
    check(r.rafAlive, `[${sc.label}] rAF loop still alive at end`);
    if (!zero) {
      const dead = Object.entries(r.phaseDraws).filter(([, v]) => v <= 0).map(([k]) => k);
      check(dead.length === 0, `[${sc.label}] canvas draws in every phase`, phases, `No draw calls in: ${dead.join(', ')}`);
    } else {
      check((r.recoveredDraws ?? 0) > 0, `[${sc.label}] recovers & draws after 0x0 -> 900x580 resize`, `${r.recoveredDraws} draw calls`);
    }
    check(cmds.includes('get_installer_info'), `[${sc.label}] invokes get_installer_info on boot`);
    check(cmds.includes('window_ready'), `[${sc.label}] invokes window_ready (zero white flash reveal)`,
      `after ${r.invoked.findIndex((c) => c.cmd === 'window_ready')} prior invoke(s)`);
    check(r.progressListenerCount > 0, `[${sc.label}] subscribes to 'install-progress'`);
    const unknown = [...new Set(cmds.filter((c) => !HANDLER_SET.has(c)))];
    check(unknown.length === 0, `[${sc.label}] runtime invokes only registered commands`, [...new Set(cmds)].join(', '), unknown.join(', '));
  }
}

/* ============================================================================
 * SUITE 4: PAYLOAD & ARTIFACT VERIFICATION
 * ========================================================================== */
function peSubsystem(buf) {
  if (buf.length < 0x40 || buf[0] !== 0x4d || buf[1] !== 0x5a) return null;
  const lfanew = buf.readUInt32LE(0x3c);
  if (buf.readUInt32LE(lfanew) !== 0x00004550) return null;
  const opt = lfanew + 24;
  return { magic: buf.readUInt16LE(opt), subsystem: buf.readUInt16LE(opt + 68), machine: buf.readUInt16LE(lfanew + 4) };
}

function resolveBinName() {
  try {
    const toml = readUtf8('installer/Cargo.toml');
    const bin = toml.match(/^\[\[bin\]\][^[]*?^\s*name\s*=\s*"([^"]+)"/ms);
    if (bin) return bin[1];
    const pkg = toml.match(/^\[package\][^[]*?^\s*name\s*=\s*"([^"]+)"/ms);
    if (pkg) return pkg[1];
  } catch { /* ignore */ }
  return 'kuro-setup';
}

function runSuite4Payload() {
  beginSuite('4. Payload & Artifact Verification');
  const gzRel = 'installer/payload/kuro.exe.gz';
  const metaRel = 'installer/payload/payload-meta.json';
  const distExeRel = `dist/Kuro-${EXPECTED_VERSION}-x64.exe`;
  const setupRel = `dist/Kuro-${EXPECTED_VERSION}-Setup.exe`;
  const msiRel = `dist/Kuro-${EXPECTED_VERSION}-Setup.msi`;

  if (!check(exists(gzRel) && exists(metaRel) && exists(distExeRel), 'Payload + source exe present', `${gzRel}, ${metaRel}, ${distExeRel}`)) return;

  const metaRaw = fs.readFileSync(abs(metaRel));
  check(!(metaRaw[0] === 0xef && metaRaw[1] === 0xbb && metaRaw[2] === 0xbf), 'payload-meta.json has no UTF-8 BOM');
  let meta;
  try {
    meta = JSON.parse(metaRaw.toString('utf8'));
    pass('payload-meta.json parses', JSON.stringify(meta));
  } catch (err) {
    fail('payload-meta.json parses', err.message);
    return;
  }
  check(meta.version === EXPECTED_VERSION, 'payload-meta.json version', meta.version);
  check(Number.isSafeInteger(meta.uncompressedSize) && meta.uncompressedSize > 0, 'payload-meta.json uncompressedSize is a positive integer', String(meta.uncompressedSize));
  check(/^[0-9a-f]{64}$/.test(meta.sha256 || ''), 'payload-meta.json sha256 is 64 lowercase hex chars');

  const gz = fs.readFileSync(abs(gzRel));
  check(gz[0] === 0x1f && gz[1] === 0x8b && gz[2] === 0x08, 'kuro.exe.gz has GZIP magic (1f 8b 08 deflate)');
  let raw;
  try {
    raw = zlib.gunzipSync(gz);
    pass('kuro.exe.gz decompresses via zlib.gunzipSync', fmtBytes(raw.length));
  } catch (err) {
    fail('kuro.exe.gz decompresses via zlib.gunzipSync', err.message);
    return;
  }
  const isize = gz.readUInt32LE(gz.length - 4);
  check(isize === (meta.uncompressedSize >>> 0), 'GZIP trailer ISIZE matches uncompressedSize', String(isize));
  check(raw.length === meta.uncompressedSize, 'Decompressed size == payload-meta.uncompressedSize', `${raw.length} == ${meta.uncompressedSize}`);
  const rawSha = sha256Hex(raw);
  check(rawSha === meta.sha256, 'Decompressed SHA-256 == payload-meta.sha256', rawSha);
  const distExe = fs.readFileSync(abs(distExeRel));
  const distSha = sha256Hex(distExe);
  check(distSha === meta.sha256 && distExe.length === raw.length, `Decompressed payload == ${distExeRel} (size + SHA-256)`, distSha);
  check(raw[0] === 0x4d && raw[1] === 0x5a, 'Decompressed payload is a PE executable (MZ)');
  const ratio = (100 * gz.length) / raw.length;
  pass('Compression ratio', `${fmtBytes(gz.length)} / ${fmtBytes(raw.length)} = ${ratio.toFixed(2)}% (saved ${(100 - ratio).toFixed(2)}%)`);

  // Setup.exe
  if (!check(exists(setupRel), `${setupRel} present`)) return;
  const setup = fs.readFileSync(abs(setupRel));
  const setupSha = sha256Hex(setup);
  pass(`${setupRel} size & SHA-256`, `${fmtBytes(setup.length)} sha256=${setupSha}`);
  const pe = peSubsystem(setup);
  check(pe && pe.magic === 0x20b && pe.machine === 0x8664, 'Setup.exe is PE32+ x64', pe ? `magic=0x${pe.magic.toString(16)} machine=0x${pe.machine.toString(16)}` : 'not a PE');
  check(pe && pe.subsystem === 2, 'Setup.exe uses Windows GUI subsystem (no console flash)', pe ? `subsystem=${pe.subsystem}` : '');
  const needle = gz.subarray(0, Math.min(gz.length, 65536));
  const tail = gz.subarray(Math.max(0, gz.length - 65536));
  const at = setup.indexOf(needle);
  check(at >= 0 && setup.indexOf(tail, at) >= 0, 'Setup.exe embeds the current kuro.exe.gz payload (head + tail found)', at >= 0 ? `offset 0x${at.toString(16)}` : 'payload bytes not found');
  check(setup.length > gz.length && setup.length < gz.length + 20 * 1048576, 'Setup.exe size sane (payload + <20 MiB runtime)', fmtBytes(setup.length - gz.length) + ' runtime overhead');
  const binRel = `installer/target/release/${resolveBinName()}.exe`;
  if (exists(binRel)) {
    check(sha256Hex(fs.readFileSync(abs(binRel))) === setupSha, `${setupRel} == ${binRel} (fresh copy)`);
  } else {
    fail(`${binRel} present`, 'Release binary missing');
  }

  // SHA256SUMS.txt
  const sumsRel = 'dist/SHA256SUMS.txt';
  if (check(exists(sumsRel), `${sumsRel} present`)) {
    const sumsRaw = fs.readFileSync(abs(sumsRel));
    check(!(sumsRaw[0] === 0xef && sumsRaw[1] === 0xbb && sumsRaw[2] === 0xbf), 'SHA256SUMS.txt has no UTF-8 BOM');
    const entries = new Map();
    for (const line of sumsRaw.toString('utf8').split(/\r?\n/)) {
      const m = line.match(/^([0-9a-f]{64}) [ *](.+)$/);
      if (m) entries.set(m[2].trim(), m[1]);
    }
    const want = [distExeRel, setupRel, msiRel].filter(exists);
    for (const rel of want) {
      const name = path.basename(rel);
      const actual = sha256Hex(fs.readFileSync(abs(rel)));
      check(entries.get(name) === actual, `SHA256SUMS.txt entry for ${name}`, actual, `listed=${entries.get(name) || 'missing'} actual=${actual}`);
    }
    const stale = [...entries.keys()].filter((n) => !want.map((w) => path.basename(w)).includes(n));
    check(stale.length === 0, 'SHA256SUMS.txt lists no stale/missing files', `${entries.size} entr(ies)`, `Stale: ${stale.join(', ')}`);
  }
}

/* ============================================================================
 * SUITE 5: HYGIENE & INVARIANTS
 * ========================================================================== */
function runSuite5Hygiene() {
  beginSuite('5. Hygiene & Invariants');
  const textExts = new Set(['.rs', '.toml', '.json', '.html', '.htm', '.css', '.js', '.mjs', '.cjs', '.ps1', '.psm1', '.md', '.txt', '.svg', '.yml', '.yaml']);
  const exclude = new Set(['target', 'payload', 'node_modules', '.git']);
  const installerFiles = walkFiles(INSTALLER, { excludeDirs: exclude, includeExts: textExts });
  const scriptFiles = walkFiles(path.join(ROOT, 'scripts'), { includeExts: textExts });
  const all = [...installerFiles, ...scriptFiles, abs('.gitignore')].filter((f) => fs.existsSync(f));
  const rel = (f) => path.relative(ROOT, f).replace(/\\/g, '/');

  // BOM
  const bom = all.filter((f) => {
    const b = fs.readFileSync(f);
    return b[0] === 0xef && b[1] === 0xbb && b[2] === 0xbf;
  });
  check(bom.length === 0, 'Zero UTF-8 BOM across installer/ + scripts/ (+ .gitignore)', `${all.length} text file(s) scanned`, `BOM in: ${bom.map(rel).join(', ')}`);

  // Secrets
  const secretPatterns = [
    ['OpenAI-style key', /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}/],
    ['AWS access key', /\bAKIA[0-9A-Z]{16}\b/],
    ['GitHub token', /\bgh[pousr]_[A-Za-z0-9]{30,}/],
    ['Slack token', /\bxox[abprs]-[A-Za-z0-9-]{10,}/],
    ['Google API key', /\bAIza[0-9A-Za-z_-]{35}\b/],
    ['Telegram bot token', /\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b/],
    ['Private key block', /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/],
    ['Hardcoded password assignment', /\b(?:password|passwd|secret|api_?key|token)\s*[:=]\s*["'][^"'\s]{8,}["']/i],
  ];
  const envSecrets = [];
  if (exists('.env')) {
    for (const line of readUtf8('.env').split(/\r?\n/)) {
      const m = line.match(/^\s*([A-Z0-9_]+)\s*=\s*(.+?)\s*$/);
      if (m && /KEY|TOKEN|SECRET|PASS|API|HASH|SESSION/.test(m[1])) {
        const v = m[2].replace(/^["']|["']$/g, '');
        if (v.length >= 8) envSecrets.push([m[1], v]);
      }
    }
  }
  const secretHits = [];
  for (const f of all) {
    const txt = fs.readFileSync(f, 'utf8');
    for (const [label, rx] of secretPatterns) if (rx.test(txt)) secretHits.push(`${rel(f)}: ${label}`);
    for (const [k, v] of envSecrets) if (txt.includes(v)) secretHits.push(`${rel(f)}: value of .env ${k}`);
  }
  check(secretHits.length === 0, 'Zero hardcoded secrets (patterns + .env values)', `${secretPatterns.length} pattern(s), ${envSecrets.length} .env secret value(s) checked`, secretHits.join(' | '));

  // Yandex (built dynamically so this file does not match itself)
  const yRx = new RegExp(['yan', 'dex|ян', 'декс'].join(''), 'i');
  const yHits = [...installerFiles, abs('scripts/build-installer.ps1'), abs('scripts/sync-latest.ps1')]
    .filter((f) => fs.existsSync(f) && yRx.test(fs.readFileSync(f, 'utf8')));
  check(yHits.length === 0, 'Zero Yandex references in installer/ + installer scripts', '', yHits.map(rel).join(', '));

  // CDN / external URLs in UI
  if (exists(UI_REL)) {
    const ui = readUtf8(UI_REL);
    const allowed = /^https?:\/\/(www\.)?w3\.org\//;
    const urls = [...ui.matchAll(/(?:https?:)?\/\/[a-z0-9.-]+\.[a-z]{2,}[^\s"'<>)`]*/gi)]
      .map((m) => m[0])
      .filter((u) => !allowed.test(u.startsWith('//') ? `https:${u}` : u));
    check(urls.length === 0, 'Zero external/CDN URLs in installer/ui/index.html (100% offline)', '', urls.slice(0, 10).join(', '));
    check(!/<link\b[^>]*rel\s*=\s*["']?stylesheet[^>]*href\s*=\s*["']?(?:https?:)?\/\//i.test(ui) && !/@import\s+url\(\s*["']?(?:https?:)?\/\//i.test(ui) && !/<script\b[^>]*\bsrc\s*=/i.test(ui),
      'No external stylesheet/@import/script src in UI');
    const uiVersions = [...ui.matchAll(/\bv(\d+\.\d+\.\d+)\b/g)].map((m) => m[1]);
    const badV = uiVersions.filter((v) => v !== EXPECTED_VERSION);
    check(badV.length === 0, `UI version strings consistent (v${EXPECTED_VERSION})`, `${uiVersions.length} occurrence(s)`, `Mismatched: ${[...new Set(badV)].join(', ')}`);
    check(!/\balert\s*\(/.test(ui.replace(/\/\/.*$/gm, '')), 'UI uses no blocking alert() dialogs');
    check(/<meta\b[^>]*charset\s*=\s*["']?utf-8/i.test(ui), 'UI declares <meta charset="utf-8">');
    check(/<html\b[^>]*lang\s*=\s*["']ru/i.test(ui), 'UI declares lang="ru"');
  }

  // Version consistency
  const versions = [];
  const tomlV = exists('installer/Cargo.toml') ? (readUtf8('installer/Cargo.toml').match(/^\[package\][^[]*?^\s*version\s*=\s*"([^"]+)"/ms) || [])[1] : null;
  versions.push(['installer/Cargo.toml', tomlV]);
  let conf = null;
  try { conf = JSON.parse(readUtf8('installer/tauri.conf.json')); } catch { /* reported below */ }
  versions.push(['installer/tauri.conf.json', conf && conf.version]);
  try { versions.push(['installer/payload/payload-meta.json', JSON.parse(readUtf8('installer/payload/payload-meta.json')).version]); } catch { versions.push(['installer/payload/payload-meta.json', null]); }
  try { versions.push(['src-tauri/tauri.conf.json', JSON.parse(readUtf8('src-tauri/tauri.conf.json')).version]); } catch { versions.push(['src-tauri/tauri.conf.json', null]); }
  const vBad = versions.filter(([, v]) => v !== EXPECTED_VERSION);
  check(vBad.length === 0, `Version ${EXPECTED_VERSION} consistent`, versions.map(([f, v]) => `${f}=${v}`).join(', '), vBad.map(([f, v]) => `${f}=${v}`).join(', '));
  if (exists(MAIN_RS_REL)) {
    const rsLits = [...stripRustComments(readUtf8(MAIN_RS_REL)).matchAll(/"(\d+\.\d+\.\d+)"/g)].map((m) => m[1]).filter((v) => /^1\.\d+\.\d+$/.test(v));
    const rsBad = rsLits.filter((v) => v !== EXPECTED_VERSION);
    check(rsBad.length === 0, 'main.rs has no stale hardcoded Kuro version literals', `${rsLits.length} literal(s)`, rsBad.join(', '));
  }

  // tauri.conf.json window invariants
  if (conf) {
    const w = (conf.app && conf.app.windows && conf.app.windows[0]) || {};
    const exp = { label: 'main', width: 900, height: 580, resizable: false, decorations: false, transparent: true, visible: false };
    const mism = Object.entries(exp).filter(([k, v]) => (k === 'label' ? (w[k] ?? 'main') : w[k]) !== v).map(([k, v]) => `${k}=${w[k]} (want ${v})`);
    check(mism.length === 0, 'tauri.conf.json main window: 900x580 frameless, transparent, hidden-until-ready', '', mism.join(', '));
    check(conf.identifier === 'ov.fallen.kuro.setup', 'tauri.conf.json identifier', conf.identifier);
    check(conf.build && conf.build.frontendDist && /ui\/?$/.test(String(conf.build.frontendDist)), 'tauri.conf.json frontendDist -> ui', conf.build && conf.build.frontendDist);
    check(conf.app && conf.app.withGlobalTauri === true, 'tauri.conf.json withGlobalTauri = true');
    const csp = conf.app && conf.app.security && conf.app.security.csp;
    check(!csp || !/https?:\/\/(?!ipc\.localhost|asset\.localhost|tauri\.localhost)/.test(typeof csp === 'string' ? csp : JSON.stringify(csp)), 'CSP allows no remote origins', csp ? String(typeof csp === 'string' ? csp : JSON.stringify(csp)).slice(0, 80) : 'no CSP');
  } else {
    fail('installer/tauri.conf.json parses');
  }
  if (exists(MAIN_RS_REL)) {
    const rs = readUtf8(MAIN_RS_REL);
    check(/#!\[cfg_attr\(\s*not\(debug_assertions\)\s*,\s*windows_subsystem\s*=\s*"windows"\s*\)\]/.test(rs), 'main.rs: windows_subsystem = "windows" in release');
    check(/include_bytes!\s*\(\s*concat!\s*\(\s*env!\s*\(\s*"OUT_DIR"\s*\)\s*,\s*"\/kuro\.exe\.gz"\s*\)\s*\)/.test(rs), 'main.rs embeds payload via include_bytes!(concat!(env!("OUT_DIR"), "/kuro.exe.gz"))');
  }
  if (exists('installer/build.rs')) {
    const b = readUtf8('installer/build.rs');
    check(/rerun-if-changed=payload\/kuro\.exe\.gz/.test(b) && /rerun-if-changed=payload\/payload-meta\.json/.test(b), 'build.rs reruns when payload/ changes');
  }
  if (exists('installer/Cargo.toml')) {
    const t = readUtf8('installer/Cargo.toml');
    const prof = (t.match(/^\[profile\.release\]([^[]*)/m) || [])[1] || '';
    check(/strip\s*=\s*true/.test(prof) && /codegen-units\s*=\s*1/.test(prof) && /lto\s*=/.test(prof), '[profile.release] strip + lto + codegen-units=1', prof.trim().replace(/\s+/g, ' '));
  }

  // .gitignore
  const gi = exists('.gitignore') ? readUtf8('.gitignore') : '';
  const giLines = gi.split(/\r?\n/).map((l) => l.trim());
  check(giLines.includes('installer/target/') && giLines.includes('installer/payload/'), '.gitignore ignores installer/target/ + installer/payload/');
  try {
    const out = execFileSync('git', ['-C', ROOT, 'check-ignore', 'installer/payload/kuro.exe.gz', 'installer/target/release/x.exe'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
    check(out.trim().split(/\r?\n/).length === 2, 'git check-ignore confirms payload + target are ignored', out.trim().replace(/\r?\n/g, ', '));
    const tracked = execFileSync('git', ['-C', ROOT, 'ls-files', 'installer/target', 'installer/payload'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
    check(tracked === '', 'No installer/target or installer/payload files tracked in git', '', tracked.split(/\r?\n/).slice(0, 5).join(', '));
  } catch (err) {
    fail('git check-ignore confirms payload + target are ignored', err.message.split('\n')[0]);
  }
}

/* ============================================================================
 * MAIN
 * ========================================================================== */
async function main() {
  const started = Date.now();
  console.log(`Kuro Setup Installer QA Suite — v${EXPECTED_VERSION}`);
  console.log(`Root: ${ROOT}`);
  const suites = [runSuite1UiSyntax, runSuite2IpcAudit, runSuite3CanvasStress, runSuite4Payload, runSuite5Hygiene];
  for (const s of suites) {
    try {
      await s();
    } catch (err) {
      fail(`${s.name} crashed`, err.stack || err.message);
    }
  }
  const bySuite = new Map();
  for (const r of results) {
    if (!bySuite.has(r.suite)) bySuite.set(r.suite, { pass: 0, fail: 0 });
    bySuite.get(r.suite)[r.ok ? 'pass' : 'fail'] += 1;
  }
  console.log('\n=== SUMMARY ===');
  for (const [s, c] of bySuite) console.log(`  ${c.fail ? 'FAIL' : 'PASS'}  ${s}: ${c.pass} passed, ${c.fail} failed`);
  const passed = results.filter((r) => r.ok).length;
  const failed = results.length - passed;
  console.log(`\nTOTAL: ${passed}/${results.length} passed, ${failed} failed (${((Date.now() - started) / 1000).toFixed(1)}s)`);
  if (failed) {
    console.log('\nFailures:');
    for (const r of results.filter((x) => !x.ok)) console.log(`  - [${r.suite.split('.')[0]}] ${r.name}${r.detail ? ` — ${r.detail.split('\n')[0]}` : ''}`);
  }
  console.log(failed ? 'INSTALLER_QA_FAIL' : 'INSTALLER_QA_OK');
  process.exitCode = failed ? 1 : 0;
}

main();
