#!/usr/bin/env node
// Security gate (starter-kit). Zero dependencies, Node >= 20.
// Turns raw scanner output (gitleaks, Semgrep) into a pass/fail decision, and
// reads the repo's security-scanning config so the workflow needs no edits.
// Extracted from the hexbanker pilot (factory proposal #90, ADR 0009).
//
//   node scripts/security-gate.mjs gate --tool gitleaks|semgrep --report <file>
//        [--config <file>] [--baseline <file>] [--summary <file>] [--report-only]
//   node scripts/security-gate.mjs semgrep-args [--config <file>]   # one argv item per line
//   node scripts/security-gate.mjs env [--config <file>]            # KEY=value lines for $GITHUB_ENV
//
// Gate exit codes: 0 pass · 1 NEW high/critical finding · 2 tool failure / bad input.
// A missing, empty or unparseable report, a Semgrep error-level error, a bad config
// or baseline, and any unexpected crash all exit 2: a broken scanner is a FAIL,
// never a silent pass. --report-only downgrades only exit 1, never exit 2.
//
// Findings never carry secret values: only tool, id (fingerprint), severity, file, line, rule.
// Docs: docs/security-scanning.md (copied from the factory's starter-kit/docs/).
import { readFileSync, appendFileSync, existsSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

export const RANK = { info: 0, low: 1, medium: 2, moderate: 2, high: 3, critical: 4 };
export const BLOCK_RANK = RANK.high;
// Scanners this gate judges. Dependencies are NOT handled here (a repo's own
// dependency audit gate does that); a future dependency gate must reuse
// parseExceptions() below with its own tool id, not ship a second validator.
export const TOOLS = ['gitleaks', 'semgrep'];
export const MAX_EXPIRY_DAYS = 366;
const DAY_MS = 86400000;

export const DEFAULT_CONFIG_PATH = 'security-scanning.config.json';
export const DEFAULT_CONFIG = Object.freeze({
  baseline: 'docs/security-baseline.json',
  semgrep: Object.freeze({
    configs: Object.freeze(['p/typescript', 'p/react', 'p/javascript', 'p/secrets', 'p/security-audit']),
    exclude: Object.freeze([]),
  }),
  codeHealth: Object.freeze({
    nodeVersion: '22',
    installCommand: 'npm ci --ignore-scripts',
  }),
});

export class GateError extends Error {}

export function rankOf(severity) {
  const r = RANK[String(severity).toLowerCase()];
  if (r === undefined) throw new GateError(`unknown severity "${severity}"`);
  return r;
}

function parseDate(value, label) {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) {
    throw new GateError(`${label} must be a YYYY-MM-DD date, got ${JSON.stringify(value)}`);
  }
  const t = Date.parse(`${value}T00:00:00Z`);
  // Date.parse rolls 2027-02-30 over to March; round-trip to reject impossible dates.
  if (Number.isNaN(t) || new Date(t).toISOString().slice(0, 10) !== value) {
    throw new GateError(`${label} is not a real date: ${value}`);
  }
  return t;
}

/**
 * THE exceptions schema (one schema for every scanner; scanners differ only in
 * how a finding's `id` is built). Validates a baseline/suppression file and
 * throws GateError on any malformed entry. Required per entry: tool, id, kind
 * (baseline | suppression), reason (15+ chars), exposure, owner, expires
 * (YYYY-MM-DD, at most 366 days after today). Expired entries are returned with
 * active=false, so the finding counts as new again.
 */
export function parseExceptions(raw, today, tools = TOOLS) {
  if (!raw || typeof raw !== 'object' || !Array.isArray(raw.entries)) {
    throw new GateError('baseline file must be an object with an "entries" array');
  }
  const todayMs = parseDate(today, 'today');
  return raw.entries.map((e, i) => {
    const where = `baseline entry #${i + 1}`;
    if (!e || typeof e !== 'object') throw new GateError(`${where} is not an object`);
    if (!tools.includes(e.tool)) throw new GateError(`${where}: tool must be one of ${tools.join(', ')}`);
    if (typeof e.id !== 'string' || !e.id) throw new GateError(`${where}: id is required`);
    if (!['baseline', 'suppression'].includes(e.kind)) {
      throw new GateError(`${where}: kind must be "baseline" or "suppression"`);
    }
    if (typeof e.reason !== 'string' || e.reason.trim().length < 15) {
      throw new GateError(`${where}: a reason of at least 15 characters is required`);
    }
    for (const k of ['owner', 'exposure']) {
      if (typeof e[k] !== 'string' || !e[k].trim()) throw new GateError(`${where}: "${k}" is required`);
    }
    const exp = parseDate(e.expires, `${where}: expires`);
    if (exp - todayMs > MAX_EXPIRY_DAYS * DAY_MS) {
      throw new GateError(`${where}: expires more than ${MAX_EXPIRY_DAYS} days out; exceptions must be reviewed at least yearly`);
    }
    return { ...e, expiresMs: exp, active: exp >= todayMs };
  });
}

export function normalizeGitleaks(report) {
  if (!Array.isArray(report)) throw new GateError('gitleaks report is not a JSON array');
  return report.map((f) => ({
    tool: 'gitleaks',
    id: String(f.Fingerprint || `${f.File}:${f.RuleID}:${f.StartLine}`),
    severity: 'critical', // a committed secret is always treated as critical
    rule: f.RuleID,
    path: f.File,
    line: f.StartLine,
    title: `Possible secret (${f.RuleID}) in commit ${String(f.Commit || '').slice(0, 8)}`,
  }));
}

// Legacy levels (ERROR/WARNING/INFO) plus the newer CRITICAL/HIGH/MEDIUM/LOW and
// the non-security INVENTORY/EXPERIMENT. Anything else is a tool failure (exit 2),
// never a silent downgrade: a new level must be mapped here deliberately.
export const SEMGREP_SEVERITY = {
  CRITICAL: 'critical', HIGH: 'high', ERROR: 'high',
  MEDIUM: 'medium', WARNING: 'medium',
  LOW: 'low', INFO: 'low',
  INVENTORY: 'info', EXPERIMENT: 'info',
};

export function normalizeSemgrep(report) {
  if (!report || !Array.isArray(report.results)) throw new GateError('semgrep report has no "results" array');
  const errors = Array.isArray(report.errors) ? report.errors : [];
  const fatal = errors.filter((e) => String(e.level).toLowerCase() === 'error');
  if (fatal.length) {
    throw new GateError(`semgrep reported ${fatal.length} scan error(s): ${fatal.map((e) => e.message || e.type).join('; ').slice(0, 300)}`);
  }
  // Excludes/ignore files that filter out every file would make a green "scan" of nothing.
  if (report.paths && Array.isArray(report.paths.scanned) && report.paths.scanned.length === 0) {
    throw new GateError('semgrep scanned 0 files; check semgrep.exclude and any .semgrepignore');
  }
  const findings = report.results.map((r) => {
    const level = String((r.extra && r.extra.severity) || '').toUpperCase();
    const severity = SEMGREP_SEVERITY[level];
    if (!severity) throw new GateError(`semgrep finding ${r.check_id} has unknown severity "${level}"`);
    return {
    tool: 'semgrep',
    // rule + file (not line): stays stable when code above it moves.
    id: `${r.check_id}|${r.path}`,
    severity,
    rule: r.check_id,
    path: r.path,
    line: r.start && r.start.line,
    title: (r.extra && r.extra.message ? String(r.extra.message).split('\n')[0] : r.check_id).slice(0, 160),
    };
  });
  const warnings = errors.filter((e) => String(e.level).toLowerCase() !== 'error').length;
  return { findings, warnings };
}

/**
 * Splits findings into blocking / reported / baselined. A finding matched only by an
 * EXPIRED entry counts as new (and is listed in `expiredHits`).
 */
export function evaluate(findings, entries, tool) {
  const result = { newBlocking: [], newOther: [], baselined: [], expiredHits: [], unusedEntries: [] };
  const used = new Set();
  for (const f of findings) {
    const matches = entries.filter((e) => e.tool === f.tool && e.id === f.id);
    const active = matches.find((e) => e.active);
    if (active) {
      used.add(active);
      result.baselined.push({ ...f, entry: active });
      continue;
    }
    if (matches.length) {
      matches.forEach((m) => used.add(m));
      result.expiredHits.push({ ...f, entry: matches[0] });
    }
    (rankOf(f.severity) >= BLOCK_RANK ? result.newBlocking : result.newOther).push(f);
  }
  result.unusedEntries = entries.filter((e) => !used.has(e) && e.tool === tool);
  return result;
}

const loc = (f) => (f.line ? `${f.path}:${f.line}` : f.path);

export function renderSummary(tool, res, extra = {}) {
  const baselinePath = extra.baselinePath || DEFAULT_CONFIG.baseline;
  const lines = [`### ${tool}: ${res.newBlocking.length ? 'FAILED' : 'passed'}`, ''];
  const row = (f) => `- ${f.severity} · \`${loc(f)}\` · \`${f.rule}\` · ${f.title}`;
  if (extra.note) lines.push(extra.note, '');
  if (res.newBlocking.length) {
    lines.push(`**${res.newBlocking.length} new high/critical finding(s) block this check. Fix them, or add a justified, expiring entry to ${baselinePath}.**`, ...res.newBlocking.map(row), '');
  } else {
    lines.push('No new high/critical findings.', '');
  }
  if (res.newOther.length) lines.push(`New lower-severity findings (reported, not blocking): ${res.newOther.length}`, ...res.newOther.map(row), '');
  if (res.expiredHits.length) {
    lines.push(`Baseline entries that EXPIRED and still match (now counted as new): ${res.expiredHits.length}`, ...res.expiredHits.map((f) => `${row(f)} (expired ${f.entry.expires})`), '');
  }
  lines.push(`Known and baselined: ${res.baselined.length}`);
  res.baselined.forEach((f) => lines.push(`${row(f)} (until ${f.entry.expires}: ${f.entry.reason})`));
  if (res.unusedEntries.length) {
    lines.push('', `Baseline entries that no longer match anything (safe to delete): ${res.unusedEntries.length}`, ...res.unusedEntries.map((e) => `- \`${e.id}\``));
  }
  return lines.join('\n') + '\n';
}

function readJson(file, label) {
  let text;
  try {
    text = readFileSync(file, 'utf8');
  } catch (e) {
    throw new GateError(`cannot read ${label} (${file}): ${e.code || e.message}`);
  }
  try {
    return JSON.parse(text);
  } catch {
    throw new GateError(`${label} (${file}) is not valid JSON; the scanner probably crashed`);
  }
}

// ---- config ---------------------------------------------------------------

// Values end up in argv items and $GITHUB_ENV lines: no newlines, ever.
const ONE_LINE = (v) => typeof v === 'string' && v.trim() !== '' && !/[\r\n]/.test(v);

function checkKeys(obj, allowed, where) {
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) throw new GateError(`${where} must be an object`);
  for (const k of Object.keys(obj)) {
    if (k.startsWith('_')) continue; // _comment etc.
    if (!allowed.includes(k)) throw new GateError(`${where}: unknown key "${k}" (allowed: ${allowed.join(', ')})`);
  }
}

function stringList(v, where, { nonEmpty = false } = {}) {
  if (!Array.isArray(v) || (nonEmpty && v.length === 0)) {
    throw new GateError(`${where} must be ${nonEmpty ? 'a non-empty' : 'an'} array of strings`);
  }
  v.forEach((s, i) => {
    if (!ONE_LINE(s) || s.startsWith('-')) throw new GateError(`${where}[${i}] must be a one-line string not starting with "-"`);
  });
  return [...v];
}

/**
 * Validates a parsed config object and merges it over DEFAULT_CONFIG. Unknown keys
 * are an error: a typo must not silently fall back to a default.
 */
export function resolveConfig(raw = {}) {
  checkKeys(raw, ['baseline', 'semgrep', 'codeHealth'], 'config');
  const out = {
    baseline: DEFAULT_CONFIG.baseline,
    semgrep: { configs: [...DEFAULT_CONFIG.semgrep.configs], exclude: [...DEFAULT_CONFIG.semgrep.exclude] },
    codeHealth: { ...DEFAULT_CONFIG.codeHealth },
  };
  if (raw.baseline !== undefined) {
    if (!ONE_LINE(raw.baseline)) throw new GateError('config.baseline must be a one-line path');
    out.baseline = raw.baseline;
  }
  if (raw.semgrep !== undefined) {
    checkKeys(raw.semgrep, ['configs', 'exclude'], 'config.semgrep');
    if (raw.semgrep.configs !== undefined) out.semgrep.configs = stringList(raw.semgrep.configs, 'config.semgrep.configs', { nonEmpty: true });
    if (raw.semgrep.exclude !== undefined) out.semgrep.exclude = stringList(raw.semgrep.exclude, 'config.semgrep.exclude');
  }
  if (raw.codeHealth !== undefined) {
    checkKeys(raw.codeHealth, ['nodeVersion', 'installCommand'], 'config.codeHealth');
    const { nodeVersion, installCommand } = raw.codeHealth;
    if (nodeVersion !== undefined) {
      if (typeof nodeVersion !== 'string' || !/^[0-9A-Za-z.x*/-]+$/.test(nodeVersion)) throw new GateError('config.codeHealth.nodeVersion must be a version string like "22"');
      out.codeHealth.nodeVersion = nodeVersion;
    }
    if (installCommand !== undefined) {
      if (!ONE_LINE(installCommand)) throw new GateError('config.codeHealth.installCommand must be a one-line command');
      out.codeHealth.installCommand = installCommand;
    }
  }
  return out;
}

/** Loads the config file. An absent file means "all defaults" (noted); a present but bad file is an error. */
export function loadConfig(path = DEFAULT_CONFIG_PATH) {
  if (!existsSync(path)) return { config: resolveConfig({}), note: `No ${path}; using the factory defaults.` };
  return { config: resolveConfig(readJson(path, 'config')), note: '' };
}

/** argv items (after `semgrep scan`) that load the configured rule packs and excludes. */
export function semgrepArgs(config) {
  const args = [];
  for (const c of config.semgrep.configs) args.push('--config', c);
  for (const x of config.semgrep.exclude) args.push('--exclude', x);
  return args;
}

/** KEY=value lines for $GITHUB_ENV (values are validated one-liners). */
export function envLines(config) {
  return [
    `SECURITY_BASELINE=${config.baseline}`,
    `CODE_HEALTH_NODE_VERSION=${config.codeHealth.nodeVersion}`,
    `CODE_HEALTH_INSTALL=${config.codeHealth.installCommand}`,
  ];
}

// ---- gate -------------------------------------------------------------------

/** Core run, returns { code, summary, res }. Pure apart from reading the given files. */
export function run(opts, today) {
  if (!TOOLS.includes(opts.tool)) throw new GateError(`--tool must be one of ${TOOLS.join(', ')}`);
  if (!opts.report) throw new GateError('--report is required');
  let baselinePath = opts.baseline;
  let configNote = '';
  if (!baselinePath) {
    const { config, note } = loadConfig(opts.config || DEFAULT_CONFIG_PATH);
    baselinePath = config.baseline;
    configNote = note;
  }
  const entries = parseExceptions(readJson(baselinePath, 'baseline'), today);
  const raw = readJson(opts.report, `${opts.tool} report`);
  let findings;
  const notes = configNote ? [configNote] : [];
  if (opts.tool === 'gitleaks') findings = normalizeGitleaks(raw);
  else {
    const s = normalizeSemgrep(raw);
    findings = s.findings;
    if (s.warnings) notes.push(`Semgrep reported ${s.warnings} non-fatal parse warning(s); those files were partly scanned.`);
  }
  const res = evaluate(findings, entries, opts.tool);
  const summary = renderSummary(opts.tool, res, { note: notes.join(' '), baselinePath });
  const failed = res.newBlocking.length > 0;
  return { code: failed && !opts.reportOnly ? 1 : 0, summary, res };
}

const VALUE_FLAGS = ['--tool', '--report', '--baseline', '--summary', '--config'];

export function parseArgs(argv) {
  const o = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--report-only') o.reportOnly = true;
    else if (VALUE_FLAGS.includes(a)) {
      const v = argv[++i];
      if (v === undefined || v.startsWith('--')) throw new GateError(`${a} needs a value`);
      o[a.slice(2)] = v;
    } else throw new GateError(`unknown argument ${a}`);
  }
  return o;
}

export function main(argv, { stdout = process.stdout, stderr = process.stderr, today } = {}) {
  // Bare flags (the pilot's CLI) mean `gate`.
  const cmd = argv[0] && !argv[0].startsWith('--') ? argv[0] : 'gate';
  const rest = cmd === argv[0] ? argv.slice(1) : argv;
  let opts = {};
  try {
    opts = parseArgs(rest);
    if (cmd === 'semgrep-args' || cmd === 'env') {
      const { config } = loadConfig(opts.config || DEFAULT_CONFIG_PATH);
      const lines = cmd === 'env' ? envLines(config) : semgrepArgs(config);
      stdout.write(lines.join('\n') + '\n');
      return 0;
    }
    if (cmd !== 'gate') throw new GateError(`unknown command "${cmd}" (gate | semgrep-args | env)`);
    const { code, summary } = run(opts, today || new Date().toISOString().slice(0, 10));
    stdout.write(summary);
    if (opts.summary) appendFileSync(opts.summary, summary);
    return code;
  } catch (e) {
    // Fail closed: ANY error (not only GateError) is a tool failure, exit 2.
    const detail = e instanceof GateError ? e.message : `unexpected error: ${e && e.stack ? e.stack : e}`;
    const msg = `### ${opts.tool || 'security gate'}: TOOL FAILURE\n\n${detail}\n\nA broken scanner counts as a failure, not a pass.\n`;
    stderr.write(msg);
    try {
      if (opts.summary) appendFileSync(opts.summary, msg);
    } catch { /* the exit code still says FAIL */ }
    return 2;
  }
}

if (import.meta.url === pathToFileURL(process.argv[1] || '').href) process.exitCode = main(process.argv.slice(2));
