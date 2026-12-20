#!/usr/bin/env node
import * as fs from 'node:fs';
import * as path from 'node:path';
import { Command } from 'commander';
import { scan, ScanError, PySdkMode, TsSdkMode } from './scanner';
import { IgnoreMatcher } from './ignore';
import { loadConfig, ConfigError, Config, FailOn } from './config';
import {
  ALL_PATTERN_IDS,
  ALL_PY_SDK_RULE_IDS,
  ALL_TS_SDK_RULE_IDS,
  ALL_SECURITY_RULE_IDS,
  ALL_APP_RULE_IDS,
  PatternId,
  PySdkRuleId,
  TsSdkRuleId,
  SecurityRuleId,
  AppRuleId,
  Confidence,
} from './types';
import { getVersion } from './constants';
import {
  reportTerminal,
  writeMarkdown,
  writeJson,
  writeSarif,
  printGithubAnnotations,
  renderJson,
} from './reporters';
import { applyFixes } from './autofix';
import { emitConformanceFixtures } from './conformance';
import { runProbeCli } from './probe-cli';
import { runPluginCli } from './plugin-cli';
import { runAuditCli } from './audit-cli';
import { runPinCli } from './pin-cli';

const CONF_VALUES: Confidence[] = ['high', 'medium', 'low'];
const FAILON_VALUES: FailOn[] = ['breaking', 'any', 'none'];
const SDK_MODE_VALUES = ['auto', 'v1', 'v2'];

function fail(msg: string): never {
  console.error(`mcp-vet: ${msg}`);
  process.exit(2);
}

type AnyRuleId = PatternId | PySdkRuleId | TsSdkRuleId | SecurityRuleId | AppRuleId;
const ALL_RULE_IDS: AnyRuleId[] = [
  ...ALL_PATTERN_IDS,
  ...ALL_PY_SDK_RULE_IDS,
  ...ALL_TS_SDK_RULE_IDS,
  ...ALL_SECURITY_RULE_IDS,
  ...ALL_APP_RULE_IDS,
];

function parsePatternIds(raw: string | undefined): AnyRuleId[] | undefined {
  if (!raw) return undefined;
  const parts = raw
    .toUpperCase()
    .split(/[\s,]+/)
    .filter(Boolean);
  const ids: AnyRuleId[] = [];
  for (const p of parts) {
    if (!ALL_RULE_IDS.includes(p as AnyRuleId)) {
      fail(`unknown rule id "${p}". Valid ids: ${ALL_RULE_IDS.join(', ')}`);
    }
    ids.push(p as AnyRuleId);
  }
  return ids;
}

function readIgnoreFile(dir: string): string[] {
  const p = path.join(dir, '.mcpvetignore');
  try {
    return fs
      .readFileSync(p, 'utf8')
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l && !l.startsWith('#'));
  } catch {
    return [];
  }
}

// `mcp-vet fixtures [dir]` — emit the protocol-level conformance fixtures that
// pair with the static scan (runtime wire-contract checks a linter can't make).
// Dispatched before commander so the scan pipeline stays untouched; a directory
// literally named "fixtures" can still be scanned as `mcp-vet ./fixtures`.
if (process.argv[2] === 'fixtures') {
  const rawDir = process.argv[3];
  const dir = path.resolve(
    process.cwd(),
    rawDir && !rawDir.startsWith('-') ? rawDir : 'mcp-vet-fixtures',
  );
  try {
    const res = emitConformanceFixtures(dir);
    console.log(`mcp-vet: wrote ${res.files.length} conformance file(s) to ${res.dir}`);
    console.log(
      'Replay them against your running server and work through CHECKLIST.md — including the dual-version (2025-11-25 + 2026-07-28) rollout matrix.',
    );
    process.exit(0);
  } catch (err) {
    fail(`could not write fixtures: ${(err as Error).message}`);
  }
}

// `mcp-vet plugin [options] <dir>` — vet an Agent Plugins 1.0 package: the
// plugin envelope against the vendored 1.0.0 schemas plus the 22 source rules
// over any bundled server code. Dispatched before commander like `fixtures`;
// a directory literally named "plugin" can still be scanned as `mcp-vet ./plugin`.
if (process.argv[2] === 'plugin') {
  process.exit(runPluginCli(process.argv.slice(3)));
}

// `mcp-vet audit [options]` — audit AI-client MCP configs offline for
// insecure URLs and plaintext secret literals; with `--probe`, launch/connect
// to configured servers for tools/list inspection, cross-server tool shadowing
// correlation, and SHA-256 tool pinning (`--pin` / `--verify-pins`).
if (process.argv[2] === 'audit') {
  runAuditCli(process.argv.slice(3)).then(
    (code) => {
      process.exitCode = code;
      setTimeout(() => process.exit(code), 2000).unref();
    },
    (err) => fail((err as Error).message),
  );
} else if (process.argv[2] === 'pin') {
  runPinCli(process.argv.slice(3)).then(
    (code) => {
      process.exitCode = code;
      setTimeout(() => process.exit(code), 2000).unref();
    },
    (err) => fail((err as Error).message),
  );
} else if (process.argv[2] === 'probe' || process.argv[2] === 'run') {
  // `mcp-vet probe [options] <url | command...>` — connect to a RUNNING server and
  // vet its wire behavior (JSON Schema dialect, stateless-protocol readiness,
  // server/discover, resource error code). `run` is an alias for `probe`.
  // Async, so the scan pipeline only runs in the else-branch.
  runProbeCli(process.argv.slice(3)).then(
    (code) => {
      // Calling process.exit() the moment the probe resolves tears the process
      // down while undici's keep-alive sockets and the AbortSignal.timeout timer
      // are still closing. On Windows that trips a libuv assertion
      // (!(handle->flags & UV_HANDLE_CLOSING)) and the process dies with
      // 0xC0000409 instead of the intended exit code. Set exitCode and let the
      // loop drain instead; the unref'd fallback stops a lingering socket from
      // ever hanging CI.
      process.exitCode = code;
      setTimeout(() => process.exit(code), 2000).unref();
    },
    (err) => fail((err as Error).message),
  );
} else {
  scanMain();
}

function scanMain(): void {
  const program = new Command();

  program
    .name('mcp-vet')
    .description(
      'Scan MCP server source code for patterns that break under the 2026-07-28 MCP spec release candidate.',
    )
    .argument('[paths...]', 'files or directories to scan', ['.'])
    .option('--github-annotations', 'emit GitHub Actions ::error/::warning annotations to stdout')
    .option('--sarif [file]', 'write a SARIF 2.1.0 report (default file: mcp-vet.sarif)')
    .option('--out-dir <dir>', 'directory for mcp-vet-report.md and mcp-vet-results.json', process.cwd())
    .option('--no-files', 'do not write the markdown/json report files')
    .option('--only <ids>', 'only run these rule ids (comma/space separated)')
    .option('--disable <ids>', 'skip these rule ids (comma/space separated)')
    .option('--fail-on <level>', `exit non-zero on: ${FAILON_VALUES.join(' | ')}`, 'breaking')
    .option('--min-confidence <level>', `report only findings at/above: ${CONF_VALUES.join(' | ')}`, 'low')
    .option(
      '--ignore <glob>',
      'ignore paths matching glob (repeatable)',
      (v: string, acc: string[]) => {
        acc.push(v);
        return acc;
      },
      [] as string[],
    )
    .option('--max-file-size <kb>', 'skip files larger than this many KB (0 = no limit)', '1536')
    .option('--no-py-fallback', 'disable the regex fallback when no Python interpreter is found')
    .option(
      '--py-sdk <mode>',
      `Python SDK v1→v2 migration rules: ${SDK_MODE_VALUES.join(' | ')} (auto reads the declared mcp specifier)`,
      'auto',
    )
    .option('--no-py-sdk', 'disable the PY_SDK_V1 rule group entirely (pre-0.12.0 output)')
    .option(
      '--ts-sdk <mode>',
      `TypeScript SDK v1→v2 migration rules: ${SDK_MODE_VALUES.join(' | ')} (auto reads the declared @modelcontextprotocol packages)`,
      'auto',
    )
    .option('--no-ts-sdk', 'disable the TS_SDK_V1 rule group entirely (pre-0.14.0 output)')
    .option('--no-security', 'disable the SEC_* prompt-injection / tool-poisoning / hidden-Unicode checks')
    .option('--apps', 'enable MCP App HTML scanning for standalone .html files in the target directory')
    .option('--no-apps', 'disable the MCP_APP_* MCP Apps (@modelcontextprotocol/ext-apps) validation checks')
    .option('--config <path>', 'path to a config file (.mcpvetrc.json)')
    .option('--fix', 'auto-apply the safe mechanical fixes in place (currently: -32002 → -32602)')
    .option('--dry-run', 'with --fix: print the rewrites that would be made, without changing files')
    .option('--json', 'print findings as a JSON array to stdout (implies a quiet terminal report)')
    .option('--color', 'force colored output')
    .option('--no-color', 'disable colored output')
    .option('--quiet', 'suppress the human-readable terminal report')
    .version(getVersion(), '-v, --version')
    .addHelpText(
      'after',
      [
        '',
        'Commands:',
        '  plugin [options] <dir>         vet an Agent Plugins 1.0 package: plugin.json/mcp.json against the vendored',
        '                                 1.0.0 schemas (offline), single-token stdio commands, cwd containment,',
        '                                 reserved env names, remote URL security, the deprecated HTTP+SSE transport,',
        '                                 skills discovery layout + SKILL.md security (SEC_*), and 22 source rules',
        '  audit [options]                audit AI-client MCP configurations (Claude Desktop, Cursor, Claude Code,',
        '                                 VS Code, Windsurf, Gemini CLI) offline for insecure URLs and secret literals;',
        '                                 add --probe for live tools/list inspection (with env-expanded headers and',
        '                                 --allow-insecure-http), cross-server tool shadowing correlation',
        '                                 (SEC_CROSS_SERVER_SHADOWING), and SHA-256 pinning (--pin / --verify-pins)',
        '  pin <keygen|sign|verify>       manage DSSE / in-toto Ed25519 signed tool-contract pin envelopes verified',
        '                                 offline via Node 22 node:crypto (zero external crypto dependencies)',
        '  fixtures [dir]                 write protocol-level conformance fixtures + CHECKLIST.md (default: ./mcp-vet-fixtures)',
        '  probe [options] <url|command>  connect to a RUNNING server and vet its wire behavior (alias: run)',
        '                                 (JSON Schema 2020-12 dialect, tool-metadata security checks SEC_*, -H/--header auth,',
        '                                 --oauth-login interactive OAuth 2.1 CIMD/PKCE or device grant, --fuzz [--seed N]',
        '                                 stateful negative-space & readOnlyHint schema-boundary wire fuzzer with ddmin shrinking,',
        '                                 --spec-version 2026-07-28, stateless readiness, server/discover, -32602;',
        '                                 with --spec 2026-07-28, ALSO the twenty-one-check compliance suite: stateless-*,',
        '                                 required-headers, deprecated-sampling/roots/logging, resultType/cacheable',
        '                                 fields, renumbered error codes, ping removal, and OAuth 2.1 / RFC 9728 / 403 checks)',
      ].join('\n'),
    )
    .showHelpAfterError();

  program.parse(process.argv);

  const opts = program.opts<{
    githubAnnotations?: boolean;
    sarif?: string | boolean;
    outDir: string;
    files: boolean;
    only?: string;
    disable?: string;
    failOn: string;
    minConfidence: string;
    ignore: string[];
    maxFileSize: string;
    pyFallback: boolean;
    pySdk: string | boolean;
    tsSdk: string | boolean;
    security: boolean;
    apps?: boolean;
    config?: string;
    fix?: boolean;
    dryRun?: boolean;
    json?: boolean;
    color?: boolean;
    quiet?: boolean;
  }>();

  const paths: string[] = program.args.length ? program.args : ['.'];

  // --- Resolve configuration (CLI over config file over defaults) ---
  let config: Config = {};
  try {
    config = loadConfig(process.cwd(), opts.config);
  } catch (err) {
    if (err instanceof ConfigError) fail(err.message);
    throw err;
  }

  // Validate enums
  if (!FAILON_VALUES.includes(opts.failOn as FailOn)) {
    fail(`invalid --fail-on "${opts.failOn}". Valid: ${FAILON_VALUES.join(', ')}`);
  }
  if (!CONF_VALUES.includes(opts.minConfidence as Confidence)) {
    fail(`invalid --min-confidence "${opts.minConfidence}". Valid: ${CONF_VALUES.join(', ')}`);
  }

  // CLI value wins when explicitly set; otherwise fall back to the config file.
  const fromCli = (key: string) => program.getOptionValueSource(key) === 'cli';

  const failOn: FailOn = fromCli('failOn')
    ? (opts.failOn as FailOn)
    : config.failOn ?? (opts.failOn as FailOn);
  const minConfidence: Confidence = fromCli('minConfidence')
    ? (opts.minConfidence as Confidence)
    : config.minConfidence ?? (opts.minConfidence as Confidence);

  const normalizeIds = (ids?: string[]): AnyRuleId[] | undefined =>
    ids
      ?.map((s) => String(s).toUpperCase())
      .filter((s): s is AnyRuleId => ALL_RULE_IDS.includes(s as AnyRuleId));

  const cliOnly = parsePatternIds(opts.only);
  const cliDisable = parsePatternIds(opts.disable);
  const only = cliOnly ?? normalizeIds(config.only);
  const disable = cliDisable ?? normalizeIds(config.disable);

  const isPattern = (id: AnyRuleId): id is PatternId => ALL_PATTERN_IDS.includes(id as PatternId);
  const isPySdk = (id: AnyRuleId): id is PySdkRuleId =>
    ALL_PY_SDK_RULE_IDS.includes(id as PySdkRuleId);
  const isTsSdk = (id: AnyRuleId): id is TsSdkRuleId =>
    ALL_TS_SDK_RULE_IDS.includes(id as TsSdkRuleId);
  const isSecurity = (id: AnyRuleId): id is SecurityRuleId =>
    ALL_SECURITY_RULE_IDS.includes(id as SecurityRuleId);
  const isApp = (id: AnyRuleId): id is AppRuleId =>
    ALL_APP_RULE_IDS.includes(id as AppRuleId);

  let enabled = new Set<PatternId>(ALL_PATTERN_IDS);
  let pySdkEnabled = new Set<PySdkRuleId>(ALL_PY_SDK_RULE_IDS);
  let tsSdkEnabled = new Set<TsSdkRuleId>(ALL_TS_SDK_RULE_IDS);
  let securityEnabled = new Set<SecurityRuleId>(ALL_SECURITY_RULE_IDS);
  let appEnabled = new Set<AppRuleId>(ALL_APP_RULE_IDS);
  if (only && only.length) {
    enabled = new Set(only.filter(isPattern));
    pySdkEnabled = new Set(only.filter(isPySdk));
    tsSdkEnabled = new Set(only.filter(isTsSdk));
    securityEnabled = new Set(only.filter(isSecurity));
    appEnabled = new Set(only.filter(isApp));
  }
  // `disable` always applies on top — so a CLI --disable still narrows a config `only`.
  if (disable && disable.length) {
    for (const id of disable) {
      if (isPattern(id)) enabled.delete(id);
      if (isPySdk(id)) pySdkEnabled.delete(id);
      if (isTsSdk(id)) tsSdkEnabled.delete(id);
      if (isSecurity(id)) securityEnabled.delete(id);
      if (isApp(id)) appEnabled.delete(id);
    }
  }
  if (
    enabled.size === 0 &&
    pySdkEnabled.size === 0 &&
    tsSdkEnabled.size === 0 &&
    securityEnabled.size === 0 &&
    appEnabled.size === 0
  ) {
    fail('no rules enabled after applying --only/--disable.');
  }

  // --py-sdk / --ts-sdk auto|v1|v2 · --no-*-sdk → false. CLI wins over config.
  // '--only' narrowed to spec rules alone leaves a group with nothing to say.
  // PySdkMode and TsSdkMode are the same union; one parser answers for both.
  const sdkMode = (flag: string, raw: string | boolean, empty: boolean): PySdkMode & TsSdkMode => {
    if (raw !== false && raw !== 'off' && !(typeof raw === 'string' && SDK_MODE_VALUES.includes(raw))) {
      fail(`invalid --${flag} "${raw}". Valid: ${SDK_MODE_VALUES.join(', ')} (or --no-${flag})`);
    }
    if (raw === false || raw === 'off' || empty) return 'off';
    return raw as PySdkMode & TsSdkMode;
  };
  const pySdkMode: PySdkMode = sdkMode(
    'py-sdk',
    fromCli('pySdk') ? opts.pySdk : config.pySdk ?? opts.pySdk,
    pySdkEnabled.size === 0,
  );
  const tsSdkMode: TsSdkMode = sdkMode(
    'ts-sdk',
    fromCli('tsSdk') ? opts.tsSdk : config.tsSdk ?? opts.tsSdk,
    tsSdkEnabled.size === 0,
  );
  const securityFlag = fromCli('security')
    ? opts.security
    : config.security != null
      ? config.security
      : opts.security;
  const security = securityFlag !== false && securityEnabled.size > 0;

  const appsForceHtml = fromCli('apps') && opts.apps === true;
  const appsFlag = fromCli('apps')
    ? opts.apps
    : config.apps != null
      ? config.apps
      : true;
  const apps = appsFlag !== false && appEnabled.size > 0;

  const maxKbRaw = Number(opts.maxFileSize);
  if (!Number.isFinite(maxKbRaw) || maxKbRaw < 0) fail(`invalid --max-file-size "${opts.maxFileSize}".`);
  const maxFileSizeKb = fromCli('maxFileSize')
    ? maxKbRaw
    : config.maxFileSizeKb != null
      ? config.maxFileSizeKb
      : maxKbRaw;

  const pythonFallback = fromCli('pyFallback')
    ? opts.pyFallback
    : config.pythonFallback != null
      ? config.pythonFallback
      : opts.pyFallback;

  const color = fromCli('color') ? opts.color : undefined;

  // Ignore patterns: config + CLI + .mcpvetignore in cwd and each root dir
  const ignorePatterns = new Set<string>([...(config.ignore ?? []), ...opts.ignore]);
  for (const line of readIgnoreFile(process.cwd())) ignorePatterns.add(line);
  for (const p of paths) {
    try {
      const abs = path.resolve(p);
      if (fs.statSync(abs).isDirectory()) {
        for (const line of readIgnoreFile(abs)) ignorePatterns.add(line);
      }
    } catch {
      /* validated later in scan() */
    }
  }
  const ignore = new IgnoreMatcher([...ignorePatterns]);

  // --- Scan ---
  let result;
  try {
    result = scan(paths, {
      enabled,
      ignore,
      maxFileSizeKb,
      pythonFallback,
      minConfidence,
      pySdkMode,
      pySdkEnabled,
      tsSdkMode,
      tsSdkEnabled,
      security,
      securityEnabled,
      apps,
      appsForceHtml,
      appEnabled,
    });
  } catch (err) {
    if (err instanceof ScanError) fail(err.message);
    throw err;
  }

  // --- Autofix (before reporting, so the report/exit reflect what remains) ---
  if (opts.fix) {
    const say = opts.json ? console.error : console.log; // keep stdout clean for --json
    const fr = applyFixes(result.findings, { dryRun: opts.dryRun });
    if (opts.dryRun) {
      if (fr.preview.length === 0) {
        say('mcp-vet: --fix --dry-run — nothing to auto-fix.');
      } else {
        say(`mcp-vet: --fix --dry-run — ${fr.preview.length} rewrite(s) that would be applied (no files changed):`);
        for (const p of fr.preview) {
          say(`  ${p.file}:${p.line}`);
          say(`    - ${p.before.trim()}`);
          say(`    + ${p.after.trim()}`);
        }
      }
    } else {
      if (fr.fixedCount > 0) {
        const fixed = new Set(fr.fixedFindings);
        result.findings = result.findings.filter((f) => !fixed.has(f));
      }
      say(
        fr.fixedCount > 0
          ? `mcp-vet: fixed ${fr.fixedCount} occurrence(s) of -32002 → -32602 in ${fr.filesChanged.length} file(s).`
          : 'mcp-vet: --fix found nothing to auto-fix.',
      );
    }
  }

  // --- Report ---
  const quiet = opts.quiet || opts.json;
  // Notices (Wrote ...) go to stderr in --json mode so stdout stays pure JSON.
  const notify = (msg: string) => (opts.json ? console.error(msg) : console.log(msg));

  if (opts.githubAnnotations) {
    printGithubAnnotations(result.findings);
  }

  if (!quiet) {
    reportTerminal(result, { color });
  }

  if (opts.json) {
    process.stdout.write(renderJson(result) + '\n');
  }

  if (opts.sarif) {
    const sarifPath = path.resolve(
      process.cwd(),
      typeof opts.sarif === 'string' ? opts.sarif : 'mcp-vet.sarif',
    );
    try {
      writeSarif(result, sarifPath);
      if (!quiet) notify(`Wrote ${sarifPath}`);
    } catch (err) {
      console.error(`mcp-vet: failed to write SARIF: ${(err as Error).message}`);
    }
  }

  if (opts.files) {
    try {
      const md = writeMarkdown(result, opts.outDir);
      const json = writeJson(result, opts.outDir);
      if (!quiet) {
        notify(`Wrote ${md}`);
        notify(`Wrote ${json}`);
      }
    } catch (err) {
      console.error(`mcp-vet: failed to write report files: ${(err as Error).message}`);
    }
  }

  // --- Exit code ---
  const hasBreaking = result.findings.some(
    (f) => f.severity === 'BREAKING' || f.severity === 'ERROR',
  );
  const hasAny = result.findings.length > 0;
  let failing = false;
  if (failOn === 'breaking') failing = hasBreaking;
  else if (failOn === 'any') failing = hasAny;
  else failing = false; // 'none'

  process.exit(failing ? 1 : 0);
}
