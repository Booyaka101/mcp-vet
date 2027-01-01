/**
 * `mcp-vet audit` — CLI wrapper for offline AI-client MCP configuration
 * auditing, opt-in live probing (`--probe`), cross-server tool shadowing
 * correlation, and deterministic SHA-256 tool pinning (`--pin` / `--verify-pins`).
 */
import * as fs from 'node:fs';
import * as path from 'node:path';
import { Command } from 'commander';
import {
  ALL_AUDIT_RULE_IDS,
  ALL_RUNTIME_RULE_IDS,
  ALL_SECURITY_RULE_IDS,
  SPEC_VERSIONS,
  SpecVersion,
  ViolationId,
} from './types';
import { Config, ConfigError, FailOn, loadConfig } from './config';
import { auditClients, ClientAuditError, ConfiguredServer } from './client-audit';
import { DEFAULT_PIN_FILE } from './pinning';
import { reportAuditTerminal, emitSubcommandOutput } from './reporters';

const FAILON_VALUES: FailOn[] = ['breaking', 'any', 'none'];
const AUDIT_RELEVANT_IDS: readonly ViolationId[] = [
  ...ALL_AUDIT_RULE_IDS,
  ...ALL_SECURITY_RULE_IDS,
  ...ALL_RUNTIME_RULE_IDS,
];
const AUDIT_RELEVANT_SET = new Set<string>(AUDIT_RELEVANT_IDS);

function fail(msg: string): never {
  console.error(`mcp-vet: ${msg}`);
  process.exit(2);
}

function parseAuditRuleIds(raw: string | undefined, flag: string): ViolationId[] | undefined {
  if (!raw) return undefined;
  const parsed: ViolationId[] = [];
  for (const part of raw.split(',')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const match = AUDIT_RELEVANT_IDS.find((id) => id.toLowerCase() === trimmed.toLowerCase());
    if (!match) {
      fail(`unknown ${flag} rule ID "${trimmed}". Valid for audit: ${AUDIT_RELEVANT_IDS.join(', ')}`);
    }
    parsed.push(match);
  }
  return parsed.length > 0 ? parsed : undefined;
}

export async function runAuditCli(argv: string[]): Promise<number> {
  const program = new Command();
  program
    .name('mcp-vet audit')
    .description(
      'Audit AI-client MCP configurations (Claude Desktop, Cursor, Claude Code, VS Code, VS Code Insiders, Cline, Roo Code, Windsurf, Gemini CLI, OpenAI Codex CLI) offline for insecure URLs and plaintext secrets. Pass --probe to opt in to spawning configured servers for live tools/prompts/resources inspection, cross-server tool shadowing correlation (SEC_CROSS_SERVER_SHADOWING), and SHA-256 tool/prompt/resource pinning (--pin / --verify-pins).',
    )
    .option(
      '--client-config <path>',
      'explicit MCP client config JSON file to audit instead of auto-discovery (repeatable)',
      (v: string, acc: string[]) => {
        acc.push(v);
        return acc;
      },
      [] as string[],
    )
    .option('--home <dir>', 'override home directory root for client config discovery')
    .option('--cwd <dir>', 'override workspace directory root for project client config discovery')
    .option('--probe', 'opt in to launching/connecting to configured MCP servers for live inspection')
    .option(
      '--allow-insecure-http',
      'allow sending auth headers over plain http:// to non-loopback hosts during --probe (emits a warning)',
    )
    .option(
      '--pin [file]',
      `write/update SHA-256 tool pins for probed servers (requires --probe; default: ${DEFAULT_PIN_FILE})`,
    )
    .option(
      '--sign-key <path>',
      'optional Ed25519 private key PEM to also write a DSSE/in-toto signed envelope alongside --pin',
    )
    .option(
      '--verify-pins [file]',
      `verify live tools against a SHA-256 pin lockfile or DSSE envelope and flag drift (requires --probe; default: ${DEFAULT_PIN_FILE})`,
    )
    .option(
      '--verify-key <path>',
      'Ed25519 public key PEM to require offline DSSE signature verification on --verify-pins',
    )
    .option(
      '--spec-version <version>',
      `MCP revision used when --probe connects to servers: ${SPEC_VERSIONS.join(' | ')}`,
      '2025-11-25',
    )
    .option('--timeout <ms>', 'per-request timeout in milliseconds when probing', '8000')
    .option('--only <patterns>', 'comma-separated audit/security/runtime rule IDs to run')
    .option('--disable <patterns>', 'comma-separated rule IDs to skip')
    .option('--config <path>', 'path to .mcpvetrc.json / mcp-vet.config.json')
    .option('--no-security', 'disable SEC_* security checks')
    .option('--fail-on <level>', `exit non-zero on: ${FAILON_VALUES.join(' | ')}`, 'breaking')
    .option('--json', 'print findings as a JSON array to stdout (notices go to stderr)')
    .option('--sarif [file]', 'write a SARIF 2.1.0 report (default file: mcp-vet.sarif)')
    .option('--color', 'force colored output')
    .option('--no-color', 'disable colored output')
    .option('--quiet', 'suppress the human-readable terminal report')
    .exitOverride()
    .showHelpAfterError();

  try {
    program.parse(argv, { from: 'user' });
  } catch (err) {
    const code = (err as { code?: string }).code;
    return code === 'commander.helpDisplayed' || code === 'commander.help' ? 0 : 2;
  }

  const opts = program.opts<{
    clientConfig: string[];
    home?: string;
    cwd?: string;
    probe?: boolean;
    allowInsecureHttp?: boolean;
    pin?: string | boolean;
    signKey?: string;
    verifyPins?: string | boolean;
    verifyKey?: string;
    specVersion: string;
    timeout: string;
    only?: string;
    disable?: string;
    config?: string;
    security: boolean;
    failOn: string;
    json?: boolean;
    sarif?: string | boolean;
    color?: boolean;
    quiet?: boolean;
  }>();

  const effectiveCwd = opts.cwd ?? process.env.MCP_VET_CWD ?? process.cwd();
  let config: Config = {};
  try {
    config = loadConfig(effectiveCwd, opts.config);
  } catch (err) {
    if (err instanceof ConfigError) fail(err.message);
    throw err;
  }

  if (!SPEC_VERSIONS.includes(opts.specVersion as SpecVersion)) {
    fail(`invalid --spec-version "${opts.specVersion}". Valid: ${SPEC_VERSIONS.join(', ')}`);
  }
  const specVersion = opts.specVersion as SpecVersion;

  const timeoutMs = Number(opts.timeout);
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    fail(`invalid --timeout "${opts.timeout}" (need a positive number of milliseconds).`);
  }
  if (!FAILON_VALUES.includes(opts.failOn as FailOn)) {
    fail(`invalid --fail-on "${opts.failOn}". Valid: ${FAILON_VALUES.join(', ')}`);
  }
  const fromCli = (key: string) => program.getOptionValueSource(key) === 'cli';
  const failOn: FailOn = fromCli('failOn')
    ? (opts.failOn as FailOn)
    : config.failOn ?? (opts.failOn as FailOn);

  const security = fromCli('security')
    ? opts.security
    : config.security !== undefined
      ? config.security
      : opts.security;

  const normalizeAuditIds = (ids?: string[]): ViolationId[] | undefined => {
    const matched = ids
      ?.map((raw) => AUDIT_RELEVANT_IDS.find((id) => id.toLowerCase() === String(raw).toLowerCase()))
      .filter((id): id is ViolationId => Boolean(id) && AUDIT_RELEVANT_SET.has(id!));
    return matched && matched.length > 0 ? matched : undefined;
  };

  const cliOnly = parseAuditRuleIds(opts.only, '--only');
  const cliDisable = parseAuditRuleIds(opts.disable, '--disable');
  const enabledList = cliOnly ?? normalizeAuditIds(config.only);
  const disabledList = cliDisable ?? (cliOnly ? undefined : normalizeAuditIds(config.disable));

  const pinFile =
    opts.pin === true ? DEFAULT_PIN_FILE : typeof opts.pin === 'string' ? opts.pin : undefined;
  const verifyPinsFile =
    opts.verifyPins === true
      ? DEFAULT_PIN_FILE
      : typeof opts.verifyPins === 'string'
        ? opts.verifyPins
        : undefined;

  let signKeyPem: string | undefined;
  if (opts.signKey) {
    if (!pinFile) fail('--sign-key requires --pin');
    try {
      signKeyPem = fs.readFileSync(path.resolve(opts.signKey), 'utf8');
    } catch (err) {
      fail(`cannot read --sign-key ${opts.signKey}: ${(err as Error).message}`);
    }
  }
  let verifyKeyPem: string | undefined;
  if (opts.verifyKey) {
    if (!verifyPinsFile) fail('--verify-key requires --verify-pins');
    try {
      verifyKeyPem = fs.readFileSync(path.resolve(opts.verifyKey), 'utf8');
    } catch (err) {
      fail(`cannot read --verify-key ${opts.verifyKey}: ${(err as Error).message}`);
    }
  }

  const quiet = Boolean(opts.quiet || opts.json);
  const announceProbe = (servers: ConfiguredServer[]) => {
    const stream = opts.json ? console.error : console.log;
    if (opts.json) {
      stream(
        `note: probing ${servers.length} configured server(s): ${servers
          .map((s) => `${s.serverName} (${s.transport}: ${s.redactedTarget})`)
          .join(', ')}`,
      );
      return;
    }
    if (quiet) return;
    stream(`mcp-vet audit: launching/probing ${servers.length} configured server(s):`);
    for (const s of servers) {
      stream(`  - ${s.serverName} (${s.client}, ${s.transport}): ${s.redactedTarget}`);
    }
  };

  let result;
  try {
    result = await auditClients({
      clientConfigs: opts.clientConfig.length > 0 ? opts.clientConfig : undefined,
      homeDir: opts.home,
      cwd: opts.cwd,
      probe: Boolean(opts.probe),
      allowInsecureHttp: Boolean(opts.allowInsecureHttp),
      pinFile,
      signKeyPem,
      verifyPinsFile,
      verifyKeyPem,
      specVersion,
      timeoutMs,
      security,
      ...(enabledList ? { enabled: new Set(enabledList) } : {}),
      ...(disabledList ? { disabled: new Set(disabledList) } : {}),
      onBeforeProbe: announceProbe,
      onWarning: opts.quiet
        ? undefined
        : (msg) => {
            process.stderr.write(`mcp-vet: ${msg}\n`);
          },
    });
  } catch (err) {
    if (err instanceof ClientAuditError) fail(err.message);
    throw err;
  }

  if (!quiet) reportAuditTerminal(result, { color: opts.color });
  return emitSubcommandOutput(result, {
    failOn,
    json: opts.json,
    sarif: opts.sarif,
    quiet: opts.quiet,
    notes: result.notes,
  });
}
