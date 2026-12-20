/**
 * `mcp-vet probe` — CLI wrapper around the runtime prober.
 *
 *   mcp-vet probe [options] <url | command [args...]>
 *
 * Targets:
 *   http(s)://...      Streamable HTTP MCP endpoint
 *   anything else      a command to spawn as a stdio MCP server
 *                      (a lone .js/.mjs/.cjs file is run with the current Node)
 */
import { Command } from 'commander';
import { SPEC_VERSIONS, SpecVersion } from './types';
import { expandDollarEnvTokens, parseProbeHeaders, probeServer, ProbeError, ProbeTarget } from './probe';
import { DEFAULT_FUZZ_CASES, DEFAULT_FUZZ_SEED } from './fuzz';
import { acquireOAuthToken, discoverForLogin, OAuthLoginFlow } from './oauth-login';
import { redactSecretsInText } from './security';
import { reportProbeTerminal, emitSubcommandOutput } from './reporters';
import { FailOn } from './config';

const FAILON_VALUES: FailOn[] = ['breaking', 'any', 'none'];
const FLOW_CHOICES: OAuthLoginFlow[] = ['auto', 'browser', 'device'];

function fail(msg: string): never {
  console.error(`mcp-vet: ${msg}`);
  process.exit(2);
}

function resolveOAuthClientSecret(raw: string): string {
  if (/[\r\n\0]/.test(raw)) {
    throw new ProbeError('--oauth-client-secret cannot contain CR/LF/NUL characters');
  }
  const expandOne = (candidate: string): string => {
    const varName = candidate.trim();
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(varName)) {
      throw new ProbeError(`--oauth-client-secret has invalid env var name "${varName}"`);
    }
    const resolved = process.env[varName];
    if (!resolved) {
      throw new ProbeError(`--oauth-client-secret env var "${varName}" is unset or empty`);
    }
    if (/[\r\n\0]/.test(resolved)) {
      throw new ProbeError(`--oauth-client-secret env var "${varName}" contains control characters`);
    }
    return resolved;
  };
  if (raw.startsWith('env:')) return expandOne(raw.slice(4));
  return raw.includes('${env:') ? expandDollarEnvTokens(raw, expandOne) : raw;
}

export async function runProbeCli(argv: string[]): Promise<number> {
  const program = new Command();
  program
    .name('mcp-vet probe')
    .description(
      'Connect to a RUNNING MCP server (stdio command or Streamable HTTP URL) and vet its wire behavior: JSON Schema dialect of tool schemas (SEP-2106), deterministic tool-metadata security checks (SEC_HIDDEN_UNICODE, SEC_TOOL_POISONING, SEC_SENSITIVE_PATH_EXFIL unless --no-security), and, with --spec-version 2026-07-28, stateless-protocol readiness, the required server/discover RPC (SEP-2575), and the -32002 -> -32602 resource error-code change. Add --spec 2026-07-28 to ALSO run the twenty-one-check compliance suite (including multi-AS RFC 9728, PKCE S256, CIMD, HTTP 401/403 OAuth auditing, and optional --oauth-login token acquisition).',
    )
    .argument('<target...>', 'server URL (http/https) or a command + args to spawn (stdio)')
    .option(
      '-H, --header <header>',
      'HTTP header for Streamable HTTP targets ("Name: value"; supports env:VAR and Bearer env:VAR; repeatable)',
      (v: string, acc: string[]) => {
        acc.push(v);
        return acc;
      },
      [] as string[],
    )
    .option(
      '--allow-insecure-http',
      'allow sending auth headers over plain http:// to non-loopback hosts (emits a warning)',
    )
    .option(
      '--oauth-login',
      'acquire an OAuth 2.1 access token interactively via CIMD/PKCE browser callback or RFC 8628 device grant before probing',
    )
    .option(
      '--oauth-client-id <id>',
      'OAuth client_id (CIMD HTTPS URL or registered client_id) for --oauth-login',
    )
    .option(
      '--oauth-client-secret <secret>',
      'optional OAuth client_secret for --oauth-login (supports env:VAR and ${env:VAR})',
    )
    .option(
      '--oauth-flow <flow>',
      `interactive OAuth flow for --oauth-login: ${FLOW_CHOICES.join(' | ')}`,
      'auto',
    )
    .option(
      '--oauth-scope <scopes>',
      'space- or comma-separated scopes to request during --oauth-login',
    )
    .option(
      '--oauth-redirect-port <port>',
      'loopback port for --oauth-login browser callback (0 = ephemeral)',
      '0',
    )
    .option(
      '--oauth-timeout <ms>',
      'interactive --oauth-login timeout in milliseconds',
      '120000',
    )
    .option(
      '--spec-version <version>',
      `MCP revision to vet against: ${SPEC_VERSIONS.join(' | ')}`,
      '2025-11-25',
    )
    .option(
      '--spec <version>',
      `shorthand for --spec-version that ALSO runs the extra twenty-one-check compliance suite (stateless-no-session, stateless-no-init, required-headers, OAuth 2.1 / RFC 9728 / PKCE / CIMD / 403 insufficient_scope checks, deprecated-sampling/roots/logging): ${SPEC_VERSIONS.join(' | ')}`,
    )
    .option('--timeout <ms>', 'per-request timeout in milliseconds', '8000')
    .option(
      '--fuzz',
      'run deterministic negative-space protocol & readOnlyHint JSON Schema 2020-12 wire fuzzer with ddmin shrinking',
    )
    .option(
      '--seed <n>',
      `deterministic PRNG seed for --fuzz (default: ${DEFAULT_FUZZ_SEED})`,
      String(DEFAULT_FUZZ_SEED),
    )
    .option(
      '--fuzz-cases <n>',
      `maximum wire fuzz cases to execute with --fuzz (default: ${DEFAULT_FUZZ_CASES})`,
      String(DEFAULT_FUZZ_CASES),
    )
    .option('--no-security', 'disable tool metadata security checks (SEC_HIDDEN_UNICODE, SEC_TOOL_POISONING, SEC_SENSITIVE_PATH_EXFIL)')
    .option('--no-apps', 'disable MCP Apps (@modelcontextprotocol/ext-apps) validation checks')
    .option('--fail-on <level>', `exit non-zero on: ${FAILON_VALUES.join(' | ')}`, 'breaking')
    .option('--json', 'print findings as a JSON array to stdout (notices go to stderr)')
    .option('--sarif [file]', 'write a SARIF 2.1.0 report (default file: mcp-vet.sarif)')
    .option('--color', 'force colored output')
    .option('--no-color', 'disable colored output')
    .option('--quiet', 'suppress the human-readable terminal report')
    .passThroughOptions() // everything after the first positional belongs to the server command
    .exitOverride()
    .showHelpAfterError();

  try {
    program.parse(argv, { from: 'user' });
  } catch (err) {
    // commander already printed the error/help text
    const code = (err as { code?: string }).code;
    return code === 'commander.helpDisplayed' || code === 'commander.help' ? 0 : 2;
  }

  const opts = program.opts<{
    header: string[];
    allowInsecureHttp?: boolean;
    oauthLogin?: boolean;
    oauthClientId?: string;
    oauthClientSecret?: string;
    oauthFlow: string;
    oauthScope?: string;
    oauthRedirectPort: string;
    oauthTimeout: string;
    specVersion: string;
    spec?: string;
    timeout: string;
    fuzz?: boolean;
    seed: string;
    fuzzCases: string;
    security: boolean;
    apps: boolean;
    failOn: string;
    json?: boolean;
    sarif?: string | boolean;
    color?: boolean;
    quiet?: boolean;
  }>();

  // `--spec` is a shorthand for `--spec-version` that ALSO enables the extra
  // compliance suite. When present it wins over --spec-version.
  const specChecks = opts.spec !== undefined;
  const rawSpec = opts.spec ?? opts.specVersion;
  if (!SPEC_VERSIONS.includes(rawSpec as SpecVersion)) {
    const flag = opts.spec !== undefined ? '--spec' : '--spec-version';
    fail(`invalid ${flag} "${rawSpec}". Valid: ${SPEC_VERSIONS.join(', ')}`);
  }
  const specVersion = rawSpec as SpecVersion;

  const timeoutMs = Number(opts.timeout);
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    fail(`invalid --timeout "${opts.timeout}" (need a positive number of milliseconds).`);
  }
  const fuzzSeed = Number(opts.seed);
  if (!Number.isInteger(fuzzSeed) || fuzzSeed < 0 || fuzzSeed > 0xffffffff) {
    fail(`invalid --seed "${opts.seed}" (need an integer between 0 and 4294967295).`);
  }
  const fuzzCases = Number(opts.fuzzCases);
  if (!Number.isInteger(fuzzCases) || fuzzCases <= 0 || fuzzCases > 500) {
    fail(`invalid --fuzz-cases "${opts.fuzzCases}" (need an integer between 1 and 500).`);
  }
  if (!FAILON_VALUES.includes(opts.failOn as FailOn)) {
    fail(`invalid --fail-on "${opts.failOn}". Valid: ${FAILON_VALUES.join(', ')}`);
  }
  const failOn = opts.failOn as FailOn;

  if (!FLOW_CHOICES.includes(opts.oauthFlow as OAuthLoginFlow)) {
    fail('invalid --oauth-flow value (expected auto, browser, or device).');
  }
  const oauthFlow = opts.oauthFlow as OAuthLoginFlow;

  const oauthRedirectPort = Number(opts.oauthRedirectPort);
  if (!Number.isInteger(oauthRedirectPort) || oauthRedirectPort < 0 || oauthRedirectPort > 65535) {
    fail('invalid --oauth-redirect-port (need an integer between 0 and 65535).');
  }

  const oauthTimeoutMs = Number(opts.oauthTimeout);
  if (!Number.isFinite(oauthTimeoutMs) || oauthTimeoutMs <= 0) {
    fail('invalid --oauth-timeout (need a positive number of milliseconds).');
  }

  let parsedHeaders: ReturnType<typeof parseProbeHeaders> | undefined;
  if (opts.header.length > 0) {
    try {
      parsedHeaders = parseProbeHeaders(opts.header);
    } catch (err) {
      if (err instanceof ProbeError) fail(err.message);
      throw err;
    }
  }

  const rawTarget = program.args;
  let target: ProbeTarget;
  if (/^https?:\/\//i.test(rawTarget[0])) {
    if (rawTarget.length > 1) {
      fail(`unexpected extra arguments after URL target: ${rawTarget.slice(1).join(' ')}`);
    }
    try {
      new URL(rawTarget[0]);
    } catch {
      fail(`invalid URL target "${rawTarget[0]}".`);
    }
    target = {
      kind: 'http',
      url: rawTarget[0],
      ...(parsedHeaders ? { headers: parsedHeaders.headers } : {}),
    };
  } else {
    if (opts.header.length > 0) {
      fail('--header (-H) is only supported on HTTP/HTTPS URL targets, not stdio commands.');
    }
    if (opts.oauthLogin) {
      fail('--oauth-login is only supported on HTTP/HTTPS URL targets, not stdio commands.');
    }
    let [command, ...args] = rawTarget;
    // Convenience: `mcp-vet probe ./server.mjs` runs the file with this Node.
    if (/\.(mjs|cjs|js)$/i.test(command)) {
      args = [command, ...args];
      command = process.execPath;
    }
    target = { kind: 'stdio', command, args };
  }

  const extraSecrets: string[] = [...(parsedHeaders?.secrets ?? [])];
  const loginNotes: string[] = [];

  if (opts.oauthLogin) {
    const clientId = opts.oauthClientId?.trim() ?? '';
    if (!clientId) {
      fail(
        '--oauth-login requires --oauth-client-id <id> (pass a CIMD HTTPS URL or registered OAuth client_id).',
      );
    }
    if (
      target.kind === 'http' &&
      target.headers &&
      Object.keys(target.headers).some((k) => k.toLowerCase() === 'authorization')
    ) {
      fail('--oauth-login cannot be combined with an explicit Authorization header (-H "Authorization: ...").');
    }

    let clientSecret: string | undefined;
    if (opts.oauthClientSecret !== undefined) {
      try {
        clientSecret = resolveOAuthClientSecret(opts.oauthClientSecret);
      } catch (err) {
        if (err instanceof ProbeError) fail(redactSecretsInText(err.message, extraSecrets));
        throw err;
      }
      if (clientSecret.length >= 4) extraSecrets.push(clientSecret);
    }

    const oauthScopes = opts.oauthScope
      ? opts.oauthScope
          .split(/[\s,]+/)
          .map((s) => s.trim())
          .filter(Boolean)
      : undefined;

    if (target.kind === 'http') {
      try {
        const discovered = await discoverForLogin(target.url, {
          timeoutMs,
          allowInsecureHttp: Boolean(opts.allowInsecureHttp),
        });
        const loginRes = await acquireOAuthToken({
          mcpUrl: target.url,
          clientId,
          ...(clientSecret ? { clientSecret } : {}),
          flow: oauthFlow,
          ...(oauthScopes && oauthScopes.length > 0
            ? { scopes: oauthScopes }
            : discovered.challengedScopes.length > 0
              ? { scopes: discovered.challengedScopes }
              : {}),
          resource: discovered.resource,
          asMetadata: discovered.asMetadata,
          issuer: discovered.issuer,
          timeoutMs: oauthTimeoutMs,
          redirectPort: oauthRedirectPort,
          allowInsecureHttp: Boolean(opts.allowInsecureHttp),
          onStatus: (msg) => {
            if (!opts.quiet) {
              process.stderr.write(`${redactSecretsInText(msg, extraSecrets)}\n`);
            }
          },
        });
        const authHeader = `${loginRes.tokenType || 'Bearer'} ${loginRes.accessToken}`;
        extraSecrets.push(authHeader, ...loginRes.secrets);
        target = {
          ...target,
          headers: {
            ...(target.headers ?? {}),
            Authorization: authHeader,
          },
        };
        for (const note of [...discovered.notes, ...loginRes.notes]) {
          loginNotes.push(redactSecretsInText(note, extraSecrets));
        }
      } catch (err) {
        if (err instanceof ProbeError) {
          fail(redactSecretsInText(err.message, extraSecrets));
        }
        throw err;
      }
    }
  }

  let result;
  try {
    result = await probeServer(target, {
      specVersion,
      timeoutMs,
      specChecks,
      security: opts.security,
      apps: opts.apps,
      fuzz: Boolean(opts.fuzz),
      seed: fuzzSeed,
      fuzzCases,
      allowInsecureHttp: Boolean(opts.allowInsecureHttp),
      extraSecrets,
      onWarning: (msg) => console.error(`mcp-vet: ${redactSecretsInText(msg, extraSecrets)}`),
    });
  } catch (err) {
    if (err instanceof ProbeError) fail(redactSecretsInText(err.message, extraSecrets));
    throw err;
  }

  if (loginNotes.length > 0) {
    result.notes.unshift(...loginNotes.map((n) => redactSecretsInText(n, extraSecrets)));
  }

  const quiet = Boolean(opts.quiet || opts.json);
  if (!quiet) reportProbeTerminal(result, { color: opts.color });
  return emitSubcommandOutput(result, {
    failOn,
    json: opts.json,
    sarif: opts.sarif,
    quiet: opts.quiet,
  });
}
