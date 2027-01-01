/**
 * `mcp-vet pin`: CLI for DSSE v1.0 / in-toto v1 Ed25519 signed tool-contract
 * pinning using Node 22 built-in `node:crypto` (zero external crypto deps).
 *
 *   mcp-vet pin keygen [options]
 *   mcp-vet pin sign [pinfile] --key <private.pem> [--out <file.dsse.json>]
 *   mcp-vet pin verify [envelope] --public-key <public.pem> [--compare <pinfile>] [--probe ...]
 */
import * as fs from 'node:fs';
import * as path from 'node:path';
import { Command } from 'commander';
import {
  DEFAULT_PIN_FILE,
  DEFAULT_SIGNED_PIN_FILE,
  PinFileError,
  diffPinLockfiles,
  generateEd25519KeyPair,
  loadPinFile,
  signPinFile,
  verifySignedPinFile,
} from './pinning';
import { auditClients, ClientAuditError } from './client-audit';
import { SPEC_VERSIONS, SpecVersion } from './types';

function fail(msg: string): never {
  console.error(`mcp-vet: ${msg}`);
  process.exit(2);
}

function formatCounts(toolCount: number, promptCount: number, resourceCount: number): string {
  const parts = [`${toolCount} tool(s)`];
  if (promptCount > 0) parts.push(`${promptCount} prompt(s)`);
  if (resourceCount > 0) parts.push(`${resourceCount} resource(s)`);
  return parts.join(', ');
}

function readPemFile(filePath: string, label: string): string {
  const abs = path.resolve(filePath);
  try {
    return fs.readFileSync(abs, 'utf8');
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === 'ENOENT') {
      fail(`${label} file not found: ${filePath}`);
    }
    fail(`cannot read ${label} file ${filePath}: ${(err as Error).message}`);
  }
}

export async function runPinCli(argv: string[]): Promise<number> {
  const program = new Command();
  let exitCode = 0;

  program
    .name('mcp-vet pin')
    .description(
      'Manage DSSE / in-toto Ed25519 signed MCP tool-contract pin envelopes (offline verification via Node 22 node:crypto).',
    )
    .exitOverride()
    .showHelpAfterError();

  program
    .command('keygen')
    .description('Generate an Ed25519 keypair (PKCS8 private PEM + SPKI public PEM) for signing pin envelopes')
    .option('--private-key <path>', 'output path for Ed25519 private key PEM', 'mcp-vet-pin.key.pem')
    .option('--public-key <path>', 'output path for Ed25519 public key PEM', 'mcp-vet-pin.pub.pem')
    .option('--force', 'overwrite existing key files')
    .option('--json', 'print result as JSON')
    .action((opts: { privateKey: string; publicKey: string; force?: boolean; json?: boolean }) => {
      const privAbs = path.resolve(opts.privateKey);
      const pubAbs = path.resolve(opts.publicKey);
      if (!opts.force) {
        if (fs.existsSync(privAbs)) {
          fail(`private key already exists: ${opts.privateKey} (pass --force to overwrite)`);
        }
        if (fs.existsSync(pubAbs)) {
          fail(`public key already exists: ${opts.publicKey} (pass --force to overwrite)`);
        }
      }
      const pair = generateEd25519KeyPair();
      fs.mkdirSync(path.dirname(privAbs), { recursive: true });
      fs.mkdirSync(path.dirname(pubAbs), { recursive: true });
      fs.writeFileSync(privAbs, pair.privateKeyPem, { encoding: 'utf8', mode: 0o600 });
      fs.writeFileSync(pubAbs, pair.publicKeyPem, { encoding: 'utf8', mode: 0o644 });
      if (opts.json) {
        process.stdout.write(
          JSON.stringify({ privateKey: privAbs, publicKey: pubAbs, keyId: pair.keyId }, null, 2) + '\n',
        );
      } else {
        console.log(`mcp-vet pin keygen: generated Ed25519 keypair`);
        console.log(`  private key: ${privAbs}`);
        console.log(`  public key:  ${pubAbs}`);
        console.log(`  keyId:       ${pair.keyId}`);
      }
      exitCode = 0;
    });

  program
    .command('sign [pinfile]')
    .description(
      `Sign a SHA-256 tool-pin lockfile (default: ${DEFAULT_PIN_FILE}) into a DSSE/in-toto Ed25519 envelope`,
    )
    .requiredOption('-k, --key <path>', 'path to Ed25519 private key PEM')
    .option('-o, --out <path>', 'output DSSE envelope file path (default: <pinfile>.dsse.json)')
    .option('--json', 'print result as JSON')
    .action((pinfileArg: string | undefined, opts: { key: string; out?: string; json?: boolean }) => {
      const pinfile = pinfileArg ?? DEFAULT_PIN_FILE;
      const privateKeyPem = readPemFile(opts.key, 'private key');
      try {
        const res = signPinFile(pinfile, privateKeyPem, opts.out);
        if (opts.json) {
          process.stdout.write(
            JSON.stringify(
              {
                signed: true,
                path: res.path,
                keyId: res.keyId,
                serverCount: res.serverCount,
                toolCount: res.toolCount,
                promptCount: res.promptCount,
                resourceCount: res.resourceCount,
              },
              null,
              2,
            ) + '\n',
          );
        } else {
          console.log(
            `mcp-vet pin sign: wrote DSSE/in-toto Ed25519 envelope to ${res.path} (${res.serverCount} server(s), ${formatCounts(res.toolCount, res.promptCount, res.resourceCount)})`,
          );
          console.log(`  keyId: ${res.keyId}`);
        }
        exitCode = 0;
      } catch (err) {
        if (err instanceof PinFileError) fail(err.message);
        throw err;
      }
    });

  program
    .command('verify [envelope]')
    .description(
      `Verify a DSSE/in-toto Ed25519 pin envelope offline (default: ${DEFAULT_SIGNED_PIN_FILE}), with optional schema-drift comparison or live --probe`,
    )
    .requiredOption('-p, --public-key <path>', 'path to Ed25519 public key PEM')
    .option('--compare <pinfile>', 'compare verified contract against another SHA-256 pin lockfile for tool schema drift')
    .option('--probe', 'also probe configured MCP servers and verify live tool definitions against the signed envelope')
    .option(
      '--client-config <path>',
      'explicit MCP client config JSON file to use with --probe (repeatable)',
      (v: string, acc: string[]) => {
        acc.push(v);
        return acc;
      },
      [] as string[],
    )
    .option('--spec-version <version>', `MCP revision used with --probe: ${SPEC_VERSIONS.join(' | ')}`, '2025-11-25')
    .option('--timeout <ms>', 'per-request timeout in milliseconds when --probe is set', '8000')
    .option('--json', 'print verification result as JSON')
    .action(
      async (
        envelopeArg: string | undefined,
        opts: {
          publicKey: string;
          compare?: string;
          probe?: boolean;
          clientConfig: string[];
          specVersion: string;
          timeout: string;
          json?: boolean;
        },
      ) => {
        const envelopeFile = envelopeArg ?? DEFAULT_SIGNED_PIN_FILE;
        const publicKeyPem = readPemFile(opts.publicKey, 'public key');

        if (!SPEC_VERSIONS.includes(opts.specVersion as SpecVersion)) {
          fail(`invalid --spec-version "${opts.specVersion}". Valid: ${SPEC_VERSIONS.join(', ')}`);
        }
        const timeoutMs = Number(opts.timeout);
        if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
          fail(`invalid --timeout "${opts.timeout}" (need a positive number of milliseconds).`);
        }

        let res;
        try {
          res = verifySignedPinFile(envelopeFile, publicKeyPem);
        } catch (err) {
          if (err instanceof PinFileError) fail(err.message);
          throw err;
        }

        if (!res.ok) {
          if (opts.json) {
            process.stdout.write(JSON.stringify(res, null, 2) + '\n');
          } else {
            console.error(`mcp-vet pin verify: FAILED [${res.code}] - ${res.message}`);
          }
          exitCode = 1;
          return;
        }

        const serverCount = Object.keys(res.lockfile.servers).length;
        let toolCount = 0;
        let promptCount = 0;
        let resourceCount = 0;
        for (const s of Object.values(res.lockfile.servers)) {
          toolCount += Object.keys(s.tools ?? {}).length;
          promptCount += s.prompts && typeof s.prompts === 'object' ? Object.keys(s.prompts).length : 0;
          resourceCount += s.resources && typeof s.resources === 'object' ? Object.keys(s.resources).length : 0;
        }

        // Optional offline lockfile diff
        let compareDiffs: ReturnType<typeof diffPinLockfiles> = [];
        if (opts.compare) {
          let actual;
          try {
            actual = loadPinFile(opts.compare);
          } catch (err) {
            if (err instanceof PinFileError) fail(err.message);
            throw err;
          }
          compareDiffs = diffPinLockfiles(res.lockfile, actual);
        }

        // Optional live server verification
        let liveFindings: { patternId: string; file: string; before: string; explanation: string }[] = [];
        if (opts.probe) {
          try {
            const auditRes = await auditClients({
              clientConfigs: opts.clientConfig.length > 0 ? opts.clientConfig : undefined,
              probe: true,
              verifyPinsFile: envelopeFile,
              verifyKeyPem: publicKeyPem,
              specVersion: opts.specVersion as SpecVersion,
              timeoutMs,
              enabled: new Set(['SEC_TOOL_PIN_MISMATCH']),
            });
            liveFindings = auditRes.findings
              .filter((f) => f.patternId === 'SEC_TOOL_PIN_MISMATCH')
              .map((f) => ({
                patternId: f.patternId,
                file: f.file,
                before: f.before,
                explanation: f.explanation,
              }));
          } catch (err) {
            if (err instanceof ClientAuditError) fail(err.message);
            throw err;
          }
        }

        const hasDrift = compareDiffs.length > 0 || liveFindings.length > 0;

        if (opts.json) {
          process.stdout.write(
            JSON.stringify(
              {
                ok: !hasDrift,
                signatureValid: true,
                keyId: res.keyId,
                predicateType: res.statement.predicateType,
                serverCount,
                toolCount,
                promptCount,
                resourceCount,
                ...(opts.compare ? { compareDrift: compareDiffs } : {}),
                ...(opts.probe ? { liveDrift: liveFindings } : {}),
              },
              null,
              2,
            ) + '\n',
          );
        } else if (!hasDrift) {
          console.log(
            `mcp-vet pin verify: OK - valid DSSE/in-toto Ed25519 signature (${serverCount} server(s), ${formatCounts(toolCount, promptCount, resourceCount)})`,
          );
          console.log(`  keyId: ${res.keyId}`);
          if (opts.compare) console.log(`  compare: 0 drifted tool(s) against ${opts.compare}`);
          if (opts.probe) console.log(`  live probe: 0 drifted tool(s)`);
        } else {
          console.error(
            `mcp-vet pin verify: FAILED [SCHEMA_DRIFT] - signature valid (${res.keyId}), but pinned contracts drifted:`,
          );
          for (const d of compareDiffs) {
            console.error(`  - [${d.kind}] ${d.serverKey}: ${d.detail}`);
          }
          for (const f of liveFindings) {
            console.error(`  - [${f.patternId}] ${f.file}: ${f.before}`);
          }
        }

        exitCode = hasDrift ? 1 : 0;
      },
    );

  try {
    await program.parseAsync(argv, { from: 'user' });
  } catch (err) {
    const code = (err as { code?: string }).code;
    return code === 'commander.helpDisplayed' || code === 'commander.help' ? 0 : 2;
  }

  return exitCode;
}
