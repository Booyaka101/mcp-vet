import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = join(here, '..');
const cli = join(repoRoot, 'dist', 'cli.js');
const appFixtures = join(repoRoot, 'test', 'apps-fixtures');
const probeFixtures = join(repoRoot, 'test', 'probe-fixtures');

const {
  isValidUiResourceUri,
  isValidMcpAppMimeType,
  classifyCspOrigin,
  validateCspConfig,
  validateAppDomain,
  validateToolResourceMetaPlacement,
  validateDisplayModes,
  validateAppPermissions,
  validateToolVisibility,
  validateToolEntrypoints,
  inspectAppHtml,
  inspectProbeApps,
} = require('../dist/apps.js');
const { APP_RULES, RUNTIME_RULES } = require('../dist/rules.js');
const { ALL_APP_RULE_IDS } = require('../dist/types.js');
const { renderSarif, renderMarkdown } = require('../dist/reporters.js');

function runScan(args, env = {}) {
  const res = spawnSync(process.execPath, [cli, ...args, '--no-files', '--no-color'], {
    encoding: 'utf8',
    env: { ...process.env, ...env },
  });
  let findings = [];
  if (args.includes('--json')) {
    try {
      findings = JSON.parse(res.stdout);
    } catch {
      /* leave [] */
    }
  }
  return { status: res.status, stdout: res.stdout, stderr: res.stderr, findings };
}

function runProbe(args) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [cli, 'probe', '--no-color', ...args], {
      encoding: 'utf8',
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => (stdout += d));
    child.stderr.on('data', (d) => (stderr += d));
    child.on('close', (status) => resolve({ status, stdout, stderr }));
  });
}

async function runProbeJson(args) {
  const res = await runProbe(['--json', ...args]);
  let findings = [];
  try {
    findings = JSON.parse(res.stdout);
  } catch {
    /* leave [] */
  }
  return { ...res, findings };
}

function startHttpFixture(mode) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [join(probeFixtures, 'server-http.mjs'), mode]);
    let out = '';
    const timer = setTimeout(() => {
      child.kill();
      reject(new Error('HTTP fixture did not print PORT within 10 s'));
    }, 10_000);
    child.stdout.on('data', (d) => {
      out += d;
      const m = /PORT=(\d+)/.exec(out);
      if (m) {
        clearTimeout(timer);
        resolve({ url: `http://127.0.0.1:${m[1]}`, kill: () => child.kill() });
      }
    });
    child.on('exit', () => clearTimeout(timer));
  });
}

// ---------------------------------------------------------------------------
// Unit tests: shared validator helpers & rule metadata
// ---------------------------------------------------------------------------

test('ext-apps shared validators accept valid values and reject malformed inputs', () => {
  assert.equal(isValidUiResourceUri('ui://weather/widget.html'), true);
  assert.equal(isValidUiResourceUri('ui://widget'), true);
  assert.equal(isValidUiResourceUri('https://example.com/widget.html'), false);
  assert.equal(isValidUiResourceUri('/relative/widget.html'), false);
  assert.equal(isValidUiResourceUri('ui://'), false);
  assert.equal(isValidUiResourceUri(''), false);

  assert.equal(isValidMcpAppMimeType('text/html;profile=mcp-app'), true);
  assert.equal(isValidMcpAppMimeType('text/html; charset=utf-8; profile=mcp-app'), true);
  assert.equal(isValidMcpAppMimeType('text/html'), false);
  assert.equal(isValidMcpAppMimeType('text/plain'), false);

  assert.equal(classifyCspOrigin('https://api.example.com'), null);
  assert.equal(classifyCspOrigin('https://*.example.com'), null);
  assert.equal(classifyCspOrigin('http://localhost:3000'), null);
  assert.equal(classifyCspOrigin('http://127.0.0.1:8080'), null);
  assert.equal(classifyCspOrigin('http://[::1]:5173'), null);
  assert.equal(classifyCspOrigin('*')?.tier, 'error');
  assert.equal(classifyCspOrigin('https://*')?.tier, 'error');
  assert.equal(classifyCspOrigin('http://api.example.com')?.tier, 'warn');

  const cspIssues = validateCspConfig({
    connectDomains: ['*', 'http://localhost:3000'],
    resourceDomains: ['https://*'],
    frameDomains: ['http://remote.example.com'],
    baseUriDomains: ['https://cdn.example.com'],
  });
  assert.equal(cspIssues.length, 3);

  assert.equal(validateAppDomain('widget.example.com'), null);
  assert.equal(validateAppDomain('a1b2c3d4e5f60718293a4b5c6d7e8f90.claudemcpcontent.com'), null);
  assert.ok(validateAppDomain('https://widget.example.com'));
  assert.ok(validateAppDomain('widget.example.com/'));
  assert.ok(validateAppDomain('widget.example.com/ui'));
  assert.ok(validateAppDomain('short.claudemcpcontent.com'));
  assert.ok(validateAppDomain('*.example.com'));
});

test('inspectAppHtml flags frame-ancestors and non-hash nav escapes while ignoring comments and hash routes', () => {
  const html = [
    '<!doctype html>',
    '<html>',
    '<head>',
    '  <!-- <meta http-equiv="Content-Security-Policy" content="frame-ancestors \'none\'"> -->',
    '  <meta http-equiv="Content-Security-Policy" content="default-src \'self\'; frame-ancestors \'none\'">',
    '</head>',
    '<body>',
    '  <script>',
    '    // window.location = "https://ignored.example";',
    '    const url = "https://example.com/ok";',
    '    location.href = url;',
    '    history.pushState({}, "", "#safe-tab");',
    '    history.replaceState({}, "", "/unsafe-path");',
    '  </script>',
    '</body>',
    '</html>',
  ].join('\n');
  const findings = inspectAppHtml(html, { file: 'view.html', mode: 'scan' });
  const ids = findings.map((f) => f.patternId);
  assert.deepEqual(ids, [
    'MCP_APP_FRAME_ANCESTORS',
    'MCP_APP_FRAME_NAV_ESCAPE',
    'MCP_APP_FRAME_NAV_ESCAPE',
  ]);
  assert.equal(findings[0].line, 5);
  assert.equal(findings[0].severity, 'BREAKING');
  assert.equal(findings[1].line, 11);
  assert.equal(findings[1].severity, 'DEPRECATED');
  assert.equal(findings[2].line, 13);

  const nonStdEndAndComments = `${'<!-- '.repeat(2000)}<script>window.location = "https://bad.example";</script\t\n bar>`;
  const edgeFindings = inspectAppHtml(nonStdEndAndComments, { file: 'edge.html', mode: 'scan' });
  assert.equal(edgeFindings.length, 0);
  const stdAndAttrEnd = `${'<!-- c -->'.repeat(1000)}<script>window.location = "https://bad.example";</script\t\n bar>`;
  const hit = inspectAppHtml(stdAndAttrEnd, { file: 'edge2.html', mode: 'scan' });
  assert.equal(hit.length, 1);
  assert.equal(hit[0].patternId, 'MCP_APP_FRAME_NAV_ESCAPE');
});

test('APP_RULES and app RuntimeRuleIds carry valid metadata and no /draft/ docUrls', () => {
  assert.equal(ALL_APP_RULE_IDS.length, 13);
  for (const id of ALL_APP_RULE_IDS) {
    const r = APP_RULES[id];
    assert.ok(r && r.docUrl && !r.docUrl.includes('/draft/'), id);
  }
  for (const id of [
    'app-invalid-resource-uri',
    'app-missing-mime-profile',
    'app-missing-ui-extension',
    'app-unsafe-csp',
    'app-invalid-domain',
    'app-frame-ancestors',
    'app-frame-nav-escape',
    'app-tool-resource-meta',
    'app-invalid-display-mode',
    'app-deprecated-cap-display-modes',
    'app-invalid-permissions',
    'app-invalid-visibility',
    'app-deprecated-flat-uri',
    'app-invalid-entrypoint',
  ]) {
    const r = RUNTIME_RULES[id];
    assert.ok(r && r.docUrl && !r.docUrl.includes('/draft/'), id);
  }
});

test('ext-apps v2.2.0 shared validators cover placement, display modes, permissions, visibility, and entrypoints', () => {
  assert.deepEqual(validateToolResourceMetaPlacement({ resourceUri: 'ui://a/v.html', visibility: ['model'] }), []);
  assert.deepEqual(
    validateToolResourceMetaPlacement({
      resourceUri: 'ui://a/v.html',
      csp: {},
      permissions: {},
      domain: 'a.example.com',
      prefers_border: true,
      availableDisplayModes: ['inline'],
      preferred_display_mode: 'inline',
    }),
    ['csp', 'permissions', 'domain', 'prefersBorder', 'availableDisplayModes', 'preferredDisplayMode'],
  );

  assert.deepEqual(
    validateDisplayModes({ availableDisplayModes: ['inline', 'fullscreen', 'pip'], preferredDisplayMode: 'fullscreen' }),
    [],
  );
  assert.ok(validateDisplayModes({ availableDisplayModes: [] }).length > 0);
  assert.ok(validateDisplayModes({ availableDisplayModes: 'inline' }).length > 0);
  assert.ok(validateDisplayModes({ availableDisplayModes: ['modal'] }).length > 0);
  assert.ok(
    validateDisplayModes({ availableDisplayModes: ['inline'], preferredDisplayMode: 'fullscreen' }).some((m) =>
      m.includes('not listed in sibling availableDisplayModes'),
    ),
  );
  assert.ok(validateDisplayModes({ preferredDisplayMode: 'popup' }).length > 0);

  assert.deepEqual(
    validateAppPermissions({ camera: {}, microphone: {}, geolocation: {}, clipboardWrite: {} }),
    [],
  );
  assert.ok(validateAppPermissions({ camera: true }).some((m) => m.includes('plain object')));
  assert.ok(validateAppPermissions({ 'clipboard-write': {} }).some((m) => m.includes('clipboardWrite')));
  assert.ok(validateAppPermissions(['camera']).some((m) => m.includes('array')));
  assert.ok(validateAppPermissions({ notifications: {} }).some((m) => m.includes('unknown permission key')));

  assert.deepEqual(validateToolVisibility(['model']), []);
  assert.deepEqual(validateToolVisibility(['model', 'app']), []);
  assert.ok(validateToolVisibility([]).length > 0);
  assert.ok(validateToolVisibility('model').length > 0);
  assert.ok(validateToolVisibility(['agent']).some((m) => m.includes('unknown visibility scope')));

  assert.deepEqual(
    validateToolEntrypoints(
      [{ type: 'global' }, { type: 'thread', title: 'Chat view' }, { type: 'com.example/custom-panel' }],
      { hasValidResourceUri: true },
    ),
    [],
  );
  assert.ok(validateToolEntrypoints([], { hasValidResourceUri: true }).length > 0);
  assert.ok(validateToolEntrypoints('global', { hasValidResourceUri: true }).length > 0);
  assert.ok(validateToolEntrypoints(['global'], { hasValidResourceUri: true }).length > 0);
  assert.ok(validateToolEntrypoints([{}], { hasValidResourceUri: true }).length > 0);
  assert.ok(
    validateToolEntrypoints([{ type: 'sidebar' }], { hasValidResourceUri: true }).some((m) =>
      m.includes('reverse-domain'),
    ),
  );
  assert.ok(
    validateToolEntrypoints([{ type: 'global' }], { hasValidResourceUri: false }).some((m) =>
      m.includes('without a valid ui:// resourceUri'),
    ),
  );

  const html = [
    '<html><body><script>',
    '// appCapabilities.availableDisplayModes',
    'const x = appCapabilities.availableDisplayModes;',
    'const y = new App({ name: "a", version: "1" }, { availableDisplayModes: ["inline"] });',
    'const z = { appCapabilities: { availableDisplayModes: ["pip"] } };',
    'const shorthand = new App({ name: "b", version: "1" }, { availableDisplayModes });',
    'const benignStr = new App({ name: "c", version: "1" }, { title: "availableDisplayModes: inline" });',
    'const benignNested = new App({ name: "d", version: "1" }, { nested: { availableDisplayModes: ["inline"] } });',
    '</script></body></html>',
  ].join('\n');
  const capFindings = inspectAppHtml(html, { file: 'cap.html', mode: 'scan' }).filter(
    (f) => f.patternId === 'MCP_APP_DEPRECATED_CAP_DISPLAY_MODES',
  );
  assert.equal(capFindings.length, 4, JSON.stringify(capFindings, null, 2));
});

// ---------------------------------------------------------------------------
// Static scan fixtures: clean, dirty, non-MCP negatives, flags, suppressions
// ---------------------------------------------------------------------------

test('clean MCP App server + HTML + TSX view produces zero findings', () => {
  const res = runScan([join(appFixtures, 'clean-server'), '--json']);
  assert.equal(res.status, 0, JSON.stringify(res.findings, null, 2));
  assert.deepEqual(res.findings, []);
});

test('dirty MCP App fixtures trigger all 13 MCP_APP_* rules across TS, TSX, Python, and HTML', () => {
  const res = runScan([join(appFixtures, 'dirty-server'), '--json']);
  assert.equal(res.status, 1, 'BREAKING MCP App findings fail default gate');
  const detected = new Set(res.findings.map((f) => f.patternId));
  for (const id of ALL_APP_RULE_IDS) {
    assert.ok(detected.has(id), `expected ${id} in ${[...detected].join(', ')}`);
  }

  // Verify TS itself catches flat ui/resourceUri, quoted 'clipboard-write', and sibling flat URI
  const tsDirtyFindings = res.findings.filter((f) => f.file === 'broken-server.ts');
  assert.ok(
    tsDirtyFindings.some((f) => f.patternId === 'MCP_APP_DEPRECATED_FLAT_URI'),
    'TS broken-server.ts should emit MCP_APP_DEPRECATED_FLAT_URI for quoted ui/resourceUri',
  );
  assert.ok(
    tsDirtyFindings.some(
      (f) => f.patternId === 'MCP_APP_INVALID_PERMISSIONS' && f.explanation.includes('camelCase "clipboardWrite"'),
    ),
    'TS broken-server.ts should emit camelCase clipboardWrite guidance for quoted clipboard-write',
  );
  assert.ok(
    tsDirtyFindings.some(
      (f) => f.patternId === 'MCP_APP_INVALID_ENTRYPOINT' && f.explanation.includes('"sidebar"'),
    ),
    'TS broken-server.ts line 67 should recognize sibling flat ui/resourceUri and flag invalid type "sidebar"',
  );

  // Verify Python AST catches the v2.2.0 metadata rules as well
  const pyIds = new Set(res.findings.filter((f) => f.file === 'broken_server.py').map((f) => f.patternId));
  for (const id of [
    'MCP_APP_TOOL_RESOURCE_META',
    'MCP_APP_INVALID_DISPLAY_MODE',
    'MCP_APP_INVALID_PERMISSIONS',
    'MCP_APP_INVALID_VISIBILITY',
    'MCP_APP_DEPRECATED_FLAT_URI',
    'MCP_APP_INVALID_ENTRYPOINT',
  ]) {
    assert.ok(pyIds.has(id), `expected Python ${id} in ${[...pyIds].join(', ')}`);
  }

  // Verify both TSX and HTML trigger MCP_APP_DEPRECATED_CAP_DISPLAY_MODES
  assert.ok(
    res.findings.some((f) => f.file === 'broken-view.tsx' && f.patternId === 'MCP_APP_DEPRECATED_CAP_DISPLAY_MODES'),
  );
  assert.ok(
    res.findings.some((f) => f.file === 'broken-view.html' && f.patternId === 'MCP_APP_DEPRECATED_CAP_DISPLAY_MODES'),
  );

  // Verify TS, TSX, Python, and HTML files all produced findings
  const files = new Set(res.findings.map((f) => f.file));
  assert.ok(files.has('broken-server.ts'));
  assert.ok(files.has('broken-view.tsx'));
  assert.ok(files.has('broken_server.py'));
  assert.ok(files.has('broken-view.html'));

  // Wildcard CSP is BREAKING; non-loopback http:// CSP is DEPRECATED; loopback 127.0.0.1 is clean
  const cspFindings = res.findings.filter(
    (f) => f.file === 'broken-server.ts' && f.patternId === 'MCP_APP_UNSAFE_CSP',
  );
  assert.equal(cspFindings.length, 3, JSON.stringify(cspFindings, null, 2));
  assert.equal(cspFindings.filter((f) => f.severity === 'BREAKING').length, 2);
  assert.equal(cspFindings.filter((f) => f.severity === 'DEPRECATED').length, 1);
  assert.ok(!cspFindings.some((f) => f.explanation.includes('127.0.0.1')));

  // Commented-out nav escape and #safe-hash in broken-view.html are skipped
  const htmlNav = res.findings.filter(
    (f) => f.file === 'broken-view.html' && f.patternId === 'MCP_APP_FRAME_NAV_ESCAPE',
  );
  assert.equal(htmlNav.length, 5, JSON.stringify(htmlNav, null, 2));
});

test('non-MCP web HTML and TS negatives produce 0 findings without --apps; --apps scans standalone HTML only', () => {
  const clean = runScan([join(appFixtures, 'non-mcp-web'), '--json']);
  assert.equal(clean.status, 0);
  assert.deepEqual(clean.findings, []);

  const forced = runScan([join(appFixtures, 'non-mcp-web'), '--apps', '--json']);
  assert.equal(forced.status, 1);
  assert.ok(forced.findings.every((f) => f.file === 'index.html'));
  assert.ok(forced.findings.some((f) => f.patternId === 'MCP_APP_FRAME_ANCESTORS'));
  assert.ok(forced.findings.some((f) => f.patternId === 'MCP_APP_FRAME_NAV_ESCAPE'));
});

test('scan supports --no-apps, config apps:false, --only/--disable, inline suppression, and SARIF', () => {
  const dirtyDir = join(appFixtures, 'dirty-server');
  const off = runScan([dirtyDir, '--no-apps', '--json']);
  assert.equal(off.status, 0);
  assert.deepEqual(off.findings, []);

  const only = runScan([dirtyDir, '--only', 'MCP_APP_INVALID_DOMAIN', '--json']);
  assert.equal(only.status, 1);
  assert.ok(only.findings.length > 0);
  assert.ok(only.findings.every((f) => f.patternId === 'MCP_APP_INVALID_DOMAIN'));

  const dir = mkdtempSync(join(tmpdir(), 'mcp-vet-apps-cfg-'));
  try {
    writeFileSync(join(dir, '.mcpvetrc.json'), JSON.stringify({ apps: false }), 'utf8');
    const cfgOff = runScan([dirtyDir, '--config', join(dir, '.mcpvetrc.json'), '--json']);
    assert.equal(cfgOff.status, 0);
    assert.deepEqual(cfgOff.findings, []);

    const suppTs = join(dir, 'suppressed.ts');
    writeFileSync(
      suppTs,
      [
        "import '@modelcontextprotocol/ext-apps/server';",
        'export const t = {',
        "  _meta: { ui: { resourceUri: 'https://bad.example' } }, // mcp-vet-disable-line MCP_APP_INVALID_RESOURCE_URI",
        '};',
      ].join('\n'),
      'utf8',
    );
    const suppRes = runScan([suppTs, '--json']);
    assert.equal(suppRes.status, 0);
    assert.deepEqual(suppRes.findings, []);

    const suppHtml = join(dir, 'suppressed.html');
    writeFileSync(
      suppHtml,
      [
        '<html><head>',
        '<!-- mcp-vet-disable-next-line MCP_APP_FRAME_ANCESTORS -->',
        '<meta http-equiv="Content-Security-Policy" content="frame-ancestors \'none\'">',
        '</head></html>',
      ].join('\n'),
      'utf8',
    );
    const htmlRes = runScan([suppHtml, '--apps', '--json']);
    assert.equal(htmlRes.status, 0);
    assert.deepEqual(htmlRes.findings, []);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }

  const sarif = JSON.parse(renderSarif({ findings: only.findings }));
  const driverIds = sarif.runs[0].tool.driver.rules.map((r) => r.id);
  assert.ok(driverIds.includes('MCP_APP_INVALID_DOMAIN'));
  assert.ok(!driverIds.includes('MCP_APP_UNSAFE_CSP'), 'unfired app rule omitted from SARIF driver');

  const md = renderMarkdown({ findings: only.findings });
  assert.match(md, /MCP_APP_INVALID_DOMAIN/);

  const gh = runScan([dirtyDir, '--only', 'MCP_APP_INVALID_DOMAIN', '--github-annotations', '--quiet']);
  assert.match(gh.stdout, /^::error .*MCP_APP_INVALID_DOMAIN/m);
});

test('inspectProbeApps records graceful notes when resources/read fails or returns empty contents', async () => {
  const res = await inspectProbeApps({
    targetLabel: 'mock-server',
    tools: [
      { name: 't1', _meta: { ui: { resourceUri: 'ui://app/missing.html' } } },
      { name: 't2', _meta: { ui: { resourceUri: 'ui://app/empty.html' } } },
    ],
    serverCapabilities: { extensions: { 'io.modelcontextprotocol/ui': {} } },
    readResource: async (uri) =>
      uri.includes('missing')
        ? { error: { code: -32602, message: 'not found' } }
        : { result: { contents: [] } },
  });
  assert.deepEqual(res.findings, []);
  assert.ok(res.notes.some((n) => n.includes('returned error -32602')));
  assert.ok(res.notes.some((n) => n.includes('returned empty contents')));
});

// ---------------------------------------------------------------------------
// Live probe integration (stdio + Streamable HTTP, zero Chromium)
// ---------------------------------------------------------------------------

test('probe validates clean stdio MCP App server with 0 findings', async () => {
  const res = await runProbeJson([
    '--spec-version',
    '2026-07-28',
    join(probeFixtures, 'server-apps.mjs'),
    'clean',
  ]);
  assert.equal(res.status, 0, `${res.stderr}\n${JSON.stringify(res.findings)}`);
  assert.deepEqual(res.findings, []);
});

test('probe catches all runtime MCP App violations on broken stdio server and respects --no-apps', async () => {
  const serverPath = join(probeFixtures, 'server-apps.mjs');
  const res = await runProbeJson(['--spec-version', '2026-07-28', serverPath, 'broken']);
  assert.equal(res.status, 1, res.stderr);
  const ids = new Set(res.findings.map((f) => f.patternId));
  for (const id of [
    'app-invalid-resource-uri',
    'app-missing-mime-profile',
    'app-missing-ui-extension',
    'app-unsafe-csp',
    'app-invalid-domain',
    'app-frame-ancestors',
    'app-frame-nav-escape',
  ]) {
    assert.ok(ids.has(id), `expected ${id} in ${[...ids].join(', ')}`);
  }

  const noApps = await runProbeJson([
    '--no-apps',
    '--spec-version',
    '2026-07-28',
    serverPath,
    'broken',
  ]);
  assert.ok(!noApps.findings.some((f) => f.patternId.startsWith('app-')));
});

test('probe deduplicates resources/read across multiple tools sharing one ui:// URI', async () => {
  const res = await runProbeJson([
    '--spec-version',
    '2026-07-28',
    join(probeFixtures, 'server-apps.mjs'),
    'dedup',
  ]);
  assert.equal(res.status, 0, JSON.stringify(res.findings, null, 2));
  assert.deepEqual(res.findings, []);
});

test('HTTP probe validates MCP Apps over Streamable HTTP (clean vs broken + --no-apps)', async () => {
  const cleanSrv = await startHttpFixture('apps-clean');
  try {
    const clean = await runProbeJson(['--spec-version', '2026-07-28', cleanSrv.url]);
    assert.equal(clean.status, 0, JSON.stringify(clean.findings, null, 2));
    assert.deepEqual(clean.findings, []);
  } finally {
    cleanSrv.kill();
  }

  const brokenSrv = await startHttpFixture('apps-broken');
  try {
    const broken = await runProbeJson(['--spec-version', '2026-07-28', brokenSrv.url]);
    assert.equal(broken.status, 1, broken.stderr);
    const ids = new Set(broken.findings.map((f) => f.patternId));
    for (const id of [
      'app-missing-mime-profile',
      'app-missing-ui-extension',
      'app-unsafe-csp',
      'app-invalid-domain',
      'app-frame-ancestors',
      'app-frame-nav-escape',
      'app-tool-resource-meta',
    ]) {
      assert.ok(ids.has(id), `expected ${id} in ${[...ids].join(', ')}`);
    }

    const noApps = await runProbeJson(['--no-apps', '--spec-version', '2026-07-28', brokenSrv.url]);
    assert.equal(noApps.status, 0, JSON.stringify(noApps.findings, null, 2));
    assert.deepEqual(noApps.findings, []);
  } finally {
    brokenSrv.kill();
  }

  const v220Srv = await startHttpFixture('apps-v220-broken');
  try {
    const v220 = await runProbeJson(['--spec-version', '2026-07-28', v220Srv.url]);
    assert.equal(v220.status, 1, v220.stderr);
    const ids = new Set(v220.findings.map((f) => f.patternId));
    for (const id of [
      'app-tool-resource-meta',
      'app-invalid-visibility',
      'app-invalid-entrypoint',
      'app-invalid-display-mode',
      'app-invalid-permissions',
    ]) {
      assert.ok(ids.has(id), `expected HTTP ${id} in ${[...ids].join(', ')}`);
    }
  } finally {
    v220Srv.kill();
  }
});

test('probe catches all ext-apps v2.2.0 violations over stdio including resources/list and tolerates -32601', async () => {
  const serverPath = join(probeFixtures, 'server-apps.mjs');
  const res = await runProbeJson(['--spec-version', '2026-07-28', serverPath, 'v220-broken']);
  assert.equal(res.status, 1, res.stderr);
  const ids = new Set(res.findings.map((f) => f.patternId));
  for (const id of [
    'app-tool-resource-meta',
    'app-invalid-visibility',
    'app-invalid-entrypoint',
    'app-invalid-display-mode',
    'app-invalid-permissions',
    'app-deprecated-flat-uri',
    'app-deprecated-cap-display-modes',
  ]) {
    assert.ok(ids.has(id), `expected stdio v2.2.0 ${id} in ${[...ids].join(', ')}`);
  }
  assert.ok(
    res.findings.some((f) => f.patternId === 'app-invalid-permissions' && f.explanation.includes('clipboardWrite')),
    'resources/list entry metadata should be inspected',
  );
  assert.ok(
    res.findings.some((f) => f.patternId === 'app-invalid-entrypoint' && f.explanation.includes('without a valid ui://')),
    'tool declaring entrypoints without resourceUri should be flagged',
  );

  // Unit check: inspectProbeApps tolerates -32601 from listResources cleanly
  const tolerated = await inspectProbeApps({
    targetLabel: 'no-list-server',
    tools: [{ name: 't1', _meta: { ui: { resourceUri: 'ui://app/ok.html', entrypoints: [{ type: 'com.acme/open' }] } } }],
    serverCapabilities: { extensions: { 'io.modelcontextprotocol/ui': {} } },
    listResources: async () => ({ error: { code: -32601, message: 'Method not found' } }),
    readResource: async (uri) => ({
      result: { contents: [{ uri, mimeType: 'text/html;profile=mcp-app', text: '<html><body>ok</body></html>' }] },
    }),
  });
  assert.deepEqual(tolerated.findings, []);
  assert.ok(tolerated.notes.some((n) => n.includes('-32601')));
});

test('non-MCP TS code with generic permissions, visibility, entrypoints, and App constructor stays clean', () => {
  const dir = mkdtempSync(join(tmpdir(), 'mcp-vet-apps-neg-'));
  try {
    writeFileSync(
      join(dir, 'generic.ts'),
      [
        'class App { constructor(public info: unknown, public caps: unknown) {} }',
        'export const cfg = {',
        '  ui: {',
        '    availableDisplayModes: ["modal"],',
        '    permissions: { camera: true },',
        '    visibility: ["private"],',
        '    entrypoints: [{ type: "sidebar" }],',
        '  },',
        '};',
        'export const a = new App({ name: "web" }, { availableDisplayModes: ["inline"] });',
      ].join('\n'),
      'utf8',
    );
    const res = runScan([dir, '--json']);
    assert.equal(res.status, 0, JSON.stringify(res.findings, null, 2));
    assert.deepEqual(res.findings, []);

    // Python parity: sibling flat ui/resourceUri satisfies entrypoint URI check, and inputSchema detects tool csp
    const pyDir = mkdtempSync(join(tmpdir(), 'mcp-vet-apps-py-'));
    try {
      writeFileSync(
        join(pyDir, 'parity.py'),
        [
          'from mcp.server.mcpserver import MCPServer',
          'LEGACY_TOOL = {',
          '    "name": "legacy",',
          '    "inputSchema": {"type": "object"},',
          '    "_meta": {',
          '        "ui/resourceUri": "ui://app/v.html",',
          '        "ui": {"entrypoints": [{"type": "global"}]},',
          '    },',
          '}',
          'MISPLACED_CSP = {',
          '    "name": "bad_csp",',
          '    "inputSchema": {"type": "object"},',
          '    "_meta": {"ui": {"csp": {"connectDomains": ["https://api.example.com"]}}},',
          '}',
        ].join('\n'),
        'utf8',
      );
      const pyRes = runScan([pyDir, '--json']);
      const pyIds = pyRes.findings.map((f) => f.patternId);
      assert.ok(pyIds.includes('MCP_APP_DEPRECATED_FLAT_URI'));
      assert.ok(pyIds.includes('MCP_APP_TOOL_RESOURCE_META'));
      assert.ok(!pyIds.includes('MCP_APP_INVALID_ENTRYPOINT'), JSON.stringify(pyRes.findings, null, 2));
    } finally {
      rmSync(pyDir, { recursive: true, force: true });
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('ext-apps v2.2.0 edge cases: shorthand/spread TS & Python unpack, dual flat+nested URI probe, null displayModes', async () => {
  // validateDisplayModes reports null cleanly (not "object")
  assert.ok(
    validateDisplayModes({ availableDisplayModes: null }).some((m) => m.includes('got null')),
  );

  // inspectProbeApps validates both nested resourceUri and flat ui/resourceUri when both exist
  const dualRes = await inspectProbeApps({
    targetLabel: 'dual-uri-server',
    tools: [
      {
        name: 'migrating_tool',
        _meta: {
          'ui/resourceUri': 'https://legacy.example/bad.html',
          ui: { resourceUri: 'ui://app/good.html', entrypoints: [{ type: 'global' }] },
        },
      },
    ],
    serverCapabilities: { extensions: { 'io.modelcontextprotocol/ui': {} } },
    readResource: async (uri) => ({
      result: { contents: [{ uri, mimeType: 'text/html;profile=mcp-app', text: '<html><body>ok</body></html>' }] },
    }),
  });
  const flatWarn = dualRes.findings.find((f) => f.patternId === 'app-deprecated-flat-uri');
  assert.ok(flatWarn && flatWarn.before.includes('https://legacy.example/bad.html'), JSON.stringify(dualRes.findings));
  const badFlat = dualRes.findings.find((f) => f.patternId === 'app-invalid-resource-uri');
  assert.ok(badFlat && badFlat.before.includes('https://legacy.example/bad.html'), JSON.stringify(dualRes.findings));
  assert.ok(!dualRes.findings.some((f) => f.patternId === 'app-invalid-entrypoint'));

  const dir = mkdtempSync(join(tmpdir(), 'mcp-vet-apps-edge-'));
  try {
    // TS shorthand + spread: no false positives on shorthand resourceUri/mimeType or spread baseUi,
    // while shorthand misplaced csp and shorthand appCapabilities.availableDisplayModes are caught
    writeFileSync(
      join(dir, 'shorthand.ts'),
      [
        "import { registerAppTool } from '@modelcontextprotocol/ext-apps/server';",
        'declare const server: any;',
        "const resourceUri = 'ui://app/v.html';",
        "const mimeType = 'text/html;profile=mcp-app';",
        "const text = '<html><body>ok</body></html>';",
        'const baseUi = { resourceUri };',
        'const csp = { connectDomains: ["https://api.example.com"] };',
        'const availableDisplayModes = ["inline"];',
        'registerAppTool(server, "shorthand_ok", {',
        '  inputSchema: {},',
        '  _meta: { ui: { resourceUri, entrypoints: [{ type: "global" }] } },',
        '}, async () => ({ contents: [{ uri: "ui://app/v.html", text, mimeType }] }));',
        'registerAppTool(server, "spread_ok", {',
        '  inputSchema: {},',
        '  _meta: { ui: { ...baseUi, entrypoints: [{ type: "thread" }] } },',
        '}, async () => ({}));',
        'registerAppTool(server, "shorthand_csp", {',
        '  inputSchema: {},',
        '  _meta: { ui: { resourceUri, csp } },',
        '}, async () => ({}));',
        'export const legacyCaps = { appCapabilities: { availableDisplayModes } };',
        'export const namespacedMeta = {',
        '  _meta: {',
        "    'io.modelcontextprotocol/ui': { permissions: { 'clipboard-write': {} } },",
        '  },',
        '};',
      ].join('\n'),
      'utf8',
    );
    writeFileSync(
      join(dir, 'unpack.py'),
      [
        'from mcp.server.mcpserver import MCPServer',
        'BASE_UI = {"resourceUri": "ui://app/v.html"}',
        'BASE_RES = {"mimeType": "text/html;profile=mcp-app"}',
        'TOOL = {"inputSchema": {}, "_meta": {"ui": {**BASE_UI, "entrypoints": [{"type": "global"}]}}}',
        'RES = {**BASE_RES, "uri": "ui://app/v.html", "text": "<html><body>ok</body></html>"}',
      ].join('\n'),
      'utf8',
    );
    const res = runScan([dir, '--json']);
    const tsFindings = res.findings.filter((f) => f.file === 'shorthand.ts');
    const tsIds = tsFindings.map((f) => f.patternId).sort();
    assert.deepEqual(
      tsIds,
      ['MCP_APP_DEPRECATED_CAP_DISPLAY_MODES', 'MCP_APP_INVALID_PERMISSIONS', 'MCP_APP_TOOL_RESOURCE_META'],
      JSON.stringify(tsFindings, null, 2),
    );
    assert.ok(
      tsFindings.some((f) => f.patternId === 'MCP_APP_INVALID_PERMISSIONS' && f.explanation.includes('clipboardWrite')),
      'quoted io.modelcontextprotocol/ui and clipboard-write keys should unquote cleanly',
    );
    const pyFindings = res.findings.filter((f) => f.file === 'unpack.py');
    assert.deepEqual(pyFindings, [], JSON.stringify(pyFindings, null, 2));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('ext-apps v2.2.0 satisfies/as-const, entrypoint spread/shorthand, Python @mcp.tool meta, and HTML optional chaining', () => {
  const html = [
    '<html><body><script>',
    'const modes = appCapabilities?.availableDisplayModes;',
    'const cfg = { "appCapabilities": { availableDisplayModes: ["inline"] } };',
    '</script></body></html>',
  ].join('\n');
  const htmlHits = inspectAppHtml(html, { file: 'opt.html', mode: 'scan' }).filter(
    (f) => f.patternId === 'MCP_APP_DEPRECATED_CAP_DISPLAY_MODES',
  );
  assert.equal(htmlHits.length, 2, JSON.stringify(htmlHits, null, 2));

  const dir = mkdtempSync(join(tmpdir(), 'mcp-vet-apps-edge2-'));
  try {
    writeFileSync(
      join(dir, 'const-and-spread.ts'),
      [
        "import { registerAppTool, registerAppResource } from '@modelcontextprotocol/ext-apps/server';",
        'declare const server: any;',
        'const baseEp = { type: "global" } as const;',
        'const basePerms = { geolocation: {} };',
        'const type = "global" as string;',
        'registerAppTool(server, "clean_dynamic_ep", {',
        '  inputSchema: {},',
        '  _meta: {',
        '    ui: {',
        '      resourceUri: "ui://app/v.html" as const,',
        '      entrypoints: [{ ...baseEp, title: "Launch" }, { type }],',
        '    } as const,',
        '  },',
        '}, async () => ({}));',
        'registerAppTool(server, "const_broken_tool", {',
        '  inputSchema: {},',
        '  _meta: {',
        '    ui: {',
        '      resourceUri: "ui://app/v.html",',
        '      csp: { connectDomains: ["*"] as const },',
        '      visibility: ["agent"],',
        '      entrypoints: [{ ...baseEp, type: "sidebar" }],',
        '    } as const,',
        '  } as const,',
        '}, async () => ({}));',
        'export const flatSiblingCsp = {',
        '  name: "flat_sibling",',
        '  _meta: {',
        "    'ui/resourceUri': 'ui://app/v.html',",
        '    ui: { csp: { connectDomains: ["https://api.example.com"] } },',
        '  },',
        '};',
        'registerAppResource(server, "res", "ui://app/v.html", { mimeType: "text/html;profile=mcp-app" }, async () => ({',
        '  contents: [{',
        '    uri: "ui://app/v.html",',
        '    mimeType: "text/html;profile=mcp-app",',
        '    _meta: { ui: { permissions: { ...basePerms, camera: true } } satisfies Record<string, unknown> },',
        '    text: "<html><body>ok</body></html>",',
        '  }],',
        '}));',
      ].join('\n'),
      'utf8',
    );
    writeFileSync(
      join(dir, 'decorators.py'),
      [
        'from mcp.server.mcpserver import MCPServer',
        'mcp = MCPServer("dec")',
        'BASE_EP = {"type": "global"}',
        'BASE_PERMS = {"geolocation": {}}',
        'CLEAN_EP = {"inputSchema": {}, "_meta": {"ui": {"resourceUri": "ui://app/v.html", "entrypoints": [{**BASE_EP, "title": "Launch"}]}}}',
        '@mcp.tool(meta={"ui": {"csp": {"connectDomains": ["https://api.example.com"]}}})',
        'def bad_tool():',
        '    return "ok"',
        '@mcp.resource("ui://app/v.html", mime_type="text/html;profile=mcp-app", meta={"ui": {"csp": {"connectDomains": ["https://api.example.com"]}, "permissions": {**BASE_PERMS, "camera": True}}})',
        'def view():',
        '    return "<html></html>"',
      ].join('\n'),
      'utf8',
    );

    const res = runScan([dir, '--json']);
    const tsFindings = res.findings.filter((f) => f.file === 'const-and-spread.ts');
    const tsIds = new Set(tsFindings.map((f) => f.patternId));
    for (const id of [
      'MCP_APP_UNSAFE_CSP',
      'MCP_APP_TOOL_RESOURCE_META',
      'MCP_APP_INVALID_VISIBILITY',
      'MCP_APP_INVALID_ENTRYPOINT',
      'MCP_APP_DEPRECATED_FLAT_URI',
      'MCP_APP_INVALID_PERMISSIONS',
    ]) {
      assert.ok(tsIds.has(id), `expected TS ${id} in ${[...tsIds].join(', ')}`);
    }
    // clean_dynamic_ep must not false-positive on [{ ...baseEp, title }] or [{ type }]
    assert.equal(
      tsFindings.filter((f) => f.patternId === 'MCP_APP_INVALID_ENTRYPOINT').length,
      1,
      JSON.stringify(tsFindings, null, 2),
    );
    // Both const_broken_tool (csp) and flatSiblingCsp (csp) must emit MCP_APP_TOOL_RESOURCE_META
    assert.equal(
      tsFindings.filter((f) => f.patternId === 'MCP_APP_TOOL_RESOURCE_META').length,
      2,
      JSON.stringify(tsFindings, null, 2),
    );

    const pyFindings = res.findings.filter((f) => f.file === 'decorators.py');
    const pyIds = pyFindings.map((f) => f.patternId).sort();
    assert.deepEqual(
      pyIds,
      ['MCP_APP_INVALID_PERMISSIONS', 'MCP_APP_TOOL_RESOURCE_META'],
      JSON.stringify(pyFindings, null, 2),
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('ext-apps v2.2.0 computed/dynamic keys in TS and Python, non-null appCapabilities, and flat URI field naming', () => {
  const dir = mkdtempSync(join(tmpdir(), 'mcp-vet-apps-computed-'));
  try {
    writeFileSync(
      join(dir, 'computed.ts'),
      [
        "import { registerAppTool, registerAppResource, RESOURCE_URI_META_KEY } from '@modelcontextprotocol/ext-apps/server';",
        'declare const server: any; declare const ctx: any;',
        'declare const MY_PERM: string; declare const EP_KEY: string; declare const MIME_KEY: string;',
        'const m1 = (ctx.appCapabilities)?.availableDisplayModes;',
        'const m2 = ctx.appCapabilities!.availableDisplayModes;',
        'registerAppTool(server, "clean_computed", {',
        '  inputSchema: {},',
        '  _meta: {',
        '    [RESOURCE_URI_META_KEY]: "ui://app/v.html",',
        '    ui: { entrypoints: [{ [EP_KEY]: "global" }] },',
        '  },',
        '}, async () => ({ contents: [{ uri: "ui://app/v.html", [MIME_KEY]: "text/html;profile=mcp-app", text: "<html></html>" }] }));',
        'registerAppTool(server, "computed_literal_flat", {',
        '  inputSchema: {},',
        '  _meta: {',
        '    ["ui/resourceUri"]: "https://bad.example/view.html",',
        '    ui: { entrypoints: [{ ["type"]: "sidebar" }] },',
        '  },',
        '}, async () => ({}));',
        'registerAppResource(server, "res", "ui://app/v.html", { mimeType: "text/html;profile=mcp-app" }, async () => ({',
        '  contents: [{',
        '    uri: "ui://app/v.html",',
        '    mimeType: "text/html;profile=mcp-app",',
        '    _meta: { ui: { permissions: { [MY_PERM]: {} } } },',
        '    text: "<html><body>ok</body></html>",',
        '  }, {',
        '    uri: "ui://app/v2.html",',
        '    mimeType: "text/html;profile=mcp-app",',
        '    _meta: { ui: { permissions: { [MY_PERM]: {}, camera: true } } },',
        '    text: "<html><body>ok</body></html>",',
        '  }],',
        '}));',
      ].join('\n'),
      'utf8',
    );
    writeFileSync(
      join(dir, 'dynamic_keys.py'),
      [
        'from mcp.server.mcpserver import MCPServer',
        'RESOURCE_URI_META_KEY = "ui/resourceUri"',
        'EP_KEY = "type"',
        'PERM_KEY = "camera"',
        'MIME_KEY = "mimeType"',
        'CLEAN_TOOL = {"inputSchema": {}, "_meta": {RESOURCE_URI_META_KEY: "ui://app/v.html", "ui": {"entrypoints": [{EP_KEY: "global"}]}}}',
        'CLEAN_RES = {"uri": "ui://app/v.html", MIME_KEY: "text/html;profile=mcp-app", "text": "<html></html>", "_meta": {"ui": {"permissions": {PERM_KEY: {}}}}}',
        'BAD_RES = {"uri": "ui://app/v2.html", "mimeType": "text/html;profile=mcp-app", "text": "<html></html>", "_meta": {"ui": {"permissions": {PERM_KEY: {}, "camera": True}}}}',
      ].join('\n'),
      'utf8',
    );

    const res = runScan([dir, '--json']);
    const tsFindings = res.findings.filter((f) => f.file === 'computed.ts');
    assert.equal(
      tsFindings.filter((f) => f.patternId === 'MCP_APP_DEPRECATED_CAP_DISPLAY_MODES').length,
      2,
      JSON.stringify(tsFindings, null, 2),
    );
    assert.equal(
      tsFindings.filter((f) => f.patternId === 'MCP_APP_DEPRECATED_FLAT_URI').length,
      1,
      JSON.stringify(tsFindings, null, 2),
    );
    const badFlatUri = tsFindings.find((f) => f.patternId === 'MCP_APP_INVALID_RESOURCE_URI');
    assert.ok(
      badFlatUri && badFlatUri.explanation.includes('_meta["ui/resourceUri"]'),
      JSON.stringify(tsFindings, null, 2),
    );
    const epFindings = tsFindings.filter((f) => f.patternId === 'MCP_APP_INVALID_ENTRYPOINT');
    assert.equal(epFindings.length, 1, JSON.stringify(epFindings, null, 2));
    assert.ok(epFindings[0].explanation.includes('"sidebar"'), JSON.stringify(epFindings[0]));
    const permFindings = tsFindings.filter((f) => f.patternId === 'MCP_APP_INVALID_PERMISSIONS');
    assert.equal(permFindings.length, 1, JSON.stringify(permFindings, null, 2));
    assert.ok(permFindings[0].explanation.includes('camera'), JSON.stringify(permFindings[0]));
    assert.equal(
      tsFindings.filter((f) => f.patternId === 'MCP_APP_MISSING_MIME_PROFILE').length,
      0,
      JSON.stringify(tsFindings, null, 2),
    );

    const pyFindings = res.findings.filter((f) => f.file === 'dynamic_keys.py');
    assert.deepEqual(
      pyFindings.map((f) => f.patternId),
      ['MCP_APP_INVALID_PERMISSIONS'],
      JSON.stringify(pyFindings, null, 2),
    );
    assert.ok(pyFindings[0].explanation.includes('camera'), JSON.stringify(pyFindings[0]));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
