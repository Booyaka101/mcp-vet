// Offline HTTP tests for src/oauth-login.ts (OAuth 2.1 CIMD + PKCE S256
// browser flow, RFC 8628 Device Authorization Grant, RFC 8707 resource,
// RFC 9207 iss verification, strict secret redaction, and listener cleanup).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { createServer } from 'node:http';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const here = dirname(fileURLToPath(import.meta.url));
const cliPath = join(here, '..', 'dist', 'cli.js');
const {
  generatePkcePair,
  generateOAuthState,
  discoverForLogin,
  acquireOAuthToken,
} = require('../dist/oauth-login.js');
const { ProbeError } = require('../dist/probe.js');

function runProbeCli(args, env = {}) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [cliPath, 'probe', '--no-color', ...args], {
      encoding: 'utf8',
      env: { ...process.env, ...env },
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => (stdout += chunk));
    child.stderr.on('data', (chunk) => (stderr += chunk));
    child.on('close', (status) => resolve({ status, stdout, stderr }));
  });
}

/**
 * Start a local loopback HTTP server with socket tracking so tests close
 * cleanly even when HTTP keep-alive connections are open.
 */
async function startMockServer(handler) {
  const sockets = new Set();
  const server = createServer((req, res) => {
    Promise.resolve(handler(req, res)).catch((err) => {
      if (!res.headersSent) {
        res.writeHead(500, { 'content-type': 'application/json', connection: 'close' });
      }
      res.end(JSON.stringify({ error: 'server_error', error_description: String(err) }));
    });
  });
  server.on('connection', (sock) => {
    sockets.add(sock);
    sock.on('close', () => sockets.delete(sock));
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  const close = async () => {
    for (const sock of sockets) sock.destroy();
    sockets.clear();
    await new Promise((resolve) => server.close(resolve));
  };
  return { baseUrl, close };
}

function readRequestBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function sendJson(res, status, payload, extraHeaders = {}) {
  res.writeHead(status, {
    'content-type': 'application/json',
    connection: 'close',
    ...extraHeaders,
  });
  res.end(JSON.stringify(payload));
}

test('generatePkcePair and generateOAuthState follow RFC 7636 S256', () => {
  const pair1 = generatePkcePair();
  const pair2 = generatePkcePair();
  assert.equal(pair1.method, 'S256');
  assert.equal(pair1.codeVerifier.length, 43);
  assert.match(pair1.codeVerifier, /^[A-Za-z0-9_-]+$/);
  const expectedChallenge = createHash('sha256')
    .update(pair1.codeVerifier, 'ascii')
    .digest('base64url');
  assert.equal(pair1.codeChallenge, expectedChallenge);
  assert.notEqual(pair1.codeVerifier, pair2.codeVerifier);

  const state1 = generateOAuthState();
  const state2 = generateOAuthState();
  assert.ok(state1.length >= 24);
  assert.match(state1, /^[A-Za-z0-9_-]+$/);
  assert.notEqual(state1, state2);
});

test('browser Authorization Code + PKCE happy path with CIMD client_id, RFC 8707 resource, and RFC 9207 iss', async () => {
  const observed = { authParams: null, tokenParams: null };
  const issuedCode = 'auth_code_fixture_987654321';
  const issuedAccessToken = 'mcp_access_tok_secret_value_12345';
  const issuedRefreshToken = 'mcp_refresh_tok_secret_value_67890';
  let expectedChallenge = '';

  const mockAs = await startMockServer(async (req, res) => {
    const u = new URL(req.url, 'http://127.0.0.1');
    if (req.method === 'GET' && u.pathname === '/authorize') {
      observed.authParams = Object.fromEntries(u.searchParams.entries());
      expectedChallenge = u.searchParams.get('code_challenge') ?? '';
      const redirect = new URL(u.searchParams.get('redirect_uri'));
      redirect.searchParams.set('code', issuedCode);
      redirect.searchParams.set('state', u.searchParams.get('state') ?? '');
      redirect.searchParams.set('iss', mockAs.baseUrl);
      res.writeHead(302, { location: redirect.toString(), connection: 'close' });
      res.end();
      return;
    }
    if (req.method === 'POST' && u.pathname === '/token') {
      const body = await readRequestBody(req);
      const form = new URLSearchParams(body);
      observed.tokenParams = Object.fromEntries(form.entries());

      const verifier = form.get('code_verifier') ?? '';
      const computed = createHash('sha256').update(verifier, 'ascii').digest('base64url');
      assert.equal(computed, expectedChallenge);
      assert.equal(form.get('code'), issuedCode);
      sendJson(res, 200, {
        access_token: issuedAccessToken,
        refresh_token: issuedRefreshToken,
        token_type: 'Bearer',
        scope: 'mcp:tools read:docs',
        expires_in: 3600,
      });
      return;
    }
    sendJson(res, 404, { error: 'not_found' });
  });

  try {
    const statusLines = [];
    const cimdClientId = 'https://client.example.test/oauth/client-metadata.json';
    const result = await acquireOAuthToken({
      mcpUrl: `${mockAs.baseUrl}/mcp#ignored-fragment`,
      clientId: cimdClientId,
      scopes: ['mcp:tools', 'read:docs'],
      issuer: mockAs.baseUrl,
      asMetadata: {
        issuer: mockAs.baseUrl,
        authorization_endpoint: `${mockAs.baseUrl}/authorize`,
        token_endpoint: `${mockAs.baseUrl}/token`,
        code_challenge_methods_supported: ['S256'],
        authorization_response_iss_parameter_supported: true,
        client_id_metadata_document_supported: true,
      },
      timeoutMs: 5_000,
      onStatus: (line) => statusLines.push(line),
      openBrowser: async (authUrl) => {
        const cbRes = await fetch(authUrl, { redirect: 'follow' });
        assert.equal(cbRes.status, 200);
        await cbRes.text();
      },
    });

    assert.equal(result.flowUsed, 'browser');
    assert.equal(result.accessToken, issuedAccessToken);
    assert.equal(result.tokenType, 'Bearer');
    assert.equal(result.scope, 'mcp:tools read:docs');
    assert.equal(result.expiresIn, 3600);
    assert.ok(result.secrets.includes(issuedAccessToken));
    assert.ok(result.secrets.includes(issuedRefreshToken));
    assert.ok(result.secrets.includes(observed.tokenParams.code_verifier));

    // Verify RFC 8707 resource (fragment stripped) and CIMD client_id on both hops.
    assert.equal(observed.authParams.client_id, cimdClientId);
    assert.equal(observed.authParams.response_type, 'code');
    assert.equal(observed.authParams.code_challenge_method, 'S256');
    assert.equal(observed.authParams.resource, `${mockAs.baseUrl}/mcp`);
    assert.equal(observed.authParams.scope, 'mcp:tools read:docs');

    assert.equal(observed.tokenParams.grant_type, 'authorization_code');
    assert.equal(observed.tokenParams.client_id, cimdClientId);
    assert.equal(observed.tokenParams.resource, `${mockAs.baseUrl}/mcp`);
    assert.equal(observed.tokenParams.redirect_uri, observed.authParams.redirect_uri);

    // Status lines reported the authorize URL and no secrets leaked into notes.
    assert.ok(statusLines.some((s) => s.includes(`${mockAs.baseUrl}/authorize`)));
    const allNotes = result.notes.join('\n');
    assert.ok(!allNotes.includes(issuedAccessToken));
    assert.ok(!allNotes.includes(issuedRefreshToken));
    assert.ok(!allNotes.includes(observed.tokenParams.code_verifier));
  } finally {
    await mockAs.close();
  }
});

test('CIMD HTTPS client_id emits a warning note when AS omits client_id_metadata_document_supported', async () => {
  const mockAs = await startMockServer(async (req, res) => {
    const u = new URL(req.url, 'http://127.0.0.1');
    if (u.pathname === '/authorize') {
      const redirect = new URL(u.searchParams.get('redirect_uri'));
      redirect.searchParams.set('code', 'cimd_warn_code_1234');
      redirect.searchParams.set('state', u.searchParams.get('state') ?? '');
      res.writeHead(302, { location: redirect.toString(), connection: 'close' });
      res.end();
      return;
    }
    if (u.pathname === '/token') {
      await readRequestBody(req);
      sendJson(res, 200, { access_token: 'cimd_warn_access_token_xyz', token_type: 'Bearer' });
      return;
    }
    sendJson(res, 404, { error: 'not_found' });
  });

  try {
    const result = await acquireOAuthToken({
      mcpUrl: `${mockAs.baseUrl}/mcp`,
      clientId: 'https://client.example.test/cimd.json',
      issuer: mockAs.baseUrl,
      asMetadata: {
        issuer: mockAs.baseUrl,
        authorization_endpoint: `${mockAs.baseUrl}/authorize`,
        token_endpoint: `${mockAs.baseUrl}/token`,
        code_challenge_methods_supported: ['S256'],
      },
      timeoutMs: 5_000,
      openBrowser: async (authUrl) => {
        await fetch(authUrl, { redirect: 'follow' });
      },
    });
    assert.ok(
      result.notes.some((n) => n.includes('client_id_metadata_document_supported')),
      `expected CIMD warning note, got: ${JSON.stringify(result.notes)}`,
    );
  } finally {
    await mockAs.close();
  }
});

test('browser callback rejects state mismatch without exchanging code', async () => {
  let tokenCalled = false;
  const mockAs = await startMockServer(async (req, res) => {
    const u = new URL(req.url, 'http://127.0.0.1');
    if (u.pathname === '/authorize') {
      const redirect = new URL(u.searchParams.get('redirect_uri'));
      redirect.searchParams.set('code', 'forged_state_code_1234');
      redirect.searchParams.set('state', 'tampered-csrf-state-value');
      redirect.searchParams.set('iss', mockAs.baseUrl);
      res.writeHead(302, { location: redirect.toString(), connection: 'close' });
      res.end();
      return;
    }
    if (u.pathname === '/token') {
      tokenCalled = true;
      sendJson(res, 200, { access_token: 'should_never_be_issued' });
      return;
    }
    sendJson(res, 404, { error: 'not_found' });
  });

  try {
    await assert.rejects(
      () =>
        acquireOAuthToken({
          mcpUrl: `${mockAs.baseUrl}/mcp`,
          clientId: 'test-client',
          issuer: mockAs.baseUrl,
          asMetadata: {
            issuer: mockAs.baseUrl,
            authorization_endpoint: `${mockAs.baseUrl}/authorize`,
            token_endpoint: `${mockAs.baseUrl}/token`,
            code_challenge_methods_supported: ['S256'],
            authorization_response_iss_parameter_supported: true,
          },
          timeoutMs: 5_000,
          openBrowser: async (authUrl) => {
            const cbRes = await fetch(authUrl, { redirect: 'follow' });
            assert.equal(cbRes.status, 400);
          },
        }),
      (err) => err instanceof ProbeError && /state mismatch/i.test(err.message),
    );
    assert.equal(tokenCalled, false);
  } finally {
    await mockAs.close();
  }
});

test('browser callback rejects RFC 9207 iss mix-up and missing required iss', async () => {
  let mode = 'wrong-iss';
  let tokenCalled = false;
  const mockAs = await startMockServer(async (req, res) => {
    const u = new URL(req.url, 'http://127.0.0.1');
    if (u.pathname === '/authorize') {
      const redirect = new URL(u.searchParams.get('redirect_uri'));
      redirect.searchParams.set('code', 'mixup_code_1234');
      redirect.searchParams.set('state', u.searchParams.get('state') ?? '');
      if (mode === 'wrong-iss') {
        redirect.searchParams.set('iss', 'https://attacker-as.example');
      }
      res.writeHead(302, { location: redirect.toString(), connection: 'close' });
      res.end();
      return;
    }
    if (u.pathname === '/token') {
      tokenCalled = true;
      sendJson(res, 200, { access_token: 'should_never_be_issued' });
      return;
    }
    sendJson(res, 404, { error: 'not_found' });
  });

  try {
    // 1. Wrong iss rejected even when authorization_response_iss_parameter_supported is false.
    await assert.rejects(
      () =>
        acquireOAuthToken({
          mcpUrl: `${mockAs.baseUrl}/mcp`,
          clientId: 'test-client',
          issuer: mockAs.baseUrl,
          asMetadata: {
            issuer: mockAs.baseUrl,
            authorization_endpoint: `${mockAs.baseUrl}/authorize`,
            token_endpoint: `${mockAs.baseUrl}/token`,
            code_challenge_methods_supported: ['S256'],
          },
          timeoutMs: 5_000,
          openBrowser: async (authUrl) => {
            const cbRes = await fetch(authUrl, { redirect: 'follow' });
            assert.equal(cbRes.status, 400);
          },
        }),
      (err) => err instanceof ProbeError && /issuer mismatch/i.test(err.message),
    );

    // 2. Missing iss rejected when authorization_response_iss_parameter_supported is true.
    mode = 'missing-iss';
    await assert.rejects(
      () =>
        acquireOAuthToken({
          mcpUrl: `${mockAs.baseUrl}/mcp`,
          clientId: 'test-client',
          issuer: mockAs.baseUrl,
          asMetadata: {
            issuer: mockAs.baseUrl,
            authorization_endpoint: `${mockAs.baseUrl}/authorize`,
            token_endpoint: `${mockAs.baseUrl}/token`,
            code_challenge_methods_supported: ['S256'],
            authorization_response_iss_parameter_supported: true,
          },
          timeoutMs: 5_000,
          openBrowser: async (authUrl) => {
            const cbRes = await fetch(authUrl, { redirect: 'follow' });
            assert.equal(cbRes.status, 400);
          },
        }),
      (err) => err instanceof ProbeError && /omitted required RFC 9207 iss/i.test(err.message),
    );

    assert.equal(tokenCalled, false);
  } finally {
    await mockAs.close();
  }
});

test('refuses to proceed when AS metadata omits PKCE S256 before opening browser', async () => {
  let browserOpened = false;
  await assert.rejects(
    () =>
      acquireOAuthToken({
        mcpUrl: 'https://mcp.example.test/mcp',
        clientId: 'test-client',
        issuer: 'https://auth.example.test',
        asMetadata: {
          issuer: 'https://auth.example.test',
          authorization_endpoint: 'https://auth.example.test/authorize',
          token_endpoint: 'https://auth.example.test/token',
          code_challenge_methods_supported: ['plain'],
        },
        timeoutMs: 2_000,
        openBrowser: () => {
          browserOpened = true;
        },
      }),
    (err) => err instanceof ProbeError && /PKCE S256/i.test(err.message),
  );
  assert.equal(browserOpened, false);
});

test('refuses non-loopback plain http:// OAuth endpoints unless allowInsecureHttp is true', async () => {
  let browserOpened = false;

  // Non-loopback http authorization_endpoint
  await assert.rejects(
    () =>
      acquireOAuthToken({
        mcpUrl: 'https://mcp.example.test/mcp',
        clientId: 'test-client',
        issuer: 'https://auth.example.test',
        asMetadata: {
          issuer: 'https://auth.example.test',
          authorization_endpoint: 'http://auth.example.test/authorize',
          token_endpoint: 'https://auth.example.test/token',
          code_challenge_methods_supported: ['S256'],
        },
        timeoutMs: 2_000,
        openBrowser: () => {
          browserOpened = true;
        },
      }),
    (err) => err instanceof ProbeError && /plain http:\/\//i.test(err.message),
  );

  // Non-loopback http token_endpoint
  await assert.rejects(
    () =>
      acquireOAuthToken({
        mcpUrl: 'https://mcp.example.test/mcp',
        clientId: 'test-client',
        issuer: 'https://auth.example.test',
        asMetadata: {
          issuer: 'https://auth.example.test',
          authorization_endpoint: 'https://auth.example.test/authorize',
          token_endpoint: 'http://auth.example.test/token',
          code_challenge_methods_supported: ['S256'],
        },
        timeoutMs: 2_000,
        openBrowser: () => {
          browserOpened = true;
        },
      }),
    (err) => err instanceof ProbeError && /plain http:\/\//i.test(err.message),
  );

  // Non-loopback http device_authorization_endpoint
  await assert.rejects(
    () =>
      acquireOAuthToken({
        mcpUrl: 'https://mcp.example.test/mcp',
        clientId: 'test-client',
        flow: 'device',
        issuer: 'https://auth.example.test',
        asMetadata: {
          issuer: 'https://auth.example.test',
          device_authorization_endpoint: 'http://auth.example.test/device',
          token_endpoint: 'https://auth.example.test/token',
          code_challenge_methods_supported: ['S256'],
        },
        timeoutMs: 2_000,
      }),
    (err) => err instanceof ProbeError && /plain http:\/\//i.test(err.message),
  );

  assert.equal(browserOpened, false);
});

test('Device Authorization Grant happy path handles authorization_pending -> slow_down -> token issued', async () => {
  const pollTimes = [];
  let deviceReqForm = null;
  let lastTokenForm = null;
  let pollAttempt = 0;
  const issuedDeviceToken = 'device_access_token_secret_77777';

  const mockAs = await startMockServer(async (req, res) => {
    const u = new URL(req.url, 'http://127.0.0.1');
    if (req.method === 'POST' && u.pathname === '/device') {
      deviceReqForm = Object.fromEntries(new URLSearchParams(await readRequestBody(req)).entries());
      sendJson(res, 200, {
        device_code: 'dev_code_secret_abcdef',
        user_code: 'WDJB-MJHT',
        verification_uri: `${mockAs.baseUrl}/verify`,
        verification_uri_complete: `${mockAs.baseUrl}/verify?user_code=WDJB-MJHT`,
        expires_in: 60,
        interval: 5,
      });
      return;
    }
    if (req.method === 'POST' && u.pathname === '/token') {
      pollAttempt += 1;
      pollTimes.push(Date.now());
      lastTokenForm = Object.fromEntries(new URLSearchParams(await readRequestBody(req)).entries());
      if (pollAttempt === 1) {
        sendJson(res, 400, { error: 'authorization_pending' });
        return;
      }
      if (pollAttempt === 2) {
        sendJson(res, 400, { error: 'slow_down' });
        return;
      }
      sendJson(res, 200, {
        access_token: issuedDeviceToken,
        token_type: 'Bearer',
        scope: 'mcp:read',
        expires_in: 1800,
      });
      return;
    }
    sendJson(res, 404, { error: 'not_found' });
  });

  try {
    const statusLines = [];
    // Using flow: 'auto' without authorization_endpoint exercises automatic device fallback.
    const result = await acquireOAuthToken({
      mcpUrl: `${mockAs.baseUrl}/mcp`,
      clientId: 'device-client-id',
      scopes: ['mcp:read'],
      issuer: mockAs.baseUrl,
      asMetadata: {
        issuer: mockAs.baseUrl,
        device_authorization_endpoint: `${mockAs.baseUrl}/device`,
        token_endpoint: `${mockAs.baseUrl}/token`,
        code_challenge_methods_supported: ['S256'],
      },
      timeoutMs: 5_000,
      pollIntervalMs: 25,
      onStatus: (msg) => statusLines.push(msg),
    });

    assert.equal(result.flowUsed, 'device');
    assert.equal(result.accessToken, issuedDeviceToken);
    assert.equal(result.tokenType, 'Bearer');
    assert.equal(result.scope, 'mcp:read');
    assert.equal(pollAttempt, 3);
    assert.equal(deviceReqForm.client_id, 'device-client-id');
    assert.equal(deviceReqForm.resource, `${mockAs.baseUrl}/mcp`);
    assert.equal(deviceReqForm.scope, 'mcp:read');
    assert.equal(lastTokenForm.grant_type, 'urn:ietf:params:oauth:grant-type:device_code');
    assert.equal(lastTokenForm.resource, `${mockAs.baseUrl}/mcp`);
    assert.ok(statusLines.some((s) => s.includes('WDJB-MJHT') && s.includes('/verify?user_code=WDJB-MJHT')));
    assert.ok(result.notes.some((n) => n.includes('slow_down')));
    assert.ok(result.secrets.includes(issuedDeviceToken));
    assert.ok(result.secrets.includes('dev_code_secret_abcdef'));
    // Interval after slow_down (pollTimes[2] - pollTimes[1]) should be larger than initial interval.
    assert.ok(pollTimes[2] - pollTimes[1] >= 35);
  } finally {
    await mockAs.close();
  }
});

test('Device Authorization Grant handles access_denied cleanly', async () => {
  const mockAs = await startMockServer(async (req, res) => {
    const u = new URL(req.url, 'http://127.0.0.1');
    if (req.method === 'POST' && u.pathname === '/device') {
      await readRequestBody(req);
      sendJson(res, 200, {
        device_code: 'dev_code_denied_9999',
        user_code: 'DENY-CODE',
        verification_uri: `${mockAs.baseUrl}/verify`,
        expires_in: 60,
        interval: 1,
      });
      return;
    }
    if (req.method === 'POST' && u.pathname === '/token') {
      await readRequestBody(req);
      sendJson(res, 400, { error: 'access_denied' });
      return;
    }
    sendJson(res, 404, { error: 'not_found' });
  });

  try {
    await assert.rejects(
      () =>
        acquireOAuthToken({
          mcpUrl: `${mockAs.baseUrl}/mcp`,
          clientId: 'device-client-id',
          flow: 'device',
          issuer: mockAs.baseUrl,
          asMetadata: {
            issuer: mockAs.baseUrl,
            device_authorization_endpoint: `${mockAs.baseUrl}/device`,
            token_endpoint: `${mockAs.baseUrl}/token`,
            code_challenge_methods_supported: ['S256'],
          },
          timeoutMs: 3_000,
          pollIntervalMs: 15,
        }),
      (err) => err instanceof ProbeError && /access_denied/i.test(err.message),
    );
  } finally {
    await mockAs.close();
  }
});

test('zero secret, token, client_secret, or PKCE code_verifier leakage in error messages', async () => {
  const clientSecret = 'super_secret_client_pwd_424242';
  const echoedToken = 'ghp_1234567890abcdefghijklmnopQRSTUV';
  let capturedVerifier = '';
  let capturedCode = 'auth_code_leak_test_55555';

  const mockAs = await startMockServer(async (req, res) => {
    const u = new URL(req.url, 'http://127.0.0.1');
    if (u.pathname === '/authorize') {
      const redirect = new URL(u.searchParams.get('redirect_uri'));
      redirect.searchParams.set('code', capturedCode);
      redirect.searchParams.set('state', u.searchParams.get('state') ?? '');
      res.writeHead(302, { location: redirect.toString(), connection: 'close' });
      res.end();
      return;
    }
    if (u.pathname === '/token') {
      const form = new URLSearchParams(await readRequestBody(req));
      capturedVerifier = form.get('code_verifier') ?? '';
      // Hostile/misconfigured AS echoes back secrets in error_description.
      sendJson(res, 400, {
        error: 'invalid_grant',
        error_description: `bad verifier ${capturedVerifier} for secret ${clientSecret} code ${capturedCode} token ${echoedToken}`,
      });
      return;
    }
    sendJson(res, 404, { error: 'not_found' });
  });

  try {
    let caught = null;
    try {
      await acquireOAuthToken({
        mcpUrl: `${mockAs.baseUrl}/mcp`,
        clientId: 'confidential-client',
        clientSecret,
        issuer: mockAs.baseUrl,
        asMetadata: {
          issuer: mockAs.baseUrl,
          authorization_endpoint: `${mockAs.baseUrl}/authorize`,
          token_endpoint: `${mockAs.baseUrl}/token`,
          code_challenge_methods_supported: ['S256'],
        },
        timeoutMs: 5_000,
        openBrowser: async (authUrl) => {
          await fetch(authUrl, { redirect: 'follow' });
        },
      });
    } catch (err) {
      caught = err;
    }

    assert.ok(caught instanceof ProbeError);
    assert.ok(capturedVerifier.length >= 43);
    assert.ok(caught.message.includes('[REDACTED]'));
    assert.ok(!caught.message.includes(capturedVerifier), 'code_verifier leaked in error');
    assert.ok(!caught.message.includes(clientSecret), 'client_secret leaked in error');
    assert.ok(!caught.message.includes(capturedCode), 'authorization code leaked in error');
    assert.ok(!caught.message.includes(echoedToken), 'token literal leaked in error');
  } finally {
    await mockAs.close();
  }
});

test('browser callback timeout closes loopback listener cleanly without hanging', async () => {
  let callbackOrigin = '';

  await assert.rejects(
    () =>
      acquireOAuthToken({
        mcpUrl: 'http://127.0.0.1:1/mcp',
        clientId: 'timeout-client',
        issuer: 'http://127.0.0.1:1',
        asMetadata: {
          issuer: 'http://127.0.0.1:1',
          authorization_endpoint: 'http://127.0.0.1:1/authorize',
          token_endpoint: 'http://127.0.0.1:1/token',
          code_challenge_methods_supported: ['S256'],
        },
        timeoutMs: 80,
        openBrowser: (authUrl) => {
          const parsed = new URL(authUrl);
          callbackOrigin = new URL(parsed.searchParams.get('redirect_uri')).origin;
          // Intentionally never invoke the callback so timeout triggers.
        },
      }),
    (err) => err instanceof ProbeError && /timed out/i.test(err.message),
  );

  assert.ok(callbackOrigin.startsWith('http://127.0.0.1:'));
  // Confirm the loopback server is actually closed (connection refused).
  await assert.rejects(() => fetch(`${callbackOrigin}/callback`));
});

test('discoverForLogin discovers PRM + AS metadata without auth headers and integrates with acquireOAuthToken', async () => {
  const authHeadersSeenOnMetadata = [];
  const issuedToken = 'discovered_flow_token_secret_8888';

  const mock = await startMockServer(async (req, res) => {
    const u = new URL(req.url, 'http://127.0.0.1');
    if (u.pathname === '/mcp') {
      res.writeHead(401, {
        'www-authenticate': `Bearer resource_metadata="${mock.baseUrl}/.well-known/oauth-protected-resource/mcp", scope="tools:read tools:call"`,
        connection: 'close',
      });
      res.end('Unauthorized');
      return;
    }
    if (u.pathname === '/.well-known/oauth-protected-resource/mcp') {
      if (req.headers.authorization) authHeadersSeenOnMetadata.push(req.headers.authorization);
      sendJson(res, 200, {
        resource: `${mock.baseUrl}/mcp`,
        authorization_servers: [mock.baseUrl],
        scopes_supported: ['tools:read', 'tools:call'],
      });
      return;
    }
    if (u.pathname === '/.well-known/oauth-authorization-server') {
      if (req.headers.authorization) authHeadersSeenOnMetadata.push(req.headers.authorization);
      sendJson(res, 200, {
        issuer: mock.baseUrl,
        authorization_endpoint: `${mock.baseUrl}/authorize`,
        token_endpoint: `${mock.baseUrl}/token`,
        code_challenge_methods_supported: ['S256'],
        authorization_response_iss_parameter_supported: true,
        client_id_metadata_document_supported: true,
      });
      return;
    }
    if (u.pathname === '/authorize') {
      assert.equal(u.searchParams.get('scope'), 'tools:read tools:call');
      const redirect = new URL(u.searchParams.get('redirect_uri'));
      redirect.searchParams.set('code', 'discovered_code_4321');
      redirect.searchParams.set('state', u.searchParams.get('state') ?? '');
      redirect.searchParams.set('iss', mock.baseUrl);
      res.writeHead(302, { location: redirect.toString(), connection: 'close' });
      res.end();
      return;
    }
    if (u.pathname === '/token') {
      await readRequestBody(req);
      sendJson(res, 200, {
        access_token: issuedToken,
        token_type: 'Bearer',
        scope: 'tools:read tools:call',
      });
      return;
    }
    sendJson(res, 404, { error: 'not_found' });
  });

  try {
    const discovered = await discoverForLogin(`${mock.baseUrl}/mcp`, { timeoutMs: 3_000 });
    assert.equal(discovered.issuer, mock.baseUrl);
    assert.equal(discovered.resource, `${mock.baseUrl}/mcp`);
    assert.deepEqual(discovered.challengedScopes, ['tools:read', 'tools:call']);
    assert.deepEqual(authHeadersSeenOnMetadata, []);

    // Also test acquireOAuthToken with automatic discovery (no asMetadata passed).
    const result = await acquireOAuthToken({
      mcpUrl: `${mock.baseUrl}/mcp`,
      clientId: 'https://client.example.test/app.json',
      timeoutMs: 5_000,
      openBrowser: async (authUrl) => {
        const r = await fetch(authUrl, { redirect: 'follow' });
        assert.equal(r.status, 200);
      },
    });
    assert.equal(result.accessToken, issuedToken);
    assert.equal(result.flowUsed, 'browser');
    assert.deepEqual(authHeadersSeenOnMetadata, []);
  } finally {
    await mock.close();
  }
});

test('rejects invalid pollIntervalMs and handles malformed callback request targets cleanly', async () => {
  for (const badPoll of [Number.NaN, 0, -10, Number.POSITIVE_INFINITY]) {
    await assert.rejects(
      () =>
        acquireOAuthToken({
          mcpUrl: 'https://mcp.example.test/mcp',
          clientId: 'device-client',
          flow: 'device',
          issuer: 'https://auth.example.test',
          asMetadata: {
            issuer: 'https://auth.example.test',
            device_authorization_endpoint: 'https://auth.example.test/device',
            token_endpoint: 'https://auth.example.test/token',
            code_challenge_methods_supported: ['S256'],
          },
          pollIntervalMs: badPoll,
        }),
      (err) => err instanceof ProbeError && /pollIntervalMs/i.test(err.message),
    );
  }

  // Send a malformed request target (invalid host URL `//[::1`) to the callback server
  // over a raw TCP socket, verify 400 response, then complete the real OAuth callback.
  const { createConnection } = await import('node:net');
  const mockAs = await startMockServer(async (req, res) => {
    const u = new URL(req.url, 'http://127.0.0.1');
    if (u.pathname === '/authorize') {
      const redirect = new URL(u.searchParams.get('redirect_uri'));
      redirect.searchParams.set('code', 'valid_after_malformed_1234');
      redirect.searchParams.set('state', u.searchParams.get('state') ?? '');
      res.writeHead(302, { location: redirect.toString(), connection: 'close' });
      res.end();
      return;
    }
    if (u.pathname === '/token') {
      await readRequestBody(req);
      sendJson(res, 200, { access_token: 'tok_after_malformed_9999', token_type: 'Bearer' });
      return;
    }
    sendJson(res, 404, { error: 'not_found' });
  });

  try {
    let rawResp = '';
    const result = await acquireOAuthToken({
      mcpUrl: `${mockAs.baseUrl}/mcp`,
      clientId: 'resilient-client',
      issuer: mockAs.baseUrl,
      asMetadata: {
        issuer: mockAs.baseUrl,
        authorization_endpoint: `${mockAs.baseUrl}/authorize`,
        token_endpoint: `${mockAs.baseUrl}/token`,
        code_challenge_methods_supported: ['S256'],
      },
      timeoutMs: 5_000,
      openBrowser: async (authUrl) => {
        const cbUrl = new URL(new URL(authUrl).searchParams.get('redirect_uri'));
        rawResp = await new Promise((resolve, reject) => {
          const sock = createConnection({ host: '127.0.0.1', port: Number(cbUrl.port) }, () => {
            sock.write('GET http://[bad-host/callback HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n');
          });
          let data = '';
          sock.on('data', (chunk) => (data += chunk.toString('utf8')));
          sock.on('end', () => resolve(data));
          sock.on('error', reject);
        });
        const cbRes = await fetch(authUrl, { redirect: 'follow' });
        assert.equal(cbRes.status, 200);
      },
    });
    assert.match(rawResp, /^HTTP\/1\.1 400 /);
    assert.equal(result.accessToken, 'tok_after_malformed_9999');
  } finally {
    await mockAs.close();
  }
});

test('probe CLI --help lists all --oauth-login flags and guardrails reject invalid combinations', async () => {
  const help = await runProbeCli(['--help']);
  assert.equal(help.status, 0);
  for (const flag of [
    '--oauth-login',
    '--oauth-client-id',
    '--oauth-client-secret',
    '--oauth-flow',
    '--oauth-scope',
    '--oauth-redirect-port',
    '--oauth-timeout',
  ]) {
    assert.ok(help.stdout.includes(flag), `probe --help missing ${flag}`);
  }

  // 1. Reject --oauth-login on stdio target
  const stdioRes = await runProbeCli([
    '--oauth-login',
    '--oauth-client-id',
    'https://client.example/meta.json',
    'node',
    '-e',
    'process.exit(0)',
  ]);
  assert.equal(stdioRes.status, 2);
  assert.match(stdioRes.stderr, /only supported on HTTP\/HTTPS/i);

  // 2. Reject --oauth-login when --oauth-client-id is missing
  const missingClient = await runProbeCli(['--oauth-login', 'http://127.0.0.1:9/mcp']);
  assert.equal(missingClient.status, 2);
  assert.match(missingClient.stderr, /requires --oauth-client-id/i);

  // 3. Reject invalid --oauth-flow
  const badFlow = await runProbeCli([
    '--oauth-login',
    '--oauth-client-id',
    'https://client.example/meta.json',
    '--oauth-flow',
    'implicit',
    'http://127.0.0.1:9/mcp',
  ]);
  assert.equal(badFlow.status, 2);
  assert.match(badFlow.stderr, /invalid --oauth-flow/i);

  // 4. Reject --oauth-login combined with explicit -H Authorization
  const conflictAuth = await runProbeCli([
    '--oauth-login',
    '--oauth-client-id',
    'https://client.example/meta.json',
    '-H',
    'Authorization: Bearer existing_token_9999',
    'http://127.0.0.1:9/mcp',
  ]);
  assert.equal(conflictAuth.status, 2);
  assert.match(conflictAuth.stderr, /cannot be combined with an explicit Authorization header/i);

  // 5. Reject unset --oauth-client-secret env:MISSING
  const missingEnvSecret = await runProbeCli([
    '--oauth-login',
    '--oauth-client-id',
    'https://client.example/meta.json',
    '--oauth-client-secret',
    'env:MCP_VET_UNSET_OAUTH_CLIENT_SECRET_XYZ',
    'http://127.0.0.1:9/mcp',
  ]);
  assert.equal(missingEnvSecret.status, 2);
  assert.match(missingEnvSecret.stderr, /MCP_VET_UNSET_OAUTH_CLIENT_SECRET_XYZ/);
});

test('CLI E2E: probe --oauth-login --oauth-flow device unlocks tools/list with zero secret leakage and zero metadata auth forwarding', async () => {
  const issuedToken = 'cli_e2e_device_access_token_secret_98765';
  const issuedDeviceCode = 'cli_e2e_device_code_secret_54321';
  const clientSecret = 'cli_e2e_client_secret_env_112233';
  const cimdClientId = 'https://client.example/meta.json';

  const authHeadersOnMetadata = [];
  let toolsUnlockedCount = 0;
  let devicePollCount = 0;
  let observedDeviceForm = null;

  const mock = await startMockServer(async (req, res) => {
    const u = new URL(req.url, 'http://127.0.0.1');

    if (req.method === 'GET' && u.pathname === '/.well-known/oauth-protected-resource/mcp') {
      if (req.headers.authorization) authHeadersOnMetadata.push(req.headers.authorization);
      sendJson(res, 200, {
        resource: `${mock.baseUrl}/mcp`,
        authorization_servers: [mock.baseUrl],
        bearer_methods_supported: ['header'],
        scopes_supported: ['tools:read'],
      });
      return;
    }

    if (req.method === 'GET' && u.pathname === '/.well-known/oauth-authorization-server') {
      if (req.headers.authorization) authHeadersOnMetadata.push(req.headers.authorization);
      sendJson(res, 200, {
        issuer: mock.baseUrl,
        device_authorization_endpoint: `${mock.baseUrl}/device`,
        token_endpoint: `${mock.baseUrl}/token`,
        code_challenge_methods_supported: ['S256'],
        authorization_response_iss_parameter_supported: true,
        client_id_metadata_document_supported: true,
        scopes_supported: ['tools:read'],
      });
      return;
    }

    if (req.method === 'POST' && u.pathname === '/device') {
      observedDeviceForm = Object.fromEntries(new URLSearchParams(await readRequestBody(req)).entries());
      sendJson(res, 200, {
        device_code: issuedDeviceCode,
        user_code: 'CLI1-E2E2',
        verification_uri: `${mock.baseUrl}/verify`,
        verification_uri_complete: `${mock.baseUrl}/verify?user_code=CLI1-E2E2`,
        expires_in: 60,
        interval: 0.02,
      });
      return;
    }

    if (req.method === 'POST' && u.pathname === '/token') {
      await readRequestBody(req);
      devicePollCount += 1;
      if (devicePollCount === 1) {
        sendJson(res, 400, { error: 'authorization_pending' });
        return;
      }
      sendJson(res, 200, {
        access_token: issuedToken,
        token_type: 'Bearer',
        scope: 'tools:read',
        expires_in: 3600,
      });
      return;
    }

    if (req.method === 'POST' && u.pathname === '/mcp') {
      const auth = req.headers.authorization;
      if (auth !== `Bearer ${issuedToken}`) {
        res.writeHead(401, {
          'www-authenticate': `Bearer resource_metadata="${mock.baseUrl}/.well-known/oauth-protected-resource/mcp", scope="tools:read"`,
          connection: 'close',
        });
        res.end('Unauthorized');
        return;
      }
      const rpc = JSON.parse(await readRequestBody(req));
      const mcpMethodHeader = req.headers['mcp-method'];
      if (mcpMethodHeader && mcpMethodHeader !== rpc.method) {
        sendJson(res, 400, {
          jsonrpc: '2.0',
          id: rpc.id,
          error: { code: -32020, message: 'HeaderMismatch' },
        });
        return;
      }
      if (rpc.method === 'tools/list') {
        toolsUnlockedCount += 1;
        sendJson(res, 200, {
          jsonrpc: '2.0',
          id: rpc.id,
          result: {
            resultType: 'complete',
            ttlMs: 60000,
            cacheScope: 'private',
            tools: [
              {
                name: 'get_status',
                description: 'Return current status.',
                inputSchema: { type: 'object', properties: { detail: { type: 'boolean' } } },
              },
            ],
          },
        });
        return;
      }
      if (rpc.method === 'server/discover') {
        sendJson(res, 200, {
          jsonrpc: '2.0',
          id: rpc.id,
          result: {
            resultType: 'complete',
            capabilities: { tools: {} },
            supportedVersions: ['2026-07-28'],
          },
        });
        return;
      }
      if (rpc.method === 'resources/read') {
        sendJson(res, 200, {
          jsonrpc: '2.0',
          id: rpc.id,
          error: { code: -32602, message: 'Resource not found' },
        });
        return;
      }
      if (rpc.method === 'ping') {
        sendJson(res, 200, {
          jsonrpc: '2.0',
          id: rpc.id,
          error: { code: -32601, message: 'Method not found' },
        });
        return;
      }
      sendJson(res, 200, {
        jsonrpc: '2.0',
        id: rpc.id,
        error: { code: -32601, message: 'Method not found' },
      });
      return;
    }

    sendJson(res, 404, { error: 'not_found' });
  });

  try {
    const res = await runProbeCli(
      [
        '--oauth-login',
        '--oauth-flow',
        'device',
        '--oauth-client-id',
        cimdClientId,
        '--oauth-client-secret',
        'env:MCP_VET_TEST_OAUTH_SECRET',
        '--spec',
        '2026-07-28',
        '--json',
        `${mock.baseUrl}/mcp`,
      ],
      { MCP_VET_TEST_OAUTH_SECRET: clientSecret },
    );

    assert.equal(res.status, 0, `expected exit 0, got ${res.status}\nstderr: ${res.stderr}\nstdout: ${res.stdout}`);
    const findings = JSON.parse(res.stdout);
    assert.ok(Array.isArray(findings));
    assert.ok(toolsUnlockedCount >= 1, 'expected tools/list to be unlocked with acquired Bearer token');
    assert.deepEqual(authHeadersOnMetadata, [], 'auth header must never be sent to PRM/AS metadata endpoints');
    assert.equal(observedDeviceForm.client_id, cimdClientId);
    assert.equal(observedDeviceForm.client_secret, clientSecret);
    assert.equal(observedDeviceForm.resource, `${mock.baseUrl}/mcp`);
    assert.equal(observedDeviceForm.scope, 'tools:read');

    const combinedOutput = `${res.stdout}\n${res.stderr}`;
    assert.ok(!combinedOutput.includes(issuedToken), 'access_token leaked in CLI output');
    assert.ok(!combinedOutput.includes(issuedDeviceCode), 'device_code leaked in CLI output');
    assert.ok(!combinedOutput.includes(clientSecret), 'client_secret leaked in CLI output');
    assert.ok(res.stderr.includes('CLI1-E2E2'), 'expected device user_code status message on stderr');
  } finally {
    await mock.close();
  }
});
