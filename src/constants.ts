import * as fs from 'node:fs';
import * as path from 'node:path';

export const SPEC_DATE = 'July 28, 2026';
export const SPEC_URL =
  'https://blog.modelcontextprotocol.io/posts/2026-07-28-release-candidate/';
/**
 * The FINAL 2026-07-28 changelog, at the DATED permalink. The dated URL 404'd
 * on release day (0.9.0 cited /specification/draft/) but resolves since —
 * re-verified 2026-08-01 with the full final Key Changes list. A /draft/ URL
 * silently drifts at the next revision, so a test asserts no rule cites one.
 * The exact sentences every rule cites are pinned in docs/SPEC-2026-07-28.md.
 */
export const CHANGELOG_URL = 'https://modelcontextprotocol.io/specification/2026-07-28/changelog';
/** MCP 2026-07-28 Security Best Practices — canonical reference for SEC_* checks. */
export const SECURITY_BEST_PRACTICES_URL =
  'https://modelcontextprotocol.io/specification/2026-07-28/basic/security_best_practices';
/** Registry of Deprecated features — the source of truth for removal windows. */
export const DEPRECATED_REGISTRY_URL = 'https://modelcontextprotocol.io/specification/2026-07-28/deprecated';
export const SEP_2106_URL = 'https://modelcontextprotocol.io/seps/2106-json-schema-2020-12';
/** SEP-2468 — iss validation before redeeming the authorization code (RFC 9207). */
export const SEP_2468_URL = 'https://github.com/modelcontextprotocol/modelcontextprotocol/pull/2468';
/** SEP-837 — required application_type during Dynamic Client Registration. */
export const SEP_837_URL = 'https://github.com/modelcontextprotocol/modelcontextprotocol/pull/837';
/** SEP-2352 — client credentials keyed by (and bound to) the issuing AS. */
export const SEP_2352_URL = 'https://github.com/modelcontextprotocol/modelcontextprotocol/pull/2352';
/** PR #2858 — DCR deprecated in favour of Client ID Metadata Documents (no SEP number). */
export const PR_2858_URL = 'https://github.com/modelcontextprotocol/modelcontextprotocol/pull/2858';
export const JSON_SCHEMA_2020_12 = 'https://json-schema.org/draft/2020-12/schema';
/**
 * The Python SDK v1→v2 migration guide — the canonical old→new mapping every
 * PY_SDK_V1 rule quotes (re-verified 2026-08-26). Anchors below point into it;
 * the #fastmcp one is the URL the v2 SDK's own ModuleNotFoundError cites.
 */
export const PY_SDK_MIGRATION_URL = 'https://py.sdk.modelcontextprotocol.io/v2/migration/';
export const PY_SDK_RELEASES_URL = 'https://github.com/modelcontextprotocol/python-sdk/releases';
/** Latest v2 release, named in the informational line when a project still declares v1. */
export const PY_SDK_LATEST_V2 = 'v2.1.1';
export const PY_SDK_LATEST_V2_DATE = '2026-08-25';
/**
 * The TypeScript SDK v1→v2 migration guide — the canonical old→new mapping
 * every TS_SDK_V1 rule quotes (docs/migration/upgrade-to-v2.md, re-verified
 * 2026-09-04). The URL is the published VERSIONED permalink: the /v2/ tree is
 * frozen for the 2.x line, unlike a /draft/ one, and a test asserts no rule
 * cites /draft/.
 */
export const TS_SDK_MIGRATION_URL =
  'https://ts.sdk.modelcontextprotocol.io/v2/migration/upgrade-to-v2.html';
/**
 * The packages that replaced the monolithic @modelcontextprotocol/sdk, and the
 * day they all went stable on npm (registry `time` field, re-verified
 * 2026-09-04: every one of them 2026-07-27T23:55Z). Named in the informational
 * line when a project still declares v1.
 */
export const TS_SDK_V2_PACKAGES =
  '@modelcontextprotocol/client, @modelcontextprotocol/server and @modelcontextprotocol/core';
export const TS_SDK_LATEST_V2 = '2.0.0';
export const TS_SDK_V2_DATE = '2026-07-27';
/** The v1 monolith, still published (1.30.0) and still a valid pin. */
export const TS_SDK_V1_PACKAGE = '@modelcontextprotocol/sdk';

/**
 * Agent Plugins 1.0 (GA in VS Code / Copilot CLI / the Copilot SDK and app on
 * 2026-08-12). The two canonical machine-readable schemas are vendored under
 * schemas/agent-plugins/1.0.0/ (fetched 2026-08-18) so `mcp-vet plugin`
 * validates offline; the skill-layout rules are spec prose, pinned verbatim in
 * schemas/agent-plugins/1.0.0/skill-layout.md.
 */
export const AGENT_PLUGINS_SPEC_URL = 'https://agent-plugins.org/specification';
export const AGENT_PLUGINS_PLUGIN_SCHEMA_URL =
  'https://agent-plugins.org/schemas/1.0.0/plugin.schema.json';
export const AGENT_PLUGINS_MCP_SCHEMA_URL =
  'https://agent-plugins.org/schemas/1.0.0/mcp.schema.json';
/**
 * agent-plugins-spec#77 — the published plugin.schema.json rejects two
 * manifests that §5.2 (unknown top-level fields) and §8.1 (non-object
 * extensions) require clients to report, ignore, and keep loading. The
 * TOLERATED envelope severity exists because of this schema/spec split.
 */
export const AGENT_PLUGINS_ISSUE_77_URL =
  'https://github.com/agentplugins/agent-plugins-spec/issues/77';
/** agent-plugins-spec#76 — the name pattern's lookahead does not compile under RE2 (Go). */
export const AGENT_PLUGINS_ISSUE_76_URL =
  'https://github.com/agentplugins/agent-plugins-spec/issues/76';

/** MCP Apps (@modelcontextprotocol/ext-apps) extension overview, v2.2.0 release notes, and GHSA-h9j8-vj8g-v3gg advisory. */
export const EXT_APPS_SPEC_URL = 'https://modelcontextprotocol.io/extensions/apps/overview';
export const EXT_APPS_V220_URL = 'https://github.com/modelcontextprotocol/ext-apps/releases/tag/v2.2.0';
export const GHSA_H9J8_URL =
  'https://github.com/modelcontextprotocol/ext-apps/security/advisories/GHSA-h9j8-vj8g-v3gg';

/** MCP 2026-07-28 HTTP authorization specification & RFC 9728 (re-verified 2026-12-16). */
export const AUTH_SPEC_URL = 'https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization';
export const AUTH_DISCOVERY_SPEC_URL =
  'https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/authorization-server-discovery';
export const AUTH_CLIENT_REG_SPEC_URL =
  'https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/client-registration';
export const AUTH_SECURITY_SPEC_URL =
  'https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/security-considerations';
export const RFC_9728_URL = 'https://datatracker.ietf.org/doc/html/rfc9728';

/**
 * 2026-07-28 changes that are real but NOT reliably detectable by static token
 * analysis — surfaced to the user so the tool is honest about its scope rather
 * than implying "clean === fully migrated".
 */
export const MANUAL_REVIEW: string[] = [
  'the long-lived server→client SSE push channel is removed (a server may only send requests while handling one); subscriptions/listen replaces it',
  'every result must carry `resultType`, and the cacheable list results must carry `ttlMs` + `cacheScope` — `mcp-vet probe --spec 2026-07-28` checks a running server',
  'MRTR replaces server-initiated requests: return resultType "input_required" with inputRequests; the client retries with inputResponses (`mcp-vet fixtures` emits a fixture)',
  'Streamable HTTP now requires Mcp-Method and Mcp-Name headers that mirror the JSON-RPC body',
  'tool inputSchema/outputSchema may now be full JSON Schema 2020-12 (do not auto-dereference external $ref) — `mcp-vet probe <server>` checks the dialect of a running server',
];

/** Resolve the package version from package.json, tolerating layout differences. */
export function getVersion(): string {
  const candidates = [
    path.join(__dirname, '..', 'package.json'), // dist/ -> package.json
    path.join(__dirname, '..', '..', 'package.json'),
  ];
  for (const c of candidates) {
    try {
      const pkg = JSON.parse(fs.readFileSync(c, 'utf8'));
      if (pkg && typeof pkg.version === 'string') return pkg.version;
    } catch {
      /* try next */
    }
  }
  return '0.0.0';
}
