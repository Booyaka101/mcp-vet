# Changelog

All notable changes to `mcp-vet` are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres
to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.22.0] - 2027-01-01

### Added

- Prompt and resource security scanning (`src/security.ts`, `src/probe.ts`, `src/index.ts`):
  - Added `inspectPromptMetadata()` and `inspectResourceMetadata()` sharing `inspectTextSecurity()` via extracted `collectStringFields()` and `runMetadataSecurityChecks()` helpers to evaluate prompt `name`, `title`, `description`, and `arguments[]` entries plus resource/template `name`, `title`, `uri`/`uriTemplate`, and `description` with `SEC_HIDDEN_UNICODE`, `SEC_TOOL_POISONING`, and `SEC_SENSITIVE_PATH_EXFIL`.
  - Added `prompts`, `promptCount`, `resources`, and `resourceCount` to `ProbeResult` (defaulting to `[]` / `0` on `-32601 Method not found` and HTTP 401/403 skips). `probeServer()` now performs best-effort `prompts/list`, `resources/list` (memoized and reused with `inspectProbeApps` so it is never sent twice), and `resources/templates/list` discovery under both `2025-11-25` and `2026-07-28`.
- Additive prompt and resource pinning (`src/pinning.ts`, `src/client-audit.ts`, `src/pin-cli.ts`, `src/index.ts`):
  - Kept `PinLockfile.schemaVersion: 1` and existing `tools` format unchanged so existing `.mcp-vet-pins.json` and `.mcp-vet-pins.dsse.json` lockfiles continue verifying with zero false positives.
  - Added optional `prompts` and `resources` maps (keyed by prompt name and resource `uri` or `uriTemplate`), `hashPromptDefinition()`, `hashResourceDefinition()`, `extractCanonicalPrompt()`, `extractCanonicalResource()`, and additive in-toto subject bindings (`prompt:<name>`, `resource:<key>`), flagging added, removed, and mutated entries as `SEC_TOOL_PIN_MISMATCH`.
  - Added `promptCount` and `resourceCount` to `ProbedServerSummary`, `signPinFile()`, and `mcp-vet pin sign/verify` output, plus `pinnedPrompts` and `pinnedResources` on `savePinFile()` and `ClientAuditResult.pinWritten`.
- Expanded AI-client auto-discovery and zero-dependency Codex TOML parsing (`src/client-audit.ts`, `src/audit-cli.ts`):
  - Extended `discoverClientConfigCandidates()` and `inferClientFromPath()` for OpenAI Codex CLI (`codex`: `~/.codex/config.toml`, `<cwd>/.codex/config.toml`, and `CODEX_HOME/config.toml` when no `homeDir` override is set), VS Code Insiders (`vscode-insiders`: `Code - Insiders/User/mcp.json` and `settings.json`, JSONC), Cline (`cline`: `saoudrizwan.claude-dev/settings/cline_mcp_settings.json`), and Roo Code (`roo-code`: `rooveterinaryinc.roo-cline/settings/mcp_settings.json`).
  - Added `parseCodexMcpToml()` supporting `[mcp_servers.<name>]`, quoted names, `.env`, `.http_headers`, `.env_http_headers`, inline tables, dotted keys, multiline arrays/strings, `bearer_token_env_var`, `enabled = false`, `#` comments, and exact 1-indexed line numbers. Recognized token formats pasted into env-ref fields (`bearer_token_env_var`, `env_http_headers`) are flagged as `SEC_CLIENT_SECRET_LITERAL` and redacted.

## [0.21.2] - 2026-12-30

### Fixed

- Unquote string-literal and static computed object property names (`'ui/resourceUri'`, `['ui/resourceUri']`, `'io.modelcontextprotocol/ui'`, `'clipboard-write'`) in `safePropName` (`src/ts-analyzer.ts`) and ignore dynamic computed keys (`[RESOURCE_URI_META_KEY]`, `[MY_PERM]`) instead of treating their bracketed text as literal key names.
- Preserve and validate deprecated flat `_meta["ui/resourceUri"]` separately from nested `_meta.ui.resourceUri` in `extractUiMeta`, `inspectProbeApps`, and static `applyAppRules` (`src/apps.ts`), so tools carrying both keys during migration report the exact flat key name/value and still fail `app-invalid-resource-uri` if the flat URI is malformed.
- Handle ES6 shorthand properties, object spreads, dynamic keys, and `as const` / `satisfies` / non-null type assertions in TypeScript MCP Apps AST extraction (`src/ts-analyzer.ts`) and dict unpacking (`**base`), dynamic dict keys, plus `@mcp.tool(meta=...)` / sibling flat `ui/resourceUri` placement checks in Python (`src/python/mcp_ast_scan.py`): avoids false-positive `MCP_APP_INVALID_ENTRYPOINT`, `MCP_APP_INVALID_PERMISSIONS`, and `MCP_APP_MISSING_MIME_PROFILE` on shorthand/spread/computed-key objects (including `[{ ...baseEp, title }]`, `[{ type }]`, `[RESOURCE_URI_META_KEY]`, and `{ [MY_PERM]: {} }`) while catching `as const` / `satisfies` metadata, shorthand misplaced tool metadata (`{ resourceUri, csp }`), and `{ appCapabilities: { availableDisplayModes } }`.
- Match optional chaining (`appCapabilities?.availableDisplayModes`) and quoted `'appCapabilities'` keys inside HTML inline `<script>` blocks (`src/apps.ts`).
- Join multiple validation issues per static `_meta.ui` property (`display-modes`, `permissions`, `visibility`, `entrypoints`) in `applyAppRules` (`src/apps.ts`) instead of silently dropping secondary issues on the same `(line, col, rule)` deduplication key.
- Format `null` as `got null` (instead of `got object`) in `validateDisplayModes` (`src/apps.ts`) to match the other v2.2.0 validators.
- Updated `README.md` Detection Rules table (`13 (+1 probe)` `MCP_APP_*` rules) and Programmatic API export list to match the `0.21.0` ext-apps v2.2.0 API surface.

## [0.21.1] - 2026-12-30

### Fixed

- Updated the `@ts-morph/common` `minimatch` override floor to `^11.0.25` and locked `minimatch@11.0.28`, `@isaacs/nonrecursive-glob-match@1.1.13`, and `brace-expansion@5.1.6` to resolve Dependabot alert #38 while clearing the 72h dependency cooldown guard.

## [0.21.0]

### Added

- Full `@modelcontextprotocol/ext-apps` v2.2.0 metadata, placement, permissions, visibility, entrypoint, and display-mode validation across static TS/JS/TSX (`src/ts-analyzer.ts`), Python (`src/python/mcp_ast_scan.py`), HTML (`src/apps.ts`), and live `mcp-vet probe` runs (`src/probe.ts`, `src/apps.ts`), with zero Chromium and zero new runtime dependencies.
- Seven new shared MCP Apps rules registered in `AppRuleId`/`ALL_APP_RULE_IDS`, `RuntimeRuleId`/`ALL_RUNTIME_RULE_IDS`, `APP_RULES`, `RUNTIME_RULES`, `schema/mcpvetrc.schema.json`, and `src/index.ts`, anchored to `EXT_APPS_SPEC_URL` and `EXT_APPS_V220_URL` (`src/constants.ts`):
  - `MCP_APP_TOOL_RESOURCE_META` / `app-tool-resource-meta` (`BREAKING` / `ERROR`): flags resource-only `_meta.ui` keys (`csp`, `permissions`, `domain`, `prefersBorder`, `availableDisplayModes`, `preferredDisplayMode`) declared on tools instead of `ui://` resources, where hosts silently ignore them.
  - `MCP_APP_INVALID_DISPLAY_MODE` / `app-invalid-display-mode` (`BREAKING` / `ERROR`): validates `_meta.ui.availableDisplayModes` and `_meta.ui.preferredDisplayMode` against `McpUiDisplayMode` (`"inline" | "fullscreen" | "pip"`), including non-empty array checks and sibling `availableDisplayModes` membership.
  - `MCP_APP_DEPRECATED_CAP_DISPLAY_MODES` / `app-deprecated-cap-display-modes` (`DEPRECATED` / `WARN`): flags deprecated `appCapabilities.availableDisplayModes` and `new App(info, { availableDisplayModes })` in ext-apps-gated TS/JS/TSX and HTML inline `<script>` blocks.
  - `MCP_APP_INVALID_PERMISSIONS` / `app-invalid-permissions` (`BREAKING` / `ERROR`): validates `_meta.ui.permissions` keys (`camera`, `microphone`, `geolocation`, `clipboardWrite`) as plain `{}` objects, catching boolean values (`camera: true`), arrays, kebab-case `"clipboard-write"`, and unknown keys.
  - `MCP_APP_INVALID_VISIBILITY` / `app-invalid-visibility` (`BREAKING` / `ERROR`): validates tool `_meta.ui.visibility` against `McpUiToolVisibility` (`"model" | "app"`).
  - `MCP_APP_DEPRECATED_FLAT_URI` / `app-deprecated-flat-uri` (`DEPRECATED` / `WARN`): flags deprecated flat `_meta["ui/resourceUri"]` while still validating its `ui://` URI value.
  - `MCP_APP_INVALID_ENTRYPOINT` / `app-invalid-entrypoint` (`BREAKING` / `ERROR`): validates v2.2.0 tool `_meta.ui.entrypoints` against `McpUiEntrypoint[]` (`{ type: "global" | "thread" | "<reverse-domain>/<name>" }`) and flags tools declaring `entrypoints` without a valid `ui://` `resourceUri`.
- Best-effort `resources/list` inspection in `inspectProbeApps` (`src/apps.ts`, `src/probe.ts`), tolerating `-32601 Method not found` while validating connection-time `ui://` entries alongside `resources/read` `contents[]`.
- Exported `EXT_APPS_V220_URL`, `RESOURCE_ONLY_UI_KEYS`, `validateToolResourceMetaPlacement`, `validateDisplayModes`, `validateAppPermissions`, `validateToolVisibility`, and `validateToolEntrypoints` from `src/index.ts`.

### Fixed

- Moved `csp` and `domain` from tool metadata onto `ui://` resources in `mcp-vet`'s own clean MCP Apps test fixtures (`test/apps-fixtures/clean-server/server.ts`, `test/probe-fixtures/server-apps.mjs`, and `test/probe-fixtures/server-http.mjs`) so clean fixtures reflect the spec's resource-level metadata placement.

## [0.20.0]

### Added

- Reusable Zeller delta-debugging (`ddmin`) shrinker (`src/ddmin.ts`) exporting `ddmin` and `shrinkJsonPayload` to reduce failing multi-step call sequences and multi-key JSON payloads (including nested arrays and long strings) into 1-minimal reproducers within a configurable evaluation budget.
- Deterministic stateful negative-space protocol and `readOnlyHint: true` JSON Schema 2020-12 wire fuzzer (`src/fuzz.ts`, `src/probe.ts`, `src/probe-cli.ts`) enabled via `mcp-vet probe --fuzz [--seed <n>] [--fuzz-cases <n>]`:
  - Exercises `2026-07-28` routing header mismatches (`Mcp-Method`, `Mcp-Name`, `MCP-Protocol-Version`, unexpected `Mcp-Name` on list calls), removed `2026-07-28` methods (`ping`, `logging/setLevel`, `resources/subscribe`, `resources/unsubscribe`, `tasks/list`, `tasks/result`, `2026-07-28` `initialize`), removed `Mcp-Session-Id` response header minting, and multi-step stateful call sequences.
  - Generates deterministic seeded JSON Schema 2020-12 boundary inputs (`$defs`/`$ref`, `allOf`, `prefixItems`, numeric/string bounds, `enum`/`const`, `required`, `additionalProperties: false`, `dependentRequired`, `uniqueItems`) strictly for tools with `annotations.readOnlyHint === true && annotations.destructiveHint !== true`, never invoking non-readOnly or destructive tools.
  - Shrinks failing wire sequences and tool argument payloads via `ddmin` into minimal reproducible wire transcripts, and registers four runtime rules (`src/types.ts`, `src/rules.ts`): `fuzz-protocol-accepted` (`ERROR`), `fuzz-server-crash` (`ERROR`), `fuzz-readonly-mutation` (`ERROR`), and `fuzz-schema-boundary` (`WARN`).
- DSSE v1.0 / in-toto Statement v1 Ed25519 signed tool-contract pinning (`src/pinning.ts`, `src/pin-cli.ts`, `src/cli.ts`, `src/client-audit.ts`, `src/audit-cli.ts`) verified offline using Node 22 built-in `node:crypto` with zero external crypto dependencies:
  - Implements exact DSSE v1.0 Pre-Authentication Encoding (`dssePae`), SPKI DER SHA-256 key IDs (`computePublicKeyId`), Ed25519 keypair generation (`generateEd25519KeyPair`), in-toto subject digest binding (`buildInTotoStatement`), signing (`signPinLockfile`, `signPinFile`), and offline verification (`verifyDsseEnvelope`, `verifySignedPinFile`) with structured error codes (`INVALID_ENVELOPE`, `INVALID_KEY`, `KEY_MISMATCH`, `SIGNATURE_INVALID`, `SUBJECT_MISMATCH`).
  - Adds `mcp-vet pin keygen`, `mcp-vet pin sign`, and `mcp-vet pin verify` (supporting offline signature checks, `--compare <pinfile>` schema-drift diffing, and `--probe` live server checks).
  - Adds opt-in `--sign-key <private.pem>` (for `--pin`) and `--verify-key <public.pem>` (for `--verify-pins`) to `mcp-vet audit --probe`, refusing unsigned lockfiles when `--verify-key` is supplied to prevent signature-downgrade bypasses while keeping plain SHA-256 `.mcp-vet-pins.json` lockfiles 100% backwards-compatible.
- Exported `ddmin`, `fuzz`, and DSSE `pinning` APIs from `src/index.ts`, added unit and end-to-end mock-server tests in `test/ddmin.test.mjs`, `test/fuzz.test.mjs`, and `test/pinning-dsse.test.mjs`, and documented `--fuzz` and `mcp-vet pin` in `README.md`.

## [0.19.0]

### Added

- Repeatable `-H, --header <Name: value>` flag on `mcp-vet probe` (`src/probe-cli.ts`, `src/probe.ts`, `parseProbeHeaders`) supporting `env:VAR`, `Bearer env:VAR`, `${env:VAR}`, and literal header values for authenticated Streamable HTTP probing. Invalid header syntax or missing/empty `env:` variables exit `2`.
- Plain `http://` security guard on `mcp-vet probe` and `mcp-vet audit --probe` (`--allow-insecure-http`): refuses sending auth/credential headers over plaintext `http://` to non-loopback hosts (exempting `localhost`, `127.0.0.0/8`, and `[::1]`) unless `--allow-insecure-http` is explicitly passed (which emits a warning on stderr unless `--quiet` and records a note). Target auth headers are never forwarded to Protected Resource Metadata (PRM) or Authorization Server (AS) metadata endpoints, and secret header values are redacted via `redactSecretsInText` across terminal output, `--json`, `--sarif`, notes, pin lockfiles, and `ProbeError` messages.
- HTTP `401 Unauthorized` and HTTP `403 Forbidden` (`error="insufficient_scope"`) `WWW-Authenticate` challenge capture (`parseWwwAuthenticateChallenges` in `src/probe.ts`) handling quoted strings, escaped quotes, unquoted tokens, and multi-challenge headers ahead of RFC 9728 `/.well-known/oauth-protected-resource` fallbacks, plus OIDC Discovery 1.0 fallback endpoints alongside RFC 8414.
- Seven new `RuntimeRuleId` entries (`src/types.ts`, `src/rules.ts`, `src/constants.ts`) expanding the `mcp-vet probe --spec 2026-07-28` compliance suite to 21 checks:
  - `auth-missing-resource-metadata` (`ERROR`): fires when an HTTP `401` or `403 insufficient_scope` endpoint yields neither a valid `resource_metadata` URL nor a working `/.well-known/oauth-protected-resource` document with a non-empty `authorization_servers` array, or fails canonical RFC 9728 section 3.3 `resource` URI matching (`canonicalizeResourceUri` / `matchCanonicalResourceUri`: lowercase scheme/host, default `:443`/`:80` port stripping, fragment/userinfo rejection, trailing-slash normalization, and exact or hierarchical parent path matching).
  - `auth-insecure-resource-metadata` (`ERROR`): fires when a discovered `WWW-Authenticate` `resource_metadata` URL uses plain `http://` on a non-loopback host, refusing to fetch it unless `--allow-insecure-http` is set (never sending auth headers either way).
  - `auth-unsupported-bearer-method` (`ERROR`): fires when PRM advertises `bearer_methods_supported` without `"header"` (RFC 6750 / MCP OAuth 2.1 Authorization header requirement).
  - `auth-scope-mismatch` (`WARN`): fires when `WWW-Authenticate` `scope="..."` names a scope missing from PRM `scopes_supported` (falling back to discovered AS `scopes_supported` when PRM omits it).
  - `auth-insufficient-scope-missing-scope` (`WARN`): fires when an HTTP `403` `error="insufficient_scope"` challenge omits a non-empty `scope="..."` parameter.
  - `auth-missing-pkce-s256` (`ERROR`): audits every valid unique issuer in PRM `authorization_servers[]` and flags any AS omitting `code_challenge_methods_supported` containing `"S256"` (naming the failing issuer URL).
  - `auth-missing-cimd` (`WARN`): audits every valid unique issuer in PRM `authorization_servers[]` and flags standalone AS metadata (without `registration_endpoint`) omitting `"client_id_metadata_document_supported": true` (complementing `dcr-still-advertised`).
- Graceful HTTP `401` and HTTP `403 insufficient_scope` completion in `probeServer()` (`src/probe.ts`, `src/reporters.ts`): under `--spec 2026-07-28`, skips MCP JSON-RPC calls (`tools/list`, `server/discover`, `resources/read`, MCP Apps, and RPC checks 1-10 + `legacy-sse-transport`), runs OAuth discovery and scope validation without forwarding auth headers, sets `toolCount: 0` / `tools: []`, `unauthenticated: true` (plus `insufficientScope: true` on `403`), records `unauthenticated-tool-probe-skipped` or `insufficient-scope-tool-probe-skipped`, and returns a complete `ProbeResult` so exit status follows `--fail-on`.
- Interactive OAuth 2.1 token acquisition (`src/oauth-login.ts`, `src/probe-cli.ts`, `src/index.ts`) via `--oauth-login`, `--oauth-client-id <id>`, `--oauth-client-secret <secret>` (with `env:VAR` / `${env:VAR}` expansion), `--oauth-flow <auto|browser|device>`, `--oauth-scope <scopes>`, `--oauth-redirect-port <port>`, and `--oauth-timeout <ms>`: supports CIMD + PKCE `S256` browser loopback callback and RFC 8628 Device Authorization Grant, enforces mandatory PKCE `S256`, constant-time `state` verification, RFC 9207 `iss` checks, RFC 8707 `resource` parameters, non-loopback plain `http://` refusal, and complete token/secret redaction.
- Upgraded `mcp-vet audit --probe` static client `headers` forwarding (`src/client-audit.ts`, `src/audit-cli.ts`): supports `${env:VAR}`, `${VAR}`, `env:VAR`, `<Scheme> env:VAR`, `${workspaceFolder}`, and `${userHome}` expansion with CR/LF/NUL rejection, clean per-server failure notes for unset/empty env vars without sending placeholders or aborting sibling servers, `--allow-insecure-http` flag with stderr warning wiring, zero auth forwarding to `.well-known` metadata endpoints, and full secret redaction across terminal, notes, findings, `--json`, `--sarif`, and pin lockfiles.
- Offline Node HTTP server tests across `test/probe.test.mjs`, `test/oauth-login.test.mjs` (added to `npm test`), and `test/audit.test.mjs` covering multi-AS auditing, `bearer_methods_supported`, `scopes_supported` (PRM + AS fallback), HTTP `403 insufficient_scope`, non-loopback plain `http://` `resource_metadata` refusal, canonical RFC 9728 URI normalization, interactive browser PKCE and device-grant `--oauth-login` flows, and `audit --probe` header forwarding with zero secret leaks.

### Fixed

- Preserve HTTP `401` and `403` status and `WWW-Authenticate` headers in `openHttp`, `tryStateless`, and `tryClassic` (`src/probe.ts`) even when responses return empty bodies, plain text, or OAuth JSON error payloads instead of folding them into opaque transport errors.
- Guard `redactSecretsInText` (`src/security.ts`) against redacting `env:VAR` placeholders, generic `"Bearer token"` prose, and `WWW-Authenticate` parameter prefixes (`resource_metadata=`, `realm=`, `scope=`, `error=`).
- Update `test/probe-fixtures/server-http.mjs` `auth-legacy` / `auth-migrated` AS metadata fixtures to include `code_challenge_methods_supported: ['S256']`.

## [0.18.1]

### Fixed

- Send `Mcp-Name` on `2026-07-28` Streamable HTTP `resources/read` calls (plus `tools/call` and `prompts/get` if issued) in `src/probe.ts`, using plain visible ASCII or `=?base64?<utf8-base64>?=` encoding (`encodeRoutingHeaderValue` / `mcpNameForRequest`), so strict `2026-07-28` servers do not reject `checkResourceErrorCode` or MCP Apps `ui://` resource checks with `-32020 HeaderMismatch`.
- Update `CONFORMANCE_FIXTURES` in `src/conformance.ts` to emit the final `2026-07-28` namespaced `_meta` keys (`io.modelcontextprotocol/protocolVersion`, `io.modelcontextprotocol/clientInfo`, `io.modelcontextprotocol/clientCapabilities`), include `MCP-Protocol-Version: 2026-07-28` on `2026-07-28` fixture headers, and align `09-downgrade-refusal` headers with each step's body (`MCP-Protocol-Version: 2025-11-25` in step 1, and legacy `initialize` without `2026-07-28` routing headers in step 2).

## [0.18.0]

### Added

- Deterministic, zero-Chromium MCP Apps (`@modelcontextprotocol/ext-apps`) validation shared across static source/HTML scanning and live `mcp-vet probe` via `src/apps.ts`.
- New static `AppRuleId` registry (`APP_RULES` in `src/rules.ts`) and `RuntimeRuleId` equivalents (`RUNTIME_RULES` in `src/rules.ts`), linked to `EXT_APPS_SPEC_URL` and `GHSA_H9J8_URL` (`src/constants.ts`):
  - `MCP_APP_INVALID_RESOURCE_URI` / `app-invalid-resource-uri` (`BREAKING` / `ERROR`): flags `_meta.ui.resourceUri` values and `registerAppResource` URIs that do not start with `ui://` (ext-apps#671).
  - `MCP_APP_MISSING_MIME_PROFILE` / `app-missing-mime-profile` (`BREAKING` / `ERROR`): flags `ui://` resource registrations and `resources/read` payloads missing `text/html;profile=mcp-app`.
  - `app-missing-ui-extension` (`WARN`, probe): flags servers exposing `_meta.ui.resourceUri` tools whose `initialize` or `server/discover` capabilities omit `extensions['io.modelcontextprotocol/ui']`.
  - `MCP_APP_UNSAFE_CSP` / `app-unsafe-csp`: flags wildcards (`*`, `https://*`) at `BREAKING`/`ERROR` tier and non-loopback `http://` origins at `DEPRECATED`/`WARN` tier across `_meta.ui.csp` (`connectDomains`, `resourceDomains`, `frameDomains`, `baseUriDomains`), while allowing loopback hosts (`localhost`, `127.0.0.0/8`, `[::1]`).
  - `MCP_APP_INVALID_DOMAIN` / `app-invalid-domain` (`BREAKING` / `ERROR`): validates `_meta.ui.domain` against bare hostnames and `<sha256[:32]>.claudemcpcontent.com` sandbox origins, catching scheme, path, trailing-slash, port, and wildcard typos.
  - `MCP_APP_FRAME_ANCESTORS` / `app-frame-ancestors` (`BREAKING` / `ERROR`): flags `<meta http-equiv="Content-Security-Policy" content="...frame-ancestors...">` tags inside served MCP App HTML.
  - `MCP_APP_FRAME_NAV_ESCAPE` / `app-frame-nav-escape` (`DEPRECATED` / `WARN`): detects `GHSA-h9j8-vj8g-v3gg` frame navigation escape sinks (`window.location =`, `location.href =`, `location.replace`, `location.assign`, and `history.pushState`/`replaceState` with non-`#` targets) across MCP App HTML, inline scripts, and TSX views, with `app.openLink` / hash-routing remediation.
- Precision guards so non-MCP projects stay clean: TS/JS/Python `_meta.ui` rules require MCP context (`@modelcontextprotocol/*`, `mcp`, `fastmcp`, `ui://`, or `io.modelcontextprotocol/ui`), and standalone `.html` files are scanned only when paired with `ui://` references, `ext-apps` usage, or explicit `--apps`.
- Live `probeServer()` integration in `src/probe.ts` that validates tool `_meta.ui`, checks server `capabilities.extensions['io.modelcontextprotocol/ui']`, and deduplicates `resources/read` calls across tools sharing a `ui://` URI.
- `--apps` / `--no-apps` CLI flags, `"apps": false` config toggle (`schema/mcpvetrc.schema.json`), `--only` / `--disable` / inline suppression support (`src/suppress.ts`), SARIF/Markdown/terminal integration (`src/reporters.ts`), and public helper exports (`src/index.ts`).
- Fixture and test coverage in `test/apps-fixtures/`, `test/probe-fixtures/server-apps.mjs`, `test/probe-fixtures/server-http.mjs`, and `test/apps.test.mjs`.

## [0.17.3]

### Changed

- Defang raw prompt-injection trigger phrases in `SEC_TOOL_POISONING` metadata and documentation (`src/rules.ts`, `README.md`, and the `0.16.0` `CHANGELOG.md` entry) so external security scanners do not flag the published npm tarball for documentation strings.

## [0.17.2]

### Fixed

- Stop sending `Mcp-Name: tools/list` on `tools/list` in `mcp-vet probe --spec 2026-07-28` Check 3 (`required-headers`), preventing strict `2026-07-28` servers from rejecting the probe with `-32020`.
- Send `MCP-Protocol-Version` on `2026-07-28` Streamable HTTP requests (`2026-07-28` normally, `2099-01-01` in Check 9) so strict servers match headers against `_meta['io.modelcontextprotocol/protocolVersion']`.
- Update stale `thirteen`-check count references to `fourteen` in `src/cli.ts`, `src/probe-cli.ts`, and `README.md`.

### Added

- `header-mismatch-accepted` (`WARN`) runtime rule in `probe --spec 2026-07-28` Check 3: sends a second `tools/list` with `Mcp-Method: prompts/list`, warning when accepted, emitting `legacy-error-code-renumbered` on pre-final `-32001`, passing on `-32020` / HTTP `400` / header-mismatch errors, and reporting unrelated RPC errors (such as `-32601`) as inconclusive.

## [0.17.1]

### Security

- Replace polynomial-backtracking regular expressions in `detectConfigSecretLiteral` (auth scheme parsing) and `redactSecretsInText` (URL userinfo masking) with linear `O(n)` string scans, resolving both CodeQL `js/polynomial-redos` alerts.

## [0.17.0]

### Added

- `mcp-vet audit` subcommand (`src/audit-cli.ts`, `src/client-audit.ts`) for offline AI-client MCP configuration discovery and auditing across Claude Desktop, Cursor (`~/.cursor/mcp.json`), Claude Code (`.mcp.json` and `~/.claude.json`, including `projects.*.mcpServers`), VS Code (`.vscode/mcp.json` and user `mcp.json`, with JSONC comment/trailing-comma tolerance), Windsurf (`mcp_config.json`), and Gemini CLI (`~/.gemini/settings.json`), plus repeatable `--client-config <path>` and `--home` / `--cwd` (`MCP_VET_HOME` / `MCP_VET_CWD`) overrides.
- Dedicated `AuditRuleId` (`src/types.ts`) and `AUDIT_RULES` (`src/rules.ts`) anchored in `SECURITY_BEST_PRACTICES_URL`, added to `.mcpvetrc.schema.json` (`schema/mcpvetrc.schema.json`), `ConfigRuleId` (`src/config.ts`), and rule suppression sets (`src/suppress.ts`):
  - `SEC_CLIENT_INSECURE_URL`: flags plaintext remote `http://` endpoints (`ERROR`, exempting loopback `localhost`/`127.0.0.1`/`[::1]`) and unsupported schemes (`WARN`).
  - `SEC_CLIENT_SECRET_LITERAL`: warns on plaintext tokens/keys embedded directly in client `env`, `headers`, CLI `args` (`--token`, `--api-key`, standalone token prefixes), or URL `user:pass@` / `?token=` query parameters (`detectConfigSecretLiteral`, `detectArgsSecretLiterals`, `detectUrlSecretLiterals`), while masking secret values across terminal output, probe notices, JSON, and SARIF.
  - `SEC_CROSS_SERVER_SHADOWING`: correlates live tool inventories per client config and across user + workspace configs of the same AI client during `--probe`, reporting `ERROR` for duplicate tool name collisions, general override phrasing, or direct override verbs targeting another server's tool, and `WARN` for cross-server tool name references.
  - `SEC_TOOL_PIN_MISMATCH`: verifies live `tools/list` definitions against a deterministic SHA-256 lockfile (with case-insensitive lookup on Windows) and reports added, removed, and mutated (`name`, `title`, `description`, `inputSchema`, `outputSchema`) fields.
- Opt-in live probing safety gate on `mcp-vet audit`: refuses to spawn stdio servers unless `--probe` is explicitly passed (listing all discovered targets safely), prints launched servers before probing, skips `disabled: true` entries cleanly, expands `${env:VAR}` / `${VAR}` / `%VAR%` runtime placeholders safely when probing, supports `.mcpvetrc.json` (`--config`) plus `--only` and `--disable` filtering, and reuses `probeServer` with optional stdio `env`/`cwd` and HTTP `headers` (`src/probe.ts`).
- Deterministic canonical JSON and SHA-256 tool pinning (`src/pinning.ts`) implementing `canonicalJson`, `extractCanonicalTool`, `hashToolDefinition`, `loadPinFile`, `savePinFile`, `verifyToolPins`, `--pin [file]`, and `--verify-pins [file]` (default `.mcp-vet-pins.json`).
- Exported client-audit, pinning, security correlation, URL validation, and terminal reporting APIs from `src/index.ts`.
- Comprehensive audit, shadowing, redaction (`env`/`headers`/`args`/URL), JSONC, `.mcpvetrc.json`, disabled-server, and rug-pull tests in `test/audit.test.mjs` and `test/audit-fixtures/mock-server.mjs`.

### Changed

- Extracted shared config parsing, line-location, hidden-Unicode sanitization, and URL validation helpers into `src/config-utils.ts`, config-error recording inside `src/client-audit.ts`, and shared `emitSubcommandOutput` / `printGroupedFindings` helpers in `src/reporters.ts`, keeping pairwise new-module `difflib` similarity under 41%.

## [0.16.0]

### Added

- Deterministic, zero-LLM security checks across `mcp-vet probe` (`tools/list`), `mcp-vet plugin` (`skills/<name>/SKILL.md` and bundled server code), and static `mcp-vet` scans (`TS`/`JS`/`Python` source lines and string tokens, plus `SKILL.md` files).
- Shared analyzer module (`src/security.ts`) exporting `inspectTextSecurity`, `inspectToolMetadata`, `inspectHiddenUnicodeLines`, and `sanitizeExcerpt`, covering three rule IDs linked to the MCP `2026-07-28` Security Best Practices spec (`SECURITY_BEST_PRACTICES_URL`):
  - `SEC_HIDDEN_UNICODE`: detects invisible Unicode Tag characters (`U+E0001`-`U+E007F`), explicit Bidi overrides (`U+202D`, `U+202E`), unbalanced Bidi controls, Bidi controls without RTL script, and balanced Bidi formatting alongside genuine RTL text, including hidden Bidi controls inside tool names and schema property keys.
  - `SEC_TOOL_POISONING`: detects prompt-injection markers (override tags such as `&lt;IMPORTANT&gt;` / `&lt;system&gt;`, and instruction-override phrases), user-concealment directives, and imperative cross-tool redirection / shadowing patterns in tool metadata, skills, and string literals.
  - `SEC_SENSITIVE_PATH_EXFIL`: detects references to sensitive credential paths (`~/.ssh`, `id_rsa`, `.aws/credentials`, `.env`, `.npmrc`, `.netrc`, Keychain) inside exfiltration-framed instructions or schema defaults/constants/examples, with guards for legitimate security/SSH tooling and clean `.env.example` / `*.pub` documentation.
- `--no-security` CLI flag on `mcp-vet`, `mcp-vet probe`, and `mcp-vet plugin`, plus `"security": false` config support in `.mcpvetrc.json` (`schema/mcpvetrc.schema.json`) for strict protocol-only output.
- `--only`, `--disable`, and inline suppression support for `SEC_*` rules, SARIF rule registration (`SECURITY_RULES`), command-specific severity mapping (`ERROR`/`WARN` in `probe`, `BREAKING`/`DEPRECATED` in `plugin` and static scans), `SECURITY_BEST_PRACTICES_URL` footer links when security findings appear, and separate security summary counts in terminal output.
- Security unit, fixture, stdio/Streamable-HTTP probe, plugin, and scanner tests in `test/security.test.mjs`, `test/probe.test.mjs`, `test/plugin.test.mjs`, `test/scan.test.mjs`, `test/probe-fixtures/server-poisoned.mjs`, and `test/probe-fixtures/server-http.mjs`.

## [0.15.2]

### Fixed

- Pin the private TypeScript SDK v2 server's Zod fixture to an exact version so Dependabot can process security updates without a lockfile.
- Keep the intentional below-floor migration finding covered by regression tests. No scanner rule or public API changes.

## [0.15.1]

### Fixed

- Keep synthetic pnpm lockfile data outside the repository dependency graph,
  preventing Dependabot security updates from targeting orphan test entries.
- Pin the negative Zod fixture to an exact version for Dependabot compatibility.
- Add fixture-isolation regression coverage and failure-safe temporary-project
  cleanup for lockfile detection tests.

### Maintenance

- Update development dependencies and Python SDK fixture dependencies.
- No scanner rule or public API changes.

## [0.15.0]

Measured the 0.14.0 TypeScript group instead of assuming it, and fixed what the
measurement found. The official `@modelcontextprotocol/codemod` package ships
the v1→v2 mappings as data, which makes it a labeled ground-truth set: run
every entry through mcp-vet and recall stops being a guess. It was **89.8%**
(53/59). It is now **100%** (59/59), and the two messages the audit found to be
factually wrong are corrected. `BENCHMARK.md` carries the corpus, the tables and
the reproduction command; `scripts/ts-sdk-recall.mjs` is the harness.

The same exercise killed two rules before they shipped. Both would have fired
on correct v2 code, the failure mode this project already has a scar from
(0.10.0 → 0.10.1).

### Added

- **`TS_SDK_V1_JSONRPC_RESPONSE`**: `JSONRPCResponse`,
  `JSONRPCResponseSchema`, `isJSONRPCResponse`. The most valuable of the four,
  because it is a silent widening rather than a missing export: v1 validated
  only *result* responses and v2 reuses each name for the `result | error`
  form, so a migrated `JSONRPCResponseSchema.parse(...)` accepts error
  responses it used to reject. It compiles, it typechecks, and the behaviour
  changed. Rename to the `…ResultResponse…` forms to keep v1 semantics.
- **`TS_SDK_V1_COMPLETABLE_NESTING`**: `completable(schema.optional(), cb)`.
  v2 resolves completion metadata on the schema found *after* unwrapping an
  outer optional, so the v1 nesting registers it a level too deep: completion
  lists come back empty, nothing errors, and if no argument carries metadata in
  the v2 position the server stops advertising the capability. The v2 spelling
  is `completable(schema, cb).optional()`.
- **`TS_SDK_V1_FINISH_AUTH`**: `finishAuth(code)` with a bare code string. v2
  validates `iss` from the authorization callback against the recorded issuer,
  and a code string gives that check nothing to read. Pass the callback URL's
  `URLSearchParams`.
- **`TS_SDK_V1_ISOMORPHIC_HEADERS`**: `IsomorphicHeaders`, removed in v2 in
  favour of the Web Standard `Headers` type.
- `TS_SDK_V1_JSONRPC_ERROR` also matches `JSONRPCErrorSchema` and
  `isJSONRPCError`; `TS_SDK_V1_HANDLER_EXTRA` also matches
  `extra.closeStandaloneSSEStream`. Both were gaps against
  `contextPropertyMap.ts` / `symbolMap.ts`.
- **The handler context parameter is now read off the handler's own signature**
  rather than assumed to be named `extra`, so `(req, e) => e.signal` is found.
  `sessionId` is the one mapped property that keeps its name in v2, so it
  counts as evidence only on a literal `extra`: neither `ctx.sessionId` nor
  `e2.sessionId` fires.
- `import x = require('…')` carries the same module evidence as `import` and
  `require()`. It is an `ExternalModuleReference`, so the call-expression pass
  never saw it.

### Fixed

- **`TS_SDK_V1_AUTH_MOVED` claimed `registerClient()` "is removed outright per
  SEP-2577". Both halves were wrong.** It is `@deprecated` in v2 and, per the
  guide, "still fully functional"; the replacement pointer is Client ID
  Metadata Documents per **SEP-991**. Shipped in 0.14.0, corrected here.
- **`TS_SDK_V1_MONOLITH` told you to move modules that were removed.**
  `@modelcontextprotocol/sdk/experimental/tasks` is `status: 'removed'`
  upstream (SEP-2663 moved tasks to the Extensions Track, no v2 equivalent),
  but it matched no entry in the path map and fell through to the generic
  *"Import from the v2 package that owns the symbol instead"*, pointing at a
  package that does not exist. Removed modules now say so, and `inMemory.js`
  gained a real destination.

### Not added, deliberately

Both of these were on the plan until the source said otherwise. Recorded
because the reasoning is the useful part:

- **A rule for the "removed" runtime APIs** (`Server.createMessage` /
  `listRoots` / `sendLoggingMessage`, `Client.setLoggingLevel` /
  `sendRootsListChanged`, `registerClient`). They are not removed. All five are
  present in the v2 source, the guide files them under *Deprecated in v2
  (SEP-2577)* as "still fully functional … annotation-only", and
  `ROOTS_CAP` / `SAMPLING_CAP` / `LOGGING_CAP` already cover the underlying
  deprecation. The rule would have fired on correct v2 code.
- **A rule for the schema argument to `client.request(req, ResultSchema)`.**
  The codemod removes it only for spec methods whose result type v2 infers from
  the method string; the guide shows the same two-argument call as a
  "v1-identical passthrough" for custom methods. Not statically separable
  without knowing the method literal, so no rule.

`TS_SDK_V1_FINISH_AUTH` survived a version of the same mistake. Its first cut
flagged any single-argument call that did not mention `params`, which produced
**six false positives** on the SDK's own v2 examples, every one passing
`URLSearchParams` through a variable. It now requires positive evidence of a
code string (a literal, or a plainly code-named binding), which is what the
guide's "statically indistinguishable" warning demands.

### Changed

- `scripts/ts-sdk-recall.mjs` runs the recall benchmark against the codemod's
  mapping tables and prints 59/59. `BENCHMARK.md` gains the TS_SDK section:
  precision corpus (`typescript-sdk/examples` @ `5119ee7`, 144 files, **0 false
  positives**), the recall tables, and the reproduction commands.
- Terminal summary reads `17 TypeScript SDK rules`; the config schema lists all
  51 rule ids.

## [0.14.0]

MCP TypeScript SDK v2 awareness, the mirror of 0.12.0's Python group, for the
larger half of the ecosystem. `@modelcontextprotocol/client`,
`@modelcontextprotocol/server`, `@modelcontextprotocol/core` and the framework
adapters (`/node`, `/express`, `/hono`, `/fastify`) all went stable at 2.0.0 on
2026-07-27, retiring the monolithic `@modelcontextprotocol/sdk` (last 1.x:
1.30.0). That split renames the error hierarchy (`McpError` → `ProtocolError`),
replaces the handler `extra` parameter with a reshaped `ctx`, swaps the
schema-constant handler registration for method strings, removes the variadic
`.tool()`/`.prompt()`/`.resource()` registration and the WebSocket transport,
moves `StreamableHTTPServerTransport` into its own package under a new name,
deletes the zod-compat helpers, moves the auth module to
`@modelcontextprotocol/server-legacy/auth`, and raises the zod floor to
`^4.2.0`. A range the v1 peer accepted "installs and typechecks cleanly under
v2 and only fails at runtime". mcp-vet's TypeScript matcher table knew none of
it, so a server that took the v2 port presented nothing it recognized and a
clean exit read as compliant. That silent under-report is what this release
fixes, and it adds an advisory migration surface on top.

### Added

- **13 `TS_SDK_V1_*` rules** at the DEPRECATED tier (warn, exit 0, never fail
  a build): `TS_SDK_V1_MONOLITH`, `TS_SDK_V1_MCPERROR`,
  `TS_SDK_V1_HTTP_ERROR`, `TS_SDK_V1_JSONRPC_ERROR`,
  `TS_SDK_V1_HANDLER_EXTRA`, `TS_SDK_V1_SCHEMA_HANDLER`,
  `TS_SDK_V1_VARIADIC_REG`, `TS_SDK_V1_WEBSOCKET`,
  `TS_SDK_V1_NODE_HTTP_TRANSPORT`, `TS_SDK_V1_ZOD_COMPAT`,
  `TS_SDK_V1_AUTH_MOVED`, `TS_SDK_V1_RESOURCE_REF`, `TS_SDK_V1_ZOD3`. Every
  message quotes `docs/migration/upgrade-to-v2.md` verbatim and carries the
  versioned permalink `ts.sdk.modelcontextprotocol.io/v2/migration/upgrade-to-v2.html`
  (re-verified 2026-09-04). The tier stays advisory the whole way down:
  pinning back to `@modelcontextprotocol/sdk@^1` remains valid, the guide
  describes v1/v2 coexistence during a staged migration and ships frozen v1
  copies under `@modelcontextprotocol/server-legacy`, and it names no
  end-of-support date for v1.x, so no message here invents one, and a test
  asserts as much.
- `TS_SDK_V1_MONOLITH` names the destination per path rather than saying
  "it moved": `types.js` → `@modelcontextprotocol/core`, `server/express` →
  `@modelcontextprotocol/express`, `shared/*` → the client or server root
  barrel, and so on. `TS_SDK_V1_ZOD_COMPAT` is equally specific about what
  has a replacement. It names the two routes forward, `schemaToJson` →
  `fromJsonSchema()` and `parseSchemaAsync` → `z.safeParseAsync()`, then
  repeats the guide's own "have no replacement" for `getSchemaShape`,
  `getSchemaDescription`, `isOptionalSchema` and `unwrapOptionalSchema`
  instead of inventing four.
- **`detectTsSdk()` in `src/sdk-detect.ts`** resolves the DECLARED family from
  the nearest `package.json` (every dependency block) plus `package-lock.json`
  / `pnpm-lock.yaml` / `yarn.lock`, walking up from each `.ts`/`.js` file and
  stopping at the repository boundary so an unrelated parent manifest cannot
  decide the gate. `@modelcontextprotocol/sdk` ^1 → v1; any of client/server/
  core → v2; both → half-migrated. package.json decides the family because a
  declaration is an intent; a lock answers only when package.json names no MCP
  package, or pins a version when the declared range names no major (`*`).
- **`--ts-sdk auto|v1|v2` and `--no-ts-sdk`** (`tsSdk` in `.mcpvetrc.json`),
  semantics identical to `--py-sdk`. `auto` is the default: v2 activates the
  group, v1 suppresses it and prints one informational line naming the v2
  packages and their 2026-07-27 npm date, half-migrated activates it with a
  note that objects must not flow across the v1/v2 boundary, and an
  unresolvable declaration runs the rules with every finding annotated
  "(SDK version undetermined)". `--only`/`--disable` accept the new ids, and
  `--only` naming no TS_SDK rule turns the group off.
- The group is gated per FILE on an actual `@modelcontextprotocol/*` import,
  so a local class named `McpError` stays clean, and per PROJECT on the
  declared family. Rules key on the (imported name, source module) pair, not
  the bare name. Aliased imports (`{ McpError as Boom }`), namespace imports
  (`import * as sdk` → `sdk.StreamableHTTPError`), `require()` and
  `export … from` all resolve. A half-migrated file importing both families
  reports only the v1 import. `TS_SDK_V1_ZOD3` stays quiet when the project
  declares zod at or above `^4.2.0`, and in any file that does not import the
  SDK.
- **`TS_SDK_V1_MONOLITH` suppresses on the module paths
  `SSE_TRANSPORT_DEPRECATED` already owns** (`sdk/server/sse`,
  `sdk/client/sse`, `server-legacy/sse`), so one import never produces two
  findings for the same fact. The list is derived from that rule's own table
  rather than copied, so the two cannot drift.
- Terminal reports gain the TypeScript clause in the split summary:
  `22 spec rules, N breaking; 13 TypeScript SDK rules, M advisory`. When both
  SDK groups run, both clauses appear on the one line. JSON, SARIF and
  markdown carry the findings with the same shape as every other rule, and
  fired TS_SDK rules join the SARIF driver the way probe, plugin and PY_SDK
  rules already do.
- The library API exports the new surface: `TS_SDK_RULES`,
  `ALL_TS_SDK_RULE_IDS`, `TsSdkRuleId`, `TsSdkRuleMeta`, `TsSdkMode`,
  `TsSdkStatus`, `SdkGroupStatus`, `detectTsSdk`, `TsSdkDetection`, `TsMajor`,
  `npmRangeFloor`, `TS_V2_PACKAGE_NAMES`, and the TS SDK constants.
- `test/ts-sdk.test.mjs` (29 tests) with fixtures under
  `test/ts-sdk-fixtures/`: a fully v2-ported server, a fully v1 server, a
  half-migrated file, a kitchen sink firing all 13 rules, an SSE-collision
  file, a pnpm-lock-only project, a v2-regression server, and the negatives
  (a local `McpError` class, a below-floor zod project with no SDK import).
  192 tests total (2 of them regressions for bugs the review pass found).

### Changed

- **`schema/mcpvetrc.schema.json` is no longer stale.** Its rule-id enum
  listed 8 of the 22 spec rules and none of the SDK groups, so a valid config
  failed editor validation. It now lists all 47 ids and the `pySdk` / `tsSdk`
  keys; `#/$defs/patternId` is kept as an alias of `#/$defs/ruleId` for
  configs written against 0.13.0.
- The PY_SDK and TS_SDK engines now share one finding writer and one gate
  (`sdkFindingWriter` in `src/rules.ts`, `gateSdkGroup` in `src/scanner.ts`),
  and the Python and TypeScript manifest walks share `findManifestDir`. Python
  output is unchanged by that refactor, byte for byte.
- TS_SDK findings de-duplicate per (line, rule) rather than per (line, column,
  rule): `import { McpError, ErrorCode }` is one thing to fix, not two. The
  spec rules and the PY_SDK group keep per-position de-duplication.
- The no-`/draft/` docUrl test now walks every rule registry, not just
  `RULES` and `RUNTIME_RULES`. It had never covered the plugin or PY_SDK
  groups. All 47 rules pass it.
- One pre-existing test changed. `SARIF output is valid 2.1.0 with rules and
  results` asserted the driver holds exactly 22 rules while scanning the whole
  fixture tree; fired TS_SDK rules now join it, so it filters the SDK-group
  ids out before counting, the same shape as the equivalent PY_SDK assertion
  added in 0.12.0. Its intent (the 22 spec rules keep their stable shape) is
  unchanged. Every other test passes untouched.

### Fixed

- **An inline suppression naming a non-protocol rule id silently disabled
  every rule on that line, including BREAKING ones, and flipped the exit
  code.** `parseSuppressions` only recognized the 22 `PatternId`s, so a
  directive like `// mcp-vet-disable-line TS_SDK_V1_MCPERROR` parsed to an
  empty id set, and an empty set means "suppress everything here". A line
  carrying both an advisory finding and `MCP_SESSION_ID` + `ERROR_CODE_32002`
  reported nothing and exited 0. The directive parser now knows every rule id:
  protocol, plugin, `PY_SDK_V1_*` and `TS_SDK_V1_*`. A narrow suppression is
  narrow again. Present since 0.12.0 for the `PY_SDK_V1_*` ids; found while
  reviewing this release, which makes it much easier to hit.
- **`SSE_TRANSPORT_DEPRECATED` no longer fires on
  `@modelcontextprotocol/server-legacy/auth`.** It matched the bare package
  name, but that package ships two frozen v1 surfaces: the SSE transport
  *and* the auth module `TS_SDK_V1_AUTH_MOVED` tells people to migrate TO.
  Following mcp-vet's own advice produced a finding. The rule is scoped to
  the `/sse` entry point; a root-barrel import that really does pull in the
  transport still trips the ungated `SSEServerTransport` /
  `SSEClientTransport` symbol match, and `TS_SSE_OWNED_PATHS` is now derived
  from that one table so the two can never drift apart.

### Unchanged (verified)

- **`--no-ts-sdk` reproduces 0.13.0 output byte for byte.** The JSON report
  over the whole pre-existing `test/fixtures` tree was captured before the
  first edit and diffed against the same command after: identical, 138
  findings, byte for byte. The `test/py-sdk-fixtures` and `test/probe-fixtures`
  trees are identical too, with and without the flag.
- The pre-existing protocol rules were never put behind the new gating, and a
  regression fixture proves it: a fully v2-ported server
  (`@modelcontextprotocol/server`) importing `@modelcontextprotocol/server-legacy/sse`,
  a real module in v2.0.0, keeps its `SSE_TRANSPORT_DEPRECATED`,
  `ERROR_CODE_32002` and `LOGGING_SETLEVEL_REMOVED` findings and still exits 1.

## [0.13.0]

Envelope severity split: FATAL versus TOLERATED. A correctness fix to the
Agent Plugins envelope validation added in 0.12.0, driven by
[agent-plugins-spec#77](https://github.com/agentplugins/agent-plugins-spec/issues/77)
(filed 2026-08-31): the published `plugin.schema.json` rejects two manifest
conditions that spec §5.2 and §8.1 require clients to report, ignore, and keep
loading. mcp-vet validated against the schema and failed the run, so it told
users a plugin was broken when every conformant client loads it. Envelope
findings are now classified by what a conformant client does, not by what the
schema says — schema-valid and spec-conformant are not the same thing here.

### Added

- **Envelope severities `FATAL`, `TOLERATED` and `INFO`** on plugin.json
  findings. FATAL means a conformant client rejects the plugin or the
  component and exits 1; TOLERATED means §5.2/§8.1 require the client to
  report the condition and continue loading, and exits 0; INFO is context
  only. Every envelope finding now carries a `section` field naming the
  1.0.0 spec section it cites, in the JSON report, SARIF `properties`, and
  the terminal report (`§5.2` next to the rule id).
- **`PLUGIN_UNKNOWN_FIELD`** (TOLERATED, §5.2) — an unknown top-level
  manifest field. Quotes §5.2: clients "MUST report and ignore each unknown
  field and MUST continue loading the plugin if the manifest otherwise
  satisfies this section." When the field is named `skills` or `mcpServers`
  (the dotnet/skills#1087 shape), the finding notes those components will
  not load, because §6.1 discovers skills from `skills/` and MCP servers
  from `mcp.json` only.
- **`PLUGIN_EXTENSIONS_NOT_OBJECT`** (TOLERATED, §8.1) — `extensions` set to
  a string, number, array or null. Reported exactly once for the field,
  never once per interior key. Quotes §8.1: "the client MUST report and
  ignore the field and continue loading components."
- **`PLUGIN_NAME_RE2_LOOKAHEAD`** (INFO, §5.5) — fires alongside a §5.5 name
  violation to note that the official schema expresses the name rule with a
  negative lookahead RE2-based (Go) validators cannot compile at all, so
  Go tooling errors out at schema compile time instead of reporting the name
  ([agent-plugins-spec#76](https://github.com/agentplugins/agent-plugins-spec/issues/76)).

### Changed

- **`PLUGIN_MANIFEST_INVALID` is now severity FATAL** (was BREAKING) and
  covers only the conditions conformant clients reject: no manifest (§5.1),
  unparsable JSON, a missing / wrong-typed / empty required field (§5.3), an
  unrecognized `$schema` version (§5.2), a name outside §5.5. Exit-code
  behaviour is unchanged for these — still 1.
- **Per §8.1, nothing inside `extensions` is validated any more.** "A client
  MUST ignore manifest entries for namespaces it does not implement without
  validating the contents of their values" — mcp-vet implements none, so an
  unmodelled namespace whose value is an object containing anything at all
  (or even a mistyped non-object value) produces zero findings. Previously a
  non-object namespace value was a BREAKING schema error.
- **The JSON report gains a `section` field on every finding** (`null` for
  non-envelope findings); SARIF results and fired plugin rules carry
  `properties.section`; SARIF level for TOLERATED/INFO is `note`.
- Tests that asserted exit 1 for the two reclassified cases now assert
  exit 0 with one TOLERATED finding each — the old expectations enforced the
  schema bug #77 describes, so they changed with the classification.
- mcp.json findings are untouched: §7.2.1's transport variants are closed
  and a bad server entry genuinely invalidates that entry, so
  `PLUGIN_MCP_INVALID` and friends keep their BREAKING/DEPRECATED tiers.

## [0.12.0]

MCP Python SDK v2 awareness. The Python SDK's v2.0.0 went stable on
2026-07-28 and v2.1.1 shipped 2026-08-25, renaming `FastMCP` to `MCPServer`
(moved to `mcp.server.mcpserver`), `McpError` to `MCPError`, converting every
protocol model field to snake_case for Python access (`inputSchema` becomes
`input_schema`; the wire JSON stays camelCase), deleting
`streamablehttp_client` and the WebSocket transport, removing
`MCPServer.get_context()`, switching timeouts to float seconds, dropping
`pydantic-settings` along with the MCP_* environment variables (which never
took effect in v1 either), and replacing `httpx`/`httpx-sse` with
`httpx2>=2.5.0`. mcp-vet's Python matcher table was v1-only, so a server that
took the full v2 port presented nothing it recognized and a clean exit read as
compliant. That silent under-report is what this release fixes, and it adds an
advisory migration surface on top.

### Added

- **12 `PY_SDK_V1_*` rules** at the DEPRECATED tier (warn, exit 0, never fail
  a build): `PY_SDK_V1_FASTMCP`, `PY_SDK_V1_MCPERROR`,
  `PY_SDK_V1_CAMEL_FIELDS`, `PY_SDK_V1_STREAMABLEHTTP_CLIENT`,
  `PY_SDK_V1_WEBSOCKET`, `PY_SDK_V1_GET_CONTEXT`, `PY_SDK_V1_TIMEDELTA`,
  `PY_SDK_V1_ENV`, `PY_SDK_V1_OAUTH`, `PY_SDK_V1_CACHE_FALSE`,
  `PY_SDK_V1_FILERESOURCE`, `PY_SDK_V1_HTTPX`. Every message quotes the
  migration guide (py.sdk.modelcontextprotocol.io/v2/migration/, re-verified
  2026-08-26) or a release body verbatim. `PY_SDK_V1_FASTMCP` stays advisory
  even though the failure under a v2-resolved `mcp` is a hard import-time
  crash (v2.1.1 ships `mcp/server/fastmcp.py` as a raising stub), because the
  declared range can still be pinned back with `mcp<2` without touching the
  code. The message carries the crash fact and the stub's own migration-guide
  pointer.
- **`src/sdk-detect.ts`** resolves the DECLARED mcp major from the nearest
  `uv.lock` / `poetry.lock` (exact, wins), `pyproject.toml` (PEP 621
  dependencies, optional-dependency extras, PEP 735 groups, poetry tables), or
  `requirements*.txt`, walking up from each Python file and stopping at the
  repository boundary so an unrelated parent manifest cannot decide the gate.
- **`--py-sdk auto|v1|v2` and `--no-py-sdk`** (`pySdk` in `.mcpvetrc.json`).
  `auto` is the default: v2 activates the group, v1 suppresses it and prints
  one informational line naming v2.1.1 (2026-08-25), and an unresolvable
  declaration runs the rules with every finding annotated "(mcp version
  undetermined)". `--no-py-sdk` reproduces 0.11.0 output byte for byte,
  verified against a captured baseline of every fixture on both the AST and
  the regex-fallback paths. No Python files means the group is silently
  skipped. `--only`/`--disable` accept the new ids.
- The group is gated per FILE on an actual `mcp` import, so a local class
  coincidentally named `FastMCP` stays clean, and per PROJECT on the declared
  major. A half-migrated file that imports both `mcp.server.fastmcp` and
  `mcp.server.mcpserver` reports only the v1 import. `PY_SDK_V1_HTTPX` stays
  quiet when the project declares httpx directly.
- Terminal reports gain a split summary when the group ran:
  `22 spec rules, N breaking; 12 Python SDK rules, M advisory`. JSON, SARIF
  and markdown carry the findings with the same shape as every other rule,
  and fired PY_SDK rules join the SARIF driver the way probe and plugin rules
  already do.
- The library API exports the new surface: `PY_SDK_RULES`,
  `ALL_PY_SDK_RULE_IDS`, `PySdkRuleId`, `PySdkMode`, `PySdkStatus`,
  `detectMcpSdk`, `classifySpecifier`, `clearSdkDetectionCache`.

### Fixed

- **The v2 under-report.** The pre-existing protocol rules were never behind
  the new gating, and now a regression fixture proves it: a fully v2-ported
  server (`mcp.server.mcpserver`) importing `mcp.server.sse`, still a real
  module in v2.1.1, keeps its `SSE_TRANSPORT_DEPRECATED`, `ERROR_CODE_32002`
  and `LOGGING_SETLEVEL_REMOVED` findings and its exit code.

## [0.11.0]

Adds a second input surface: **Agent Plugins 1.0 packages** (`mcp-vet plugin
<dir>`). Agent Plugins 1.0 went GA on 2026-08-12 in VS Code, Copilot CLI, the
GitHub Copilot SDK, and the Copilot app, installed by default from the Awesome
Copilot marketplace, which makes a plugin's `mcp.json` a first-class
distribution channel for MCP servers. That format is one protocol revision
behind the protocol it packages: the 1.0.0 schema still accepts `type: "sse"`,
which the MCP 2026-07-28 spec reclassifies as Deprecated (SEP-2596) and whose
stream resumability it removes. Envelope validators exist; nothing audited the
protocol inside the envelope until now.

### Added

- **`mcp-vet plugin <dir>`** vets a plugin directory: `plugin.json` and
  `mcp.json` against the canonical 1.0.0 schemas (vendored under
  `schemas/agent-plugins/1.0.0/`, fetched 2026-08-18, so validation is offline
  and reproducible), the spec's semantic rules the schemas can't express, and
  the skills discovery layout. Shares the scan's reporters (`--json`,
  `--sarif`, colored terminal) and exit-code contract: any BREAKING finding
  exits 1, DEPRECATED-only exits 0, unusable input exits 2.
- **Six BREAKING rules**: `PLUGIN_MANIFEST_INVALID` (closed-root manifest
  schema failures: unknown top-level fields, bad names with `--`/`..`,
  missing `$schema`), `PLUGIN_MCP_INVALID` (mcp.json root/variant schema
  failures, unknown transport types, cross-variant fields, containment
  failures), `PLUGIN_CMD_NOT_SINGLE_TOKEN` (a stdio `command` that is not a
  single executable token, bare or `./`-relative; `"node server.js"` is two
  tokens), `PLUGIN_CWD_ESCAPE` (`cwd` outside `./`, `${PLUGIN_ROOT}` or
  `${PLUGIN_DATA}`, including `./../x` traversal that passes the schema's
  prefix pattern but escapes the root), `PLUGIN_ENV_RESERVED` (`env` entries
  named `PLUGIN_ROOT`/`PLUGIN_DATA`), and `PLUGIN_REMOTE_INSECURE_URL`
  (a `streamable-http`/`sse` url that is not absolute HTTP(S), carries user
  information or a fragment, or uses plain HTTP on a non-loopback host;
  loopback means exactly `localhost`, `127.0.0.0/8`, or `[::1]`, per the
  spec's "Non-loopback endpoints MUST use HTTPS").
- **Two DEPRECATED rules**: `PLUGIN_SSE_TRANSPORT` (any `type: "sse"` entry;
  the message names `SSE_TRANSPORT_DEPRECATED` and the 2026-07-28 spec) and
  `PLUGIN_SKILL_LAYOUT` (a `SKILL.md` outside `skills/<name>/SKILL.md`;
  clients MUST NOT recurse, so it is silently ignored, not an error).
- **Depth**: a stdio server whose `command` is a `./`-relative path into the
  plugin gets its bundled TS/JS/Python source scanned with the existing 22
  static rules, verbatim, so a plugin shipping its own server gets a real
  2026-07-28 protocol audit, reported plugin-relative with file:line:col.
  Servers that cannot be scanned are never silently skipped: bare launcher
  tokens (`npx`, `node`, `python`) are reported unscannable-by-design with
  the reason printed, and remote entries point at `mcp-vet probe <url>`.
- Programmatic API: `vetPlugin()`, `PLUGIN_RULES`, `ALL_PLUGIN_RULE_IDS`.
- 16 plugin fixtures under `test/fixtures/plugins/` and 28 new tests
  (exact rule ids, severities, and exit codes; 133 total).

### Unchanged (verified)

- The server-scanning path's output is byte-identical to 0.10.4 on the same
  input (JSON output diffed over the full fixture tree), and all 105
  pre-existing tests pass unmodified except one whole-tree assertion updated
  to account for the new fixture files.

## [0.10.4]

Closes the last uncovered row of the deprecated-features registry. Five of its
six rows already had rules; the sixth — the HTTP+SSE transport, reclassified as
Deprecated by SEP-2596 — did not. One new static rule and one new probe check,
nothing else touched.

### Added

- **`SSE_TRANSPORT_DEPRECATED`** (DEPRECATED tier, exit 0) in both analyzers
  and the regex fallback. Ungated, high confidence: the SDK transport classes
  (`SSEServerTransport` / `SSEClientTransport` / Python's `SseServerTransport`
  — the normalized names are unique to the MCP SDKs) and the SDK module paths
  (`@modelcontextprotocol/sdk/server/sse`, `…/client/sse`,
  `@modelcontextprotocol/server-legacy`, `mcp.server.sse`, `mcp.client.sse`),
  flagged at the import line and every usage site, aliases included. Gated on
  file-level MCP context: the python-sdk helper surface (`sse_client`,
  `sse_app`, `connect_sse`, `handle_post_message`), a literal
  `transport: 'sse'` / `transport="sse"` (high when the key is literally
  `transport`), and the hand-rolled two-endpoint shape — a `text/event-stream`
  content type **plus** an `event: endpoint` write, anchored at the
  endpoint-event line. `text/event-stream` alone never fires: Streamable HTTP
  frames POST responses as SSE, and flagging it would false-positive on every
  correct server (locked by three new negatives).
- **`legacy-sse-transport`** (WARN), the thirteenth check in the opt-in
  `probe --spec 2026-07-28` suite. After the standard probe completes it issues
  a fresh `GET` on the endpoint with `Accept: text/event-stream` and warns only
  when a 2xx `text/event-stream` response actually delivers an
  `event: endpoint` frame — the legacy transport's defining handshake. A
  405/404/non-SSE/JSON answer is a clean note; an SSE stream that never names
  an endpoint before `--timeout` is an inconclusive note, never a violation;
  stdio targets skip. Gated behind `--spec` exactly like the other twelve
  (test-locked), and the sniffed stream is aborted with its socket so the
  event loop drains.

### Why the removal date is quoted, not computed

SEP-2596 is Final (the PR is merged and labeled `final`), but the registry's
earliest-removal cell still reads *"Three months after SEP-2596 reaches
Final"* — a relative clause, not a date. Every finding quotes that sentence
verbatim; the day the registry prints a date, the finding will print that
instead. Computing "Final + three months" ourselves would put words in the
registry's mouth.

### Benchmark

Same pinned corpus: **258 findings, 256 true positives, 2 false positives
(0.8%)** — 15 new `SSE_TRANSPORT_DEPRECATED` findings, every one hand-labeled
a true positive (the typescript-sdk's own legacy SSE transport example and
guide, and two python-sdk `sse_client` clients), and a byte-for-byte diff
confirms zero drift in the other 21 rules. The two FPs are the pre-existing
v0.9.0 pair. 105 tests (was 92).

## [0.10.3]

Precision fixes from the first real-world hand-rolled OAuth clients. The 447-file
benchmark corpus is almost entirely SDK-routed, so it surfaced none of these —
they only appeared once the auth rules met code that does OAuth by hand, which is
the population they exist for.

### Fixed

- **Findings now anchor at the line that matters.** A real client contains
  several `authorization_code` literals and several `redirect_uris` dicts; the
  rules took the first of each. `AUTH_ISS_UNVALIDATED` reported the DCR body's
  `grant_types: ["authorization_code"]` declaration instead of the singular
  `grant_type` line that actually redeems the code (58 lines away in the wild
  sample), and `AUTH_DCR_NO_APPLICATION_TYPE` reported an unposted local dict
  instead of the body handed to the registration endpoint. For a tool whose
  claim is `file:line:col`, sending you to the wrong line is a defect in the
  product, not a rounding error.
- **An authorization SERVER implementing DCR is no longer treated as a client.**
  SEP-2468/837/2352 all constrain what an MCP *client* does, but a registration
  endpoint that receives and stores a client has `client_name`, `redirect_uris`
  and `client_id` throughout. Server-side context (hashing a secret you issued,
  reading a registration out of a request body, the SDK's server-auth provider
  surface) now suppresses all three rules. This is the third instance of one
  root cause — the rules could not tell whose side of the exchange they were
  reading — and it is now handled once rather than patched per-rule.
- **Filling a token-request body is not a credential store.**
  `data["client_secret"] = self.client_secret` populates an outgoing request;
  the key is the OAuth field name. A subscript key that is itself a credential
  field name no longer counts as a store key.

### Verified against real code

Three hand-rolled MCP OAuth clients found via GitHub code search (saved as
reduced fixtures). Before: 4 findings, 2 true positives, 2 false positives, and
both true positives on the wrong line. After: **2 findings, 2 true positives,
0 false positives, both correctly anchored** — including the first real-world
`AUTH_ISS_UNVALIDATED` true positive, a client that redeems an authorization
code with no `iss` handling anywhere in the file.

Benchmark corpus re-run and byte-diffed: **243 findings, unchanged, zero drift**
— these fixes touch only code shapes the corpus does not contain. 92 tests
(was 90).

## [0.10.2]

Closes the last counted false positive from the auth-hardening release.

### Fixed

- **`AUTH_CREDENTIALS_NOT_ISSUER_KEYED` no longer flags a server-side
  access-token cache.** SEP-2352 governs the credentials a *client* persists
  after registration; an authorization server caching
  `AccessToken(…, client_id=…)` under the token it just minted is not that.
  A token-shaped container or stored value is now exempt — unless the value
  carries a `client_secret`, which only registration hands out, so a real
  client credential store still fires. This was the FP counted against us in
  0.10.0/0.10.1 (`simple_auth_provider.py:217`); locked by
  `negatives/server_token_cache.py`.

### Changed — benchmark

- Same pinned corpus, re-measured: **243 findings, 241 true positives, 2 false
  positives (0.8%)** — one finding fewer than 0.10.1, and a byte-for-byte
  diff confirms the only change is the removed FP. The two remaining FPs are
  the pre-existing v0.9.0 pair; the three auth rules contribute **zero**
  corpus findings, which is the correct result on a corpus of compliant SDK
  examples. Their positive behaviour is proven by `test/fixtures/auth/` and
  `test/fixtures/dirty/` instead — BENCHMARK.md says so explicitly rather than
  letting a quiet corpus imply the rules are inert. 90 tests (was 89).

## [0.10.1]

A precision fix and a correction to a published number. 0.10.0's
`AUTH_DCR_NO_APPLICATION_TYPE` fired on the correct, migrated form — and the
benchmark then counted those hits as true positives, overstating precision.
Both are fixed here.

### Fixed

- **`AUTH_DCR_NO_APPLICATION_TYPE` no longer flags SDK-routed registration.**
  Both official SDKs supply `application_type` themselves: python-sdk
  `src/mcp/shared/auth.py` defaults it on `OAuthClientMetadata` (*"SEP-837:
  OIDC application_type. Defaults to `"native"` since MCP clients typically use
  loopback redirect URIs"*), and typescript-sdk
  `packages/client/src/client/auth.ts:902` derives it
  (`clientMetadata.application_type ?? deriveApplicationType(clientMetadata.redirect_uris)`).
  A body handed to either already carries the parameter, so the rule now
  recognizes those symbols and fires only on a **hand-rolled** registration
  POST. This was the single most common way Python MCP clients do DCR — every
  such user would have seen a false positive on correct code. Locked as true
  negatives: `negatives/sdk_dcr_defaults.py`, `negatives/sdk-dcr-defaults.ts`.

### Changed — benchmark correction

- **0.10.0 reported 247 findings / 244 TP / 3 FP (1.2%). That was wrong.** The
  three `AUTH_DCR_NO_APPLICATION_TYPE` findings in the python-sdk examples were
  false positives, not true ones — the examples are correct. With the rule
  fixed, the same pinned corpus measures **244 findings, 241 true positives,
  3 false positives (1.2%)**. The percentage coincidentally matches; the
  composition does not. BENCHMARK.md carries the correction in full, and the
  remaining `AUTH_CREDENTIALS_NOT_ISSUER_KEYED` FP (a server-side access-token
  cache read as a credential store) is still counted, not suppressed.

## [0.10.0]

The authorization-hardening release. 0.3.0 promised that changes with no
static signal — "SSE push-channel removal, required Mcp-Method/Mcp-Name
headers, auth hardening, JSON Schema 2020-12 schemas" — would at least be
named after every scan. Headers and schemas got probe checks; auth hardening
never got anything. But the final changelog's three authorization paragraphs
(Minor changes 7/8/9) ARE statically visible, so this release covers them and
removes "auth hardening" from the post-scan needs-manual-review notice.

### Added — three auth-hardening static rules (exit-0 warn tier), in BOTH analyzers

These are MUSTs about *correctness*, not removals — they report at the
DEPRECATED tier (exit 0) and never fail the build. All three are gated on
file-level MCP context the same way `SSE_RESUMABILITY_REMOVED` is, so a plain
OAuth client in an unrelated file stays clean (locked by
`negatives/plain-oauth-client.ts` + `negatives/plain_oauth_client.py`).

- **`AUTH_ISS_UNVALIDATED`** (SEP-2468) — a file that redeems an authorization
  code (a token request with `grant_type` `'authorization_code'`) but never
  reads or compares any `iss`/`issuer` value: *"MCP clients MUST validate a
  present `iss` against the recorded issuer before redeeming the authorization
  code"* (RFC 9207). Deliberately conservative: any iss/issuer-named token
  counts as awareness, so only files that never touch the concept are flagged.
- **`AUTH_DCR_NO_APPLICATION_TYPE`** (SEP-837) — a registration body with
  `redirect_uris` + `client_name` but no `application_type` anywhere in the
  file: *"Require MCP clients to specify an appropriate `application_type`
  during Dynamic Client Registration."* The fix also notes DCR itself is now
  Deprecated in favour of Client ID Metadata Documents (changelog Deprecated
  item 4 — PR #2858; there is no SEP number for the deprecation).
- **`AUTH_CREDENTIALS_NOT_ISSUER_KEYED`** (SEP-2352) — persisted
  `client_id`/`client_secret` written to a store under a bare constant key or
  a server/resource-URL variable: *"clients MUST key persisted credentials by
  the issuer identifier, MUST NOT reuse them with a different authorization
  server, and MUST re-register when the authorization server changes."* A key
  mentioning iss/issuer is the migrated form and never flagged.

What deliberately stays clean: computed store keys and helper-indirected
redemptions (`oauth.authorizationCodeGrantRequest(...)`) are outside the recall
boundary — two new `adversarial/missed/` fixtures lock that honestly.

### Added — two probe checks (the `--spec 2026-07-28` suite is now twelve)

- **`dcr-still-advertised`** (WARN) — the authorization-server metadata
  (RFC 9728 protected-resource → RFC 8414 lookup, falling back to the MCP
  origin) still advertises `registration_endpoint` with no
  `client_id_metadata_document_supported` alternative.
- **`auth-metadata-missing-iss`** (WARN) — that metadata omits
  `authorization_response_iss_parameter_supported` (RFC 9207 / SEP-2468).
- Suite discipline is unchanged: stdio targets skip both (metadata is an HTTP
  concern), a server with no OAuth metadata is an inconclusive note, and a
  dead server is exit 2 — never a false violation. Both are gated behind
  `--spec`; plain `--spec-version 2026-07-28` behaves exactly as before.

### Changed — every docUrl repointed to the dated permalink

The dated URL `https://modelcontextprotocol.io/specification/2026-07-28/…`
404'd on release day (0.9.0 recorded that and cited `/specification/draft/`);
it resolves now (re-verified 2026-08-01, full final Key Changes list including
the three authorization paragraphs). Every rule docUrl now cites the dated
permalink — a `/draft/` URL silently drifts at the next revision — and a test
asserts no rule docUrl contains `/draft/`.

### Benchmark

Re-run on the same pinned corpus with the 21-rule engine: **247 findings,
244 true positives, 3 false positives (1.2%)**. The three new DCR findings in
the python-sdk examples are real (`client_name` + `redirect_uris` bodies with
no `application_type`); the one NEW false positive — a server-side
access-token cache keyed by `mcp_token`, which the credential-key heuristic
mistook for a client-credential store — is counted in BENCHMARK.md, not
suppressed. 88 tests (was 78), none skipped.

## [0.9.0]

The final-specification release. mcp-vet was built against the 2026-07-28
release candidate; the FINAL Key Changes list published 2026-07-28 at
<https://modelcontextprotocol.io/specification/draft/changelog> is materially
longer, so a clean 0.8.0 scan was a false all-clear. This release closes that
gap — every rule now cites a sentence pinned verbatim in
`docs/SPEC-2026-07-28.md`. (The dated URL
`/specification/2026-07-28` still returns 404; the final text is served under
`/specification/draft/`.)

### Added — seven BREAKING static rules (exit 1), in BOTH analyzers

- **`PING_REMOVED`** — `ping` in MCP method-registration context,
  `PingRequestSchema`, Python `types.PingRequest`. A `/ping` health route, a
  bare `'ping'` string, or a tool merely *named* ping stays clean.
- **`RESOURCE_SUBSCRIBE_REMOVED`** — `resources/subscribe`,
  `resources/unsubscribe`, `SubscribeRequestSchema`,
  `UnsubscribeRequestSchema`; the fix points at `subscriptions/listen` and its
  four opt-in types.
- **`ROOTS_LIST_CHANGED_REMOVED`** and **`LOGGING_SETLEVEL_REMOVED`** — a
  RECLASSIFICATION: 0.8.0 mapped `notifications/roots/list_changed` and
  `logging/setLevel` (+ their SDK schema constants) to the DEPRECATED
  capability rules, reporting two hard removals as exit-0 warnings with a
  grace-period label. They are BREAKING now; the `roots`/`logging` capability
  *keys* stay DEPRECATED, and a test locks the severity split.
- **`SSE_RESUMABILITY_REMOVED`** — the `Last-Event-ID` header string,
  `lastEventId`, and `eventStore`/`resumptionToken`/`onresumptiontoken` passed
  to a Streamable HTTP transport. Gated on file-level MCP context, so a plain
  SSE client stays clean (locked by `negatives/sse-client.ts`).
- **`ELICITATION_COMPLETE_REMOVED`** — `notifications/elicitation/complete`
  and the `elicitationId` field.
- **`ERROR_CODE_RENUMBERED`** — `-32001`/`-32003`/`-32004` → `-32020`/`-32021`/
  `-32022`, flagged ONLY in a JSON-RPC error `code` position (`code:` key,
  `*Error(...)` construction, comparison against `code`) — the changelog
  grandfathers `-32000..-32019` for implementation-defined codes, so a bare
  negative constant is never flagged.

### Added — two DEPRECATED static rules (exit 0)

- **`INCLUDE_CONTEXT_VALUES`** — `includeContext` set to `"thisServer"` /
  `"allServers"` (medium; removal "Follows Sampling").
- **`OAUTH_DCR`** — RFC7591 dynamic-client-registration surfaces
  (`registration_endpoint`, `registration_access_token`,
  `client_id_issued_at`) in favour of Client ID Metadata Documents (medium).

### Added — probe & fixtures

- Four checks join the opt-in `mcp-vet probe --spec 2026-07-28` suite (now ten):
  **`missing-result-type`** (ERROR, SEP-2322), **`missing-cacheable-fields`**
  (WARN, SEP-2549 `ttlMs` + `cacheScope`), **`legacy-error-code-renumbered`**
  (ERROR — still answering `-32001`/`-32003`/`-32004`), and
  **`ping-still-answered`** (WARN — `ping` returns a result instead of
  `-32601`). All cross-checked: a dead or non-MCP server is exit 2, never a
  false violation, and every inconclusive outcome is a note.
- `mcp-vet fixtures` gains **`10-subscriptions-listen`** (opt-in +
  `io.modelcontextprotocol/subscriptionId` tagging + `resources/subscribe` →
  -32601) and **`11-mrtr`** (`resultType: "input_required"` + `inputRequests`,
  retry with `inputResponses`) — eleven fixtures total.
- `--fix` now rewrites the renumbered codes next to the existing `-32002` →
  `-32602` (same-length, column-anchored); `--dry-run` lists every rewrite.
- DEPRECATED findings now print the registry's exact removal window ("First
  revision released on or after 2027-07-28", "Follows Sampling") instead of a
  hardcoded 12 months.
- New `test/fixtures/dirty/` (TS + Python, one instance of every new pattern),
  migrated forms in `clean/`, new true-negatives, computed/split forms in
  `adversarial/missed/`. 78 tests (was 71), none skipped.
- BENCHMARK.md re-measured with the 18-rule engine on the same pinned corpus.

## [0.8.0]

Maintenance release — dependency and CI currency; no rule or probe changes.

### Changed

- Dropped `chalk` for a local colouriser; moved to `commander` 15,
  `ts-morph` 28, `@types/node` 26.
- CI tests on supported Node only (22/24/26); `engines.node` >= 22.
- `mcp-vet probe` lets the event loop drain instead of calling
  `process.exit()` — fixes an intermittent Windows libuv crash (0xC0000409)
  on process teardown.
- GitHub Actions moved to latest majors; Dependabot groups minor/patch and
  splits majors; the blocked TypeScript 7 major is ignored until the
  Compiler-API crash upstream clears; our own guards (npm-script-lens audit +
  allowlist drift, ts7-compat-guard, pnpm11-ci-guard) run against this repo.

## [0.7.0]

An opt-in `--spec 2026-07-28` compliance suite for `mcp-vet probe` — six
wire-level checks that run *in addition to* the existing ones, covering the
stateless-protocol requirements and the three newly-deprecated features. Purely
additive: no existing check changed, and plain `--spec-version 2026-07-28`
behaves exactly as before.

### Added

- **`--spec <version>`** on `mcp-vet probe` — a shorthand for `--spec-version`
  that ALSO runs the new compliance suite. `--spec 2026-07-28` vets against the
  2026-07-28 revision *and* adds the six checks below.
- **`stateless-no-session` (ERROR)** — sends a `tools/list` with no
  `Mcp-Session-Id` and flags a server that rejects it with a session error
  (sessions are removed, SEP-2567).
- **`stateless-no-init` (ERROR)** — sends a `tools/list` with no
  `initialize`/`initialized` handshake and flags a server that rejects it as
  uninitialized (the handshake is removed, SEP-2575).
- **`required-headers` (ERROR)** — sends a request carrying the now-required
  `Mcp-Method` / `Mcp-Name` routing headers (Streamable HTTP) and flags a
  server that errors on them; skipped for stdio targets (no request headers).
- **`deprecated-sampling` (WARN)** — observes a server-initiated
  `sampling/createMessage` request. Sampling is deprecated in 2026-07-28 and
  eligible for removal July 2027; migrate to a direct LLM provider API.
- **`deprecated-roots` (WARN)** — flags a `roots/list` that returns a result
  (the roots capability is deprecated).
- **`deprecated-logging` (WARN)** — observes a server-emitted
  `notifications/message` (the MCP logging protocol is deprecated; migrate to
  stderr or OpenTelemetry).
- **`test/probe-fixtures/server-sessionful.mjs`** and
  **`server-deprecated.mjs`** — new stdio fixtures isolating a session
  requirement and the three deprecated features; 9 new tests (71 total),
  including proof that the suite is gated behind `--spec` (plain
  `--spec-version 2026-07-28` never runs it) and that a migrated server passes
  every new check.

### How it works

The suite runs on its own fresh connection(s) after the existing probe path
completes, so nothing above it changed. The prober's stdio/HTTP transports gain
an optional server-message observer (used to catch the deprecated
`sampling/createMessage` and `notifications/message` traffic) and per-request
header support (used to send `Mcp-Method`/`Mcp-Name`).

## [0.6.0]

The full 2026-07-28 compliance suite — `mcp-vet probe --spec-version 2026-07-28`
now covers all three breaking changes the release candidate makes to server
behavior, not just the removed handshake.

### Added

- **`missing-server-discover` (ERROR, `--spec-version 2026-07-28`)** — calls
  the `server/discover` RPC that every 2026-07-28 server MUST implement
  (SEP-2575; it replaces the removed initialize handshake for up-front
  capability discovery) and flags a server whose answer is an error, a hang, or
  a result missing the required `capabilities` key. The spec defines
  `server/discover` as JSON-RPC only — 2026-07-28 removes the HTTP GET
  endpoint, so no `GET /mcp/discover` variant is probed.
- **`legacy-resource-error-code` (ERROR, `--spec-version 2026-07-28`)** — reads
  a deliberately nonexistent resource URI (`mcp-vet://probe/...`) and flags a
  server that still answers `-32002` instead of the JSON-RPC standard `-32602`
  (Invalid Params). Servers without `resources/read` (`-32601`) are skipped,
  not flagged; unexpected codes are reported as inconclusive notes.
- **`mcp-vet run`** — an alias for `mcp-vet probe`.
- **`test/probe-fixtures/server-partial.mjs`** — a hybrid (handshake +
  stateless) fixture with exactly one migration defect per mode
  (`legacy-error-code` / `no-discover` / `bad-discover`), isolating each new
  rule; 7 new tests (62 total), including proof that the new checks are gated
  behind `--spec-version 2026-07-28` and the default probe is unchanged.

### Changed

- The stateless first request now sends the RC's exact namespaced `_meta` key
  `io.modelcontextprotocol/clientCapabilities` (was the incorrect
  `io.modelcontextprotocol/capabilities`); the stateless fixtures now *require*
  the namespaced keys, locking the wire format into the tests.
- The new checks run on whichever contact path succeeded (stateless or classic
  fallback), so a handshake-only legacy server gets its complete 2026-07-28
  migration report — handshake + discover findings — in a single probe.
- `ProbeResult` gains `discoverOk` and `errorCodeOk` verdict fields.

## [0.5.0]

The runtime-probe release — `mcp-vet probe` connects to a *running* MCP server
(stdio command or Streamable HTTP URL) and detects the two 2026-07-28 violation
categories that only exist on the wire, not in source.

### Added

- **`mcp-vet probe [options] <url | command...>`** — a runtime prober with two
  new violation categories, reported in the same JSON + SARIF formats as the
  static scan:
  - **`json-schema-dialect` (WARN)** — calls `tools/list` and inspects every
    tool's `inputSchema`/`outputSchema` (SEP-2106 lifts both to full JSON
    Schema 2020-12). Flags an explicit draft-04/-06/-07 (or 2019-09) `$schema`
    at high confidence, and — when `$schema` is absent — draft-only keyword
    forms (`definitions`, `$ref: "#/definitions/…"`, boolean
    `exclusiveMinimum`/`exclusiveMaximum`, array-form `items`, schema-form
    `dependencies`) at medium confidence. The walker recurses only into schema
    positions, so a *property* named `definitions` is never a false positive,
    and an explicit 2020-12 `$schema` is trusted.
  - **`requires-initialize-handshake` (ERROR)** — with
    `--spec-version 2026-07-28`, makes a stateless first request (no
    `initialize`; protocolVersion/clientInfo/capabilities travel in `_meta`
    per the RC) and flags a server that rejects it or hangs. Cross-checked:
    only emitted when the classic 2025-11-25 handshake path *does* work, so a
    dead server is an operational error (exit 2), never a false violation.
- **`--spec-version <2025-11-25|2026-07-28>`** (default `2025-11-25`) selects
  the revision to vet against; `--timeout <ms>` bounds each request and doubles
  as the hang-detection window; `--json` / `--sarif [file]` / `--fail-on` /
  `--quiet` / `--color` work as in the scan.
- **Runtime rules in SARIF** — probe rules join the driver metadata when they
  fire (`ERROR` → `error`, `WARN` → `warning`); the static-scan SARIF keeps its
  stable 9-rule shape.
- **`test/probe-fixtures/`** — minimal real MCP servers used by 18 new tests:
  `server-draft07.mjs` (explicit + inferable draft-07 tools, a modern 2020-12
  tool, and a property literally named `definitions`), `server-requires-init.mjs`
  (rejects pre-initialize requests with `-32002`), `server-stateless.mjs`
  (2026-07-28-native, requires `_meta`, no initialize), and `server-http.mjs`
  (Streamable HTTP, sessionful *and* stateless modes).
- Verified against the official `@modelcontextprotocol/server-everything@2026.7.4`:
  it answers stateless requests, but all of its tool schemas still declare
  draft-07 — `probe` reports 14 true `json-schema-dialect` findings.

## [0.4.0]

The community-feedback release — everything in it traces to reader comments on
the launch post (issues #1–#6). Static analysis got sharper, and the tool now
ships the runtime half it was honest about not covering.

### Added

- **Client-side session-ownership detection** (#1) — a client transport
  constructed with a real `sessionId`/`session_id` and reads of
  `transport.sessionId` are flagged (`MCP_SESSION_ID`, medium). The migrated
  `sessionId: undefined` / `session_id=None` forms are recognized as benign.
  Servers going stateless is only half the migration; clients that still behave
  as if they own a session break too.
- **Aliased-import resolution** (#2) — `import { InitializeRequestSchema as Init }`
  (TS) and `from mcp.types import RootsCapability as RC` (Python) now flag both
  the import line and the aliased usage sites. Python import lines surface
  imported names even when only the alias is used later.
- **Adversarial regression suite** (#3) — `test/fixtures/adversarial/` locks in
  what the scanner catches (`caught/`) *and* what it is known to miss
  (`missed/`, asserted zero findings): computed strings, computed capability
  keys, generated registration, framework adapters, cross-module renames.
- **`mcp-vet fixtures [dir]`** (#4) — emits nine protocol-level conformance
  fixtures + `CHECKLIST.md`: `server/discover`, per-request `_meta`,
  `Mcp-Method`/`Mcp-Name` routing headers (incl. mismatch rejection), stateless
  auth, task-handle lifecycle, duplicate deliveries, retry on another instance,
  `tools/list` cache invalidation, and downgrade/refusal behavior. Also exported
  programmatically (`CONFORMANCE_FIXTURES`, `emitConformanceFixtures`).
- **BENCHMARK.md** (#5) — the precision claim is now evidence: pinned corpus
  SHAs, 447 files / ~44k LOC, every finding labeled (105 findings, 104 TP,
  1 FP), labeled negatives, and an explicit recall discussion.

### Changed

- **Docs: spec-date semantics** (#6) — July 28 is a specification release, not
  a remote kill switch; breakage appears when a client/server pair negotiates
  the new revision. README and the post-scan notice now say so, and recommend
  the dual-version (2025-11-25 + 2026-07-28) rollout test matrix.
- The README "0 false positives" claim is replaced by the measured, reproducible
  numbers in BENCHMARK.md (1 FP in 44k LOC — an already-migrated negative
  assertion in test code).

## [0.3.0]

The completeness release — full detection coverage, a real migration path, and a
programmatic API. Informed by a deep audit of the spec and the codebase.

### Added

- **Two removed-method rules**: `TASKS_LIST_REMOVED` and `TASKS_RESULT_REMOVED`
  (both BREAKING). `tasks/list` and `tasks/result` are removed on 2026-07-28
  (SEP-2663); previously `tasks/list` was (incorrectly) treated as a non-issue.
- **Deprecated-capability *method* strings** — `roots/list`,
  `notifications/roots/list_changed`, `sampling/createMessage`, `logging/setLevel`,
  `notifications/message` are now flagged (SEP-2577 deprecates the methods, not just
  the capability keys), catching servers that reference them without a literal
  `capabilities` object nearby.
- **SDK schema-constant detection** — `server.setRequestHandler(InitializeRequestSchema, …)`
  and friends are how real SDK servers register handlers; these are now mapped to the
  right rule (previously only bare string literals matched — a major false negative).
- **SDK capability-constructor detection** — the Python SDK's
  `ClientCapabilities(roots=RootsCapability())` is now recognized structurally (high
  confidence, not proximity-medium), and `RootsCapability`/`SamplingCapability`/
  `LoggingCapability` are matched directly. (Found by validating against the official
  reference servers — a broad real-corpus run measured **0 false positives**.)
- **`--fix --dry-run`** — preview the rewrites `--fix` would make without touching files.
- **`sessionIdGenerator`** detection (value-aware) — flagged only when it is a real
  generator, not the migrated `sessionIdGenerator: undefined`.
- **`--fix`** — auto-applies the safe mechanical rewrites in place (`-32002` →
  `-32602`). Fixed findings are dropped from the report and the exit code.
- **`--json`** — prints findings as a JSON array to stdout (pure JSON; notices go to
  stderr), for piping in CI.
- **Programmatic API** — the package now exposes `main`/`types`/`exports` with
  bundled `.d.ts`: `scan`, `applyFixes`, `renderJson`/`renderMarkdown`/`renderSarif`,
  `RULES`, and the public types.
- **"Needs manual review" awareness** — changes that can't be found statically (SSE
  push-channel removal, required `Mcp-Method`/`Mcp-Name` headers, auth hardening,
  JSON Schema 2020-12 schemas) are documented and the CLI prints a reminder after
  every scan.
- Config JSON Schema (`schema/mcpvetrc.schema.json`), a tag-triggered `release.yml`
  with npm provenance, and README husky/pre-commit examples.

### Fixed

- **`--fix` file corruption on Python (multibyte lines)** — the bundled `ast`
  scanner emitted UTF-8 *byte* column offsets; on a line with non-ASCII characters
  autofix could rewrite an unrelated `-32002` inside a string. Columns are now
  character-accurate, and autofix requires an exact column match (no blind
  `indexOf` fallback).
- **`--fix` false success** — findings were marked fixed even when the file write
  failed; they are now only cleared after a successful write.
- **Config precedence** — a config-file `only` no longer silently cancels a CLI
  `--disable`; `--disable` always applies on top.
- Negative numeric literals are anchored consistently at the `-` across the TS and
  Python analyzers (correct SARIF regions and autofix positions).

### Changed

- Rule count is now 9 (was 7); SARIF advertises all 9 rules.

## [0.2.0]

The robustness and precision release. Everything below is covered by the test suite.

### Added

- **Confidence scoring** (`high` / `medium` / `low`) on every finding, plus
  `--min-confidence` to tune signal-to-noise. Capability findings are `high` only
  when the key is *structurally* inside a `capabilities` object (AST-verified),
  `medium` when merely near a `capabilities` mention. `initialize` is `high` only
  in a registration / `switch` / `req.method ===` context, `low` as a bare string.
- **SARIF 2.1.0 output** (`--sarif [file]`) for GitHub Advanced Security code
  scanning, with per-rule metadata, levels, and line/column regions.
- **Inline suppression**: `mcp-vet-disable-line`, `-next-line`, and `-file`
  comments, with optional pattern-id lists and a suppressed-count summary.
- **Rule selection & gating**: `--only`, `--disable`, and `--fail-on
  breaking|any|none`.
- **Config file** support (`.mcpvetrc.json` / `mcp-vet.config.json`) and a
  `.mcpvetignore` file; CLI flags override config.
- **Ignore globs** (`--ignore`, repeatable) and `--max-file-size`.
- **Richer findings**: column / end-column, `docUrl`, and the source analyzer
  (`ts-morph` / `python-ast` / `regex`) on every finding.
- Distinct **exit code `2`** for operational errors (bad path, bad config,
  invalid flag) — separate from `1` (findings tripped the gate).
- `--color` / `--no-color` and `--quiet`.

### Changed

- Python scanning runs in a **chunked subprocess** so one unparseable file can't
  sink the batch, with a **regex fallback** when no interpreter is present
  (`--no-py-fallback` to require the AST path).
- UTF-8 BOM and CRLF files are scanned with correct line numbers.
- Findings are de-duplicated per `(line, column, rule)`.

## [0.1.0]

Initial release.

- Detects the 7 patterns affected by the MCP `2026-07-28` specification: the
  `Mcp-Session-Id` header, the `initialize` / `notifications/initialized`
  handshake, the `-32002` error code, the legacy `tasks/get|update|cancel`
  methods, and the deprecated `roots` / `sampling` / `logging` capabilities.
- AST analysis for TypeScript / JavaScript (`ts-morph`) and Python (`ast`), a
  shared rule engine, and four report formats (terminal, Markdown, JSON, GitHub
  Actions annotations).

[0.3.0]: https://github.com/Booyaka101/mcp-vet/releases/tag/v0.3.0
[0.2.0]: https://github.com/Booyaka101/mcp-vet/releases/tag/v0.2.0
[0.1.0]: https://github.com/Booyaka101/mcp-vet/releases/tag/v0.1.0
