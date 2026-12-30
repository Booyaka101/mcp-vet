/**
 * BREAKING/DEPRECATED are the static-scan severities; ERROR/WARN are the
 * runtime-probe severities (`mcp-vet probe`); FATAL/TOLERATED/INFO are the
 * plugin-envelope severities (`mcp-vet plugin`, plugin.json findings). FATAL
 * means a conformant client rejects the plugin or the component; TOLERATED
 * means it reports the condition and keeps loading (spec §5.2 / §8.1 — see
 * agent-plugins-spec#77); INFO is context only. BREAKING, ERROR and FATAL
 * fail the build under `--fail-on breaking`; everything else only warns.
 */
export type Severity = 'BREAKING' | 'DEPRECATED' | 'ERROR' | 'WARN' | 'FATAL' | 'TOLERATED' | 'INFO';

export type Confidence = 'high' | 'medium' | 'low';

/** MCP spec revisions `mcp-vet probe` can vet a running server against. */
export type SpecVersion = '2025-11-25' | '2026-07-28';

export const SPEC_VERSIONS: SpecVersion[] = ['2025-11-25', '2026-07-28'];

export type PatternId =
  | 'MCP_SESSION_ID'
  | 'INITIALIZE_HANDLER'
  | 'ERROR_CODE_32002'
  | 'ERROR_CODE_RENUMBERED'
  | 'TASKS_LEGACY'
  | 'TASKS_LIST_REMOVED'
  | 'TASKS_RESULT_REMOVED'
  | 'PING_REMOVED'
  | 'RESOURCE_SUBSCRIBE_REMOVED'
  | 'ROOTS_LIST_CHANGED_REMOVED'
  | 'LOGGING_SETLEVEL_REMOVED'
  | 'SSE_RESUMABILITY_REMOVED'
  | 'ELICITATION_COMPLETE_REMOVED'
  | 'ROOTS_CAP'
  | 'SAMPLING_CAP'
  | 'LOGGING_CAP'
  | 'INCLUDE_CONTEXT_VALUES'
  | 'OAUTH_DCR'
  | 'AUTH_ISS_UNVALIDATED'
  | 'AUTH_DCR_NO_APPLICATION_TYPE'
  | 'AUTH_CREDENTIALS_NOT_ISSUER_KEYED'
  | 'SSE_TRANSPORT_DEPRECATED';

export const ALL_PATTERN_IDS: PatternId[] = [
  'MCP_SESSION_ID',
  'INITIALIZE_HANDLER',
  'ERROR_CODE_32002',
  'ERROR_CODE_RENUMBERED',
  'TASKS_LEGACY',
  'TASKS_LIST_REMOVED',
  'TASKS_RESULT_REMOVED',
  'PING_REMOVED',
  'RESOURCE_SUBSCRIBE_REMOVED',
  'ROOTS_LIST_CHANGED_REMOVED',
  'LOGGING_SETLEVEL_REMOVED',
  'SSE_RESUMABILITY_REMOVED',
  'ELICITATION_COMPLETE_REMOVED',
  'ROOTS_CAP',
  'SAMPLING_CAP',
  'LOGGING_CAP',
  'INCLUDE_CONTEXT_VALUES',
  'OAUTH_DCR',
  'AUTH_ISS_UNVALIDATED',
  'AUTH_DCR_NO_APPLICATION_TYPE',
  'AUTH_CREDENTIALS_NOT_ISSUER_KEYED',
  'SSE_TRANSPORT_DEPRECATED',
];

/**
 * Violations only detectable against a *running* server (`mcp-vet probe`),
 * not by static source analysis. Kebab-case ids are deliberate — they are the
 * wire-level category names, distinct from the static PatternId rule ids.
 */
export type RuntimeRuleId =
  | 'json-schema-dialect'
  | 'requires-initialize-handshake'
  | 'missing-server-discover'
  | 'legacy-resource-error-code'
  // the `--spec 2026-07-28` compliance suite (added on top of the checks above)
  | 'stateless-no-session'
  | 'stateless-no-init'
  | 'required-headers'
  | 'header-mismatch-accepted'
  | 'deprecated-sampling'
  | 'deprecated-roots'
  | 'deprecated-logging'
  // added in 0.9.0, from the FINAL 2026-07-28 changelog (SEP-2322 / SEP-2549 /
  // the error-code allocation policy / the ping removal)
  | 'missing-result-type'
  | 'missing-cacheable-fields'
  | 'legacy-error-code-renumbered'
  | 'ping-still-answered'
  // added in 0.10.0 — authorization-server metadata checks (auth hardening)
  | 'dcr-still-advertised'
  | 'auth-metadata-missing-iss'
  // added in 0.19.0 — OAuth 2.1 / RFC 9728 discovery, PKCE S256, and standalone CIMD
  | 'auth-missing-resource-metadata'
  | 'auth-missing-pkce-s256'
  | 'auth-missing-cimd'
  // OAuth 2.1 multi-AS, bearer methods, scope validation, 403 step-up, and HTTPS metadata checks
  | 'auth-unsupported-bearer-method'
  | 'auth-scope-mismatch'
  | 'auth-insufficient-scope-missing-scope'
  | 'auth-insecure-resource-metadata'
  // added in 0.10.4 — the deprecated HTTP+SSE transport (SEP-2596)
  | 'legacy-sse-transport'
  // added in 0.18.0: MCP Apps (@modelcontextprotocol/ext-apps) runtime validation
  | 'app-invalid-resource-uri'
  | 'app-missing-mime-profile'
  | 'app-missing-ui-extension'
  | 'app-unsafe-csp'
  | 'app-invalid-domain'
  | 'app-frame-ancestors'
  | 'app-frame-nav-escape'
  // added in 0.21.0: @modelcontextprotocol/ext-apps v2.2.0 metadata, placement, permissions & display-mode contracts
  | 'app-tool-resource-meta'
  | 'app-invalid-display-mode'
  | 'app-deprecated-cap-display-modes'
  | 'app-invalid-permissions'
  | 'app-invalid-visibility'
  | 'app-deprecated-flat-uri'
  | 'app-invalid-entrypoint'
  // stateful negative-space protocol & readOnlyHint schema-boundary wire fuzzer
  | 'fuzz-protocol-accepted'
  | 'fuzz-server-crash'
  | 'fuzz-readonly-mutation'
  | 'fuzz-schema-boundary';

export const ALL_RUNTIME_RULE_IDS: RuntimeRuleId[] = [
  'json-schema-dialect',
  'requires-initialize-handshake',
  'missing-server-discover',
  'legacy-resource-error-code',
  'stateless-no-session',
  'stateless-no-init',
  'required-headers',
  'header-mismatch-accepted',
  'deprecated-sampling',
  'deprecated-roots',
  'deprecated-logging',
  'missing-result-type',
  'missing-cacheable-fields',
  'legacy-error-code-renumbered',
  'ping-still-answered',
  'dcr-still-advertised',
  'auth-metadata-missing-iss',
  'auth-missing-resource-metadata',
  'auth-missing-pkce-s256',
  'auth-missing-cimd',
  'auth-unsupported-bearer-method',
  'auth-scope-mismatch',
  'auth-insufficient-scope-missing-scope',
  'auth-insecure-resource-metadata',
  'legacy-sse-transport',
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
  'fuzz-protocol-accepted',
  'fuzz-server-crash',
  'fuzz-readonly-mutation',
  'fuzz-schema-boundary',
];

/**
 * Violations in an Agent Plugins 1.0 package (`mcp-vet plugin <dir>`) — the
 * plugin envelope (plugin.json / mcp.json / skills layout) rather than MCP
 * server source. Bundled server source found inside a plugin is scanned with
 * the ordinary PatternId rules, not these.
 */
export type PluginRuleId =
  | 'PLUGIN_MANIFEST_INVALID'
  | 'PLUGIN_UNKNOWN_FIELD'
  | 'PLUGIN_EXTENSIONS_NOT_OBJECT'
  | 'PLUGIN_NAME_RE2_LOOKAHEAD'
  | 'PLUGIN_MCP_INVALID'
  | 'PLUGIN_CMD_NOT_SINGLE_TOKEN'
  | 'PLUGIN_CWD_ESCAPE'
  | 'PLUGIN_ENV_RESERVED'
  | 'PLUGIN_REMOTE_INSECURE_URL'
  | 'PLUGIN_SSE_TRANSPORT'
  | 'PLUGIN_SKILL_LAYOUT';

export const ALL_PLUGIN_RULE_IDS: PluginRuleId[] = [
  'PLUGIN_MANIFEST_INVALID',
  'PLUGIN_UNKNOWN_FIELD',
  'PLUGIN_EXTENSIONS_NOT_OBJECT',
  'PLUGIN_NAME_RE2_LOOKAHEAD',
  'PLUGIN_MCP_INVALID',
  'PLUGIN_CMD_NOT_SINGLE_TOKEN',
  'PLUGIN_CWD_ESCAPE',
  'PLUGIN_ENV_RESERVED',
  'PLUGIN_REMOTE_INSECURE_URL',
  'PLUGIN_SSE_TRANSPORT',
  'PLUGIN_SKILL_LAYOUT',
];

/**
 * Python SDK v1→v2 migration rules (added in 0.12.0). These are SDK-level, not
 * protocol-level: they fire on v1 python-sdk API surface (`mcp.server.fastmcp`,
 * `McpError`, camelCase model fields, …) in a project whose declared `mcp`
 * dependency resolves to major 2 — where that surface is a hard import-time
 * crash or a silent behavior change. All DEPRECATED tier: they warn, exit 0,
 * and never fail a build.
 */
export type PySdkRuleId =
  | 'PY_SDK_V1_FASTMCP'
  | 'PY_SDK_V1_MCPERROR'
  | 'PY_SDK_V1_CAMEL_FIELDS'
  | 'PY_SDK_V1_STREAMABLEHTTP_CLIENT'
  | 'PY_SDK_V1_WEBSOCKET'
  | 'PY_SDK_V1_GET_CONTEXT'
  | 'PY_SDK_V1_TIMEDELTA'
  | 'PY_SDK_V1_ENV'
  | 'PY_SDK_V1_OAUTH'
  | 'PY_SDK_V1_CACHE_FALSE'
  | 'PY_SDK_V1_FILERESOURCE'
  | 'PY_SDK_V1_HTTPX';

export const ALL_PY_SDK_RULE_IDS: PySdkRuleId[] = [
  'PY_SDK_V1_FASTMCP',
  'PY_SDK_V1_MCPERROR',
  'PY_SDK_V1_CAMEL_FIELDS',
  'PY_SDK_V1_STREAMABLEHTTP_CLIENT',
  'PY_SDK_V1_WEBSOCKET',
  'PY_SDK_V1_GET_CONTEXT',
  'PY_SDK_V1_TIMEDELTA',
  'PY_SDK_V1_ENV',
  'PY_SDK_V1_OAUTH',
  'PY_SDK_V1_CACHE_FALSE',
  'PY_SDK_V1_FILERESOURCE',
  'PY_SDK_V1_HTTPX',
];

/**
 * TypeScript SDK v1→v2 migration rules (added in 0.14.0). The mirror of the
 * PY_SDK_V1 group: SDK-level, not protocol-level, firing on v1 typescript-sdk
 * API surface (`@modelcontextprotocol/sdk/...` imports, `McpError`,
 * `RequestHandlerExtra`, schema-constant handler registration, …) in a project
 * whose declared dependency resolves to the v2 package split. All DEPRECATED
 * tier: they warn, exit 0, and never fail a build, because pinning back to
 * `@modelcontextprotocol/sdk@^1` stays valid and the guide sets no
 * end-of-support date for v1.x.
 */
export type TsSdkRuleId =
  | 'TS_SDK_V1_MONOLITH'
  | 'TS_SDK_V1_MCPERROR'
  | 'TS_SDK_V1_HTTP_ERROR'
  | 'TS_SDK_V1_JSONRPC_ERROR'
  | 'TS_SDK_V1_HANDLER_EXTRA'
  | 'TS_SDK_V1_SCHEMA_HANDLER'
  | 'TS_SDK_V1_VARIADIC_REG'
  | 'TS_SDK_V1_WEBSOCKET'
  | 'TS_SDK_V1_NODE_HTTP_TRANSPORT'
  | 'TS_SDK_V1_ZOD_COMPAT'
  | 'TS_SDK_V1_AUTH_MOVED'
  | 'TS_SDK_V1_RESOURCE_REF'
  | 'TS_SDK_V1_ZOD3'
  | 'TS_SDK_V1_JSONRPC_RESPONSE'
  | 'TS_SDK_V1_COMPLETABLE_NESTING'
  | 'TS_SDK_V1_FINISH_AUTH'
  | 'TS_SDK_V1_ISOMORPHIC_HEADERS';

export const ALL_TS_SDK_RULE_IDS: TsSdkRuleId[] = [
  'TS_SDK_V1_MONOLITH',
  'TS_SDK_V1_MCPERROR',
  'TS_SDK_V1_HTTP_ERROR',
  'TS_SDK_V1_JSONRPC_ERROR',
  'TS_SDK_V1_HANDLER_EXTRA',
  'TS_SDK_V1_SCHEMA_HANDLER',
  'TS_SDK_V1_VARIADIC_REG',
  'TS_SDK_V1_WEBSOCKET',
  'TS_SDK_V1_NODE_HTTP_TRANSPORT',
  'TS_SDK_V1_ZOD_COMPAT',
  'TS_SDK_V1_AUTH_MOVED',
  'TS_SDK_V1_RESOURCE_REF',
  'TS_SDK_V1_ZOD3',
  'TS_SDK_V1_JSONRPC_RESPONSE',
  'TS_SDK_V1_COMPLETABLE_NESTING',
  'TS_SDK_V1_FINISH_AUTH',
  'TS_SDK_V1_ISOMORPHIC_HEADERS',
];

/**
 * Security checks for MCP tool metadata, SKILL.md instructions, and source
 * strings (added in 0.16.0 — 100% deterministic, zero LLM calls).
 *
 * Mapped per command so each subcommand's reporters and `--fail-on` gates
 * tally them accurately: ERROR/WARN in `mcp-vet probe`, BREAKING/DEPRECATED
 * in `mcp-vet plugin` and static `mcp-vet` scans.
 */
export type SecurityRuleId =
  | 'SEC_HIDDEN_UNICODE'
  | 'SEC_TOOL_POISONING'
  | 'SEC_SENSITIVE_PATH_EXFIL';

export const ALL_SECURITY_RULE_IDS: SecurityRuleId[] = [
  'SEC_HIDDEN_UNICODE',
  'SEC_TOOL_POISONING',
  'SEC_SENSITIVE_PATH_EXFIL',
];

/**
 * Client-configuration, cross-server shadowing, and SHA-256 tool-pinning rules
 * (`mcp-vet audit`, added in 0.17.0 — 100% deterministic, zero LLM calls).
 */
export type AuditRuleId =
  | 'SEC_CLIENT_INSECURE_URL'
  | 'SEC_CLIENT_SECRET_LITERAL'
  | 'SEC_CROSS_SERVER_SHADOWING'
  | 'SEC_TOOL_PIN_MISMATCH';

export const ALL_AUDIT_RULE_IDS: AuditRuleId[] = [
  'SEC_CLIENT_INSECURE_URL',
  'SEC_CLIENT_SECRET_LITERAL',
  'SEC_CROSS_SERVER_SHADOWING',
  'SEC_TOOL_PIN_MISMATCH',
];

/**
 * MCP Apps (`@modelcontextprotocol/ext-apps`) validation rules (added in 0.18.0:
 * 100% deterministic, zero Chromium). Shared across static TS/JS/Py/HTML scans
 * and live `mcp-vet probe` (`RuntimeRuleId` equivalents).
 */
export type AppRuleId =
  | 'MCP_APP_INVALID_RESOURCE_URI'
  | 'MCP_APP_MISSING_MIME_PROFILE'
  | 'MCP_APP_UNSAFE_CSP'
  | 'MCP_APP_INVALID_DOMAIN'
  | 'MCP_APP_FRAME_ANCESTORS'
  | 'MCP_APP_FRAME_NAV_ESCAPE'
  | 'MCP_APP_TOOL_RESOURCE_META'
  | 'MCP_APP_INVALID_DISPLAY_MODE'
  | 'MCP_APP_DEPRECATED_CAP_DISPLAY_MODES'
  | 'MCP_APP_INVALID_PERMISSIONS'
  | 'MCP_APP_INVALID_VISIBILITY'
  | 'MCP_APP_DEPRECATED_FLAT_URI'
  | 'MCP_APP_INVALID_ENTRYPOINT';

export const ALL_APP_RULE_IDS: AppRuleId[] = [
  'MCP_APP_INVALID_RESOURCE_URI',
  'MCP_APP_MISSING_MIME_PROFILE',
  'MCP_APP_UNSAFE_CSP',
  'MCP_APP_INVALID_DOMAIN',
  'MCP_APP_FRAME_ANCESTORS',
  'MCP_APP_FRAME_NAV_ESCAPE',
  'MCP_APP_TOOL_RESOURCE_META',
  'MCP_APP_INVALID_DISPLAY_MODE',
  'MCP_APP_DEPRECATED_CAP_DISPLAY_MODES',
  'MCP_APP_INVALID_PERMISSIONS',
  'MCP_APP_INVALID_VISIBILITY',
  'MCP_APP_DEPRECATED_FLAT_URI',
  'MCP_APP_INVALID_ENTRYPOINT',
];

/** Any violation id: static pattern, runtime probe category, plugin rule, SDK migration rule, security rule, client audit rule, or MCP App rule. */
export type ViolationId =
  | PatternId
  | RuntimeRuleId
  | PluginRuleId
  | PySdkRuleId
  | TsSdkRuleId
  | SecurityRuleId
  | AuditRuleId
  | AppRuleId;

/**
 * A normalized syntactic token emitted by a language analyzer. Every analyzer
 * (ts-morph, the Python subprocess, and the regex fallback) emits this exact
 * shape so the rule engine can be written once and applied uniformly.
 */
export interface Token {
  /** string literal, numeric literal, identifier/variable name, or object key */
  kind: 'string' | 'number' | 'name' | 'key';
  /** literal text of the token. For numbers, the signed decimal (e.g. "-32002"). */
  value: string;
  /** 1-indexed line number */
  line: number;
  /** 1-indexed column number, when known */
  col?: number;
  /**
   * True when this token is *structurally* inside a `capabilities`
   * object/argument (AST-verified). Drives high-confidence capability findings.
   */
  inCapabilities?: boolean;
  /**
   * True when a string literal appears in a method-registration / switch-case /
   * method-comparison context (used to raise confidence for `initialize`).
   */
  registration?: boolean;
  /**
   * True when this token is an already-migrated no-op that must NOT be flagged —
   * e.g. `sessionIdGenerator: undefined`, the documented stateless migration.
   */
  benign?: boolean;
  /**
   * True when a `sessionId`/`session_id` token sits in *client-side* session
   * ownership context — a client transport constructed with a session id, or a
   * read of `transport.sessionId`. Client code that still owns a session breaks
   * against a stateless server even when the server itself scans clean.
   */
  clientSession?: boolean;
  /**
   * True when a numeric literal sits in a JSON-RPC error `code` position — the
   * value of a `code` key/kwarg, an argument to an *Error(...) construction, or
   * a comparison against something named `code`. Guards ERROR_CODE_RENUMBERED
   * so arbitrary negative constants are never flagged (the 2026-07-28 changelog
   * grandfathers -32000..-32019 for implementation-defined codes).
   */
  errorCode?: boolean;
  /**
   * True when an SSE-resumability option (`eventStore`, `resumptionToken`,
   * `onresumptiontoken`, and their snake_case forms) is passed to something
   * transport/client shaped. Raises SSE_RESUMABILITY_REMOVED to high confidence.
   */
  transportCtx?: boolean;
  /**
   * True when this token is the KEY under which client credentials
   * (client_id/client_secret) are persisted, and that key is not derived from
   * an issuer identifier — a bare string constant, or a variable named like a
   * server/resource URL. SEP-2352 requires credentials to be keyed by the
   * issuer. Guards AUTH_CREDENTIALS_NOT_ISSUER_KEYED; a key mentioning
   * iss/issuer is never marked.
   */
  credKey?: boolean;
  /**
   * True when this token is a `transport`-named key/kwarg whose value is the
   * literal string 'sse' (FastMCP `mcp.run(transport="sse")`,
   * `{ transport: 'sse' }`). Guards SSE_TRANSPORT_DEPRECATED; a transport name
   * held in a variable is never marked (a documented miss).
   */
  transportSse?: boolean;
  /**
   * True when this token is an `event`-named field/kwarg whose value is the
   * literal string 'endpoint' — the legacy HTTP+SSE transport's endpoint-event
   * write (e.g. Python `{"event": "endpoint", ...}`). One half of the
   * hand-rolled two-endpoint signal for SSE_TRANSPORT_DEPRECATED.
   */
  sseEndpointEvent?: boolean;
  /**
   * True when a name/string token comes from an `import`/`from ... import`
   * statement rather than a usage site. The PY_SDK_V1 rules key on imports —
   * a bare identifier that happens to be named `httpx` or `FastMCP` is not
   * evidence of the SDK dependency; the import is.
   */
  importName?: boolean;
  /**
   * True when a string token is a dotted module path surfaced from an import
   * (`mcp.server.fastmcp`, `mcp.client.websocket`, plus the dotless allowlist
   * `mcp` / `httpx` — dotless modules are otherwise never emitted so unrelated
   * `from initialize import x` lines can't collide with method-string rules).
   */
  importModule?: boolean;
  /**
   * True when a name token is the attribute of an attribute access
   * (`tool.inputSchema` → `inputSchema`). PY_SDK_V1_CAMEL_FIELDS only fires on
   * attribute/kwarg forms — a `{"inputSchema": ...}` dict key is building wire
   * JSON, which is still camelCase in SDK v2 and must stay clean.
   */
  attr?: boolean;
  /** True when a key token is a call keyword argument (not a dict literal key). */
  kwarg?: boolean;
  /** For kwarg tokens: the name of the called function (`Client`, `FileResource`, …). */
  callee?: string;
  /** True when a kwarg's value is a `timedelta(...)` call (v1 timeout shape). */
  timedeltaValue?: boolean;
  /** True when a kwarg's value is the literal `False` (guards `Client(cache=False)`). */
  isFalse?: boolean;
  /**
   * For an `importName` token: the module specifier it was imported FROM
   * (`'@modelcontextprotocol/sdk/types.js'`). The TS_SDK_V1 rules key on the
   * (name, source) pair rather than the bare name, so a local class called
   * `McpError` is not evidence of the SDK. Also set on a property read off a
   * namespace import (`import * as sdk` → `sdk.McpError`).
   */
  importFrom?: string;
  /**
   * True when this name token is a property read off something called `extra` —
   * the v1 handler-context parameter that v2 renames to `ctx` and reshapes
   * (`extra.signal` → `ctx.mcpReq.signal`).
   */
  extraProp?: boolean;
  /**
   * True when this name token is the first argument of `setRequestHandler` /
   * `setNotificationHandler` and is a `*RequestSchema` / `*NotificationSchema`
   * constant — v2 takes a method string there instead.
   */
  schemaHandlerArg?: boolean;
  /**
   * True when this name token is the first argument of `completable(...)` and
   * that argument ends in `.optional()` — the v1 nesting v2 resolves past.
   */
  completableOptional?: boolean;
  /**
   * True when this name token is a `finishAuth` call taking exactly one
   * argument that is not `URLSearchParams`-shaped, so the v2 `iss` check has
   * no input to read.
   */
  finishAuthSingleArg?: boolean;
  /**
   * True when this name token is a property read off the handler-context
   * parameter resolved from the handler's own signature rather than the
   * literal name `extra` (`(req, e) => e.signal`).
   */
  ctxParamProp?: boolean;
  /**
   * True when this name token is the `tool` / `prompt` / `resource` method of a
   * `x.tool(...)` call — the variadic registration removed in favour of
   * `registerTool` / `registerPrompt` / `registerResource`.
   */
  variadicReg?: boolean;
  /**
   * MCP Apps (`@modelcontextprotocol/ext-apps`) semantic tag emitted by AST
   * analyzers and consumed by `src/apps.ts`.
   */
  appKind?:
    | 'resource-uri'
    | 'mime-type'
    | 'csp-origin'
    | 'domain'
    | 'nav-escape'
    | 'tool-resource-meta'
    | 'display-modes'
    | 'permissions'
    | 'visibility'
    | 'flat-resource-uri'
    | 'entrypoint'
    | 'deprecated-cap-display-modes';
  /** Optional field/context label for `appKind` (e.g. `connectDomains`, `missing-mimeType`). */
  appField?: string;
  /** Structured literal payload extracted by AST analyzers for MCP Apps validators. */
  appData?: unknown;
  /** True when a string token came from a TemplateExpression containing HTML. */
  appHtml?: boolean;
}

export interface Finding {
  /** path relative to the scan root, forward-slashed */
  file: string;
  line: number;
  /** 1-indexed column, when known */
  column?: number;
  /** 1-indexed end column, when known (for SARIF regions / editor selection) */
  endColumn?: number;
  patternId: ViolationId;
  patternLabel: string;
  severity: Severity;
  confidence: Confidence;
  /** one-sentence explanation of what changes */
  explanation: string;
  /** canonical docs anchor for this pattern */
  docUrl: string;
  /** the offending line + one line of context */
  before: string;
  /** the correct 2026-07-28 pattern */
  after: string;
  /** Agent Plugins 1.0.0 spec section the finding cites (e.g. "5.2") — envelope findings only */
  section?: string;
  /** absolute path — internal only, stripped from serialized output */
  absPath?: string;
  /** the analyzer that produced it — internal only */
  source?: 'ts-morph' | 'python-ast' | 'regex';
}
