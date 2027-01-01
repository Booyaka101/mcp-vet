/**
 * Programmatic API for mcp-vet.
 *
 * The CLI (`dist/cli.js`) is the primary entry point, but the scanner and its
 * reporters are usable as a library — e.g. from an editor extension, a custom CI
 * step, or a migration harness:
 *
 * ```ts
 * import { scan, renderJson, applyFixes } from '@booyaka/mcp-vet';
 * const result = scan(['./src'], {
 *   enabled: new Set(ALL_PATTERN_IDS),
 *   ignore: new IgnoreMatcher([]),
 *   maxFileSizeKb: 0,
 *   pythonFallback: true,
 *   minConfidence: 'low',
 * });
 * console.log(result.findings);
 * ```
 */
export { scan, ScanError } from './scanner';
export type {
  ScanOptions,
  ScanResult,
  PythonMode,
  PySdkMode,
  PySdkStatus,
  TsSdkMode,
  TsSdkStatus,
  SdkGroupStatus,
  SdkDeclaration,
} from './scanner';

export { applyFixes, isFixable } from './autofix';
export type { FixResult } from './autofix';

export { renderJson, renderMarkdown, renderSarif, toPublicFinding, reportAuditTerminal } from './reporters';

export {
  RULES,
  RUNTIME_RULES,
  PLUGIN_RULES,
  PY_SDK_RULES,
  TS_SDK_RULES,
  SECURITY_RULES,
  AUDIT_RULES,
  APP_RULES,
} from './rules';
export type {
  RuntimeRuleMeta,
  PluginRuleMeta,
  PySdkRuleMeta,
  TsSdkRuleMeta,
  SecurityRuleMeta,
  AuditRuleMeta,
  AppRuleMeta,
} from './rules';

export {
  detectMcpSdk,
  detectTsSdk,
  classifySpecifier,
  npmRangeFloor,
  clearSdkDetectionCache,
  TS_V2_PACKAGE_NAMES,
} from './sdk-detect';
export type { SdkDetection, McpMajor, TsSdkDetection, TsMajor } from './sdk-detect';

export { vetPlugin, PluginVetError } from './inputs/plugin';
export type { PluginVetOptions, PluginVetResult, PluginServerInfo } from './inputs/plugin';
export { CONFORMANCE_FIXTURES, emitConformanceFixtures } from './conformance';
export type { ConformanceFixture, ConformanceStep, EmitResult } from './conformance';
export { IgnoreMatcher } from './ignore';
export {
  SPEC_URL,
  SPEC_DATE,
  CHANGELOG_URL,
  DEPRECATED_REGISTRY_URL,
  SECURITY_BEST_PRACTICES_URL,
  EXT_APPS_SPEC_URL,
  EXT_APPS_V220_URL,
  GHSA_H9J8_URL,
  AUTH_SPEC_URL,
  AUTH_DISCOVERY_SPEC_URL,
  AUTH_CLIENT_REG_SPEC_URL,
  AUTH_SECURITY_SPEC_URL,
  RFC_9728_URL,
  SEP_2106_URL,
  JSON_SCHEMA_2020_12,
  AGENT_PLUGINS_SPEC_URL,
  AGENT_PLUGINS_PLUGIN_SCHEMA_URL,
  AGENT_PLUGINS_MCP_SCHEMA_URL,
  MANUAL_REVIEW,
  PY_SDK_MIGRATION_URL,
  PY_SDK_RELEASES_URL,
  PY_SDK_LATEST_V2,
  PY_SDK_LATEST_V2_DATE,
  TS_SDK_MIGRATION_URL,
  TS_SDK_V2_PACKAGES,
  TS_SDK_LATEST_V2,
  TS_SDK_V2_DATE,
  getVersion,
} from './constants';

export {
  probeServer,
  ProbeError,
  targetLabel,
  parseProbeHeaders,
  parseWwwAuthenticateChallenges,
  canonicalizeResourceUri,
  matchCanonicalResourceUri,
} from './probe';
export type {
  ProbeTarget,
  ProbeOptions,
  ProbeResult,
  ParsedProbeHeaders,
  WwwAuthChallenge,
} from './probe';
export {
  generatePkcePair,
  generateOAuthState,
  discoverForLogin,
  acquireOAuthToken,
} from './oauth-login';
export type {
  OAuthLoginFlow,
  OAuthLoginOptions,
  OAuthLoginResult,
  OAuthLoginDiscoveryResult,
  DiscoverForLoginOptions,
  PkcePair,
} from './oauth-login';
export { analyzeSchemaDialect } from './schema-dialect';
export type { DialectIssue } from './schema-dialect';
export {
  inspectTextSecurity,
  inspectToolMetadata,
  inspectPromptMetadata,
  inspectResourceMetadata,
  inspectHiddenUnicodeLines,
  inspectCrossServerShadowing,
  detectConfigSecretLiteral,
  detectUrlSecretLiterals,
  detectArgsSecretLiterals,
  redactSecretsInText,
  sanitizeExcerpt,
} from './security';
export type {
  TextSecurityOptions,
  ToolMetadataOptions,
  SecuritySeverityMode,
  ServerToolInventory,
  SecretLiteralDetection,
  UrlSecretLiteralDetection,
  ArgSecretLiteralDetection,
} from './security';

export {
  auditClients,
  discoverClientConfigCandidates,
  parseCodexMcpToml,
  ClientAuditError,
} from './client-audit';
export type {
  ClientAuditOptions,
  ClientAuditResult,
  DiscoveredConfig,
  ConfiguredServer,
  ProbedServerSummary,
  ParsedCodexMcpConfig,
} from './client-audit';

export {
  DEFAULT_PIN_FILE,
  DEFAULT_SIGNED_PIN_FILE,
  DSSE_IN_TOTO_PAYLOAD_TYPE,
  IN_TOTO_STATEMENT_TYPE,
  MCP_TOOL_CONTRACT_PREDICATE_TYPE,
  PIN_MUTABLE_FIELDS,
  PROMPT_PIN_MUTABLE_FIELDS,
  RESOURCE_PIN_MUTABLE_FIELDS,
  canonicalJson,
  extractCanonicalTool,
  extractCanonicalPrompt,
  extractCanonicalResource,
  hashToolDefinition,
  hashPromptDefinition,
  hashResourceDefinition,
  isDsseEnvelope,
  loadPinFile,
  loadVerifiedPinLockfile,
  savePinFile,
  verifyToolPins,
  generateEd25519KeyPair,
  computePublicKeyId,
  dssePae,
  buildInTotoStatement,
  signPinLockfile,
  signPinFile,
  verifyDsseEnvelope,
  verifySignedPinFile,
  diffPinLockfiles,
  PinFileError,
} from './pinning';
export type {
  PinMutableField,
  PromptPinMutableField,
  ResourcePinMutableField,
  CanonicalToolPayload,
  CanonicalPromptPayload,
  CanonicalResourcePayload,
  PinnedToolEntry,
  PinnedPromptEntry,
  PinnedResourceEntry,
  PinnedServerEntry,
  PinLockfile,
  ToolHashSummary,
  PromptHashSummary,
  ResourceHashSummary,
  LiveServerTools,
  DsseSignature,
  DsseEnvelope,
  InTotoSubject,
  InTotoToolContractStatement,
  Ed25519KeyPair,
  DsseVerifyErrorCode,
  DsseVerificationResult,
  PinLockfileDiffItem,
  VerifyToolPinsOptions,
} from './pinning';

export { ddmin, shrinkJsonPayload } from './ddmin';
export type { DdminOptions, DdminResult, ShrinkPayloadResult } from './ddmin';

export {
  DEFAULT_FUZZ_SEED,
  DEFAULT_FUZZ_CASES,
  createSeededRng,
  generateSchemaBoundaryInputs,
  isReadOnlyTool,
  formatWireTranscript,
  runWireFuzzer,
} from './fuzz';
export type {
  SeededRng,
  SchemaBoundaryCase,
  FuzzRpcResponse,
  FuzzConnection,
  FuzzStepExpectation,
  FuzzWireStep,
  FuzzTranscriptEntry,
  FuzzRuleId,
  FuzzFailure,
  FuzzReport,
  WireFuzzerInput,
} from './fuzz';

export { remoteUrlIssue, isLoopbackHost } from './config-utils';
export {
  RESOURCE_ONLY_UI_KEYS,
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
  applyAppRules,
  inspectProbeApps,
} from './apps';
export type {
  AppSeverityMode,
  CspOriginIssue,
  CspIssue,
  DisplayModesInput,
  EntrypointValidationOptions,
  AppHtmlOptions,
  ApplyAppOptions,
  ProbeAppsOptions,
} from './apps';

export {
  ALL_PATTERN_IDS,
  ALL_RUNTIME_RULE_IDS,
  ALL_PLUGIN_RULE_IDS,
  ALL_PY_SDK_RULE_IDS,
  ALL_TS_SDK_RULE_IDS,
  ALL_SECURITY_RULE_IDS,
  ALL_AUDIT_RULE_IDS,
  ALL_APP_RULE_IDS,
  SPEC_VERSIONS,
} from './types';
export type {
  Finding,
  PatternId,
  RuntimeRuleId,
  PluginRuleId,
  PySdkRuleId,
  TsSdkRuleId,
  SecurityRuleId,
  AuditRuleId,
  AppRuleId,
  ViolationId,
  SpecVersion,
  Severity,
  Confidence,
  Token,
} from './types';
