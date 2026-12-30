import { Project, SyntaxKind, Node } from 'ts-morph';
import { Token } from './types';

let project: Project | null = null;
let counter = 0;

const CAP = new Set(['roots', 'sampling', 'logging']);
const INIT_STRINGS = new Set(['initialize', 'notifications/initialized']);
// SSE-resumability option keys (SEP-2575 removal) — flagged at high confidence
// only when passed to something transport/client shaped.
const SSE_OPTION_KEYS = new Set(['eventStore', 'resumptionToken', 'onresumptiontoken']);
// The variadic registration methods removed in SDK v2 (registerTool/-Prompt/
// -Resource replace them).
const VARIADIC_REG = new Set(['tool', 'prompt', 'resource']);
const APP_CSP_ARRAY_KEYS = new Set([
  'connectDomains',
  'resourceDomains',
  'frameDomains',
  'baseUriDomains',
  'connect_domains',
  'resource_domains',
  'frame_domains',
  'base_uri_domains',
]);
const APP_UI_ANCESTORS = new Set(['ui', 'io.modelcontextprotocol/ui', '_meta', 'meta', 'uiMeta']);
const APP_UI_STRICT_ANCESTORS = new Set(['ui', 'io.modelcontextprotocol/ui', 'uiMeta']);
const APP_UI_SIBLINGS = new Set([
  'resourceUri',
  'resource_uri',
  'csp',
  'prefersBorder',
  'prefers_border',
  'ui/resourceUri',
  'availableDisplayModes',
  'available_display_modes',
  'preferredDisplayMode',
  'preferred_display_mode',
  'permissions',
  'visibility',
  'entrypoints',
]);
const APP_TOOL_META_SIBLINGS = new Set(['resourceUri', 'resource_uri', 'visibility', 'entrypoints']);
const APP_RESOURCE_ONLY_KEYS: Record<string, string> = {
  csp: 'csp',
  permissions: 'permissions',
  domain: 'domain',
  prefersBorder: 'prefersBorder',
  prefers_border: 'prefersBorder',
  availableDisplayModes: 'availableDisplayModes',
  available_display_modes: 'availableDisplayModes',
  preferredDisplayMode: 'preferredDisplayMode',
  preferred_display_mode: 'preferredDisplayMode',
};
const STATIC_UNRESOLVED = Symbol('unresolved');
const HTML_HINT_RE = /<(?:!doctype\s+html|html|head|meta|script|body)\b/i;

function isTransparentWrapper(node: Node): boolean {
  const k = node.getKind();
  return (
    k === SyntaxKind.ParenthesizedExpression ||
    k === SyntaxKind.AsExpression ||
    k === SyntaxKind.SatisfiesExpression ||
    k === SyntaxKind.NonNullExpression
  );
}

function unwrapExpr(node: Node): Node {
  let cur = node;
  while (isTransparentWrapper(cur)) {
    cur = (cur as any).getExpression();
  }
  return cur;
}

function unwrapParent(node: Node): Node | undefined {
  let cur = node.getParent();
  while (cur && isTransparentWrapper(cur)) {
    cur = cur.getParent();
  }
  return cur;
}

function extractStaticLiteral(
  node: Node | undefined,
  depth = 0,
  requireTypeOnSpread = false,
): unknown {
  if (!node || depth > 8) return STATIC_UNRESOLVED;
  const cur = unwrapExpr(node);
  const k = cur.getKind();
  if (k === SyntaxKind.StringLiteral || k === SyntaxKind.NoSubstitutionTemplateLiteral) {
    try {
      return (cur as any).getLiteralValue();
    } catch {
      return STATIC_UNRESOLVED;
    }
  }
  if (k === SyntaxKind.NumericLiteral) {
    const n = Number(cur.getText());
    return Number.isFinite(n) ? n : STATIC_UNRESOLVED;
  }
  if (k === SyntaxKind.TrueKeyword) return true;
  if (k === SyntaxKind.FalseKeyword) return false;
  if (k === SyntaxKind.NullKeyword) return null;
  if (k === SyntaxKind.ArrayLiteralExpression) {
    const arr: unknown[] = [];
    for (const el of cur.asKind(SyntaxKind.ArrayLiteralExpression)!.getElements()) {
      if (el.getKind() === SyntaxKind.SpreadElement) return STATIC_UNRESOLVED;
      const val = extractStaticLiteral(el, depth + 1, requireTypeOnSpread);
      if (val === STATIC_UNRESOLVED) return STATIC_UNRESOLVED;
      arr.push(val);
    }
    return arr;
  }
  if (k === SyntaxKind.ObjectLiteralExpression) {
    const out: Record<string, unknown> = {};
    let hasDynamic = false;
    for (const prop of cur.asKind(SyntaxKind.ObjectLiteralExpression)!.getProperties()) {
      if (prop.getKind() === SyntaxKind.SpreadAssignment) {
        hasDynamic = true;
        continue;
      }
      if (prop.getKind() === SyntaxKind.ShorthandPropertyAssignment) {
        if (safePropName(prop) === 'type') return STATIC_UNRESOLVED;
        continue;
      }
      if (prop.getKind() !== SyntaxKind.PropertyAssignment) continue;
      const pName = safePropName(prop);
      if (!pName) {
        hasDynamic = true;
        continue;
      }
      const val = extractStaticLiteral(
        prop.asKind(SyntaxKind.PropertyAssignment)!.getInitializer(),
        depth + 1,
        requireTypeOnSpread,
      );
      if (val === STATIC_UNRESOLVED) {
        if (pName === 'type') return STATIC_UNRESOLVED;
        continue;
      }
      out[pName] = val;
    }
    if (hasDynamic && !('type' in out) && (requireTypeOnSpread || Object.keys(out).length === 0)) {
      return STATIC_UNRESOLVED;
    }
    return out;
  }
  return STATIC_UNRESOLVED;
}

function isToolUiObject(uiObj: Node, propMap: Map<string, Node>): boolean {
  // Check enclosing object containing `_meta` (grandparent of `ui: { ... }`)
  const metaPa = unwrapParent(uiObj);
  const metaObj = metaPa?.getParent()?.asKind(SyntaxKind.ObjectLiteralExpression);
  const ownerPa = metaObj ? unwrapParent(metaObj) : undefined;
  const ownerObj = ownerPa?.getParent()?.asKind(SyntaxKind.ObjectLiteralExpression);
  let ownerHasUriAndBody = false;
  let ownerHasInputSchema = false;
  if (ownerObj) {
    let hasUri = false;
    let hasBody = false;
    for (const p of ownerObj.getProperties()) {
      const pName = safePropName(p);
      if (pName === 'uri') hasUri = true;
      else if (pName === 'text' || pName === 'blob') hasBody = true;
      else if (pName === 'inputSchema' || pName === 'input_schema') ownerHasInputSchema = true;
    }
    ownerHasUriAndBody = hasUri && hasBody;
  }
  if (ownerHasUriAndBody) return false;
  if (ownerHasInputSchema) return true;
  if (metaObj?.getProperties().some((p) => safePropName(p) === 'ui/resourceUri')) {
    return true;
  }
  for (const k of APP_TOOL_META_SIBLINGS) {
    if (propMap.has(k)) return true;
  }
  let depth = 0;
  for (const anc of uiObj.getAncestors()) {
    if (depth++ > 10) break;
    const k = anc.getKind();
    if (
      k === SyntaxKind.ArrowFunction ||
      k === SyntaxKind.FunctionExpression ||
      k === SyntaxKind.FunctionDeclaration ||
      k === SyntaxKind.MethodDeclaration
    ) {
      break;
    }
    if (k === SyntaxKind.CallExpression) {
      const exprText = anc.asKind(SyntaxKind.CallExpression)!.getExpression().getText();
      if (/(?:^|\.)(?:registerAppResource|registerResource)$/.test(exprText)) return false;
      if (/(?:^|\.)(?:registerAppTool|registerTool)$/.test(exprText)) return true;
    }
  }
  return false;
}

function stringLitValue(node: Node | undefined): string | undefined {
  if (!node) return undefined;
  const cur = unwrapExpr(node);
  const k = cur.getKind();
  if (k !== SyntaxKind.StringLiteral && k !== SyntaxKind.NoSubstitutionTemplateLiteral) {
    return undefined;
  }
  try {
    return (cur as any).getLiteralValue();
  } catch {
    return undefined;
  }
}

function getPropKeyChain(node: Node): string[] {
  const keys: string[] = [];
  let depth = 0;
  for (const anc of node.getAncestors()) {
    if (depth++ > 14) break;
    if (anc.getKind() === SyntaxKind.PropertyAssignment) {
      const name = safePropName(anc);
      if (name) keys.push(name);
    }
  }
  return keys;
}

function isInUiResourceContext(pa: Node): boolean {
  const obj = pa.getParent()?.asKind(SyntaxKind.ObjectLiteralExpression);
  if (obj) {
    for (const prop of obj.getProperties()) {
      if (prop.getKind() !== SyntaxKind.PropertyAssignment) continue;
      const pName = safePropName(prop);
      if (pName === 'uri' || pName === 'resourceUri' || pName === 'resource_uri') {
        const val = stringLitValue(prop.asKind(SyntaxKind.PropertyAssignment)!.getInitializer());
        if (val !== undefined) return val.startsWith('ui://');
      }
    }
  }
  let depth = 0;
  for (const anc of pa.getAncestors()) {
    if (depth++ > 12) break;
    const k = anc.getKind();
    if (k === SyntaxKind.CallExpression) {
      const call = anc.asKind(SyntaxKind.CallExpression)!;
      const exprText = call.getExpression().getText();
      if (/(?:^|\.)registerAppResource$/.test(exprText)) return true;
      if (/(?:^|\.)(?:registerResource|resource|setRequestHandler)$/.test(exprText)) {
        const strArgs = call.getArguments().map((a) => stringLitValue(a)).filter((v): v is string => v !== undefined);
        if (strArgs.some((v) => v.startsWith('ui://'))) return true;
        if (strArgs.some((v) => /^[a-z][a-z0-9+.-]*:\/\//i.test(v))) return false;
      }
    } else if (k === SyntaxKind.IfStatement) {
      const cond = anc.asKind(SyntaxKind.IfStatement)!.getExpression().getText();
      if (cond.includes('ui://')) return true;
    } else if (k === SyntaxKind.CaseClause) {
      const expr = anc.asKind(SyntaxKind.CaseClause)!.getExpression().getText();
      if (expr.includes('ui://')) return true;
    }
  }
  return false;
}

/**
 * The name a request handler gives its second (context) parameter, or
 * undefined. v1 calls it `extra` by convention and v2 calls it `ctx`, but the
 * name is the author's choice, so the rules read it off the signature instead
 * of assuming. `ctx` is excluded: reads off an already-renamed parameter are
 * the migrated form.
 */
function contextParamName(handler: Node): string | undefined {
  const fn =
    handler.asKind(SyntaxKind.ArrowFunction) ?? handler.asKind(SyntaxKind.FunctionExpression);
  if (!fn) return undefined;
  const params = fn.getParameters();
  if (params.length < 2) return undefined;
  const name = params[1].getName();
  return name && name !== 'ctx' ? name : undefined;
}

function getProject(): Project {
  if (!project) {
    project = new Project({
      useInMemoryFileSystem: true,
      skipAddingFilesFromTsConfig: true,
      compilerOptions: {
        allowJs: true,
        noLib: true, // pure syntactic extraction — no type checking / lib needed
      },
    });
  }
  return project;
}

function scanExtension(absPath: string): string {
  const p = absPath.toLowerCase();
  if (p.endsWith('.tsx')) return '.tsx';
  if (p.endsWith('.jsx')) return '.jsx';
  if (p.endsWith('.mts') || p.endsWith('.cts')) return '.ts';
  if (p.endsWith('.js') || p.endsWith('.mjs') || p.endsWith('.cjs')) return '.js';
  return '.ts';
}

function safePropName(node: Node): string | undefined {
  const pa =
    node.asKind(SyntaxKind.PropertyAssignment) ??
    node.asKind(SyntaxKind.ShorthandPropertyAssignment);
  if (!pa) return undefined;
  try {
    const nameNode = pa.getNameNode();
    const nk = nameNode.getKind();
    if (nk === SyntaxKind.StringLiteral || nk === SyntaxKind.NoSubstitutionTemplateLiteral) {
      return (nameNode as any).getLiteralValue();
    }
    if (nk === SyntaxKind.ComputedPropertyName) {
      return stringLitValue(nameNode.asKind(SyntaxKind.ComputedPropertyName)!.getExpression());
    }
    return pa.getName();
  } catch {
    return undefined;
  }
}

const TRANSPORTISH = /transport|client/i;

// Credential-store shapes (SEP-2352): a persist-ish call whose value side
// carries client_id/client_secret. The KEY argument is classified — an
// issuer-derived key is the migrated form; a bare string constant or a
// server/resource-URL variable violates the issuer-keying MUST.
const STORE_VERBS = /^(set|setItem|put|add|write)$/i;
const STOREISH_SUBSTR = /save|store|persist|upsert|cache|credential/i;
const CREDENTIALISH = /client_secret|clientSecret|client_id|clientId|credential/i;
const SERVERISH_KEY = /server|url|uri|resource|endpoint|host|base|target|mcp/i;
const ISSUERISH = /\biss\b|issuer/i;
// A server-side ACCESS-TOKEN cache is not a client credential store: SEP-2352
// covers the credentials a client obtains from registration. A client_secret in
// the value settles it the other way — only registration hands one out.
const TOKENISH = /(^|[._])tokens?([._]|$)|access_?token|oauth_?token|refresh_?token|bearer_?token/i;
const CLIENT_SECRETISH = /client_secret|clientSecret/i;
const looksLikeTokenStore = (containerText: string, valueText: string): boolean =>
  !CLIENT_SECRETISH.test(valueText) && (TOKENISH.test(containerText) || TOKENISH.test(valueText));

/**
 * Is `node` inside a call/constructor argument of something transport/client
 * shaped (e.g. `new StreamableHTTPClientTransport(url, { sessionId })`)?
 * Drives the client-side session-ownership check.
 */
function isClientTransportContext(node: Node): boolean {
  let depth = 0;
  for (const anc of node.getAncestors()) {
    if (depth++ > 8) break;
    const k = anc.getKind();
    if (k === SyntaxKind.CallExpression || k === SyntaxKind.NewExpression) {
      const expr = (anc as any).getExpression?.();
      if (expr && TRANSPORTISH.test(expr.getText())) return true;
    }
  }
  return false;
}

/**
 * Is this numeric literal in a JSON-RPC error `code` position? Accepts the
 * value of a `code:` property, an argument to an *Error(...) call/constructor,
 * or a ==/=== comparison against something named code. Guards
 * ERROR_CODE_RENUMBERED (-32000..-32019 stays implementation-defined).
 */
function isErrorCodeContext(anchor: Node): boolean {
  const parent = anchor.getParent();
  if (!parent) return false;

  // { code: -32001 }
  if (parent.getKind() === SyntaxKind.PropertyAssignment) {
    try {
      const pa = parent.asKind(SyntaxKind.PropertyAssignment)!;
      if (pa.getName() === 'code' && pa.getInitializer()?.getStart() === anchor.getStart()) {
        return true;
      }
    } catch {
      /* computed key */
    }
  }

  // err.code === -32001  /  code == -32001
  if (parent.getKind() === SyntaxKind.BinaryExpression) {
    const be = parent.asKind(SyntaxKind.BinaryExpression)!;
    const op = be.getOperatorToken().getKind();
    if (op === SyntaxKind.EqualsEqualsEqualsToken || op === SyntaxKind.EqualsEqualsToken) {
      const left = be.getLeft();
      const other = left.getStart() === anchor.getStart() ? be.getRight() : left;
      if (/code/i.test(other.getText())) return true;
    }
  }

  // new McpError(-32001, ...) / makeRpcError(-32001, ...)
  if (
    parent.getKind() === SyntaxKind.CallExpression ||
    parent.getKind() === SyntaxKind.NewExpression
  ) {
    const expr = (parent as any).getExpression?.();
    if (expr && /error/i.test(expr.getText())) return true;
  }

  return false;
}

/** Is `node` structurally inside a `capabilities` object / call argument? */
function isInCapabilities(node: Node): boolean {
  let depth = 0;
  for (const anc of node.getAncestors()) {
    if (depth++ > 12) break;
    const k = anc.getKind();
    if (k === SyntaxKind.PropertyAssignment || k === SyntaxKind.ShorthandPropertyAssignment) {
      if (safePropName(anc) === 'capabilities') return true;
    } else if (k === SyntaxKind.VariableDeclaration) {
      try {
        if (anc.asKind(SyntaxKind.VariableDeclaration)!.getName() === 'capabilities') return true;
      } catch {
        /* ignore */
      }
    } else if (k === SyntaxKind.CallExpression || k === SyntaxKind.NewExpression) {
      const expr = (anc as any).getExpression?.();
      if (expr && /capabilit/i.test(expr.getText())) return true;
    }
  }
  return false;
}

/**
 * Is this string literal used like a registered method name? `strict` drops the
 * `name:` property form — a tool literally *named* "ping" is legal and common,
 * so PING_REMOVED only accepts method/type keys, cases, comparisons and handler
 * registration.
 */
function isRegistrationContext(node: Node, strict = false): boolean {
  const parent = node.getParent();
  if (!parent) return false;

  // switch (x) { case 'initialize': }
  if (parent.getKind() === SyntaxKind.CaseClause) return true;

  // x.method === 'initialize'
  if (parent.getKind() === SyntaxKind.BinaryExpression) {
    const be = parent.asKind(SyntaxKind.BinaryExpression)!;
    const op = be.getOperatorToken().getKind();
    if (op === SyntaxKind.EqualsEqualsEqualsToken || op === SyntaxKind.EqualsEqualsToken) {
      const left = be.getLeft();
      const other = left.getStart() === node.getStart() ? be.getRight() : left;
      if (/method|type/i.test(other.getText())) return true;
    }
  }

  // { method: 'initialize' }
  if (parent.getKind() === SyntaxKind.PropertyAssignment) {
    const pa = parent.asKind(SyntaxKind.PropertyAssignment)!;
    try {
      if (
        pa.getInitializer()?.getStart() === node.getStart() &&
        (strict ? /^(method|type)$/i : /^(method|type|name)$/i).test(pa.getName())
      ) {
        return true;
      }
    } catch {
      /* ignore */
    }
  }

  // server.setRequestHandler('initialize', handler)
  let cur: Node | undefined = node;
  for (let i = 0; i < 4 && cur; i++) {
    const p = cur.getParent();
    if (!p) break;
    if (p.getKind() === SyntaxKind.CallExpression) {
      const call = p.asKind(SyntaxKind.CallExpression)!;
      const isArg = call
        .getArguments()
        .some((a) => a.getStart() === cur!.getStart() && a.getEnd() === cur!.getEnd());
      if (isArg) {
        const exprText = call.getExpression().getText();
        // strict: registerTool('ping', ...) registers a TOOL NAME, not a method.
        if (strict && /tool|prompt|resource/i.test(exprText)) break;
        if (/handler|handle|register|method|route|request|notification|(^|\.)on$/i.test(exprText)) {
          return true;
        }
      }
      break;
    }
    cur = p;
  }
  return false;
}

/**
 * Parse a TypeScript/JavaScript file with ts-morph and emit normalized tokens:
 * string literals, numeric literals (with sign), identifiers, and object keys —
 * annotated with structural capability context and registration context.
 */
export function analyzeTs(absPath: string, text: string): Token[] {
  const proj = getProject();
  const ext = scanExtension(absPath);
  const sf = proj.createSourceFile(`__scan_${counter++}${ext}`, text, { overwrite: true });
  const tokens: Token[] = [];

  const posOf = (node: Node) => {
    try {
      const { line, column } = sf.getLineAndColumnAtPos(node.getStart());
      return { line, col: column };
    } catch {
      return { line: node.getStartLineNumber(), col: undefined as number | undefined };
    }
  };

  // Aliased named imports (`import { InitializeRequestSchema as Init }`): map the
  // local alias back to its canonical SDK name so *usage sites* are flagged too,
  // not just the import line where the original identifier happens to appear.
  const aliases = new Map<string, string>();
  try {
    for (const imp of sf.getImportDeclarations()) {
      for (const spec of imp.getNamedImports()) {
        const aliasNode = spec.getAliasNode();
        if (aliasNode) aliases.set(aliasNode.getText(), spec.getName());
      }
    }
  } catch {
    /* ignore malformed imports */
  }

  try {
    sf.forEachDescendant((node) => {
      const kind = node.getKind();

      if (
        kind === SyntaxKind.StringLiteral ||
        kind === SyntaxKind.NoSubstitutionTemplateLiteral
      ) {
        let value: string;
        try {
          value = (node as any).getLiteralValue();
        } catch {
          const raw = node.getText();
          value = raw.length >= 2 ? raw.slice(1, -1) : raw;
        }
        const { line, col } = posOf(node);
        const tok: Token = { kind: 'string', value, line, col };
        if (CAP.has(value)) tok.inCapabilities = isInCapabilities(node);
        if (INIT_STRINGS.has(value)) tok.registration = isRegistrationContext(node);
        // 'ping' uses the STRICT registration check (a tool `name: 'ping'` is
        // legal and must not count as MCP method registration).
        if (value === 'ping') tok.registration = isRegistrationContext(node, true);
        tokens.push(tok);
        return;
      }

      if (kind === SyntaxKind.TemplateExpression) {
        const raw = node.getText();
        if (HTML_HINT_RE.test(raw)) {
          const te = node.asKind(SyntaxKind.TemplateExpression)!;
          let reconstructed = te.getHead().getLiteralText();
          for (const span of te.getTemplateSpans()) {
            const exprText = span.getExpression().getText();
            const nlCount = (exprText.match(/\n/g) || []).length;
            reconstructed += '__EXPR__' + '\n'.repeat(nlCount) + span.getLiteral().getLiteralText();
          }
          const { line, col } = posOf(node);
          tokens.push({ kind: 'string', value: reconstructed, line, col: col !== undefined ? col + 1 : undefined, appHtml: true });
        }
        return;
      }

      if (kind === SyntaxKind.NumericLiteral) {
        const raw = node.getText();
        let value = raw;
        let anchor: Node = node; // for negatives, anchor at the '-' so col + value.length is exact
        const parent = node.getParent();
        if (parent && parent.getKind() === SyntaxKind.PrefixUnaryExpression) {
          const pu = parent.asKind(SyntaxKind.PrefixUnaryExpression);
          if (pu && pu.getOperatorToken() === SyntaxKind.MinusToken) {
            value = '-' + raw;
            anchor = parent;
          }
        }
        const { line, col } = posOf(anchor);
        const tok: Token = { kind: 'number', value, line, col };
        if (isErrorCodeContext(anchor)) tok.errorCode = true;
        tokens.push(tok);
        return;
      }

      if (kind === SyntaxKind.Identifier) {
        const { line, col } = posOf(node);
        const text = node.getText();
        tokens.push({ kind: 'name', value: text, line, col });
        // An aliased identifier also counts as its canonical imported name —
        // except inside the import specifier itself, where the original
        // identifier is already present (avoids a duplicate import-line finding).
        const original = aliases.get(text);
        if (original && node.getParent()?.getKind() !== SyntaxKind.ImportSpecifier) {
          tokens.push({ kind: 'name', value: original, line, col });
        }
        return;
      }
    });

    // Import bindings, for the TS_SDK_V1 group (0.14.0). The rules key on the
    // (imported name, source module) pair rather than the bare name, so a local
    // class called `McpError` is not evidence of the SDK. Module specifiers are
    // re-emitted with `importModule` — the plain string token is already there
    // for the protocol rules, and the two never collide (findings dedupe on
    // line|col|ruleId).
    const namespaceBindings = new Map<string, string>();
    const emitImportBindings = (moduleNode: Node | undefined, decl: Node) => {
      if (!moduleNode) return;
      let spec: string;
      try {
        spec = (moduleNode as any).getLiteralValue();
      } catch {
        return;
      }
      const modPos = posOf(moduleNode);
      tokens.push({ kind: 'string', value: spec, line: modPos.line, col: modPos.col, importModule: true });
      const imp = decl.asKind(SyntaxKind.ImportDeclaration);
      if (!imp) return;
      for (const named of imp.getNamedImports()) {
        // getName() is the ORIGINAL export name, so `{ McpError as E }` still
        // resolves — the same way the alias map above handles usage sites.
        const nameNode = named.getNameNode();
        const { line, col } = posOf(nameNode);
        tokens.push({ kind: 'name', value: named.getName(), line, col, importName: true, importFrom: spec });
      }
      const ns = imp.getNamespaceImport();
      if (ns) namespaceBindings.set(ns.getText(), spec);
    };
    for (const imp of sf.getImportDeclarations()) {
      try {
        emitImportBindings(imp.getModuleSpecifier(), imp);
      } catch {
        /* malformed import */
      }
    }
    for (const exp of sf.getExportDeclarations()) {
      try {
        emitImportBindings(exp.getModuleSpecifier(), exp);
      } catch {
        /* malformed re-export */
      }
    }

    // `import x = require('…')` — an ExternalModuleReference, not a call, so
    // the pass below never sees it.
    for (const ref of sf.getDescendantsOfKind(SyntaxKind.ExternalModuleReference)) {
      try {
        const arg = ref.getExpression();
        if (!arg) continue;
        const k = arg.getKind();
        if (k !== SyntaxKind.StringLiteral && k !== SyntaxKind.NoSubstitutionTemplateLiteral) continue;
        const { line, col } = posOf(arg);
        tokens.push({
          kind: 'string',
          value: (arg as any).getLiteralValue(),
          line,
          col,
          importModule: true,
        });
      } catch {
        /* ignore */
      }
    }

    // Handler-context parameter names resolved from handler signatures, so
    // `(req, e) => e.signal` is found as well as the conventional `extra`.
    const contextParamNames = new Set<string>();

    // One pass over call expressions, for the module evidence a plain-JS server
    // gives (`require('…')`, dynamic `import('…')` — neither produces an
    // ImportDeclaration), the schema-constant handler registration v2 replaces
    // with a method string, and the removed variadic `server.tool(…)`. The
    // receiver text rides along on `callee` so the rule can score confidence.
    for (const call of sf.getDescendantsOfKind(SyntaxKind.CallExpression)) {
      try {
        const expr = call.getExpression();
        const args = call.getArguments();
        if (expr.getKind() !== SyntaxKind.PropertyAccessExpression) {
          const exprText = expr.getText();
          if (exprText === 'completable') {
            // v2 resolves completion metadata after unwrapping an outer
            // optional, so `completable(schema.optional(), cb)` registers it a
            // level too deep and completions come back empty. Nothing errors.
            const first = args[0];
            if (first && /\.optional\(\s*\)\s*$/.test(first.getText())) {
              const { line, col } = posOf(expr);
              tokens.push({ kind: 'name', value: 'completable', line, col, completableOptional: true });
            }
            continue;
          }
          if (exprText === 'registerAppResource' && args.length >= 3) {
            const uriVal = stringLitValue(args[2]);
            if (uriVal !== undefined) {
              const { line, col } = posOf(args[2]);
              tokens.push({ kind: 'string', value: uriVal, line, col, appKind: 'resource-uri', appField: 'registerAppResource' });
            }
            continue;
          }
          if (exprText !== 'require' && exprText !== 'import') continue;
          const arg = args[0];
          const kind = arg?.getKind();
          if (kind !== SyntaxKind.StringLiteral && kind !== SyntaxKind.NoSubstitutionTemplateLiteral) {
            continue;
          }
          const { line, col } = posOf(arg);
          tokens.push({
            kind: 'string',
            value: (arg as any).getLiteralValue(),
            line,
            col,
            importModule: true,
          });
          continue;
        }
        const pae = expr.asKind(SyntaxKind.PropertyAccessExpression)!;
        const method = pae.getName();
        if (method === 'registerAppResource' && args.length >= 3) {
          const uriVal = stringLitValue(args[2]);
          if (uriVal !== undefined) {
            const { line, col } = posOf(args[2]);
            tokens.push({ kind: 'string', value: uriVal, line, col, appKind: 'resource-uri', appField: 'registerAppResource' });
          }
        }
        const dottedCallee = expr.getText().replace(/\s+/g, '');
        if (/^(?:(?:window|self|globalThis|document|top|parent)\.)?location\.(?:replace|assign)$/.test(dottedCallee)) {
          const { line, col } = posOf(expr);
          tokens.push({ kind: 'name', value: `${dottedCallee}(...)`, line, col, appKind: 'nav-escape', appField: method });
        } else if (/^(?:(?:window|self|globalThis)\.)?history\.(?:pushState|replaceState)$/.test(dottedCallee)) {
          if (args.length >= 3) {
            const targetArg = unwrapExpr(args[2]);
            const tk = targetArg.getKind();
            const lit = stringLitValue(targetArg);
            let safe = false;
            if (tk === SyntaxKind.NullKeyword || (tk === SyntaxKind.Identifier && targetArg.getText() === 'undefined')) {
              safe = true;
            } else if (lit !== undefined) {
              safe = lit === '' || lit.startsWith('#');
            } else if (tk === SyntaxKind.TemplateExpression) {
              safe = targetArg.asKind(SyntaxKind.TemplateExpression)!.getHead().getLiteralText().startsWith('#');
            }
            if (!safe) {
              const { line, col } = posOf(expr);
              tokens.push({
                kind: 'name',
                value: `${dottedCallee}(..., ${targetArg.getText()})`,
                line,
                col,
                appKind: 'nav-escape',
                appField: method,
              });
            }
          }
        }
        if (method === 'setRequestHandler' || method === 'setNotificationHandler') {
          const first = args[0];
          if (first && first.getKind() === SyntaxKind.Identifier) {
            const canonical = aliases.get(first.getText()) ?? first.getText();
            if (/(Request|Notification)Schema$/.test(canonical)) {
              const { line, col } = posOf(first);
              tokens.push({ kind: 'name', value: canonical, line, col, schemaHandlerArg: true });
            }
          }
          // The handler's own signature names the context parameter, so a
          // handler that calls it anything other than `extra` is still found.
          const handler = args[args.length - 1];
          const ctxParam = handler && contextParamName(handler);
          if (ctxParam) contextParamNames.add(ctxParam);
        } else if (method === 'finishAuth' && args.length === 1) {
          // v2 reads `iss` alongside `code` from the callback's URLSearchParams;
          // a bare code string leaves the mix-up defense with no input. The
          // guide calls the two one-argument forms "statically
          // indistinguishable", so this needs POSITIVE evidence of a code
          // string — a literal, or a plainly code-named binding. Absence of the
          // word "params" is not evidence: the SDK's own examples pass
          // URLSearchParams as `params`, `callbackParams`, and the result of a
          // helper call, and every one of those must stay clean.
          const arg = args[0];
          const k = arg.getKind();
          const text = arg.getText();
          const literal = k === SyntaxKind.StringLiteral || k === SyntaxKind.NoSubstitutionTemplateLiteral;
          const codeNamed = k === SyntaxKind.Identifier && /^(auth(orization)?)?code$/i.test(text);
          if (literal || codeNamed) {
            const { line, col } = posOf(pae.getNameNode());
            tokens.push({ kind: 'name', value: method, line, col, finishAuthSingleArg: true });
          }
        } else if (VARIADIC_REG.has(method) && args.length >= 2) {
          const { line, col } = posOf(pae.getNameNode());
          tokens.push({
            kind: 'name',
            value: method,
            line,
            col,
            variadicReg: true,
            callee: pae.getExpression().getText(),
          });
        }
      } catch {
        /* ignore */
      }
    }

    // One pass over property accesses, for three reads: client-side session
    // ownership (`<transport>.sessionId` means the client still behaves as if it
    // owns a session against a stateless server), the v1 handler-context
    // parameter (`extra.signal`), and a namespace import of an SDK module
    // (`import * as sdk` → `sdk.McpError`).
    for (const pae of sf.getDescendantsOfKind(SyntaxKind.PropertyAccessExpression)) {
      try {
        const name = pae.getName();
        const objectText = pae.getExpression().getText();
        const { line, col } = posOf(pae.getNameNode());
        if (name === 'sessionId' && TRANSPORTISH.test(objectText)) {
          tokens.push({ kind: 'name', value: 'sessionId', line, col, clientSession: true });
        }
        if (objectText === 'extra') {
          tokens.push({ kind: 'name', value: name, line, col, extraProp: true });
        } else if (contextParamNames.has(objectText)) {
          // Same read, but the parameter name came from the signature rather
          // than the `extra` convention — the rule scores it separately because
          // one mapped property (`sessionId`) keeps its name in v2.
          tokens.push({ kind: 'name', value: name, line, col, extraProp: true, ctxParamProp: true });
        }
        const from = namespaceBindings.get(objectText);
        if (from) {
          tokens.push({ kind: 'name', value: name, line, col, importName: true, importFrom: from });
        }
        if (name === 'availableDisplayModes') {
          const unwrappedObjText = unwrapExpr(pae.getExpression()).getText();
          if (/(?:^|\.)appCapabilities$/.test(unwrappedObjText)) {
            tokens.push({
              kind: 'name',
              value: 'appCapabilities.availableDisplayModes',
              line,
              col,
              appKind: 'deprecated-cap-display-modes',
              appField: 'appCapabilities.availableDisplayModes',
            });
          }
        }
      } catch {
        /* ignore */
      }
    }

    // Deprecated `new App(info, { availableDisplayModes })` in ext-apps v2.2.0
    for (const ne of sf.getDescendantsOfKind(SyntaxKind.NewExpression)) {
      try {
        const exprText = ne.getExpression().getText();
        if (!/(?:^|\.)App$/.test(exprText)) continue;
        const args = ne.getArguments();
        if (args.length < 2) continue;
        const second = unwrapExpr(args[1]);
        if (second.getKind() !== SyntaxKind.ObjectLiteralExpression) continue;
        for (const prop of second.asKind(SyntaxKind.ObjectLiteralExpression)!.getProperties()) {
          if (prop.getKind() !== SyntaxKind.PropertyAssignment && prop.getKind() !== SyntaxKind.ShorthandPropertyAssignment) {
            continue;
          }
          if (safePropName(prop) === 'availableDisplayModes') {
            const { line, col } = posOf(prop);
            tokens.push({
              kind: 'name',
              value: 'availableDisplayModes',
              line,
              col,
              appKind: 'deprecated-cap-display-modes',
              appField: 'new App(info, { availableDisplayModes })',
            });
          }
        }
      } catch {
        /* ignore */
      }
    }

    // Credential-store writes (SEP-2352). Two shapes: a persist-ish call
    // (`store.set(key, creds)`, `saveCredentials(key, ...)`) and an
    // element-access assignment (`creds[serverUrl] = {...}`). The key is only
    // marked when it is clearly NOT issuer-derived; computed keys (template
    // expressions, function calls) are skipped — a documented miss.
    const emitCredKey = (keyNode: Node) => {
      const keyText = keyNode.getText();
      if (ISSUERISH.test(keyText)) return; // issuer-keyed — the migrated form
      // `data['client_secret'] = ...` builds a token-REQUEST body; the key is
      // the OAuth field name, not a store key. Never a credential store.
      if (CREDENTIALISH.test(keyText)) return;
      const k = keyNode.getKind();
      const { line, col } = posOf(keyNode);
      if (k === SyntaxKind.StringLiteral || k === SyntaxKind.NoSubstitutionTemplateLiteral) {
        let value: string;
        try {
          value = (keyNode as any).getLiteralValue();
        } catch {
          value = keyText;
        }
        tokens.push({ kind: 'string', value, line, col, credKey: true });
      } else if (
        (k === SyntaxKind.Identifier || k === SyntaxKind.PropertyAccessExpression) &&
        SERVERISH_KEY.test(keyText)
      ) {
        tokens.push({ kind: 'name', value: keyText, line, col, credKey: true });
      }
      // anything else is computed/indirect — unknown, deliberately not flagged
    };
    for (const call of sf.getDescendantsOfKind(SyntaxKind.CallExpression)) {
      try {
        const expr = call.getExpression();
        const calleeName =
          expr.getKind() === SyntaxKind.PropertyAccessExpression
            ? expr.asKind(SyntaxKind.PropertyAccessExpression)!.getName()
            : expr.getText();
        if (!STORE_VERBS.test(calleeName) && !STOREISH_SUBSTR.test(calleeName)) continue;
        const args = call.getArguments();
        if (args.length < 2) continue;
        const valueText = args.slice(1).map((a) => a.getText()).join(' ');
        if (!CREDENTIALISH.test(valueText) && !/credential/i.test(calleeName)) continue;
        if (looksLikeTokenStore(expr.getText(), valueText)) continue;
        emitCredKey(args[0]);
      } catch {
        /* ignore */
      }
    }
    for (const bin of sf.getDescendantsOfKind(SyntaxKind.BinaryExpression)) {
      try {
        if (bin.getOperatorToken().getKind() !== SyntaxKind.EqualsToken) continue;
        const left = unwrapExpr(bin.getLeft());
        if (left.getKind() === SyntaxKind.PropertyAccessExpression) {
          const lhsText = left.getText().replace(/\s+/g, '');
          if (
            /^(?:window|self|globalThis|document|top|parent)\.location$/.test(lhsText) ||
            /^(?:(?:window|self|globalThis|document|top|parent)\.)?location\.(?:href|pathname|search)$/.test(lhsText)
          ) {
            const { line, col } = posOf(left);
            tokens.push({
              kind: 'name',
              value: `${lhsText} =`,
              line,
              col,
              appKind: 'nav-escape',
              appField: 'location assignment',
            });
          }
        }
        if (left.getKind() !== SyntaxKind.ElementAccessExpression) continue;
        const ea = left.asKind(SyntaxKind.ElementAccessExpression)!;
        const baseText = ea.getExpression().getText();
        const rhsText = bin.getRight().getText();
        if (!CREDENTIALISH.test(rhsText) && !/credential/i.test(baseText)) continue;
        if (looksLikeTokenStore(baseText, rhsText)) continue;
        const arg = ea.getArgumentExpression();
        if (arg) emitCredKey(arg);
      } catch {
        /* ignore */
      }
    }

    // Object literal keys (roots:, "sampling":, logging shorthand, ...)
    const emitKey = (nameNode: Node, value: string, benign = false, literalValue?: string) => {
      const { line, col } = posOf(nameNode);
      const tok: Token = { kind: 'key', value, line, col };
      if (CAP.has(value)) tok.inCapabilities = isInCapabilities(nameNode);
      if (benign) tok.benign = true;
      // `transport: 'sse'` / `{ event: 'endpoint' }` — the literal forms of the
      // deprecated HTTP+SSE transport (SEP-2596). A value held in a variable is
      // never marked (a documented miss — adversarial/missed/dynamic-transport.ts).
      if (literalValue === 'sse' && /transport/i.test(value)) tok.transportSse = true;
      if (literalValue === 'endpoint' && value === 'event') tok.sseEndpointEvent = true;
      // `sessionId` passed into a client transport constructor/factory = the
      // client resuming/owning a session.
      if (value === 'sessionId' && isClientTransportContext(nameNode)) {
        tok.clientSession = true;
      }
      // SSE-resumability options handed to a transport (eventStore, resumption
      // token callbacks) — removed by 2026-07-28 (SEP-2575).
      if (SSE_OPTION_KEYS.has(value) && isClientTransportContext(nameNode)) {
        tok.transportCtx = true;
      }
      tokens.push(tok);
    };
    for (const pa of sf.getDescendantsOfKind(SyntaxKind.PropertyAssignment)) {
      try {
        const name = safePropName(pa);
        if (!name) continue;
        // `sessionIdGenerator: undefined` / `sessionId: undefined` (or null) is
        // the migrated, stateless form.
        let benign = false;
        if (name === 'sessionIdGenerator' || name === 'sessionId') {
          const init = pa.getInitializer()?.getText();
          benign = init === 'undefined' || init === 'null';
        }
        const init = pa.getInitializer();
        const unwrappedInit = init ? unwrapExpr(init) : undefined;
        const literalValue = stringLitValue(unwrappedInit);
        emitKey(pa.getNameNode(), name, benign, literalValue);

        // MCP Apps (@modelcontextprotocol/ext-apps) metadata tags
        const chain = getPropKeyChain(pa);
        const inUiAnc = chain.some((k) => APP_UI_ANCESTORS.has(k));
        if (name === 'ui/resourceUri') {
          const keyPos = posOf(pa.getNameNode());
          tokens.push({
            kind: 'key',
            value: 'ui/resourceUri',
            line: keyPos.line,
            col: keyPos.col,
            appKind: 'flat-resource-uri',
            appField: 'ui/resourceUri',
          });
        }
        if (name === 'availableDisplayModes' && chain.includes('appCapabilities')) {
          const keyPos = posOf(pa.getNameNode());
          tokens.push({
            kind: 'key',
            value: 'availableDisplayModes',
            line: keyPos.line,
            col: keyPos.col,
            appKind: 'deprecated-cap-display-modes',
            appField: 'appCapabilities.availableDisplayModes',
          });
        }
        if (
          literalValue !== undefined &&
          (name === 'ui/resourceUri' ||
            ((name === 'resourceUri' || name === 'resource_uri') && (inUiAnc || name === 'resourceUri')))
        ) {
          const { line, col } = posOf(unwrappedInit!);
          tokens.push({ kind: 'string', value: literalValue, line, col, appKind: 'resource-uri', appField: name });
        } else if (
          APP_CSP_ARRAY_KEYS.has(name) &&
          unwrappedInit?.getKind() === SyntaxKind.ArrayLiteralExpression &&
          (chain.includes('csp') || inUiAnc)
        ) {
          for (const elem of unwrappedInit.asKind(SyntaxKind.ArrayLiteralExpression)!.getElements()) {
            const elemVal = stringLitValue(elem);
            if (elemVal !== undefined) {
              const { line, col } = posOf(elem);
              tokens.push({ kind: 'string', value: elemVal, line, col, appKind: 'csp-origin', appField: name });
            }
          }
        } else if (name === 'domain' && literalValue !== undefined) {
          const parentObj = pa.getParent()?.asKind(SyntaxKind.ObjectLiteralExpression);
          const hasUiSibling =
            parentObj?.getProperties().some((p) => APP_UI_SIBLINGS.has(safePropName(p) ?? '')) ?? false;
          if (chain.includes('ui') || chain.includes('io.modelcontextprotocol/ui') || hasUiSibling) {
            const { line, col } = posOf(unwrappedInit!);
            tokens.push({ kind: 'string', value: literalValue, line, col, appKind: 'domain', appField: 'domain' });
          }
        } else if ((name === 'mimeType' || name === 'mime_type') && literalValue !== undefined) {
          if (isInUiResourceContext(pa)) {
            const { line, col } = posOf(unwrappedInit!);
            tokens.push({ kind: 'string', value: literalValue, line, col, appKind: 'mime-type', appField: name });
          }
        }
      } catch {
        /* computed / unusual key */
      }
    }
    const propInit = (p: Node) => p.asKind(SyntaxKind.PropertyAssignment)?.getInitializer();
    const propNameNode = (p: Node) =>
      p.asKind(SyntaxKind.PropertyAssignment)?.getNameNode() ??
      p.asKind(SyntaxKind.ShorthandPropertyAssignment)!.getNameNode();

    for (const obj of sf.getDescendantsOfKind(SyntaxKind.ObjectLiteralExpression)) {
      try {
        const props = obj.getProperties();
        let hasDynamicProp = false;
        const propMap = new Map<string, Node>();
        let uiUriNode: Node | undefined;
        let hasBody = false;
        let hasMime = false;
        for (const p of props) {
          const pk = p.getKind();
          if (pk === SyntaxKind.SpreadAssignment) {
            hasDynamicProp = true;
            continue;
          }
          if (pk !== SyntaxKind.PropertyAssignment && pk !== SyntaxKind.ShorthandPropertyAssignment) continue;
          const pName = safePropName(p);
          if (!pName) {
            hasDynamicProp = true;
            continue;
          }
          propMap.set(pName, p);
          if (pName === 'uri') {
            const v = stringLitValue(propInit(p));
            if (v && v.startsWith('ui://')) uiUriNode = p;
          } else if (pName === 'text' || pName === 'blob') {
            hasBody = true;
          } else if (pName === 'mimeType' || pName === 'mime_type') {
            hasMime = true;
          }
        }
        if (!hasDynamicProp && uiUriNode && hasBody && !hasMime) {
          const { line, col } = posOf(uiUriNode);
          tokens.push({ kind: 'key', value: 'uri', line, col, appKind: 'mime-type', appField: 'missing-mimeType' });
        }

        // Strict `_meta.ui` / `io.modelcontextprotocol/ui` / `uiMeta` object inspection
        const parentPa = unwrapParent(obj)?.asKind(SyntaxKind.PropertyAssignment);
        const parentKey = parentPa ? safePropName(parentPa) : undefined;
        if (parentKey && APP_UI_STRICT_ANCESTORS.has(parentKey)) {
          if (isToolUiObject(obj, propMap)) {
            for (const [pName, pNode] of propMap.entries()) {
              const canonical = APP_RESOURCE_ONLY_KEYS[pName];
              if (!canonical) continue;
              const { line, col } = posOf(propNameNode(pNode));
              tokens.push({
                kind: 'key',
                value: pName,
                line,
                col,
                appKind: 'tool-resource-meta',
                appField: canonical,
              });
            }
          }

          const availNode = propMap.get('availableDisplayModes') ?? propMap.get('available_display_modes');
          const prefNode = propMap.get('preferredDisplayMode') ?? propMap.get('preferred_display_mode');
          if (availNode || prefNode) {
            const availVal = availNode ? extractStaticLiteral(propInit(availNode)) : STATIC_UNRESOLVED;
            const prefVal = prefNode ? extractStaticLiteral(propInit(prefNode)) : STATIC_UNRESOLVED;
            const hasAvail = availVal !== STATIC_UNRESOLVED;
            const hasPref = prefVal !== STATIC_UNRESOLVED;
            if (hasAvail || hasPref) {
              const anchor = availNode ?? prefNode!;
              const { line, col } = posOf(propNameNode(anchor));
              tokens.push({
                kind: 'key',
                value: safePropName(anchor) ?? 'availableDisplayModes',
                line,
                col,
                appKind: 'display-modes',
                appData: {
                  hasAvailable: hasAvail,
                  ...(hasAvail ? { availableDisplayModes: availVal } : {}),
                  hasPreferred: hasPref,
                  ...(hasPref ? { preferredDisplayMode: prefVal } : {}),
                },
              });
            }
          }

          const permNode = propMap.get('permissions');
          if (permNode) {
            const permVal = extractStaticLiteral(propInit(permNode));
            if (permVal !== STATIC_UNRESOLVED) {
              const { line, col } = posOf(propNameNode(permNode));
              tokens.push({
                kind: 'key',
                value: 'permissions',
                line,
                col,
                appKind: 'permissions',
                appData: permVal,
              });
            }
          }

          const visNode = propMap.get('visibility');
          if (visNode) {
            const visVal = extractStaticLiteral(propInit(visNode));
            if (visVal !== STATIC_UNRESOLVED) {
              const { line, col } = posOf(propNameNode(visNode));
              tokens.push({
                kind: 'key',
                value: 'visibility',
                line,
                col,
                appKind: 'visibility',
                appData: visVal,
              });
            }
          }

          const epNode = propMap.get('entrypoints');
          if (epNode) {
            const uriProp = propMap.get('resourceUri') ?? propMap.get('resource_uri');
            let hasValidResourceUri = hasDynamicProp;
            if (uriProp) {
              const uriLit = stringLitValue(propInit(uriProp));
              hasValidResourceUri =
                uriLit !== undefined ? /^ui:\/\/[^\s/]+(?:\/[^\s]*)?$/.test(uriLit.trim()) : true;
            } else {
              // Check sibling flat `_meta['ui/resourceUri']`, spread, or dynamic computed key in `_meta`
              const metaObj = parentPa?.getParent()?.asKind(SyntaxKind.ObjectLiteralExpression);
              if (metaObj) {
                for (const mp of metaObj.getProperties()) {
                  if (mp.getKind() === SyntaxKind.SpreadAssignment) {
                    hasValidResourceUri = true;
                  } else if (mp.getKind() === SyntaxKind.PropertyAssignment) {
                    const mpName = safePropName(mp);
                    if (!mpName) {
                      hasValidResourceUri = true;
                    } else if (mpName === 'ui/resourceUri') {
                      const flatLit = stringLitValue(propInit(mp));
                      hasValidResourceUri =
                        flatLit !== undefined ? /^ui:\/\/[^\s/]+(?:\/[^\s]*)?$/.test(flatLit.trim()) : true;
                    }
                  }
                }
              }
            }
            const epVal = extractStaticLiteral(propInit(epNode), 0, true);
            const { line, col } = posOf(propNameNode(epNode));
            if (epVal !== STATIC_UNRESOLVED) {
              tokens.push({
                kind: 'key',
                value: 'entrypoints',
                line,
                col,
                appKind: 'entrypoint',
                appData: { entrypoints: epVal, hasValidResourceUri },
              });
            } else if (!hasValidResourceUri) {
              tokens.push({
                kind: 'key',
                value: 'entrypoints',
                line,
                col,
                appKind: 'entrypoint',
                appData: { skipValueCheck: true, hasValidResourceUri: false },
              });
            }
          }
        }
      } catch {
        /* ignore */
      }
    }
    for (const sp of sf.getDescendantsOfKind(SyntaxKind.ShorthandPropertyAssignment)) {
      try {
        const spName = sp.getName();
        emitKey(sp.getNameNode(), spName);
        if (spName === 'availableDisplayModes' && getPropKeyChain(sp).includes('appCapabilities')) {
          const { line, col } = posOf(sp.getNameNode());
          tokens.push({
            kind: 'key',
            value: 'availableDisplayModes',
            line,
            col,
            appKind: 'deprecated-cap-display-modes',
            appField: 'appCapabilities.availableDisplayModes',
          });
        }
      } catch {
        /* ignore */
      }
    }
  } finally {
    proj.removeSourceFile(sf);
  }

  return tokens;
}
