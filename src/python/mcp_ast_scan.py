#!/usr/bin/env python3
"""Bundled Python AST scanner for mcp-vet.

Reads a newline-separated list of file paths on stdin, parses each with
``ast.parse`` and emits normalized tokens the Node rule engine consumes. Output
is a single JSON object mapping each file path to its list of tokens:

    {"/abs/path.py": [{"kind": "string", "value": "...", "line": 12, "col": 5}, ...]}

Token kinds match the TypeScript analyzer: "string", "number", "name", "key".
Capability keys carry ``inCapabilities`` (structurally inside a ``capabilities``
object/kwarg) and ``initialize`` strings carry ``registration`` (used like a
registered method name), so the engine can assign confidence uniformly.
"""
import ast
import json
import re
import sys

sys.setrecursionlimit(20000)

CAP = {"roots", "sampling", "logging"}
INIT_STRINGS = {"initialize", "notifications/initialized"}
HANDLERISH = re.compile(r"handler|handle|register|route|request|notification|method|^on$", re.I)
CAPS_RE = re.compile(r"capabilit", re.I)
TRANSPORTISH = re.compile(r"transport|client", re.I)
ERRORISH = re.compile(r"error", re.I)
METHODISH = ("method", "type")
SESSION_KWARGS = ("session_id", "sessionId")
# SSE-resumability option kwargs (SEP-2575 removal) — transport context only.
SSE_KWARGS = (
    "event_store", "eventStore",
    "resumption_token", "resumptionToken",
    "on_resumption_token", "onresumptiontoken",
)
# Credential-store shapes (SEP-2352): a persist-ish call/subscript-assign whose
# value side carries client_id/client_secret. The KEY is classified — an
# issuer-derived key is the migrated form; a bare string constant or a
# server/resource-URL variable violates the issuer-keying MUST.
STORE_VERBS = re.compile(r"^(set|setitem|put|add|write|__setitem__)$", re.I)
STOREISH = re.compile(r"save|store|persist|upsert|cache|credential", re.I)
CREDENTIALISH = re.compile(r"client_secret|client_id|credential", re.I)
SERVERISH_KEY = re.compile(r"server|url|uri|resource|endpoint|host|base|target|mcp", re.I)
ISSUERISH = re.compile(r"\biss\b|issuer", re.I)
# A server-side ACCESS-TOKEN cache is not a client credential store: SEP-2352 is
# about the credentials a client obtains from registration. `self.tokens[tok] =
# AccessToken(..., client_id=...)` mentions client_id but is not that.
TOKENISH = re.compile(r"(^|[._])tokens?([._]|$)|access_?token|oauth_?token|refresh_?token|bearer_?token", re.I)
CLIENT_SECRETISH = re.compile(r"client_secret", re.I)
APP_CSP_KEYS = {
    "connectDomains", "resourceDomains", "frameDomains", "baseUriDomains",
    "connect_domains", "resource_domains", "frame_domains", "base_uri_domains",
}
APP_UI_ANCESTORS = {"ui", "io.modelcontextprotocol/ui", "_meta", "meta"}
APP_UI_STRICT_ANCESTORS = {"ui", "io.modelcontextprotocol/ui", "uiMeta"}
APP_UI_SIBLINGS = {
    "resourceUri", "resource_uri", "csp", "prefersBorder", "prefers_border",
    "ui/resourceUri", "availableDisplayModes", "available_display_modes",
    "preferredDisplayMode", "preferred_display_mode", "permissions",
    "visibility", "entrypoints",
}
APP_TOOL_META_SIBLINGS = {"resourceUri", "resource_uri", "visibility", "entrypoints"}
APP_RESOURCE_ONLY_KEYS = {
    "csp": "csp",
    "permissions": "permissions",
    "domain": "domain",
    "prefersBorder": "prefersBorder",
    "prefers_border": "prefersBorder",
    "availableDisplayModes": "availableDisplayModes",
    "available_display_modes": "availableDisplayModes",
    "preferredDisplayMode": "preferredDisplayMode",
    "preferred_display_mode": "preferredDisplayMode",
}
_UI_URI_RE = re.compile(r"^ui://[^\s/]+(?:/[^\s]*)?$")
_UNRESOLVED = object()


def _extract_static_literal(node, depth=0, require_type_on_spread=False):
    if node is None or depth > 8:
        return _UNRESOLVED
    if isinstance(node, ast.Constant):
        if isinstance(node.value, (str, int, float, bool)) or node.value is None:
            return node.value
        return _UNRESOLVED
    if isinstance(node, (ast.List, ast.Tuple)):
        arr = []
        for el in node.elts:
            if isinstance(el, ast.Starred):
                return _UNRESOLVED
            val = _extract_static_literal(el, depth + 1, require_type_on_spread)
            if val is _UNRESOLVED:
                return _UNRESOLVED
            arr.append(val)
        return arr
    if isinstance(node, ast.Dict):
        out = {}
        has_spread = False
        for k, v in zip(node.keys, node.values):
            if k is None:
                has_spread = True
                continue
            if not (isinstance(k, ast.Constant) and isinstance(k.value, str)):
                continue
            val = _extract_static_literal(v, depth + 1, require_type_on_spread)
            if val is _UNRESOLVED:
                if k.value == "type":
                    return _UNRESOLVED
                continue
            out[k.value] = val
        if has_spread and "type" not in out and (require_type_on_spread or not out):
            return _UNRESOLVED
        return out
    return _UNRESOLVED


def _func_mentions_caps(func):
    """True when a call target names a capabilities container, e.g.
    ClientCapabilities(...) / ServerCapabilities(...) — the Python SDK's way of
    declaring capabilities, so `roots=`/`sampling=`/`logging=` kwargs inside are
    structural (high confidence), not merely near the word 'capabilities'."""
    name = ""
    if isinstance(func, ast.Attribute):
        name = func.attr
    elif isinstance(func, ast.Name):
        name = func.id
    return bool(CAPS_RE.search(name))


def _is_int_constant(node):
    return (
        isinstance(node, ast.Constant)
        and isinstance(node.value, int)
        and not isinstance(node.value, bool)
    )


def _byte_to_char_col(line, byte_off):
    """Convert a CPython ``ast`` UTF-8 *byte* col_offset to a 1-based *character*
    column, matching ts-morph and JS string indexing. col_offset always lands on
    a character boundary (start of a node), so the truncated decode is clean."""
    if line is None:
        return byte_off + 1
    prefix = line.encode("utf-8", "surrogatepass")[:byte_off]
    return len(prefix.decode("utf-8", "ignore")) + 1


def _mentions_method(o):
    if isinstance(o, ast.Attribute):
        return o.attr.lower() in METHODISH
    if isinstance(o, ast.Name):
        return o.id.lower() in METHODISH
    if isinstance(o, ast.Subscript):
        s = o.slice
        if isinstance(s, ast.Index):  # py<3.9 compatibility
            s = s.value
        if isinstance(s, ast.Constant) and isinstance(s.value, str):
            return s.value.lower() in METHODISH
    return False


def _func_is_handlerish(func):
    name = ""
    if isinstance(func, ast.Attribute):
        name = func.attr
    elif isinstance(func, ast.Name):
        name = func.id
    return bool(HANDLERISH.search(name))


def _is_registration(node, strict=False):
    """Method-registration context for a string literal. ``strict`` drops the
    ``"name"`` dict-key form — a tool literally *named* "ping" is legal, so
    PING_REMOVED only accepts method/type keys, comparisons and handler calls."""
    p = getattr(node, "parent", None)
    if p is None:
        return False
    if isinstance(p, ast.Compare):
        for o in [p.left, *p.comparators]:
            if o is not node and _mentions_method(o):
                return True
    if isinstance(p, ast.Call) and node in p.args and _func_is_handlerish(p.func):
        # strict: register_tool("ping", ...) registers a TOOL NAME, not a method.
        if not (strict and re.search(r"tool|prompt|resource", _func_name(p.func), re.I)):
            return True
    if isinstance(p, ast.Dict):
        try:
            idx = p.values.index(node)
        except ValueError:
            idx = -1
        if idx >= 0:
            k = p.keys[idx]
            if isinstance(k, ast.Constant) and isinstance(k.value, str):
                keys = ("method", "type") if strict else ("method", "type", "name")
                if k.value.lower() in keys:
                    return True
    return False


def _number_value(node):
    """The signed int value of a Constant / UnaryOp(-Constant), else None."""
    if _is_int_constant(node):
        return node.value
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub) and _is_int_constant(node.operand):
        return -node.operand.value
    return None


def _is_error_code_context(node):
    """Is this numeric literal in a JSON-RPC error `code` position? Accepts the
    value of a "code" dict key, a code= kwarg, an argument to an *Error*(...)
    call, or a comparison against something named code. Guards
    ERROR_CODE_RENUMBERED (-32000..-32019 stays implementation-defined)."""
    p = getattr(node, "parent", None)
    if p is None:
        return False
    if isinstance(p, ast.Dict):
        try:
            idx = p.values.index(node)
        except ValueError:
            idx = -1
        if idx >= 0:
            k = p.keys[idx]
            if isinstance(k, ast.Constant) and k.value == "code":
                return True
    if isinstance(p, ast.keyword) and p.arg == "code":
        return True
    if isinstance(p, ast.Call) and node in p.args and ERRORISH.search(_func_name(p.func)):
        return True
    if isinstance(p, ast.Compare):
        for o in [p.left, *p.comparators]:
            if o is not node:
                name = o.attr if isinstance(o, ast.Attribute) else (o.id if isinstance(o, ast.Name) else "")
                if name and "code" in name.lower():
                    return True
                if isinstance(o, ast.Subscript):
                    s = o.slice
                    if isinstance(s, ast.Index):  # py<3.9 compatibility
                        s = s.value
                    if isinstance(s, ast.Constant) and s.value == "code":
                        return True
    return False


def _func_name(func):
    if isinstance(func, ast.Attribute):
        return func.attr
    if isinstance(func, ast.Name):
        return func.id
    return ""


def _base_name(node):
    """Leftmost usable name of an attribute chain (`transport.session_id` -> 'transport')."""
    if isinstance(node, ast.Attribute):
        return _base_name(node.value) or node.attr
    if isinstance(node, ast.Name):
        return node.id
    return ""


def _subtree_mentions_credentials(node):
    """True when a value expression carries client_id/client_secret/credential
    in any name, attribute, kwarg, or string (incl. dict keys)."""
    for n in ast.walk(node):
        if isinstance(n, ast.Name) and CREDENTIALISH.search(n.id):
            return True
        if isinstance(n, ast.Attribute) and CREDENTIALISH.search(n.attr):
            return True
        if isinstance(n, ast.Constant) and isinstance(n.value, str) and CREDENTIALISH.search(n.value):
            return True
        if isinstance(n, ast.keyword) and n.arg and CREDENTIALISH.search(n.arg):
            return True
    return False


def _mentions_client_secret(node):
    for n in ast.walk(node):
        if isinstance(n, ast.Name) and CLIENT_SECRETISH.search(n.id):
            return True
        if isinstance(n, ast.Attribute) and CLIENT_SECRETISH.search(n.attr):
            return True
        if isinstance(n, ast.Constant) and isinstance(n.value, str) and CLIENT_SECRETISH.search(n.value):
            return True
        if isinstance(n, ast.keyword) and n.arg and CLIENT_SECRETISH.search(n.arg):
            return True
    return False


def _looks_like_token_store(base, value_node):
    """True for a token cache rather than a persisted-registration-credential
    store. A client_secret in the value settles it the other way — only
    registration hands one out."""
    if _mentions_client_secret(value_node):
        return False
    if TOKENISH.search(base or ""):
        return True
    if isinstance(value_node, ast.Call) and TOKENISH.search(_func_name(value_node.func)):
        return True
    return False


def _expr_text(node):
    """Rough textual name of a key expression, for issuer/server classification."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return _expr_text(node.value) + "." + node.attr
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return ""


def _collect_aliases(tree):
    """Map local alias -> canonical imported name, so `from mcp.types import
    RootsCapability as RC` still flags `RC()` usage sites (and the import line)."""
    aliases = {}
    for n in ast.walk(tree):
        if isinstance(n, (ast.Import, ast.ImportFrom)):
            for a in n.names:
                if a.asname and a.asname != a.name:
                    aliases[a.asname] = a.name.rsplit(".", 1)[-1]
    return aliases


class Scanner:
    def __init__(self, lines, aliases=None):
        self.tokens = []
        self.lines = lines
        self.aliases = aliases or {}

    def _col(self, node):
        c = getattr(node, "col_offset", None)
        if not isinstance(c, int):
            return None
        ln = getattr(node, "lineno", None)
        line = self.lines[ln - 1] if isinstance(ln, int) and 1 <= ln <= len(self.lines) else None
        return _byte_to_char_col(line, c)

    def emit_for(self, node, in_caps):
        if isinstance(node, ast.Constant):
            if isinstance(node.value, str):
                tok = {"kind": "string", "value": node.value, "line": node.lineno, "col": self._col(node)}
                if node.value in CAP:
                    tok["inCapabilities"] = in_caps
                if node.value in INIT_STRINGS:
                    tok["registration"] = _is_registration(node)
                # 'ping' uses the STRICT registration check (a tool named "ping"
                # is legal and must not count as MCP method registration).
                if node.value == "ping":
                    tok["registration"] = _is_registration(node, strict=True)
                self.tokens.append(tok)
            elif _is_int_constant(node):
                tok = {"kind": "number", "value": str(node.value), "line": node.lineno, "col": self._col(node)}
                if _is_error_code_context(node):
                    tok["errorCode"] = True
                self.tokens.append(tok)
        elif isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub) and _is_int_constant(node.operand):
            # Anchor negative numbers at the '-' (the UnaryOp), matching ts-morph.
            tok = {"kind": "number", "value": str(-node.operand.value), "line": node.lineno, "col": self._col(node)}
            if _is_error_code_context(node):
                tok["errorCode"] = True
            self.tokens.append(tok)
        elif isinstance(node, ast.Name):
            self.tokens.append({"kind": "name", "value": node.id, "line": node.lineno, "col": self._col(node)})
            # An aliased identifier also counts as its canonical imported name.
            original = self.aliases.get(node.id)
            if original:
                self.tokens.append({"kind": "name", "value": original, "line": node.lineno, "col": self._col(node)})
        elif isinstance(node, ast.Attribute):
            tok = {"kind": "name", "value": node.attr, "line": node.lineno, "col": self._col(node), "attr": True}
            # `transport.session_id` read = client-side session ownership.
            if node.attr in SESSION_KWARGS and TRANSPORTISH.search(_base_name(node.value)):
                tok["clientSession"] = True
            self.tokens.append(tok)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            # Surface imported names so `from mcp.types import X as Y` still
            # flags the import line even though usages only say `Y`.
            for a in node.names:
                line = getattr(a, "lineno", None) or node.lineno
                self.tokens.append(
                    {"kind": "name", "value": a.name.rsplit(".", 1)[-1], "line": line,
                     "col": self._col(a) or self._col(node), "importName": True}
                )
                # `import mcp.server.sse` — the dotted path itself is a signal
                # (module-path rules match on it), so surface it whole too.
                if "." in a.name:
                    self.tokens.append(
                        {"kind": "string", "value": a.name, "line": line,
                         "col": self._col(a) or self._col(node), "importModule": True}
                    )
            # `from mcp.server.sse import X` — surface the module path, which
            # otherwise never appears as a token (it is not a quoted string).
            # Dotless modules are surfaced only from an allowlist: the PY_SDK
            # gate needs `from mcp import ...` / `from httpx import ...`, but a
            # module named e.g. `initialize` must not collide with the
            # method-string rules.
            if isinstance(node, ast.ImportFrom) and node.module and (
                "." in node.module or node.module in ("mcp", "httpx", "fastmcp")
            ):
                self.tokens.append(
                    {"kind": "string", "value": node.module, "line": node.lineno,
                     "col": self._col(node), "importModule": True}
                )
            elif isinstance(node, ast.Import):
                for a in node.names:
                    if "." not in a.name and a.name in ("mcp", "httpx", "fastmcp"):
                        line = getattr(a, "lineno", None) or node.lineno
                        self.tokens.append(
                            {"kind": "string", "value": a.name, "line": line,
                             "col": self._col(a) or self._col(node), "importModule": True}
                        )

    def _maybe_cred_key(self, key_node):
        """Emit a credKey token when `key_node` is clearly NOT issuer-derived.
        Computed keys (calls, f-strings) are skipped — a documented miss."""
        s = key_node
        if isinstance(s, ast.Index):  # py<3.9 compatibility
            s = s.value
        text = _expr_text(s)
        if not text or ISSUERISH.search(text):
            return
        # `data["client_secret"] = ...` builds a token-REQUEST body; the key is
        # the OAuth field name, not a store key. Never a credential store.
        if CREDENTIALISH.search(text):
            return
        if isinstance(s, ast.Constant) and isinstance(s.value, str):
            self.tokens.append(
                {"kind": "string", "value": s.value, "line": s.lineno, "col": self._col(s), "credKey": True}
            )
        elif isinstance(s, (ast.Name, ast.Attribute)) and SERVERISH_KEY.search(text):
            self.tokens.append(
                {"kind": "name", "value": text, "line": s.lineno, "col": self._col(s), "credKey": True}
            )

    def visit(self, node, in_caps, key_path=()):
        self.emit_for(node, in_caps)

        # Credential-store subscript assignment: store[server_url] = {...client_secret...}
        if isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Subscript):
                    base = _expr_text(tgt.value)
                    if _subtree_mentions_credentials(node.value) or CREDENTIALISH.search(base):
                        if not _looks_like_token_store(base, node.value):
                            self._maybe_cred_key(tgt.slice)

        if isinstance(node, ast.Dict):
            dict_keys = {}
            dict_key_nodes = {}
            has_dict_unpack = False
            for k, v in zip(node.keys, node.values):
                if k is None:
                    has_dict_unpack = True
                elif isinstance(k, ast.Constant) and isinstance(k.value, str):
                    dict_keys[k.value] = v
                    dict_key_nodes[k.value] = k
            has_ui_sibling = any(sk in dict_keys for sk in APP_UI_SIBLINGS)
            uri_node = dict_keys.get("uri")
            uri_str = uri_node.value if isinstance(uri_node, ast.Constant) and isinstance(uri_node.value, str) else None
            in_ui_dict = bool(APP_UI_ANCESTORS.intersection(key_path)) or has_ui_sibling

            if not has_dict_unpack and uri_str and uri_str.startswith("ui://") and ("text" in dict_keys or "blob" in dict_keys) and "mimeType" not in dict_keys and "mime_type" not in dict_keys:
                self.tokens.append({
                    "kind": "key", "value": "uri", "line": uri_node.lineno,
                    "col": self._col(uri_node), "appKind": "mime-type", "appField": "missing-mimeType"
                })

            if key_path and key_path[-1] in APP_UI_STRICT_ANCESTORS:
                meta_parent = getattr(node, "parent", None)
                meta_dict = {}
                meta_has_unpack = False
                if isinstance(meta_parent, ast.Dict):
                    for mk, mv in zip(meta_parent.keys, meta_parent.values):
                        if mk is None:
                            meta_has_unpack = True
                        elif isinstance(mk, ast.Constant) and isinstance(mk.value, str):
                            meta_dict[mk.value] = mv
                owner_parent = getattr(meta_parent, "parent", None) if meta_parent is not None else None
                owner_dict = {}
                if isinstance(owner_parent, ast.Dict):
                    for ok, ov in zip(owner_parent.keys, owner_parent.values):
                        if isinstance(ok, ast.Constant) and isinstance(ok.value, str):
                            owner_dict[ok.value] = ov
                owner_has_uri_and_body = "uri" in owner_dict and ("text" in owner_dict or "blob" in owner_dict)
                owner_has_input_schema = "inputSchema" in owner_dict or "input_schema" in owner_dict
                in_tool_call = False
                in_resource_call = False
                cur_anc = meta_parent
                for _ in range(6):
                    if cur_anc is None or isinstance(
                        cur_anc, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)
                    ):
                        break
                    if isinstance(cur_anc, ast.Call):
                        cname = _func_name(cur_anc.func).lower()
                        if cname in ("resource", "register_resource", "register_app_resource"):
                            in_resource_call = True
                            break
                        if cname in ("tool", "register_tool", "register_app_tool"):
                            in_tool_call = True
                            break
                    cur_anc = getattr(cur_anc, "parent", None)
                is_tool_ui = not owner_has_uri_and_body and not in_resource_call and (
                    owner_has_input_schema
                    or "ui/resourceUri" in meta_dict
                    or in_tool_call
                    or any(tk in dict_keys for tk in APP_TOOL_META_SIBLINGS)
                )
                if is_tool_ui:
                    for dk, k_node in dict_key_nodes.items():
                        canonical = APP_RESOURCE_ONLY_KEYS.get(dk)
                        if canonical:
                            self.tokens.append({
                                "kind": "key", "value": dk, "line": k_node.lineno,
                                "col": self._col(k_node), "appKind": "tool-resource-meta",
                                "appField": canonical,
                            })

                avail_key = "availableDisplayModes" if "availableDisplayModes" in dict_keys else (
                    "available_display_modes" if "available_display_modes" in dict_keys else None
                )
                pref_key = "preferredDisplayMode" if "preferredDisplayMode" in dict_keys else (
                    "preferred_display_mode" if "preferred_display_mode" in dict_keys else None
                )
                if avail_key or pref_key:
                    avail_val = _extract_static_literal(dict_keys[avail_key]) if avail_key else _UNRESOLVED
                    pref_val = _extract_static_literal(dict_keys[pref_key]) if pref_key else _UNRESOLVED
                    has_avail = avail_val is not _UNRESOLVED
                    has_pref = pref_val is not _UNRESOLVED
                    if has_avail or has_pref:
                        anchor_key = avail_key or pref_key
                        anchor_node = dict_key_nodes[anchor_key]
                        payload = {"hasAvailable": has_avail, "hasPreferred": has_pref}
                        if has_avail:
                            payload["availableDisplayModes"] = avail_val
                        if has_pref:
                            payload["preferredDisplayMode"] = pref_val
                        self.tokens.append({
                            "kind": "key", "value": anchor_key, "line": anchor_node.lineno,
                            "col": self._col(anchor_node), "appKind": "display-modes",
                            "appData": payload,
                        })

                if "permissions" in dict_keys:
                    perm_val = _extract_static_literal(dict_keys["permissions"])
                    if perm_val is not _UNRESOLVED:
                        p_node = dict_key_nodes["permissions"]
                        self.tokens.append({
                            "kind": "key", "value": "permissions", "line": p_node.lineno,
                            "col": self._col(p_node), "appKind": "permissions",
                            "appData": perm_val,
                        })

                if "visibility" in dict_keys:
                    vis_val = _extract_static_literal(dict_keys["visibility"])
                    if vis_val is not _UNRESOLVED:
                        v_node = dict_key_nodes["visibility"]
                        self.tokens.append({
                            "kind": "key", "value": "visibility", "line": v_node.lineno,
                            "col": self._col(v_node), "appKind": "visibility",
                            "appData": vis_val,
                        })

                if "entrypoints" in dict_keys:
                    uri_val_node = dict_keys.get("resourceUri") or dict_keys.get("resource_uri")
                    if uri_val_node is None:
                        uri_val_node = meta_dict.get("ui/resourceUri")
                    if uri_val_node is None:
                        has_valid_uri = has_dict_unpack or meta_has_unpack
                    elif isinstance(uri_val_node, ast.Constant) and isinstance(uri_val_node.value, str):
                        has_valid_uri = bool(_UI_URI_RE.match(uri_val_node.value.strip()))
                    else:
                        has_valid_uri = True
                    ep_val = _extract_static_literal(dict_keys["entrypoints"], 0, True)
                    ep_node = dict_key_nodes["entrypoints"]
                    if ep_val is not _UNRESOLVED:
                        self.tokens.append({
                            "kind": "key", "value": "entrypoints", "line": ep_node.lineno,
                            "col": self._col(ep_node), "appKind": "entrypoint",
                            "appData": {"entrypoints": ep_val, "hasValidResourceUri": has_valid_uri},
                        })
                    elif not has_valid_uri:
                        self.tokens.append({
                            "kind": "key", "value": "entrypoints", "line": ep_node.lineno,
                            "col": self._col(ep_node), "appKind": "entrypoint",
                            "appData": {"skipValueCheck": True, "hasValidResourceUri": False},
                        })

            for k, v in zip(node.keys, node.values):
                if k is not None:
                    self.visit(k, in_caps, key_path)
                    if isinstance(k, ast.Constant) and isinstance(k.value, str):
                        tok = {"kind": "key", "value": k.value, "line": k.lineno, "col": self._col(k)}
                        if k.value in CAP:
                            tok["inCapabilities"] = in_caps
                        # {"transport": "sse"} / {"event": "endpoint"} — the
                        # literal forms of the HTTP+SSE transport (SEP-2596).
                        if isinstance(v, ast.Constant) and v.value == "sse" and re.search(r"transport", k.value, re.I):
                            tok["transportSse"] = True
                        if isinstance(v, ast.Constant) and v.value == "endpoint" and k.value == "event":
                            tok["sseEndpointEvent"] = True
                        self.tokens.append(tok)

                        if k.value == "ui/resourceUri":
                            self.tokens.append({
                                "kind": "key", "value": "ui/resourceUri", "line": k.lineno,
                                "col": self._col(k), "appKind": "flat-resource-uri",
                                "appField": "ui/resourceUri",
                            })

                        # MCP Apps metadata tags
                        if isinstance(v, ast.Constant) and isinstance(v.value, str):
                            if k.value == "ui/resourceUri" or (k.value in ("resourceUri", "resource_uri") and (in_ui_dict or k.value == "resourceUri")):
                                self.tokens.append({
                                    "kind": "string", "value": v.value, "line": v.lineno,
                                    "col": self._col(v), "appKind": "resource-uri", "appField": k.value
                                })
                            elif k.value == "domain" and ("ui" in key_path or "io.modelcontextprotocol/ui" in key_path or has_ui_sibling):
                                self.tokens.append({
                                    "kind": "string", "value": v.value, "line": v.lineno,
                                    "col": self._col(v), "appKind": "domain", "appField": "domain"
                                })
                            elif k.value in ("mimeType", "mime_type") and uri_str and uri_str.startswith("ui://"):
                                self.tokens.append({
                                    "kind": "string", "value": v.value, "line": v.lineno,
                                    "col": self._col(v), "appKind": "mime-type", "appField": k.value
                                })
                        elif k.value in APP_CSP_KEYS and isinstance(v, (ast.List, ast.Tuple)) and ("csp" in key_path or in_ui_dict):
                            for elem in v.elts:
                                if isinstance(elem, ast.Constant) and isinstance(elem.value, str):
                                    self.tokens.append({
                                        "kind": "string", "value": elem.value, "line": elem.lineno,
                                        "col": self._col(elem), "appKind": "csp-origin", "appField": k.value
                                    })
                child_caps = in_caps or (isinstance(k, ast.Constant) and k.value == "capabilities")
                next_path = (*key_path, k.value) if isinstance(k, ast.Constant) and isinstance(k.value, str) else key_path
                self.visit(v, child_caps, next_path)
            return

        if isinstance(node, ast.Call):
            # Credential-store call: store.set(key, creds) / save_credentials(key, ...)
            fname = _func_name(node.func)
            if (STORE_VERBS.match(fname) or STOREISH.search(fname)) and len(node.args) >= 2:
                value_side = node.args[1:] + [kw.value for kw in node.keywords]
                if STOREISH.search(fname) and "credential" in fname.lower():
                    creds = True
                else:
                    creds = any(_subtree_mentions_credentials(a) for a in value_side)
                if creds and not _looks_like_token_store(fname, node):
                    self._maybe_cred_key(node.args[0])

            # MCP Apps resource call/decorator context: @mcp.resource("ui://...", mime_type=...)
            has_ui_uri_arg = any(
                isinstance(a, ast.Constant) and isinstance(a.value, str) and a.value.startswith("ui://")
                for a in node.args
            ) or any(
                kw.arg in ("uri", "resource_uri", "resourceUri") and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str) and kw.value.value.startswith("ui://")
                for kw in node.keywords
            )

            # A call to ClientCapabilities(...) / ServerCapabilities(...) is itself
            # a capabilities container — its args/kwargs are structurally in-caps.
            caps_ctx = in_caps or _func_mentions_caps(node.func)
            self.visit(node.func, in_caps, key_path)
            for a in node.args:
                self.visit(a, caps_ctx, key_path)
            for kw in node.keywords:
                if kw.arg is not None:
                    line = getattr(kw, "lineno", None) or getattr(kw.value, "lineno", 0)
                    # Call kwargs carry the callee so kwarg-shaped rules
                    # (cache=False on Client, is_binary= on FileResource, ...)
                    # can bind the argument to the API taking it.
                    tok = {"kind": "key", "value": kw.arg, "line": line, "col": self._col(kw),
                           "kwarg": True, "callee": fname}
                    if isinstance(kw.value, ast.Call) and _func_name(kw.value.func) == "timedelta":
                        tok["timedeltaValue"] = True
                    if isinstance(kw.value, ast.Constant) and kw.value.value is False:
                        tok["isFalse"] = True
                    if kw.arg in CAP:
                        tok["inCapabilities"] = caps_ctx
                    # `session_id=` into a transport/client factory = the client
                    # resuming/owning a session. `session_id=None` is migrated.
                    if kw.arg in SESSION_KWARGS and TRANSPORTISH.search(_func_name(node.func)):
                        if isinstance(kw.value, ast.Constant) and kw.value.value is None:
                            tok["benign"] = True
                        else:
                            tok["clientSession"] = True
                    # SSE-resumability options handed to a transport factory
                    # (event_store=..., resumption_token=...) — removed 2026-07-28.
                    if kw.arg in SSE_KWARGS and TRANSPORTISH.search(_func_name(node.func)):
                        tok["transportCtx"] = True
                    # mcp.run(transport="sse") / send(event="endpoint") — the
                    # literal kwarg forms of the HTTP+SSE transport (SEP-2596).
                    if isinstance(kw.value, ast.Constant) and kw.value.value == "sse" and re.search(r"transport", kw.arg, re.I):
                        tok["transportSse"] = True
                    if isinstance(kw.value, ast.Constant) and kw.value.value == "endpoint" and kw.arg == "event":
                        tok["sseEndpointEvent"] = True
                    self.tokens.append(tok)

                    if kw.arg in ("mime_type", "mimeType") and has_ui_uri_arg and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                        self.tokens.append({
                            "kind": "string", "value": kw.value.value, "line": kw.value.lineno,
                            "col": self._col(kw.value), "appKind": "mime-type", "appField": kw.arg
                        })
                    if kw.arg in ("resourceUri", "resource_uri") and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str) and (kw.arg == "resourceUri" or APP_UI_ANCESTORS.intersection(key_path)):
                        self.tokens.append({
                            "kind": "string", "value": kw.value.value, "line": kw.value.lineno,
                            "col": self._col(kw.value), "appKind": "resource-uri", "appField": kw.arg
                        })
                child_caps = caps_ctx or (kw.arg == "capabilities")
                self.visit(kw.value, child_caps, key_path)
            return

        for child in ast.iter_child_nodes(node):
            self.visit(child, in_caps, key_path)


def scan_source(src):
    try:
        tree = ast.parse(src)
    except (SyntaxError, ValueError):
        return []
    for n in ast.walk(tree):
        for c in ast.iter_child_nodes(n):
            c.parent = n
    scanner = Scanner(src.split("\n"), _collect_aliases(tree))
    try:
        scanner.visit(tree, False)
    except RecursionError:
        pass
    return scanner.tokens


def main():
    data = sys.stdin.read()
    files = [line for line in data.splitlines() if line.strip()]
    result = {}
    for f in files:
        try:
            # utf-8-sig strips a leading BOM (common on Windows-authored files);
            # a BOM left in the source makes ast.parse raise SyntaxError.
            with open(f, "r", encoding="utf-8-sig", errors="replace") as fh:
                src = fh.read()
        except OSError:
            result[f] = []
            continue
        result[f] = scan_source(src)
    sys.stdout.write(json.dumps(result))


if __name__ == "__main__":
    main()
