function decodeHeaderValue(header) {
  if (header.startsWith('=?base64?') && header.endsWith('?=')) {
    const b64 = header.slice('=?base64?'.length, -'?='.length);
    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(b64) || b64.length % 4 !== 0) return null;
    return Buffer.from(b64, 'base64').toString('utf8');
  }
  return header;
}

/**
 * Shared 2026-07-28 Streamable HTTP routing-header validation for probe test fixtures.
 * Returns { code, message, status } on mismatch, or null when headers are consistent.
 */
export function validateRoutingHeaders(req, msg, version) {
  if (req.headers['mcp-method'] && req.headers['mcp-method'] !== msg.method) {
    return {
      code: -32020,
      message: 'HeaderMismatch: Mcp-Method does not match body.method',
      status: 400,
    };
  }
  const expectedName =
    msg.method === 'resources/read'
      ? msg.params?.uri
      : msg.method === 'tools/call' || msg.method === 'prompts/get'
        ? msg.params?.name
        : undefined;
  if (typeof expectedName === 'string') {
    const rawName = req.headers['mcp-name'];
    if (typeof rawName !== 'string' || decodeHeaderValue(rawName) !== expectedName) {
      return {
        code: -32020,
        message: `HeaderMismatch: Mcp-Name missing or does not match ${msg.method} body`,
        status: 400,
      };
    }
  } else if (req.headers['mcp-name']) {
    return {
      code: -32020,
      message: `HeaderMismatch: unexpected Mcp-Name on ${msg.method}`,
      status: 400,
    };
  }
  if (req.headers['mcp-protocol-version'] && req.headers['mcp-protocol-version'] !== version) {
    return {
      code: -32020,
      message: 'HeaderMismatch: MCP-Protocol-Version does not match _meta',
      status: 400,
    };
  }
  return null;
}
