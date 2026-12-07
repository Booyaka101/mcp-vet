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
  if (msg.method === 'tools/list' && req.headers['mcp-name']) {
    return {
      code: -32020,
      message: 'HeaderMismatch: unexpected Mcp-Name on tools/list',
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
