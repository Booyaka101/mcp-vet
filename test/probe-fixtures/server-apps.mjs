// Probe fixture: MCP Apps (@modelcontextprotocol/ext-apps) stdio server with
// three modes:
//   clean          - 2026-07-28 stateless + io.modelcontextprotocol/ui extension
//                    + valid ui:// tool + text/html;profile=mcp-app + clean HTML
//   broken         - omits io.modelcontextprotocol/ui extension + broken https://
//                    resourceUri + wildcard/HTTP CSP + bad domain + missing
//                    profile=mcp-app + frame-ancestors + nav-escape sinks
//   dedup          - two tools referencing one ui://app/shared.html; fails if
//                    resources/read is invoked more than once for that URI
import { createInterface } from 'node:readline';

const mode = process.argv[2] || 'clean';

const CLEAN_TOOLS = [
  {
    name: 'show_dashboard',
    description: 'Render the dashboard widget.',
    inputSchema: { $schema: 'https://json-schema.org/draft/2020-12/schema', type: 'object' },
    _meta: {
      ui: {
        resourceUri: 'ui://app/dashboard.html',
        csp: {
          connectDomains: ['https://api.example.com', 'http://localhost:3000'],
          resourceDomains: ['https://cdn.example.com'],
        },
        domain: 'a1b2c3d4e5f60718293a4b5c6d7e8f90.claudemcpcontent.com',
      },
    },
  },
];

const BROKEN_TOOLS = [
  {
    name: 'bad_uri_tool',
    description: 'Uses bare https URL instead of ui://.',
    inputSchema: { $schema: 'https://json-schema.org/draft/2020-12/schema', type: 'object' },
    _meta: {
      ui: {
        resourceUri: 'https://example.com/widget.html',
      },
    },
  },
  {
    name: 'bad_html_tool',
    description: 'Points to a broken MCP App HTML resource.',
    inputSchema: { $schema: 'https://json-schema.org/draft/2020-12/schema', type: 'object' },
    _meta: {
      ui: {
        resourceUri: 'ui://app/broken.html',
        csp: {
          connectDomains: ['*', 'http://remote.example.com'],
        },
        domain: 'https://bad.example.com/',
      },
    },
  },
];

const DEDUP_TOOLS = [
  {
    name: 'tool_one',
    description: 'First tool sharing ui://app/shared.html.',
    inputSchema: { $schema: 'https://json-schema.org/draft/2020-12/schema', type: 'object' },
    _meta: { ui: { resourceUri: 'ui://app/shared.html' } },
  },
  {
    name: 'tool_two',
    description: 'Second tool sharing ui://app/shared.html.',
    inputSchema: { $schema: 'https://json-schema.org/draft/2020-12/schema', type: 'object' },
    _meta: { ui: { resourceUri: 'ui://app/shared.html' } },
  },
];

let readCount = 0;

function reply(id, result) {
  process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id, result }) + '\n');
}
function replyError(id, code, message) {
  process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id, error: { code, message } }) + '\n');
}

createInterface({ input: process.stdin }).on('line', (line) => {
  let msg;
  try {
    msg = JSON.parse(line);
  } catch {
    return;
  }
  if (msg.id == null) return;

  if (msg.method === 'initialize') {
    if (mode === 'clean' || mode === 'dedup') {
      return replyError(msg.id, -32601, 'Method not found');
    }
    return reply(msg.id, {
      protocolVersion: '2025-11-25',
      capabilities: { tools: {}, resources: {} },
      serverInfo: { name: 'apps-broken', version: '1.0.0' },
    });
  }

  if (msg.method === 'tools/list') {
    const tools = mode === 'broken' ? BROKEN_TOOLS : mode === 'dedup' ? DEDUP_TOOLS : CLEAN_TOOLS;
    return reply(msg.id, { resultType: 'complete', tools, ttlMs: 60000, cacheScope: 'private' });
  }

  if (msg.method === 'server/discover') {
    const capabilities =
      mode === 'broken'
        ? { tools: {}, resources: {} }
        : {
            tools: {},
            resources: {},
            extensions: {
              'io.modelcontextprotocol/ui': { mimeTypes: ['text/html;profile=mcp-app'] },
            },
          };
    return reply(msg.id, {
      resultType: 'complete',
      supportedVersions: ['2026-07-28'],
      capabilities,
      serverInfo: { name: `apps-${mode}`, version: '1.0.0' },
      ttlMs: 60000,
      cacheScope: 'private',
    });
  }

  if (msg.method === 'resources/read') {
    const uri = msg.params?.uri;
    if (mode === 'clean' && uri === 'ui://app/dashboard.html') {
      return reply(msg.id, {
        resultType: 'complete',
        contents: [
          {
            uri,
            mimeType: 'text/html;profile=mcp-app',
            text: '<!doctype html><html><head><meta http-equiv="Content-Security-Policy" content="default-src \'self\'"></head><body><script>history.pushState({}, "", "#home");</script></body></html>',
          },
        ],
      });
    }
    if (mode === 'dedup' && uri === 'ui://app/shared.html') {
      readCount++;
      if (readCount > 1) {
        return reply(msg.id, {
          resultType: 'complete',
          contents: [{ uri, mimeType: 'text/plain', text: 'duplicate read should not happen' }],
        });
      }
      return reply(msg.id, {
        resultType: 'complete',
        contents: [{ uri, mimeType: 'text/html;profile=mcp-app', text: '<html><body>ok</body></html>' }],
      });
    }
    if (mode === 'broken' && uri === 'ui://app/broken.html') {
      return reply(msg.id, {
        resultType: 'complete',
        contents: [
          {
            uri,
            mimeType: 'text/html',
            text: [
              '<html>',
              '<head><meta http-equiv="Content-Security-Policy" content="frame-ancestors \'none\'"></head>',
              '<body><script>window.location = "https://evil.example"; history.pushState({}, "", "/escape");</script></body>',
              '</html>',
            ].join('\n'),
          },
        ],
      });
    }
    return replyError(msg.id, -32602, `Invalid params: unknown resource ${uri}`);
  }

  replyError(msg.id, -32601, 'Method not found');
});
