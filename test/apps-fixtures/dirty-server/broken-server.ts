import { McpServer } from '@modelcontextprotocol/server';
import { registerAppTool, registerAppResource } from '@modelcontextprotocol/ext-apps/server';

const server = new McpServer({ name: 'dirty-app', version: '1.0.0' });

registerAppTool(
  server,
  'broken_tool',
  {
    description: 'Broken MCP App tool.',
    inputSchema: {},
    _meta: {
      ui: {
        resourceUri: 'https://example.com/widget.html',
        csp: {
          connectDomains: ['*', 'https://*', 'http://api.example.com', 'http://127.0.0.1:4000'],
        },
        domain: 'https://widget.example.com/',
      },
    },
  },
  async () => ({ content: [{ type: 'text', text: 'ok' }] }),
);

const badSandboxMeta = {
  ui: {
    resourceUri: 'ui://app/view.html',
    domain: 'short.claudemcpcontent.com',
  },
};

registerAppResource(
  server,
  'Broken View',
  'ui://app/view.html',
  { mimeType: 'text/html' },
  async () => ({
    contents: [
      {
        uri: 'ui://app/view.html',
        _meta: {
          ui: {
            availableDisplayModes: ['inline'],
            preferredDisplayMode: 'fullscreen',
            permissions: { camera: true, 'clipboard-write': {} },
          },
        },
        text: `<html>
<head><meta http-equiv="Content-Security-Policy" content="frame-ancestors 'none'"></head>
<body><script>window.location = 'https://evil.example';</script></body>
</html>`,
      },
    ],
  }),
);

registerAppTool(
  server,
  'broken_v220_tool',
  {
    description: 'Broken v2.2.0 metadata.',
    inputSchema: {},
    _meta: {
      'ui/resourceUri': 'ui://app/legacy.html',
      ui: {
        visibility: ['agent'],
        entrypoints: [{ type: 'sidebar' }],
      },
    },
  },
  async () => ({ content: [{ type: 'text', text: 'ok' }] }),
);

registerAppTool(
  server,
  'orphan_entrypoint_tool',
  {
    description: 'Entrypoint without ui:// resourceUri.',
    inputSchema: {},
    _meta: {
      ui: {
        entrypoints: [{ type: 'global' }],
      },
    },
  },
  async () => ({ content: [{ type: 'text', text: 'ok' }] }),
);

export { badSandboxMeta };
