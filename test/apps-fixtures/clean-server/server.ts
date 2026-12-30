import { McpServer } from '@modelcontextprotocol/server';
import { registerAppTool, registerAppResource, RESOURCE_MIME_TYPE } from '@modelcontextprotocol/ext-apps/server';

const server = new McpServer({ name: 'clean-app', version: '1.0.0' });

registerAppTool(
  server,
  'get_weather',
  {
    description: 'Show interactive weather forecast.',
    inputSchema: {},
    _meta: {
      ui: {
        resourceUri: 'ui://weather/widget.html',
        visibility: ['model', 'app'],
        entrypoints: [{ type: 'global' }, { type: 'thread' }, { type: 'com.example/sidebar' }],
      },
    },
  },
  async () => ({ content: [{ type: 'text', text: 'ok' }] }),
);

registerAppResource(
  server,
  'Weather Widget',
  'ui://weather/widget.html',
  { mimeType: RESOURCE_MIME_TYPE },
  async () => ({
    contents: [
      {
        uri: 'ui://weather/widget.html',
        mimeType: 'text/html;profile=mcp-app',
        _meta: {
          ui: {
            csp: {
              connectDomains: ['https://api.weather.gov', 'http://localhost:3000'],
              resourceDomains: ['https://cdn.jsdelivr.net', 'https://*.example.com'],
            },
            domain: 'a1b2c3d4e5f60718293a4b5c6d7e8f90.claudemcpcontent.com',
            permissions: { camera: {}, clipboardWrite: {} },
            availableDisplayModes: ['inline', 'fullscreen'],
            preferredDisplayMode: 'inline',
            prefersBorder: true,
          },
        },
        text: [
          '<!doctype html>',
          '<html>',
          '<head><meta http-equiv="Content-Security-Policy" content="default-src \'self\'"></head>',
          '<body>',
          '<script>',
          "  history.pushState({ tab: 'hourly' }, '', '#hourly');",
          '  const current = window.location.href;',
          '</script>',
          '</body>',
          '</html>',
        ].join('\n'),
      },
    ],
  }),
);
