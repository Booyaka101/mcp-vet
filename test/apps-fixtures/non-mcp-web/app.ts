export const config = {
  _meta: {
    ui: {
      resourceUri: 'https://example.com/plain-web.html',
      csp: { connectDomains: ['*'] },
      domain: 'https://plain-web.example.com/',
    },
  },
};

export function navigate() {
  window.location = '/home' as unknown as Location;
}
