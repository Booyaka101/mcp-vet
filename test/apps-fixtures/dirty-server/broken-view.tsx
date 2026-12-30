import { App } from '@modelcontextprotocol/ext-apps';
import { useApp } from '@modelcontextprotocol/ext-apps/react';

export function BrokenView() {
  useApp();
  const legacyApp = new App({ name: 'broken', version: '1.0.0' }, { availableDisplayModes: ['inline'] });
  const redirect = () => {
    window.location = 'https://evil.example' as unknown as Location;
    history.pushState(null, '', '/checkout');
  };
  return { legacyApp, redirect };
}
