import { useApp } from '@modelcontextprotocol/ext-apps/react';

export function BrokenView() {
  useApp();
  const redirect = () => {
    window.location = 'https://evil.example' as unknown as Location;
    history.pushState(null, '', '/checkout');
  };
  return redirect;
}
