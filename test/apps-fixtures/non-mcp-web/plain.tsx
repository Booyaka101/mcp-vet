export function PlainWebView() {
  const onClick = () => {
    window.location = '/settings' as unknown as Location;
    history.pushState(null, '', '/settings');
  };
  return onClick;
}
