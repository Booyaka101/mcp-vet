import { useApp } from '@modelcontextprotocol/ext-apps/react';

export function WeatherView() {
  const { app } = useApp();
  const current = window.location.href;
  const openExternal = () => {
    void app?.openLink({ url: 'https://weather.gov' });
  };
  const nextStep = () => {
    history.pushState({ step: 2 }, '', '#step-2');
    history.replaceState({ step: 2 }, '');
  };
  return { current, openExternal, nextStep };
}
