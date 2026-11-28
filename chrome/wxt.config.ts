import { defineConfig } from 'wxt';

export default defineConfig({
  modules: ['@wxt-dev/module-react'],
  manifest: () => {
    const apiBaseUrl = import.meta.env.WXT_API_BASE_URL || 'https://beyond-https.vercel.app';
    const apiOrigin = new URL(apiBaseUrl).origin;
    return {
    name: 'Beyond HTTPS',
    description: 'Explainable phishing and suspicious-request protection.',
    permissions: ['storage', 'activeTab', 'webRequest', 'scripting', 'sidePanel', 'declarativeNetRequestWithHostAccess'],
    host_permissions: [`${apiOrigin}/*`, 'http://*/*', 'https://*/*'],
    icons: {
      16: 'icons/icon-16.png',
      32: 'icons/icon-32.png',
      48: 'icons/icon-48.png',
      128: 'icons/icon-128.png',
    },
    action: {
      default_title: 'Beyond HTTPS',
      default_icon: {
        16: 'icons/icon-16.png',
        32: 'icons/icon-32.png',
        48: 'icons/icon-48.png',
        128: 'icons/icon-128.png',
      },
    },
    side_panel: {
      default_path: 'sidepanel.html',
    },
    };
  },
});
