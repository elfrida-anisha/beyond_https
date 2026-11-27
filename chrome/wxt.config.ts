import { defineConfig } from 'wxt';

export default defineConfig({
  modules: ['@wxt-dev/module-react'],
  manifest: () => {
    const apiBaseUrl = import.meta.env.WXT_API_BASE_URL || 'http://127.0.0.1:8000';
    const apiOrigin = new URL(apiBaseUrl).origin;
    return {
    name: 'Beyond HTTPS',
    description: 'Explainable phishing and suspicious-request protection.',
    permissions: ['storage', 'activeTab'],
    optional_permissions: ['webRequest', 'scripting', 'declarativeNetRequestWithHostAccess'],
    optional_host_permissions: ['http://*/*', 'https://*/*'],
    host_permissions: [`${apiOrigin}/*`],
    };
  },
});
