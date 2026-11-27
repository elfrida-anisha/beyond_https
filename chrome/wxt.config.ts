import { defineConfig } from 'wxt';

export default defineConfig({
  modules: ['@wxt-dev/module-react'],
  manifest: {
    name: 'Beyond HTTPS',
    description: 'Explainable phishing and suspicious-request protection.',
    permissions: ['storage'],
    optional_permissions: ['webRequest', 'declarativeNetRequestWithHostAccess'],
    optional_host_permissions: ['http://*/*', 'https://*/*'],
  },
});
