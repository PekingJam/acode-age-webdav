import { init, pluginMeta } from './plugin.js';

const PLUGIN_ID = pluginMeta.id;
let dispose = null;

if (window.acode) {
  window.acode.setPluginInit(PLUGIN_ID, async (baseUrl, $page, options) => {
    dispose = init(window.acode, baseUrl, $page, options || {});
  });

  window.acode.setPluginUnmount(PLUGIN_ID, () => {
    if (typeof dispose === 'function') {
      try {
        dispose();
      } catch (e) {
        console.warn('Age WebDAV unmount 失败', e);
      }
    }
    dispose = null;
  });
}
