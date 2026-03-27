import vue from '@vitejs/plugin-vue'
import { fileURLToPath, URL } from 'node:url'
import AutoImport from 'unplugin-auto-import/vite'
import { ElementPlusResolver } from 'unplugin-vue-components/resolvers'
import Components from 'unplugin-vue-components/vite'
import { defineConfig } from 'vite'
import basicSsl from '@vitejs/plugin-basic-ssl'
import legacy from "@vitejs/plugin-legacy"



// https://vitejs.dev/config/
export default defineConfig(({ mode }) => {
  // Determine the base path based on the mode
  const base = mode === 'production' ? './' : '/tools';

  return {
    base, // Use the determined base path
    server: {
      host: '0.0.0.0',
      port: 8099,
      https:true
    },
    plugins: [
      vue(),
      basicSsl(),
      AutoImport({
        resolvers: [ElementPlusResolver()],
      }),
      Components({
        resolvers: [ElementPlusResolver()],
      }),
      legacy({
        targets: ["ie>=11"],
        additionalLegacyPolyfills: ["regenerator-runtime/runtime"],
      }),
    ],
    resolve: {
      alias: {
        '@': fileURLToPath(new URL('./src', import.meta.url))
      }
    },
    build:{
      cssCodeSplit:false
    }
  };
});
