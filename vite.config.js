import vue from '@vitejs/plugin-vue'
import { fileURLToPath, URL } from 'node:url'
import AutoImport from 'unplugin-auto-import/vite'
import { ElementPlusResolver } from 'unplugin-vue-components/resolvers'
import Components from 'unplugin-vue-components/vite'
import { defineConfig } from 'vite'
import basicSsl from '@vitejs/plugin-basic-ssl'

export default defineConfig(({ mode }) => {
  const base = mode === 'production' ? './' : '/tools'

  return {
    base,
    server: {
      host: '0.0.0.0',
      port: 8099,
      https: true,
    },
    plugins: [
      vue(),
      basicSsl(),
      AutoImport({
        resolvers: [ElementPlusResolver()],
      }),
      Components({
        resolvers: [ElementPlusResolver({ importStyle: 'css' })],
      }),
    ],
    resolve: {
      alias: {
        '@': fileURLToPath(new URL('./src', import.meta.url)),
        // @lryncloud/crypto 在无 WebCrypto 时回退 require('node:crypto')
        'node:crypto': fileURLToPath(new URL('./src/shims/node-crypto.js', import.meta.url)),
      },
    },
    build: {
      cssCodeSplit: true,
      commonjsOptions: {
        include: [/node_modules/, /@lryncloud\/crypto/],
        transformMixedEsModules: true,
      },
      rollupOptions: {
        output: {
          manualChunks(id) {
            if (!id.includes('node_modules')) return
            if (id.includes('element-plus')) return 'element-plus'
            if (id.includes('node-forge')) return 'node-forge'
            if (id.includes('crypto-js')) return 'crypto-js'
            if (id.includes('@noble')) return 'noble'
            if (id.includes('sm-crypto')) return 'sm-crypto'
            if (id.includes('@lryncloud/crypto')) return 'gm-ext'
            if (id.includes('elliptic') || id.includes('tweetnacl')) return 'ecc'
            if (id.includes('vue') || id.includes('pinia') || id.includes('vue-router') || id.includes('vue-i18n')) {
              return 'vue-vendor'
            }
          },
        },
      },
    },
  }
})
