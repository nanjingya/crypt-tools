/*
 * @Author: wangzhengnan 17611298738@163.com
 * @Date: 2025-01-03 09:43:42
 * @LastEditors: wangzhengnan
 * @LastEditTime: 2026-01-16 17:45:43
 * @FilePath: \crypt-tools\src\router\index.js
 * @Description: 这是默认设置,请设置`customMade`, 打开koroFileHeader查看配置 进行设置: https://github.com/OBKoro1/koro1FileHeader/wiki/%E9%85%8D%E7%BD%AE
 */
import { createRouter, createWebHistory } from 'vue-router'

const router = createRouter({
  history: createWebHistory(import.meta.env.BASE_URL),
  routes: [
    {
      path: '/',
      name: 'SymmetricEncryption',
      component: () => import('../views/encrypt_decrypt.vue'),
      meta: { title: 'SymmetricEncryption' }  // 定义 title
    },
    {
      path: '/asen',
      name: 'AsymmetricEncryption',
      // route level code-splitting
      // this generates a separate chunk (About.[hash].js) for this route
      // which is lazy-loaded when the route is visited.
      component: () => import('../views/rsasm2.vue'),
      meta: { title: 'AsymmetricEncryption' }  // 定义 title
    },
    {
      path: '/ende',
      name: 'EncodingDecoding',
      // route level code-splitting
      // this generates a separate chunk (About.[hash].js) for this route
      // which is lazy-loaded when the route is visited.
      component: () => import('../views/encode_decode.vue'),
      meta: { title: 'EncodingDecoding' }  // 定义 title
    },

    {
      path: '/about',
      name: 'about',
      // route level code-splitting
      // this generates a separate chunk (About.[hash].js) for this route
      // which is lazy-loaded when the route is visited.
      component: () => import('../views/about.vue'),
      meta: { title: 'About' }  // 定义 title
    },

    {
      path: '/hash',
      name: 'hash',
      // route level code-splitting
      // this generates a separate chunk (hash.[hash].js) for this route
      // which is lazy-loaded when the route is visited.
      component: () => import('../views/hash.vue'),
      meta: { title: 'Hash' }  // 定义 title
    },

    {
      path: '/randompwd',
      name: 'randompwd',
      // route level code-splitting
      // this generates a separate chunk (randompwd.[randompwd].js) for this route
      // which is lazy-loaded when the route is visited.
      component: () => import('../views/randompwd.vue'),
      meta: { title: 'Random Password' }  // 定义 title
    },
    {
      path: '/file_encrypt',
      name: 'file_encrypt',
      // route level code-splitting
      // this generates a separate chunk (randompwd.[randompwd].js) for this route
      // which is lazy-loaded when the route is visited.
      component: () => import('../views/file_encrypt.vue'),
      meta: { title: 'File Encrypt & Decrypt' }  // 定义 title
    },
    {
      path: '/message_authCode',
      name: 'message_authCode',
      // route level code-splitting
      // this generates a separate chunk (randompwd.[randompwd].js) for this route
      // which is lazy-loaded when the route is visited.
      component: () => import('../views/message_authCode.vue'),
      meta: { title: 'message Auth Code' }  // 定义 title
    },
    {
      path: '/cert_tools',
      name: 'cert_tools',
      // route level code-splitting
      // this generates a separate chunk (randompwd.[randompwd].js) for this route
      // which is lazy-loaded when the route is visited.
      component: () => import('../views/cert_tools.vue'),
      meta: { title: 'cert tools' }  // 定义 title
    },
    {
      path: '/lowCodeDev',
      name: 'lowCodeDev',
      component: () => import('../views/lowCodeDev.vue'),
      meta: { title: 'cLow Code Development' }  // 定义 title
    },
    {
      path: '/cert_parse',
      name: 'cert_parse',
      component: () => import('../views/cert_parse.vue'),
      meta: { title: 'cert parse' }
    },
    {
      path: '/jwt',
      name: 'jwt_tool',
      component: () => import('../views/jwt_tool.vue'),
      meta: { title: 'JWT 工具' }
    },
    {
      path: '/format-convert',
      name: 'format_convert',
      component: () => import('../views/format_convert.vue'),
      meta: { title: '格式转换' }
    },
    {
      path: '/kdf',
      name: 'kdf_tool',
      component: () => import('../views/kdf_tool.vue'),
      meta: { title: '密钥派生' }
    },
    {
      path: '/file-hash',
      name: 'file_hash',
      component: () => import('../views/file_hash.vue'),
      meta: { title: '文件哈希' }
    },
    {
      path: '/totp',
      name: 'totp_tool',
      component: () => import('../views/totp_tool.vue'),
      meta: { title: 'TOTP 动态验证码' }
    },
    {
      path: '/hybrid-encrypt',
      name: 'hybrid_encrypt',
      component: () => import('../views/hybrid_encrypt.vue'),
      meta: { title: '数字信封 / 混合加密' }
    },
    {
      path: '/uuid',
      name: 'uuid_tool',
      component: () => import('../views/uuid_tool.vue'),
      meta: { title: 'UUID / 唯一ID 生成器' }
    },
    {
      path: '/cert-chain',
      name: 'cert_chain',
      component: () => import('../views/cert_chain.vue'),
      meta: { title: '证书链验证' }
    },
    {
      path: '/cert-compare',
      name: 'cert_compare',
      component: () => import('../views/cert_compare.vue'),
      meta: { title: '证书对比' }
    },
    {
      path: '/cert-template-check',
      name: 'cert_template_check',
      component: () => import('../views/cert_template_check.vue'),
      meta: { title: '证书模板校验' }
    }
  ]
})

export default router
