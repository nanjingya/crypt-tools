import { createRouter, createWebHistory } from 'vue-router'

const router = createRouter({
  history: createWebHistory(import.meta.env.BASE_URL),
  routes: [
    {
      path: '/',
      name: 'Home',
      component: () => import('../views/home.vue'),
      meta: { titleKey: 'home.title' }
    },
    {
      path: '/encrypt-decrypt',
      name: 'SymmetricEncryption',
      component: () => import('../views/encrypt_decrypt.vue'),
      meta: { titleKey: 'nav.symmetric_encryption' }
    },
    {
      path: '/asen',
      name: 'AsymmetricEncryption',
      component: () => import('../views/rsasm2.vue'),
      meta: { titleKey: 'nav.asymmetric_encryption' }
    },
    {
      path: '/ende',
      name: 'EncodingDecoding',
      component: () => import('../views/encode_decode.vue'),
      meta: { titleKey: 'nav.encoding' }
    },
    {
      path: '/hash',
      name: 'hash',
      component: () => import('../views/hash.vue'),
      meta: { titleKey: 'nav.hash' }
    },
    {
      path: '/randompwd',
      name: 'randompwd',
      component: () => import('../views/randompwd.vue'),
      meta: { titleKey: 'nav.random_password' }
    },
    {
      path: '/file_encrypt',
      name: 'file_encrypt',
      component: () => import('../views/file_encrypt.vue'),
      meta: { titleKey: 'nav.file_encrypt' }
    },
    {
      path: '/message_authCode',
      name: 'message_authCode',
      component: () => import('../views/message_authCode.vue'),
      meta: { titleKey: 'nav.message_authCode' }
    },
    {
      path: '/cert_tools',
      name: 'cert_tools',
      component: () => import('../views/cert_tools.vue'),
      meta: { titleKey: 'nav.cert_generation' }
    },
    {
      path: '/pqc-cert',
      name: 'pqc_cert',
      component: () => import('../views/pqc_cert.vue'),
      meta: { titleKey: 'nav.pqc_cert' }
    },
    {
      path: '/key-protect',
      name: 'key_protect',
      component: () => import('../views/key_protect.vue'),
      meta: { titleKey: 'nav.key_protect' }
    },
    {
      path: '/asn1-viewer',
      name: 'asn1_viewer',
      component: () => import('../views/asn1_viewer.vue'),
      meta: { titleKey: 'nav.asn1_viewer' }
    },
    {
      path: '/cert_parse',
      name: 'cert_parse',
      component: () => import('../views/cert_parse.vue'),
      meta: { titleKey: 'nav.cert_parse_page' }
    },
    {
      path: '/jwt',
      name: 'jwt_tool',
      component: () => import('../views/jwt_tool.vue'),
      meta: { titleKey: 'nav.jwt' }
    },
    {
      path: '/format-convert',
      name: 'format_convert',
      component: () => import('../views/format_convert.vue'),
      meta: { titleKey: 'nav.format_convert' }
    },
    {
      path: '/kdf',
      name: 'kdf_tool',
      component: () => import('../views/kdf_tool.vue'),
      meta: { titleKey: 'nav.kdf' }
    },
    {
      path: '/file-hash',
      name: 'file_hash',
      component: () => import('../views/file_hash.vue'),
      meta: { titleKey: 'nav.file_hash' }
    },
    {
      path: '/totp',
      name: 'totp_tool',
      component: () => import('../views/totp_tool.vue'),
      meta: { titleKey: 'nav.totp' }
    },
    {
      path: '/hybrid-encrypt',
      name: 'hybrid_encrypt',
      component: () => import('../views/hybrid_encrypt.vue'),
      meta: { titleKey: 'nav.hybrid_encrypt' }
    },
    {
      path: '/key-exchange',
      name: 'key_exchange',
      component: () => import('../views/key_exchange.vue'),
      meta: { titleKey: 'nav.key_exchange' }
    },
    {
      path: '/uuid',
      name: 'uuid_tool',
      component: () => import('../views/uuid_tool.vue'),
      meta: { titleKey: 'nav.uuid' }
    },
    {
      path: '/cert-chain',
      name: 'cert_chain',
      component: () => import('../views/cert_chain.vue'),
      meta: { titleKey: 'nav.cert_chain' }
    },
    {
      path: '/cert-compare',
      name: 'cert_compare',
      component: () => import('../views/cert_compare.vue'),
      meta: { titleKey: 'nav.cert_compare' }
    },
    {
      path: '/cert-template-check',
      name: 'cert_template_check',
      component: () => import('../views/cert_template_check.vue'),
      meta: { titleKey: 'nav.cert_template_check' }
    },
    {
      path: '/ssh',
      name: 'ssh_tool',
      component: () => import('../views/ssh_tool.vue'),
      meta: { titleKey: 'nav.ssh' }
    },
    {
      path: '/pqc',
      name: 'pqc_tool',
      component: () => import('../views/pqc_tool.vue'),
      meta: { titleKey: 'nav.pqc' }
    },
    {
      path: '/sm9',
      name: 'sm9_tool',
      component: () => import('../views/sm9_tool.vue'),
      meta: { titleKey: 'nav.sm9' }
    }
  ]
})

export default router
