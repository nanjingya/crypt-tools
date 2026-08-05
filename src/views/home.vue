<template>
  <div class="home-container">
    <div class="home-hero">
      <h1 class="home-title">{{ $t('home.title') }}</h1>
      <p class="home-desc">{{ $t('home.desc') }}</p>
    </div>

    <div v-for="group in groups" :key="group.key" class="home-group">
      <h2 class="group-title">{{ group.label }}</h2>
      <div class="tool-grid">
        <div
          v-for="tool in group.tools"
          :key="tool.path"
          class="tool-card"
          @click="navTo(tool.path)"
        >
          <el-icon class="tool-icon"><component :is="tool.icon" /></el-icon>
          <div class="tool-info">
            <div class="tool-name">{{ tool.label }}</div>
            <div class="tool-desc">{{ tool.desc }}</div>
          </div>
        </div>
      </div>
    </div>
  </div>
</template>

<script setup>
import { computed } from 'vue'
import { useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import {
  Lock,
  Key,
  Box,
  Share,
  Folder,
  MagicStick,
  Aim,
  Switch,
  Histogram,
  Files,
  DocumentAdd,
  View,
  Link,
  ScaleToOriginal,
  Checked,
  Refresh,
  Tickets,
  Timer,
  Cpu,
  Connection,
} from '@element-plus/icons-vue'

const { t } = useI18n()
const router = useRouter()

const navTo = (path) => {
  router.push(path)
}

/** 与侧栏菜单保持一致（不含已注释的低代码） */
const groups = computed(() => [
  {
    key: 'encrypt',
    label: t('home.group_encrypt'),
    tools: [
      { path: '/randompwd', icon: MagicStick, label: t('nav.random_password'), desc: t('home.random_password') },
      { path: '/encrypt-decrypt', icon: Lock, label: t('nav.symmetric_encryption'), desc: t('home.symmetric_encrypt') },
      { path: '/asen', icon: Key, label: t('nav.asymmetric_encryption'), desc: t('home.asymmetric_encrypt') },
      { path: '/file_encrypt', icon: Folder, label: t('nav.file_encrypt'), desc: t('home.file_encrypt') },
      { path: '/message_authCode', icon: Aim, label: t('nav.message_authCode'), desc: t('home.message_authCode') },
      { path: '/hybrid-encrypt', icon: Box, label: t('nav.hybrid_encrypt'), desc: t('home.hybrid_encrypt') },
      { path: '/key-exchange', icon: Share, label: t('nav.key_exchange'), desc: t('home.key_exchange') },
    ],
  },
  {
    key: 'code',
    label: t('home.group_code'),
    tools: [
      { path: '/ende', icon: Switch, label: t('nav.encoding'), desc: t('home.encoding') },
      { path: '/hash', icon: Histogram, label: t('nav.hash'), desc: t('home.hash') },
      { path: '/file-hash', icon: Files, label: t('nav.file_hash'), desc: t('home.file_hash') },
    ],
  },
  {
    key: 'cert',
    label: t('home.group_cert'),
    tools: [
      { path: '/cert_tools', icon: DocumentAdd, label: t('nav.cert_generation'), desc: t('home.cert_generation') },
      { path: '/cert_parse', icon: View, label: t('nav.cert_parse_page'), desc: t('home.cert_parse') },
      { path: '/cert-chain', icon: Link, label: t('nav.cert_chain'), desc: t('home.cert_chain') },
      { path: '/cert-compare', icon: ScaleToOriginal, label: t('nav.cert_compare'), desc: t('home.cert_compare') },
      { path: '/cert-template-check', icon: Checked, label: t('nav.cert_template_check'), desc: t('home.cert_template_check') },
      { path: '/format-convert', icon: Refresh, label: t('nav.format_convert'), desc: t('home.format_convert') },
    ],
  },
  {
    key: 'more',
    label: t('home.group_more'),
    tools: [
      { path: '/jwt', icon: Tickets, label: t('nav.jwt'), desc: t('home.jwt') },
      { path: '/kdf', icon: Key, label: t('nav.kdf'), desc: t('home.kdf') },
      { path: '/totp', icon: Timer, label: t('nav.totp'), desc: t('home.totp') },
      { path: '/uuid', icon: Cpu, label: t('nav.uuid'), desc: t('home.uuid') },
      { path: '/ssh', icon: Connection, label: t('nav.ssh'), desc: t('home.ssh') },
      // { path: '/lowCodeDev', icon: Grid, label: t('nav.lowCodeDev'), desc: t('home.lowCodeDev') }
    ],
  },
])
</script>

<style scoped>
.home-container {
  width: 100%;
  max-width: none;
  margin: 0;
  padding: 24px 32px 36px;
  box-sizing: border-box;
}

.home-hero {
  text-align: center;
  padding: 32px 16px 24px;
}

.home-title {
  font-size: 2em;
  font-weight: 700;
  color: #1d1d1f;
  margin: 0 0 8px;
}

.home-desc {
  color: #6b7280;
  font-size: 15px;
  margin: 0;
}

.home-group {
  margin-bottom: 28px;
}

.group-title {
  font-size: 17px;
  font-weight: 600;
  color: #1d1d1f;
  margin: 0 0 12px;
  padding-left: 10px;
  border-left: 4px solid #007aff;
}

.tool-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(240px, 1fr));
  gap: 14px;
}

.tool-card {
  background: #fff;
  border: 1px solid #e4e7ed;
  border-radius: 12px;
  padding: 18px;
  display: flex;
  align-items: flex-start;
  gap: 12px;
  cursor: pointer;
  transition: all 0.2s ease;
}

.tool-card:hover {
  border-color: #007aff;
  box-shadow: 0 6px 16px rgba(0, 122, 255, 0.12);
  transform: translateY(-2px);
}

.tool-icon {
  font-size: 26px;
  color: #007aff;
  flex-shrink: 0;
  margin-top: 2px;
}

.tool-info {
  min-width: 0;
}

.tool-name {
  font-size: 15px;
  font-weight: 600;
  color: #1d1d1f;
  margin-bottom: 4px;
}

.tool-desc {
  font-size: 13px;
  color: #6b7280;
  line-height: 1.4;
}

@media (max-width: 768px) {
  .home-container {
    padding: 16px 12px 24px;
  }

  .tool-grid {
    grid-template-columns: 1fr;
  }
}
</style>
