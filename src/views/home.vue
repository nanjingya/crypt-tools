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
  Document,
  View,
  Link,
  ScaleToOriginal,
  Checked,
  Refresh,
  Tickets,
  Timer,
  Cpu,
  Connection,
  Compass,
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
      { path: '/sm9', icon: Key, label: t('nav.sm9'), desc: t('home.sm9') },
      { path: '/file_encrypt', icon: Folder, label: t('nav.file_encrypt'), desc: t('home.file_encrypt') },
      { path: '/message_authCode', icon: Aim, label: t('nav.message_authCode'), desc: t('home.message_authCode') },
      { path: '/hybrid-encrypt', icon: Box, label: t('nav.hybrid_encrypt'), desc: t('home.hybrid_encrypt') },
      { path: '/key-exchange', icon: Share, label: t('nav.key_exchange'), desc: t('home.key_exchange') },
      { path: '/pqc', icon: Compass, label: t('nav.pqc'), desc: t('home.pqc') },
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
      { path: '/pqc-cert', icon: Compass, label: t('nav.pqc_cert'), desc: t('home.pqc_cert') },
      { path: '/key-protect', icon: Lock, label: t('nav.key_protect'), desc: t('home.key_protect') },
      { path: '/cert_parse', icon: View, label: t('nav.cert_parse_page'), desc: t('home.cert_parse') },
      { path: '/cert-chain', icon: Link, label: t('nav.cert_chain'), desc: t('home.cert_chain') },
      { path: '/cert-compare', icon: ScaleToOriginal, label: t('nav.cert_compare'), desc: t('home.cert_compare') },
      { path: '/cert-template-check', icon: Checked, label: t('nav.cert_template_check'), desc: t('home.cert_template_check') },
      { path: '/format-convert', icon: Refresh, label: t('nav.format_convert'), desc: t('home.format_convert') },
      { path: '/asn1-viewer', icon: Document, label: t('nav.asn1_viewer'), desc: t('home.asn1_viewer') },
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
  padding: 28px 32px 40px;
  box-sizing: border-box;
}

.home-hero {
  text-align: left;
  padding: 28px 28px 24px;
  margin-bottom: 8px;
  border-radius: 20px;
  background:
    linear-gradient(135deg, rgba(255, 255, 255, 0.94), rgba(248, 250, 252, 0.9));
  border: 1px solid rgba(125, 211, 252, 0.28);
  box-shadow:
    inset 0 1px 0 rgba(255, 255, 255, 0.85),
    0 12px 36px rgba(2, 8, 23, 0.22);
  contain: layout paint;
}

.home-title {
  font-size: clamp(1.75rem, 2.4vw, 2.15rem);
  font-weight: 750;
  color: #0f172a;
  margin: 0 0 10px;
  letter-spacing: -0.02em;
}

.home-desc {
  color: #64748b;
  font-size: 15px;
  margin: 0;
  max-width: 52ch;
  line-height: 1.55;
}

.home-group {
  margin-bottom: 28px;
}

.group-title {
  font-size: 15px;
  font-weight: 650;
  color: #1e293b;
  margin: 0 0 12px;
  padding: 8px 14px;
  letter-spacing: 0.02em;
  display: inline-flex;
  align-items: center;
  gap: 10px;
  border-radius: 999px;
  border: 1px solid rgba(125, 211, 252, 0.28);
  background: rgba(255, 255, 255, 0.92);
  box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.85), 0 4px 12px rgba(2, 8, 23, 0.12);
}

.group-title::before {
  content: '';
  width: 8px;
  height: 8px;
  border-radius: 50%;
  background: linear-gradient(135deg, #67e8f9, #06b6d4);
  box-shadow: 0 0 10px rgba(34, 211, 238, 0.65);
}

.tool-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(240px, 1fr));
  gap: 14px;
}

.tool-card {
  background: rgba(255, 255, 255, 0.92);
  border: 1px solid rgba(125, 211, 252, 0.28);
  border-radius: 16px;
  padding: 18px;
  display: flex;
  align-items: flex-start;
  gap: 12px;
  cursor: pointer;
  transition: box-shadow 0.2s ease, border-color 0.2s ease, background 0.2s ease;
  box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.85), 0 8px 20px rgba(2, 8, 23, 0.16);
  contain: layout paint;
}

.tool-card:hover {
  border-color: rgba(34, 211, 238, 0.5);
  background: rgba(255, 255, 255, 0.98);
  box-shadow:
    inset 0 1px 0 rgba(255, 255, 255, 0.95),
    0 10px 24px rgba(6, 182, 212, 0.16);
}

.tool-icon {
  font-size: 22px;
  color: var(--app-accent, #06b6d4);
  flex-shrink: 0;
  margin-top: 2px;
  width: 42px;
  height: 42px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border-radius: 14px;
  background: linear-gradient(145deg, rgba(255, 255, 255, 0.95), rgba(165, 243, 252, 0.4));
  border: 1px solid rgba(125, 211, 252, 0.35);
  box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.9), 0 2px 8px rgba(6, 182, 212, 0.12);
}

.tool-info {
  min-width: 0;
}

.tool-name {
  font-size: 15px;
  font-weight: 650;
  color: #0f172a;
  margin-bottom: 4px;
}

.tool-desc {
  font-size: 13px;
  color: #64748b;
  line-height: 1.45;
}

@media (max-width: 768px) {
  .home-container {
    padding: 16px 12px 24px;
  }

  .home-hero {
    padding: 20px 16px;
    text-align: center;
  }

  .home-desc {
    max-width: none;
  }

  .tool-grid {
    grid-template-columns: 1fr;
  }
}
</style>
