<template>
  <el-config-provider :locale="elLocale">
    <el-container class="app-layout">
      <!-- 液态玻璃折射底色 -->
      <div class="liquid-bg" aria-hidden="true">
        <span class="tech-grid" />
        <span class="liquid-blob liquid-blob-a" />
        <span class="liquid-blob liquid-blob-b" />
        <span class="liquid-blob liquid-blob-c" />
        <span class="liquid-blob liquid-blob-d" />
        <span class="aurora-beam aurora-beam-a" />
        <span class="aurora-beam aurora-beam-b" />
      </div>

      <!-- 移动端遮罩 -->
      <div v-if="isMobile && drawerOpen" class="layout-mask" @click="drawerOpen = false"></div>

      <el-aside :width="isMobile ? '268px' : sidebarWidth" class="app-aside"
        :class="{ 'aside-collapsed': isCollapse && !isMobile, 'aside-mobile': isMobile, 'aside-open': drawerOpen }">
        <div class="aside-glass-sheen" aria-hidden="true" />
        <div class="aside-logo" @click="goHome">
          <img src="~@/assets/favicon.jpg" alt="logo" />
          <span v-show="!isCollapse || isMobile" class="logo-title">{{ $t('nav.app_name') }}</span>
        </div>

        <el-menu
          :default-active="activeIndex"
          :collapse="isCollapse && !isMobile"
          :collapse-transition="true"
          router
          unique-opened
          class="aside-menu"
          @select="onMenuSelect"
        >
          <el-menu-item index="/">
            <el-icon><HomeFilled /></el-icon>
            <template #title>{{ $t('nav.home') }}</template>
          </el-menu-item>

          <el-sub-menu index="encrypt-group">
            <template #title>
              <el-icon><Lock /></el-icon>
              <span>{{ $t('nav.encryption') }}</span>
            </template>
            <el-menu-item index="/randompwd">{{ $t('nav.random_password') }}</el-menu-item>
            <el-menu-item index="/encrypt-decrypt">{{ $t('nav.symmetric_encryption') }}</el-menu-item>
            <el-menu-item index="/asen">{{ $t('nav.asymmetric_encryption') }}</el-menu-item>
            <el-menu-item index="/sm9">{{ $t('nav.sm9') }}</el-menu-item>
            <el-menu-item index="/file_encrypt">{{ $t('nav.file_encrypt') }}</el-menu-item>
            <el-menu-item index="/message_authCode">{{ $t('nav.message_authCode') }}</el-menu-item>
            <el-menu-item index="/hybrid-encrypt">{{ $t('nav.hybrid_encrypt') }}</el-menu-item>
            <el-menu-item index="/key-exchange">{{ $t('nav.key_exchange') }}</el-menu-item>
            <el-menu-item index="/pqc">{{ $t('nav.pqc') }}</el-menu-item>
          </el-sub-menu>

          <el-sub-menu index="code-group">
            <template #title>
              <el-icon><EditPen /></el-icon>
              <span>{{ $t('nav.code_hash') }}</span>
            </template>
            <el-menu-item index="/ende">{{ $t('nav.encoding') }}</el-menu-item>
            <el-menu-item index="/hash">{{ $t('nav.hash') }}</el-menu-item>
            <el-menu-item index="/file-hash">{{ $t('nav.file_hash') }}</el-menu-item>
          </el-sub-menu>

          <el-sub-menu index="cert-group">
            <template #title>
              <el-icon><Document /></el-icon>
              <span>{{ $t('nav.cert_tools_group') }}</span>
            </template>
            <el-menu-item index="/cert_tools">{{ $t('nav.cert_generation') }}</el-menu-item>
            <el-menu-item index="/pqc-cert">{{ $t('nav.pqc_cert') }}</el-menu-item>
            <el-menu-item index="/key-protect">{{ $t('nav.key_protect') }}</el-menu-item>
            <el-menu-item index="/cert_parse">{{ $t('nav.cert_parse_page') }}</el-menu-item>
            <el-menu-item index="/cert-chain">{{ $t('nav.cert_chain') }}</el-menu-item>
            <el-menu-item index="/cert-compare">{{ $t('nav.cert_compare') }}</el-menu-item>
            <el-menu-item index="/cert-template-check">{{ $t('nav.cert_template_check') }}</el-menu-item>
            <el-menu-item index="/format-convert">{{ $t('nav.format_convert') }}</el-menu-item>
            <el-menu-item index="/asn1-viewer">{{ $t('nav.asn1_viewer') }}</el-menu-item>
          </el-sub-menu>

          <el-sub-menu index="more-group">
            <template #title>
              <el-icon><MoreFilled /></el-icon>
              <span>{{ $t('nav.more_tools') }}</span>
            </template>
            <el-menu-item index="/jwt">{{ $t('nav.jwt') }}</el-menu-item>
            <el-menu-item index="/kdf">{{ $t('nav.kdf') }}</el-menu-item>
            <el-menu-item index="/totp">{{ $t('nav.totp') }}</el-menu-item>
            <el-menu-item index="/uuid">{{ $t('nav.uuid') }}</el-menu-item>
            <el-menu-item index="/ssh">{{ $t('nav.ssh') }}</el-menu-item>
            <!-- <el-menu-item index="/lowCodeDev">{{ $t('nav.lowCodeDev') }}</el-menu-item> -->
          </el-sub-menu>
        </el-menu>
      </el-aside>

      <el-container class="app-body">
        <el-header class="app-header">
          <div class="header-left">
            <el-icon class="collapse-btn" @click="toggleSidebar">
              <Expand v-if="isCollapse && !isMobile" />
              <Fold v-else-if="!isMobile" />
              <Menu v-else />
            </el-icon>
            <Transition name="title-fade" mode="out-in">
              <span class="header-title" :key="currentTitle">{{ currentTitle }}</span>
            </Transition>
          </div>
          <div class="header-right">
            <el-dropdown trigger="click" @command="changeLanguage">
              <span class="lang-trigger">
                <i class="fi" :class="locale === 'zh' ? 'fi-cn' : 'fi-us'"></i>
                <span class="lang-text">{{ locale === 'zh' ? '中文' : 'English' }}</span>
                <el-icon><ArrowDown /></el-icon>
              </span>
              <template #dropdown>
                <el-dropdown-menu>
                  <el-dropdown-item command="zh"><i class="fi fi-cn"></i> 中文</el-dropdown-item>
                  <el-dropdown-item command="en"><i class="fi fi-us"></i> English</el-dropdown-item>
                </el-dropdown-menu>
              </template>
            </el-dropdown>
          </div>
        </el-header>

        <el-main class="app-main">
          <RouterView v-slot="{ Component }">
            <div v-if="routeLoading" class="route-loading" aria-live="polite">
              <el-icon class="is-loading route-loading-icon"><Loading /></el-icon>
              <span>{{ $t('nav.loading') }}</span>
            </div>
            <Transition name="liquid-page" mode="out-in">
              <KeepAlive :max="12">
                <component :is="Component" v-if="Component" :key="route.path" />
              </KeepAlive>
            </Transition>
          </RouterView>
        </el-main>
      </el-container>
    </el-container>
  </el-config-provider>
</template>

<script setup>
import { ref, computed, onMounted, onBeforeUnmount, watch, nextTick } from 'vue'
import { RouterView, useRoute, useRouter } from 'vue-router'
import enLocale from 'element-plus/es/locale/lang/en'
import zhLocale from 'element-plus/es/locale/lang/zh-cn'
import { useI18n } from 'vue-i18n'
import { useMainStore } from '@/store'
import {
  HomeFilled,
  Lock,
  EditPen,
  Document,
  MoreFilled,
  Expand,
  Fold,
  Menu,
  ArrowDown,
  Loading,
} from '@element-plus/icons-vue'

const { locale, t } = useI18n()
const elLocale = ref(enLocale)
const route = useRoute()
const router = useRouter()
const store = useMainStore()

const isMobile = computed(() => store.isMobile)
const isCollapse = ref(false)
const drawerOpen = ref(false)
const activeIndex = ref('/')
const routeLoading = ref(false)
let loadingTimer = 0

const sidebarWidth = computed(() => (isCollapse.value ? '64px' : '230px'))

const currentTitle = computed(() => {
  if (route.meta?.titleKey) return t(route.meta.titleKey)
  return route.meta?.title || t('nav.app_name')
})

const toggleSidebar = () => {
  if (isMobile.value) {
    drawerOpen.value = !drawerOpen.value
  } else {
    isCollapse.value = !isCollapse.value
  }
}

const onMenuSelect = (index) => {
  if (isMobile.value) drawerOpen.value = false
  // 悬停预取失败时，点击后再确保导航
  if (index && index.startsWith('/')) {
    prefetchRoute(index)
  }
}

const goHome = () => {
  router.push('/')
  if (isMobile.value) drawerOpen.value = false
}

/** 预取懒加载路由 chunk，减轻点击后卡顿 */
const prefetchRoute = (path) => {
  const resolved = router.resolve(path)
  const matched = resolved.matched
  for (const record of matched) {
    const comp = record.components?.default
    if (typeof comp === 'function') {
      Promise.resolve(comp()).catch(() => {})
    }
  }
}

const onMenuMouseEnter = (e) => {
  const item = e.target?.closest?.('.el-menu-item')
  const index = item?.getAttribute?.('index')
  if (index && index.startsWith('/')) prefetchRoute(index)
}

// 初始化语言
const initLanguage = () => {
  const saved = localStorage.getItem('locale')
  if (saved === 'zh' || saved === 'en') {
    locale.value = saved
  }
  elLocale.value = locale.value === 'zh' ? zhLocale : enLocale
}

const changeLanguage = (lang) => {
  locale.value = lang
  elLocale.value = lang === 'zh' ? zhLocale : enLocale
  localStorage.setItem('locale', lang)
}

watch(
  () => route.path,
  (path) => {
    activeIndex.value = path
  },
  { immediate: true }
)

router.beforeEach((to, from, next) => {
  if (to.path !== from.path) {
    clearTimeout(loadingTimer)
    // 延迟显示，缓存命中时不闪屏
    loadingTimer = window.setTimeout(() => {
      routeLoading.value = true
    }, 120)
  }
  next()
})

router.afterEach(() => {
  clearTimeout(loadingTimer)
  nextTick(() => {
    routeLoading.value = false
    const main = document.querySelector('.app-main')
    if (main) main.scrollTop = 0
  })
})

router.onError(() => {
  routeLoading.value = false
})

/** 滚动时暂停背景动画，减少合成层压力 */
let scrollIdleTimer = 0
let mainScrollEl = null
const onMainScroll = () => {
  document.documentElement.classList.add('is-scrolling')
  clearTimeout(scrollIdleTimer)
  scrollIdleTimer = window.setTimeout(() => {
    document.documentElement.classList.remove('is-scrolling')
  }, 140)
}

onMounted(() => {
  initLanguage()
  const menuEl = document.querySelector('.aside-menu')
  menuEl?.addEventListener('mouseenter', onMenuMouseEnter, true)
  mainScrollEl = document.querySelector('.app-main')
  mainScrollEl?.addEventListener('scroll', onMainScroll, { passive: true })
})

onBeforeUnmount(() => {
  mainScrollEl?.removeEventListener('scroll', onMainScroll)
  clearTimeout(scrollIdleTimer)
  document.documentElement.classList.remove('is-scrolling')
})
</script>

<style scoped>
.app-layout {
  height: 100%;
  width: 100%;
  overflow: hidden;
  font-family: 'SF Pro Text', -apple-system, BlinkMacSystemFont, 'Segoe UI', 'PingFang SC',
    'Hiragino Sans GB', 'Microsoft YaHei', sans-serif;
  background: var(--app-main-bg);
  position: relative;
}

.liquid-bg {
  position: fixed;
  inset: 0;
  overflow: hidden;
  pointer-events: none;
  z-index: 0;
  contain: paint;
  transform: translateZ(0);
  background:
    radial-gradient(ellipse 80% 50% at 50% -10%, rgba(6, 182, 212, 0.22), transparent 55%),
    radial-gradient(ellipse 60% 40% at 100% 30%, rgba(251, 146, 60, 0.12), transparent 50%),
    radial-gradient(ellipse 50% 45% at 0% 80%, rgba(34, 211, 238, 0.14), transparent 50%),
    linear-gradient(160deg, #070b18 0%, #0b1224 42%, #0f172a 100%);
}

.tech-grid {
  position: absolute;
  inset: 0;
  opacity: 0.18;
  background-image:
    linear-gradient(rgba(125, 211, 252, 0.07) 1px, transparent 1px),
    linear-gradient(90deg, rgba(125, 211, 252, 0.07) 1px, transparent 1px);
  background-size: 56px 56px;
  mask-image: radial-gradient(ellipse 70% 60% at 50% 40%, #000 20%, transparent 75%);
  -webkit-mask-image: radial-gradient(ellipse 70% 60% at 50% 40%, #000 20%, transparent 75%);
}

/* 用径向渐变代替 filter:blur，避免滚动时持续重绘模糊层 */
.liquid-blob {
  position: absolute;
  border-radius: 50%;
  opacity: 0.85;
  animation: liquid-float 22s ease-in-out infinite;
  transform: translateZ(0);
  backface-visibility: hidden;
}

.liquid-blob-a {
  width: 46vw;
  height: 46vw;
  max-width: 560px;
  max-height: 560px;
  left: -10%;
  top: -14%;
  background: radial-gradient(circle, rgba(34, 211, 238, 0.55) 0%, rgba(6, 182, 212, 0.18) 35%, transparent 68%);
}

.liquid-blob-b {
  width: 38vw;
  height: 38vw;
  max-width: 480px;
  max-height: 480px;
  right: -8%;
  top: 12%;
  background: radial-gradient(circle, rgba(56, 189, 248, 0.45) 0%, rgba(14, 165, 233, 0.14) 38%, transparent 68%);
  animation-delay: -5s;
  animation-duration: 28s;
}

.liquid-blob-c {
  width: 50vw;
  height: 50vw;
  max-width: 620px;
  max-height: 620px;
  left: 24%;
  bottom: -28%;
  background: radial-gradient(circle, rgba(45, 212, 191, 0.4) 0%, rgba(20, 184, 166, 0.12) 40%, transparent 68%);
  animation-delay: -10s;
  animation-duration: 32s;
}

.liquid-blob-d {
  width: 28vw;
  height: 28vw;
  max-width: 360px;
  max-height: 360px;
  right: 18%;
  bottom: 8%;
  background: radial-gradient(circle, rgba(251, 146, 60, 0.35) 0%, rgba(244, 114, 182, 0.12) 40%, transparent 68%);
  animation-delay: -3s;
  animation-duration: 24s;
  opacity: 0.7;
}

.aurora-beam {
  position: absolute;
  width: 55vw;
  height: 18vw;
  max-width: 720px;
  max-height: 220px;
  border-radius: 50%;
  opacity: 0.28;
  animation: aurora-sweep 18s ease-in-out infinite;
  transform: translateZ(0);
  backface-visibility: hidden;
}

.aurora-beam-a {
  left: -5%;
  top: 35%;
  background: radial-gradient(ellipse at center, rgba(34, 211, 238, 0.45), transparent 70%);
  transform: rotate(-12deg);
}

.aurora-beam-b {
  right: -10%;
  top: 55%;
  background: radial-gradient(ellipse at center, rgba(251, 146, 60, 0.32), transparent 70%);
  transform: rotate(8deg);
  animation-delay: -6s;
  animation-duration: 22s;
  animation-name: aurora-sweep-b;
}

@keyframes aurora-sweep {
  0%, 100% { transform: translate3d(0, 0, 0) rotate(-12deg); opacity: 0.22; }
  50% { transform: translate3d(4%, -3%, 0) rotate(-10deg); opacity: 0.34; }
}

@keyframes aurora-sweep-b {
  0%, 100% { transform: translate3d(0, 0, 0) rotate(8deg); opacity: 0.2; }
  50% { transform: translate3d(-3%, 2%, 0) rotate(10deg); opacity: 0.32; }
}

@keyframes liquid-float {
  0%, 100% { transform: translate3d(0, 0, 0); }
  50% { transform: translate3d(2.5%, 3%, 0); }
}

.app-aside {
  position: relative;
  z-index: 2;
  background:
    linear-gradient(165deg, rgba(255, 255, 255, 0.1) 0%, rgba(15, 23, 42, 0.88) 40%, rgba(8, 14, 32, 0.94) 100%);
  border-right: 1px solid rgba(125, 211, 252, 0.16);
  box-shadow:
    inset 1px 0 0 rgba(255, 255, 255, 0.1),
    inset 0 1px 0 rgba(255, 255, 255, 0.08),
    12px 0 32px rgba(2, 8, 23, 0.35);
  transition: width 0.28s cubic-bezier(0.22, 1, 0.36, 1);
  overflow-x: hidden;
  display: flex;
  flex-direction: column;
  height: 100%;
  isolation: isolate;
}

.aside-glass-sheen {
  position: absolute;
  inset: 0;
  pointer-events: none;
  background: linear-gradient(
    115deg,
    transparent 0%,
    rgba(255, 255, 255, 0.06) 36%,
    rgba(255, 255, 255, 0.14) 48%,
    rgba(255, 255, 255, 0.04) 60%,
    transparent 72%
  );
  opacity: 0.4;
  z-index: 0;
}

.aside-logo {
  position: relative;
  z-index: 1;
  height: 64px;
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 10px;
  cursor: pointer;
  border-bottom: 1px solid rgba(255, 255, 255, 0.12);
  flex-shrink: 0;
  padding: 0 12px;
  transition: background 0.25s ease;
}

.aside-logo:hover { background: rgba(255, 255, 255, 0.08); }

.aside-logo img {
  width: 36px;
  height: 36px;
  border-radius: 10px;
  box-shadow: 0 0 0 1px rgba(125, 211, 252, 0.45), 0 8px 20px rgba(6, 182, 212, 0.4);
}

.logo-title {
  font-size: 15px;
  font-weight: 650;
  letter-spacing: 0.02em;
  color: rgba(248, 250, 252, 0.96);
  white-space: nowrap;
  text-shadow: 0 1px 8px rgba(15, 23, 42, 0.35);
}

.aside-menu {
  position: relative;
  z-index: 1;
  flex: 1;
  border-right: none !important;
  overflow-y: auto;
  overflow-x: hidden;
  background: transparent !important;
  padding: 10px 8px 16px;
  --el-menu-bg-color: transparent;
  --el-menu-hover-bg-color: transparent;
  --el-menu-text-color: rgba(226, 232, 240, 0.88);
  --el-menu-active-color: #fff;
  --el-menu-item-height: 42px;
}

.aside-menu :deep(.el-menu) {
  background: transparent;
  border: none;
}

.aside-menu :deep(.el-menu-item),
.aside-menu :deep(.el-sub-menu__title) {
  border-radius: 14px;
  margin: 3px 0;
  color: rgba(226, 232, 240, 0.9);
  border: 1px solid transparent;
  transition:
    background 0.2s ease,
    color 0.2s ease,
    box-shadow 0.2s ease,
    border-color 0.2s ease;
}

.aside-menu :deep(.el-menu-item:hover),
.aside-menu :deep(.el-sub-menu__title:hover) {
  background: linear-gradient(135deg, rgba(255, 255, 255, 0.14), rgba(255, 255, 255, 0.04)) !important;
  color: #fff !important;
  border-color: rgba(125, 211, 252, 0.22);
  box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.2);
}

.aside-menu :deep(.el-menu-item:active) { transform: none; }

.aside-menu :deep(.el-menu-item.is-active) {
  background:
    linear-gradient(145deg, rgba(34, 211, 238, 0.32) 0%, rgba(56, 189, 248, 0.16) 45%, rgba(15, 23, 42, 0.35) 100%) !important;
  color: #fff !important;
  font-weight: 600;
  border-color: rgba(125, 211, 252, 0.45) !important;
  box-shadow:
    inset 0 1px 0 rgba(255, 255, 255, 0.35),
    0 8px 20px rgba(6, 182, 212, 0.22);
}

.aside-menu :deep(.el-sub-menu .el-menu) {
  background: rgba(255, 255, 255, 0.06) !important;
  border: 1px solid rgba(255, 255, 255, 0.1);
  border-radius: 14px;
  padding: 4px;
  margin: 2px 0 6px;
  box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.1);
}

.aside-menu :deep(.el-sub-menu .el-menu-item) {
  min-width: 0;
  padding-left: 44px !important;
  font-size: 13px;
}

.aside-menu :deep(.el-icon) {
  color: inherit;
  transition: transform 0.25s cubic-bezier(0.22, 1, 0.36, 1);
}

.aside-menu :deep(.el-menu-item:hover .el-icon),
.aside-menu :deep(.el-sub-menu__title:hover .el-icon) {
  transform: scale(1.1);
}

.aside-menu :deep(.el-sub-menu__icon-arrow) {
  color: rgba(226, 232, 240, 0.65);
  transition: transform 0.3s cubic-bezier(0.22, 1, 0.36, 1);
}

.aside-menu :deep(.el-menu--inline) {
  transition: max-height 0.36s cubic-bezier(0.22, 1, 0.36, 1), opacity 0.28s ease;
}

.app-body {
  position: relative;
  z-index: 1;
  display: flex;
  flex-direction: column;
  min-width: 0;
  min-height: 0;
  flex: 1;
  height: 100%;
  overflow: hidden;
  background: transparent;
}

.app-header {
  height: 60px;
  flex-shrink: 0;
  background: rgba(8, 14, 32, 0.82);
  border-bottom: 1px solid rgba(125, 211, 252, 0.16);
  box-shadow:
    inset 0 1px 0 rgba(255, 255, 255, 0.08),
    0 8px 20px rgba(2, 8, 23, 0.25);
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 0 22px;
  z-index: 1;
}

.header-left {
  display: flex;
  align-items: center;
  gap: 12px;
}

.collapse-btn {
  font-size: 20px;
  cursor: pointer;
  color: #94a3b8;
  padding: 6px;
  border-radius: 10px;
  transition: color 0.2s, background 0.25s, box-shadow 0.25s;
}

.collapse-btn:hover {
  color: var(--app-accent);
  background: rgba(34, 211, 238, 0.12);
  box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.15), 0 0 16px rgba(34, 211, 238, 0.2);
}

.header-title {
  font-size: 16px;
  font-weight: 650;
  color: #f1f5f9;
  letter-spacing: 0.01em;
  display: inline-block;
  text-shadow: 0 0 24px rgba(34, 211, 238, 0.25);
}

.title-fade-enter-active,
.title-fade-leave-active {
  transition: opacity 0.22s ease, transform 0.22s ease, filter 0.22s ease;
}

.title-fade-enter-from {
  opacity: 0;
  transform: translateY(4px);
}

.title-fade-leave-to {
  opacity: 0;
  transform: translateY(-3px);
}

.header-right { display: flex; align-items: center; }

.lang-trigger {
  display: flex;
  align-items: center;
  gap: 6px;
  cursor: pointer;
  color: #94a3b8;
  font-size: 14px;
  outline: none;
  padding: 6px 12px;
  border-radius: 999px;
  border: 1px solid rgba(125, 211, 252, 0.22);
  background: rgba(15, 23, 42, 0.65);
  transition: border-color 0.2s, color 0.2s, background 0.2s, box-shadow 0.2s;
}

.lang-trigger:hover {
  color: var(--app-accent);
  border-color: rgba(34, 211, 238, 0.55);
  background: rgba(34, 211, 238, 0.12);
  box-shadow: 0 0 16px rgba(34, 211, 238, 0.2);
}

.app-main {
  background: transparent;
  padding: 0;
  flex: 1;
  min-height: 0;
  overflow-y: auto;
  overflow-x: hidden;
  position: relative;
  /* 独立滚动层，减少与固定背景的同步重绘 */
  -webkit-overflow-scrolling: touch;
  overscroll-behavior: contain;
}

.app-main::before {
  content: '';
  position: absolute;
  inset: 12px 12px 12px 0;
  border-radius: 22px 0 0 22px;
  pointer-events: none;
  z-index: 0;
  background: linear-gradient(
    160deg,
    rgba(255, 255, 255, 0.06) 0%,
    rgba(34, 211, 238, 0.03) 45%,
    rgba(255, 255, 255, 0.04) 100%
  );
  border: 1px solid rgba(125, 211, 252, 0.12);
  border-right: none;
}

.app-main > * {
  position: relative;
  z-index: 1;
}

.liquid-page-enter-active {
  transition: opacity 0.28s ease, transform 0.28s ease;
}

.liquid-page-leave-active {
  transition: opacity 0.18s ease, transform 0.18s ease;
}

.liquid-page-enter-from {
  opacity: 0;
  transform: translateY(8px);
}

.liquid-page-leave-to {
  opacity: 0;
  transform: translateY(-4px);
}

.route-loading {
  position: absolute;
  inset: 0;
  z-index: 20;
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 8px;
  background: rgba(8, 14, 32, 0.55);
  color: #94a3b8;
  font-size: 14px;
  pointer-events: none;
  animation: route-loading-in 0.2s ease;
}

@keyframes route-loading-in {
  from { opacity: 0; }
  to { opacity: 1; }
}

.route-loading-icon {
  font-size: 22px;
  color: var(--app-accent);
}

.layout-mask {
  position: fixed;
  inset: 0;
  background: rgba(8, 14, 32, 0.55);
  z-index: 999;
  animation: mask-in 0.2s ease;
}

@keyframes mask-in {
  from { opacity: 0; }
  to { opacity: 1; }
}

@media (max-width: 768px) {
  .app-aside {
    position: fixed;
    left: 0;
    top: 0;
    bottom: 0;
    z-index: 1000;
    transform: translateX(-100%);
    transition: transform 0.32s cubic-bezier(0.22, 1, 0.36, 1);
    box-shadow: 12px 0 48px rgba(15, 23, 42, 0.28);
  }
  .app-aside.aside-open { transform: translateX(0); }

  .app-main::before {
    inset: 8px;
    border-radius: 18px;
    border-right: 1px solid rgba(125, 211, 252, 0.12);
  }
}

/* 滚动中暂停背景动画 */
:global(html.is-scrolling) .liquid-blob,
:global(html.is-scrolling) .aurora-beam {
  animation-play-state: paused !important;
}

@media (prefers-reduced-motion: reduce) {
  .liquid-blob,
  .aurora-beam {
    animation: none !important;
  }

  .liquid-page-enter-active,
  .liquid-page-leave-active,
  .title-fade-enter-active,
  .title-fade-leave-active,
  .aside-menu :deep(.el-menu-item),
  .aside-menu :deep(.el-sub-menu__title),
  .app-aside {
    transition: none !important;
    animation: none !important;
  }

  .liquid-page-enter-from,
  .liquid-page-leave-to,
  .title-fade-enter-from,
  .title-fade-leave-to {
    opacity: 1;
    transform: none;
  }
}
</style>
