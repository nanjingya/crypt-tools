<template>
  <el-config-provider :locale="elLocale">
    <el-container class="app-layout">
      <!-- 移动端遮罩 -->
      <div v-if="isMobile && drawerOpen" class="layout-mask" @click="drawerOpen = false"></div>

      <el-aside :width="isMobile ? '260px' : sidebarWidth" class="app-aside"
        :class="{ 'aside-collapsed': isCollapse && !isMobile, 'aside-mobile': isMobile, 'aside-open': drawerOpen }">
        <div class="aside-logo" @click="goHome">
          <img src="~@/assets/favicon.jpg" alt="logo" />
          <span v-show="!isCollapse || isMobile" class="logo-title">{{ $t('nav.app_name') }}</span>
        </div>

        <el-menu :default-active="activeIndex" :collapse="isCollapse && !isMobile" :collapse-transition="false"
          router unique-opened class="aside-menu" @select="onMenuSelect">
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
            <el-menu-item index="/file_encrypt">{{ $t('nav.file_encrypt') }}</el-menu-item>
            <el-menu-item index="/message_authCode">{{ $t('nav.message_authCode') }}</el-menu-item>
            <el-menu-item index="/hybrid-encrypt">{{ $t('nav.hybrid_encrypt') }}</el-menu-item>
            <el-menu-item index="/key-exchange">{{ $t('nav.key_exchange') }}</el-menu-item>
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
            <el-menu-item index="/cert_parse">{{ $t('nav.cert_parse_page') }}</el-menu-item>
            <el-menu-item index="/cert-chain">{{ $t('nav.cert_chain') }}</el-menu-item>
            <el-menu-item index="/cert-compare">{{ $t('nav.cert_compare') }}</el-menu-item>
            <el-menu-item index="/cert-template-check">{{ $t('nav.cert_template_check') }}</el-menu-item>
            <el-menu-item index="/format-convert">{{ $t('nav.format_convert') }}</el-menu-item>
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
            <span class="header-title">{{ currentTitle }}</span>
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
          <RouterView />
        </el-main>
      </el-container>
    </el-container>
  </el-config-provider>
</template>

<script setup>
import { ref, computed, onMounted, watch } from 'vue'
import { RouterView, useRoute, useRouter } from 'vue-router'
import enLocale from 'element-plus/es/locale/lang/en'
import zhLocale from 'element-plus/es/locale/lang/zh-cn'
import { useI18n } from 'vue-i18n'
import { useMainStore } from '@/store'

const { locale, t } = useI18n()
const elLocale = ref(enLocale)
const route = useRoute()
const router = useRouter()
const store = useMainStore()

const isMobile = computed(() => store.isMobile)
const isCollapse = ref(false)
const drawerOpen = ref(false)
const activeIndex = ref('/')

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

const onMenuSelect = () => {
  if (isMobile.value) drawerOpen.value = false
}

const goHome = () => {
  router.push('/')
  if (isMobile.value) drawerOpen.value = false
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

onMounted(initLanguage)
</script>

<style scoped>
.app-layout {
  height: 100%;
  width: 100%;
  overflow: hidden;
  font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif;
}

.app-aside {
  background-color: #fff;
  border-right: 1px solid #e4e7ed;
  transition: width 0.2s;
  overflow-x: hidden;
  display: flex;
  flex-direction: column;
  height: 100%;
}

.aside-logo {
  height: 60px;
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 10px;
  cursor: pointer;
  border-bottom: 1px solid #f0f0f0;
  flex-shrink: 0;
}

.aside-logo img {
  width: 36px;
  height: 36px;
  border-radius: 8px;
}

.logo-title {
  font-size: 16px;
  font-weight: 600;
  color: #1d1d1f;
  white-space: nowrap;
}

.aside-menu {
  flex: 1;
  border-right: none;
  overflow-y: auto;
  overflow-x: hidden;
}

.app-body {
  display: flex;
  flex-direction: column;
  min-width: 0;
  min-height: 0;
  flex: 1;
  height: 100%;
  overflow: hidden;
}

.app-header {
  height: 60px;
  flex-shrink: 0;
  background-color: #fff;
  border-bottom: 1px solid #e4e7ed;
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 0 20px;
}

.header-left {
  display: flex;
  align-items: center;
  gap: 12px;
}

.collapse-btn {
  font-size: 20px;
  cursor: pointer;
  color: #606266;
}

.collapse-btn:hover {
  color: #007aff;
}

.header-title {
  font-size: 16px;
  font-weight: 600;
  color: #1d1d1f;
}

.header-right {
  display: flex;
  align-items: center;
}

.lang-trigger {
  display: flex;
  align-items: center;
  gap: 6px;
  cursor: pointer;
  color: #606266;
  font-size: 14px;
  outline: none;
}

.app-main {
  background-color: #f5f7fa;
  padding: 0;
  flex: 1;
  min-height: 0;
  overflow-y: auto;
  overflow-x: hidden;
}

.layout-mask {
  position: fixed;
  inset: 0;
  background: rgba(0, 0, 0, 0.4);
  z-index: 999;
}

@media (max-width: 768px) {
  .app-aside {
    position: fixed;
    left: 0;
    top: 0;
    bottom: 0;
    z-index: 1000;
    transform: translateX(-100%);
    transition: transform 0.25s;
    box-shadow: 2px 0 8px rgba(0, 0, 0, 0.1);
  }

  .app-aside.aside-open {
    transform: translateX(0);
  }
}
</style>