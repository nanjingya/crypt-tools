<template>
  <el-config-provider :locale="elLocale">
    <el-container class="layout-container">
      <el-header>
        <!-- <nav>
        <RouterLink to="/">SymmetricEncryption</RouterLink>
        <RouterLink to="/asen">AsymmetricEncryption</RouterLink>
        <RouterLink to="/ende">EncodingDecoding</RouterLink>
      </nav> -->
        <el-menu :default-active="activeIndex" :default-openeds="['1']" router mode="horizontal" :ellipsis="false"
          @select="handleSelect">
          <el-menu-item index="about">
            <img style="width: 50px;height: 50px;" src="~@/assets/favicon.jpg" alt="Vite APP" />
          </el-menu-item>

          <el-sub-menu index="0">
            <template #title><svg preserveAspectRatio="xMidYMid meet" viewBox="0 0 24 24" width="1.2em" height="1.2em"
                data-v-f414ea64="">
                <path fill="currentColor"
                  d="m18.5 10l4.4 11h-2.155l-1.201-3h-4.09l-1.199 3h-2.154L16.5 10h2zM10 2v2h6v2h-1.968a18.222 18.222 0 0 1-3.62 6.301a14.864 14.864 0 0 0 2.336 1.707l-.751 1.878A17.015 17.015 0 0 1 9 13.725a16.676 16.676 0 0 1-6.201 3.548l-.536-1.929a14.7 14.7 0 0 0 5.327-3.042A18.078 18.078 0 0 1 4.767 8h2.24A16.032 16.032 0 0 0 9 10.877a16.165 16.165 0 0 0 2.91-4.876L2 6V4h6V2h2zm7.5 10.885L16.253 16h2.492L17.5 12.885z">
                </path>
              </svg></template>
            <el-menu-item @click="changeLanguage('zh')"><i class="fi fi-cn"></i> &nbsp; 中文</el-menu-item>
            <el-menu-item @click="changeLanguage('en')"><i class="fi fi-us"></i> &nbsp; English</el-menu-item>
          </el-sub-menu>

          <!-- 加解密 -->
          <el-sub-menu index="encrypt-group">
            <template #title>{{ $t('nav.encryption') }}</template>
            <el-menu-item index="/randompwd">{{ $t('nav.random_password') }}</el-menu-item>
            <el-menu-item index="/">{{ $t('nav.symmetric_encryption') }}</el-menu-item>
            <el-menu-item index="/asen">{{ $t('nav.asymmetric_encryption') }}</el-menu-item>
            <el-menu-item index="/file_encrypt">{{ $t('nav.file_encrypt') }}</el-menu-item>
            <el-menu-item index="/message_authCode">{{ $t('nav.message_authCode') }}</el-menu-item>
          </el-sub-menu>

          <!-- 编码 & 哈希 -->
          <el-menu-item index="/ende">{{ $t('nav.encoding') }}</el-menu-item>
          <el-menu-item index="/hash">{{ $t('nav.hash') }}</el-menu-item>

          <!-- 证书工具 -->
          <el-sub-menu index="cert-group">
            <template #title>{{ $t('nav.cert_tools_group') }}</template>
            <el-menu-item index="/cert_tools">{{ $t('nav.cert_generation') }}</el-menu-item>
            <el-menu-item index="/cert_parse">{{ $t('nav.cert_parse_page') }}</el-menu-item>
            <el-menu-item index="/cert-chain">{{ $t('nav.cert_chain') }}</el-menu-item>
            <el-menu-item index="/cert-compare">{{ $t('nav.cert_compare') }}</el-menu-item>
            <el-menu-item index="/cert-template-check">{{ $t('nav.cert_template_check') }}</el-menu-item>
            <el-menu-item index="/format-convert">{{ $t('nav.format_convert') }}</el-menu-item>
          </el-sub-menu>

          <!-- 更多工具 -->
          <el-sub-menu index="more-group">
            <template #title>{{ $t('nav.more_tools') }}</template>
            <el-menu-item index="/jwt">{{ $t('nav.jwt') }}</el-menu-item>
            <el-menu-item index="/kdf">{{ $t('nav.kdf') }}</el-menu-item>
            <el-menu-item index="/file-hash">{{ $t('nav.file_hash') }}</el-menu-item>
            <el-menu-item index="/totp">{{ $t('nav.totp') }}</el-menu-item>
            <el-menu-item index="/hybrid-encrypt">{{ $t('nav.hybrid_encrypt') }}</el-menu-item>
            <el-menu-item index="/uuid">{{ $t('nav.uuid') }}</el-menu-item>
          </el-sub-menu>

          <el-menu-item index="/lowCodeDev">{{ $t('nav.lowCodeDev') }}</el-menu-item>

        </el-menu>

      </el-header>
      <el-main>
        <RouterView />
      </el-main>
      <!-- <el-footer height="30px">@copyright</el-footer> -->

      <!-- <el-table mb-1 :data="[]" />
      <el-pagination :total="100" /> -->


    </el-container>
  </el-config-provider>
</template>
<script setup>
import { RouterView } from 'vue-router'
import { ref, watch, computed } from 'vue'
import { useRoute } from 'vue-router';
import enLocale from 'element-plus/es/locale/lang/en';
import zhLocale from 'element-plus/es/locale/lang/zh-cn';
import { useI18n } from 'vue-i18n';
import { useMainStore } from '@/store';
const { locale } = useI18n();
const elLocale = ref(enLocale)
const activeIndex = ref('/')
const handleSelect = (key, keyPath) => {

}

const store = useMainStore();
const isMobile = computed(() => store.isMobile);

const openGitHub = () => {
  window.open('https://www.bjca.cn/', '_blank', 'noopener,noreferrer');
};

const route = useRoute();
// Watch for changes in the route
watch(route, (newRoute) => {
  activeIndex.value = newRoute.path; // Update activeIndex based on the current path
});

const changeLanguage = (lang) => {
  locale.value = lang;
  elLocale.value = lang === 'zh' ? zhLocale : enLocale
  // Store the selected language in localStorage
  localStorage.setItem('locale', lang);

};

</script>


<style scoped>
.layout-container {
  font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif;
}

.el-menu--horizontal>.el-menu-item:nth-child(1) {
  margin-right: auto;
}

.el-main {
  padding: 0;
}
</style>