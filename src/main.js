
// main.ts
import { createApp } from 'vue'
import { createPinia } from 'pinia'
import { useMainStore } from './store'
import './assets/main.css'
import App from './App.vue'
import i18n from './i18n'
import { detectOS } from './utils/system-detect'
import router from './router'

router.beforeEach((to, from, next) => {
    const defaultTitle = 'Nan Jing Ya'
    let title = ''
    if (to.meta.titleKey) {
        title = i18n.global.t(to.meta.titleKey)
    } else if (to.meta.title) {
        title = to.meta.title
    }
    document.title = (title ? title + ' | ' : '') + defaultTitle
    next()
})

const app = createApp(App)
const pinia = createPinia()

app.use(pinia)
const store = useMainStore(pinia)

// 仅在配置了测量 ID 时加载分析（默认关闭）
if (import.meta.env.VITE_GOOGLE_ANALYTICS_ID) {
  import('./utils/use-analytics.js').then(({ analytics }) => {
    analytics.page()
    app.config.globalProperties.$analytics = analytics
  })
}

app.config.globalProperties.$trackEvent = function (category, action, label) {
  if (!import.meta.env.VITE_GOOGLE_ANALYTICS_ID) return
  import('./utils/use-analytics.js').then(({ trackEvent }) => {
    trackEvent(category, action, label)
  })
}

app.use(i18n)
app.use(router)

store.lang = i18n.global.locale
const os = detectOS()

function handleResize() {
  store.setIsMobile(window.innerWidth < 768 || os.isAndroid || os.isIOS)
}
handleResize()
window.addEventListener('resize', handleResize)

app.mount('#app')
