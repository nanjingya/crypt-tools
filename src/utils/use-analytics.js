/**
 * 访问统计（默认关闭）。仅在配置了 VITE_GOOGLE_ANALYTICS_ID 时真正加载 analytics。
 */
const analyticsID = import.meta.env.VITE_GOOGLE_ANALYTICS_ID || ''

let analyticsPromise = null

function loadAnalytics() {
  if (!analyticsID) return Promise.resolve(null)
  if (!analyticsPromise) {
    analyticsPromise = Promise.all([
      import('analytics'),
      import('@analytics/google-analytics'),
    ]).then(([analyticsMod, gaMod]) => {
      const Analytics = analyticsMod.default
      const googleAnalytics = gaMod.default
      return Analytics({
        app: 'crypt-tools',
        plugins: [
          googleAnalytics({
            measurementIds: [analyticsID],
          }),
        ],
      })
    })
  }
  return analyticsPromise
}

function trackEvent(category, action, label) {
  if (!analyticsID) return
  loadAnalytics().then((analytics) => {
    analytics?.track(action, { category, label })
  })
}

const analytics = {
  page() {
    if (!analyticsID) return
    loadAnalytics().then((a) => a?.page())
  },
  track(...args) {
    if (!analyticsID) return
    loadAnalytics().then((a) => a?.track(...args))
  },
}

export { analytics, trackEvent }
