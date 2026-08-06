/**
 * 按需加载 public/cert/x509.js（挂到 window.X509）
 * 证书生成 / 签发 / ECC CRL 依赖此库；不再在 index.html 全局引入以减轻首屏。
 */

let loading = null

const scriptUrl = () => {
  const base = import.meta.env.BASE_URL || '/'
  const normalized = base.endsWith('/') ? base : `${base}/`
  return `${normalized}cert/x509.js`
}

/**
 * @returns {Promise<object>} window.X509
 */
export function ensureX509() {
  if (typeof window !== 'undefined' && window.X509) {
    return Promise.resolve(window.X509)
  }
  if (loading) return loading

  loading = new Promise((resolve, reject) => {
    const existing = document.querySelector('script[data-x509-lib]')
    if (existing && window.X509) {
      resolve(window.X509)
      return
    }

    const script = document.createElement('script')
    script.src = scriptUrl()
    script.async = true
    script.dataset.x509Lib = '1'
    script.onload = () => {
      if (window.X509) {
        resolve(window.X509)
      } else {
        loading = null
        reject(new Error('x509.js 已加载，但未找到全局 X509'))
      }
    }
    script.onerror = () => {
      loading = null
      script.remove()
      reject(new Error('加载 x509.js 失败，请确认 /cert/x509.js 可访问'))
    }
    document.head.appendChild(script)
  })

  return loading
}

export default ensureX509
