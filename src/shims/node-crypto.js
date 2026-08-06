/** 浏览器端占位：@lryncloud/crypto 仅在无 getRandomValues 时走此路径 */
export function randomBytes() {
  throw new Error('node:crypto 在浏览器中不可用')
}
export default { randomBytes }
