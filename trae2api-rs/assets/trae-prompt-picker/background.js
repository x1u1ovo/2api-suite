// 真实 Firefox：把 TRAE 发出的 Google 授权请求强制加上 prompt=select_account，
// 即使已有登录态也弹账号选择框（可换号），且真实浏览器不会被 Google 风控拒绝。
function forcePicker(details) {
  try {
    const url = new URL(details.url);
    if (url.hostname === 'accounts.google.com' && url.pathname === '/o/oauth2/auth') {
      // 只在 TRAE 发起的授权（redirect 回 trae.ai）上注入，避免影响其他站点
      const redirect = url.searchParams.get('redirect_uri') || '';
      if (redirect.includes('trae.ai') || redirect.includes('trae.cn')) {
        url.searchParams.set('prompt', 'select_account');
        url.searchParams.delete('authuser');
        return { redirectUrl: url.toString() };
      }
    }
  } catch (e) {}
}
browser.webRequest.onBeforeRequest.addListener(
  forcePicker,
  { urls: ['*://accounts.google.com/o/oauth2/auth*'] },
  ['blocking']
);
