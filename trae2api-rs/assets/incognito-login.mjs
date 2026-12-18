#!/usr/bin/env node
/**
 * incognito-login.mjs —— OAuth 登录助手（复用本地 Firefox 登录 cookie + 强制账号选择框）
 *
 * 由 trae2api-rs 面板在「添加账号」时拉起：
 *   1. 新建临时 Chromium context，并从本地 Firefox cookies.sqlite 注入
 *      Google / GitHub / TRAE 已登录 cookie —— 复用本地登录态，不用重新输密码。
 *   2. 打开网关下发的授权 URL。
 *   3. 关键：拦截 accounts.google.com/o/oauth2/auth 请求，注入
 *      prompt=select_account，即使已有 Google 会话也强制弹出账号选择框，
 *      可以换成另一个 Google 账号登录。
 *   4. 用户在窗口里选账号并点「登录并打开 TRAE」，浏览器 302 到本地回调
 *      127.0.0.1:33727/authorize，由网关完成 token 交换与入库。
 *   5. 关闭浏览器、删除临时 profile（本地 Firefox 的原始 cookie 不受影响）。
 *
 * 参数:
 *   --no-local-cookies   不读取本地 Firefox cookie（退回空 profile）
 *   --no-picker          不强制账号选择框
 *
 * 用法:
 *   node incognito-login.mjs --session-id <SID> --url <AUTH_URL> \
 *        [--callback-port 33727] [--gateway http://127.0.0.1:8792] \
 *        [--api-key KEY] [--headless] [--timeout-ms 360000]
 *
 * 登录成功后只输出一行 JSON: {"ok":true,"final_url":"...","profile":"..."}
 * 退出码: 0 成功 / 2 参数或环境错误 / 3 超时或登录未完成。
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { DatabaseSync } from 'node:sqlite';

// ---- 参数 ----
const argv = process.argv.slice(2);
function opt(name, dflt) {
  const i = argv.indexOf(name);
  return i >= 0 && argv[i + 1] ? argv[i + 1] : dflt;
}
const SESSION_ID = opt('--session-id', '');
const AUTH_URL = opt('--url', '');
const CALLBACK_PORT = parseInt(opt('--callback-port', '33727'), 10);
const GATEWAY = opt('--gateway', 'http://127.0.0.1:8792');
const API_KEY = opt('--api-key', '');
const HEADLESS = argv.includes('--headless');
const TIMEOUT_MS = parseInt(opt('--timeout-ms', '360000'), 10);
const CALLBACK_MARK = `/authorize`;
const CALLBACK_HOSTS = new Set(['127.0.0.1', 'localhost']);

if (!SESSION_ID || !AUTH_URL) {
  process.stderr.write(JSON.stringify({ ok: false, error: '缺少 --session-id 或 --url' }) + '\n');
  process.exit(2);
}

// ---- 解析 playwright（优先项目 vendored，其次常见 npx 缓存，最后 require） ----
const PW_CANDIDATES = [
  process.env.PLAYWRIGHT_MODULE,
  path.join(os.homedir(), '.npm/_npx/e41f203b7505f1fb/node_modules/playwright/index.mjs'),
  '/home/czy/.npm/_npx/e41f203b7505f1fb/node_modules/playwright/index.mjs',
].filter(Boolean);

async function loadPlaywright() {
  for (const p of PW_CANDIDATES) {
    try {
      const mod = await import(pathToFileURL(p).href);
      if (mod.chromium) return mod;
    } catch { /* try next */ }
  }
  try {
    // createRequire 兜底
    const { createRequire } = await import('node:module');
    const req = createRequire(import.meta.url);
    return req('playwright');
  } catch {
    return null;
  }
}
const pw = await loadPlaywright();
if (!pw) {
  process.stderr.write(JSON.stringify({ ok: false, error: '未找到 playwright，无法启动隔离浏览器' }) + '\n');
  process.exit(2);
}

// ---- 从本地 Firefox 读取已登录 cookie（复用登录态） ----
// 默认 READ_LOCAL_COOKIES=1：把 Firefox 的 google/github/trae cookie 注入临时
// Playwright context。这样不用每次重新输入密码，但配合下面的 prompt=select_account
// 拦截，Google/GitHub 每次都会弹出账号选择框，可以换成另一个同类型账号。
const READ_LOCAL_COOKIES = !argv.includes('--no-local-cookies');
const FIREFOX_PROFILES = [
  path.join(os.homedir(), 'snap/firefox/common/.mozilla/firefox'),
  path.join(os.homedir(), '.mozilla/firefox'),
];

function findFirefoxCookiesDb() {
  let best = null, bestMtime = 0;
  for (const root of FIREFOX_PROFILES) {
    if (!fs.existsSync(root)) continue;
    for (const name of fs.readdirSync(root)) {
      const dir = path.join(root, name);
      const db = path.join(dir, 'cookies.sqlite');
      if (!fs.existsSync(db)) continue;
      const m = fs.statSync(db).mtimeMs;
      if (m > bestMtime) { bestMtime = m; best = db; }
    }
  }
  return best;
}

function readLocalCookies() {
  const dbPath = findFirefoxCookiesDb();
  if (!dbPath) return [];
  // 复制到临时文件再读，避免锁住 Firefox 正在使用的库
  const tmp = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'ffcookies-')), 'cookies.sqlite');
  try {
    for (const suffix of ['', '-wal', '-shm']) {
      const src = dbPath + suffix;
      if (fs.existsSync(src)) fs.copyFileSync(src, tmp + suffix);
    }
    const db = new DatabaseSync(tmp);
    const rows = db.prepare(
      "select host, name, value, path, expiry, isSecure, isHttpOnly, sameSite from moz_cookies " +
      "where host like '%google%' or host like '%github%' or host like '%trae%'"
    ).all();
    db.close();
    const sameSiteMap = { 0: 'None', 1: 'Lax', 2: 'Strict' };
    // 关键：Chromium 对 __Host- 前缀 cookie 要求 host-only（不能带 domain），
    // 否则整条丢弃 → Google 会话不完整 → signin/rejected。
    // 用 url 字段注入可自动满足 host-only 约束。
    const out = [];
    for (const r of rows) {
      if (!r.value || !r.name) continue;
      const isHostPrefix = r.name.startsWith('__Host-');
      const cookie = {
        name: r.name,
        value: r.value,
        expires: r.expiry > 0 ? Math.floor(r.expiry / 1000) : -1,
        httpOnly: !!r.isHttpOnly,
        secure: !!r.isSecure,
        sameSite: sameSiteMap[r.sameSite] ?? 'Lax',
      };
      if (isHostPrefix) {
        // host-only cookie：用 url 指定精确来源；不能同时给 path/domain（Playwright 限制）
        cookie.url = `https://${r.host.startsWith('.') ? r.host.slice(1) : r.host}/`;
      } else {
        cookie.domain = r.host.startsWith('.') ? r.host.slice(1) : r.host;
        cookie.path = r.path || '/';
      }
      out.push(cookie);
    }
    return out;
  } catch (e) {
    process.stderr.write(JSON.stringify({ ok: false, warn: '读取本地 cookie 失败: ' + e.message }) + '\n');
    return [];
  } finally {
    try { fs.rmSync(path.dirname(tmp), { recursive: true, force: true }); } catch { /* ignore */ }
  }
}

// ---- 临时 profile（承载本地 cookie；用完即删，但 cookie 来自本地 Firefox，不是空无痕） ----
const profileDir = fs.mkdtempSync(path.join(os.tmpdir(), 'trae-incognito-'));
let browser = null;
let result = { ok: false, error: '未完成' };

function cleanup() {
  try { if (browser) browser.close().catch(() => {}); } catch { /* ignore */ }
  try { fs.rmSync(profileDir, { recursive: true, force: true, maxRetries: 3 }); } catch { /* ignore */ }
}
process.on('exit', cleanup);
process.on('SIGINT', () => { cleanup(); process.exit(3); });
process.on('SIGTERM', () => { cleanup(); process.exit(3); });

try {
  // 用真实 Firefox 引擎：Google 对 chromium/Chrome for Testing 的自动化特征风控严格，
  // 会拦「此浏览器或应用可能不安全」。Firefox 驱动 UA 是正常 rv:153.0，不会被拦。
  browser = await pw.firefox.launchPersistentContext(profileDir, {
    headless: HEADLESS,
    viewport: null,
  });

  // 复用本地 Firefox 已登录 cookie（Google / GitHub / TRAE），
  // 这样不用每次重新登录，同时下面用 prompt=select_account 强制弹账号选择框。
  if (READ_LOCAL_COOKIES) {
    try {
      const cookies = readLocalCookies();
      if (cookies.length) {
        await browser.addCookies(cookies);
        process.stderr.write(`[incognito] 已注入本地 Firefox cookie ${cookies.length} 条\n`);
      }
    } catch (e) {
      process.stderr.write(`[incognito] 注入本地 cookie 失败（继续用空 profile）: ${e.message}\n`);
    }
  }

  const deadline = Date.now() + TIMEOUT_MS;

  // Google：强制 prompt=select_account 弹账号选择框。
  // GitHub：GitHub OAuth 没有 select_account 参数；要换号必须在进入授权前
  //   清掉 GitHub 的会话 cookie（user_session / logged_in / __Host-user_session_same_site），
  //   否则它会用本地会话直接静默授权。清掉后 GitHub 会显示登录页，可换账号登录。
  const FORCE_PICKER = !argv.includes('--no-picker');
  let githubSessCleared = false;
  await browser.route('**/*', async (route) => {
    const req = route.request();
    let u;
    try { u = new URL(req.url()); } catch { return route.continue(); }
    if (FORCE_PICKER && u.hostname === 'accounts.google.com' && u.pathname === '/o/oauth2/auth') {
      u.searchParams.set('prompt', 'select_account');
      u.searchParams.delete('authuser');
      return route.continue({ url: u.toString() });
    }
    // GitHub：首次进入 GitHub 登录/授权页时清掉会话 cookie，触发账号选择/登录
    if (FORCE_PICKER && (u.hostname === 'github.com' || u.hostname === 'www.github.com')
        && (u.pathname === '/login' || u.pathname.startsWith('/login/oauth/authorize'))
        && !githubSessCleared) {
      githubSessCleared = true;
      try {
        await browser.clearCookies({ domain: 'github.com' });
        process.stderr.write('[incognito] 已清除 GitHub 会话 cookie，强制显示登录/选账号页\n');
      } catch (e) {
        process.stderr.write(`[incognito] 清 GitHub cookie 失败: ${e.message}\n`);
      }
      return route.continue();
    }
    return route.continue();
  });

  let settled = false;
  let resolveDone;
  const donePromise = new Promise((res) => { resolveDone = res; });
  const settle = (payload) => {
    if (settled) return;
    settled = true;
    resolveDone(payload);
  };
  // 回调可能发生在主窗口或 Google/GitHub 弹出的子窗口，全部监听。
  const watch = (pg) => {
    try {
      pg.on('framenavigated', (frame) => {
        try {
          const u = new URL(frame.url());
          if (CALLBACK_HOSTS.has(u.hostname) && u.port === String(CALLBACK_PORT) && u.pathname.startsWith(CALLBACK_MARK)) {
            settle({ ok: true, final_url: frame.url() });
          }
        } catch { /* ignore */ }
      });
    } catch { /* ignore */ }
  };
  browser.on('page', watch);
  for (const pg of browser.pages()) watch(pg);

  const timer = setInterval(() => {
    if (Date.now() > deadline) {
      clearInterval(timer);
      settle({ ok: false, error: '登录超时（未完成回调）' });
    }
  }, 1000);

  const page = browser.pages()[0] || (await browser.newPage());
  page.goto(AUTH_URL, { waitUntil: 'domcontentloaded' }).catch(() => {});
  result = await donePromise;
  clearInterval(timer);

  // 回传网关：把最终回调 URL 交给服务端完成 token 交换/落库（更可靠，
  // 因为本地回调服务器已由网关持有，这里仅作为兜底通知）。
  if (result.ok) {
    try {
      await fetch(`${GATEWAY}/admin/api/oauth/callback-url`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          ...(API_KEY ? { authorization: `Bearer ${API_KEY}` } : {}),
        },
        body: JSON.stringify({ session_id: SESSION_ID, url: result.final_url }),
      });
    } catch { /* 网关自身回调已处理，忽略 */ }
  }
} catch (e) {
  result = { ok: false, error: String(e && e.message ? e.message : e) };
}

process.stdout.write(JSON.stringify({ ...result, profile: profileDir }) + '\n');
process.exit(result.ok ? 0 : 3);
