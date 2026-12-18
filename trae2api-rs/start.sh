#!/usr/bin/env bash
# Trae 双区网关（Rust）启动脚本
#
# 网关  : http://127.0.0.1:8792/v1   面板: http://127.0.0.1:8792/
# 账号  : accounts/<uid>.json 或面板「＋添加账号」浏览器 OAuth 登录
#
# 用法: ./start.sh            前台
#       ./start.sh --bg       后台
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
BG=0
[ "${1:-}" = "--bg" ] && BG=1

log() { echo "[trae2api-rs] $*"; }

mkdir -p "$HERE/accounts"

if [ ! -x "$HERE/target/release/trae2api-rs" ]; then
  log "首次运行，编译 Rust 网关..."
  (cd "$HERE" && cargo build --release)
fi

export TRAE_ACCOUNTS_DIR="$HERE/accounts"
if [ "$BG" = 1 ]; then
  setsid nohup "$HERE/target/release/trae2api-rs" -config "$HERE/config.json" > "$HERE/gateway.log" 2>&1 < /dev/null &
  log "后台启动完成"
else
  exec "$HERE/target/release/trae2api-rs" -config "$HERE/config.json"
fi
log "Rust 网关: http://127.0.0.1:8792/v1  面板: http://127.0.0.1:8792/"
