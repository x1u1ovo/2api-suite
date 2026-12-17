#!/usr/bin/env bash
# 容器每次启动后补跑一次当天签到（签到幂等，重复跑安全）。
# 由 cron 每 10 分钟巡检：只在检测到「新的 StartedAt」时才动作。
set -uo pipefail
export PATH=/usr/local/bin:/usr/bin:/bin
cd "$(dirname "$0")"

CT=workbuddy2api
MARK=data/.last_startup_checkin
mkdir -p data

STARTED=$(sudo -n docker inspect "$CT" --format '{{.State.StartedAt}}' 2>/dev/null || true)
[ -z "$STARTED" ] && exit 0                      # 容器不在，交给下次巡检

LAST=""
[ -f "$MARK" ] && LAST=$(cat "$MARK" 2>/dev/null || true)
[ "$LAST" = "$STARTED" ] && exit 0               # 本次启动已处理过

echo "[$(date '+%F %T')] 检测到新启动 $STARTED"

# 等健康（最多 90s）
for _ in $(seq 1 30); do
  [ "$(sudo -n docker inspect "$CT" --format '{{.State.Health.Status}}' 2>/dev/null || echo)" = "healthy" ] && break
  sleep 3
done
sleep 20                                          # 再等内部调度器就绪

if ./checkin_trigger.sh; then
  echo "$STARTED" > "$MARK"
  echo "[$(date '+%F %T')] 补跑完成"
else
  echo "[$(date '+%F %T')] 触发失败，下次巡检重试（不写标记）"
fi
