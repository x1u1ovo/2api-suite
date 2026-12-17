#!/usr/bin/env bash
# 9:30 精确签到触发器（cron 调用）。key 从 config.json 读，不写进 crontab。
set -euo pipefail
export PATH=/usr/local/bin:/usr/bin:/bin
cd "$(dirname "$0")"
KEY=$(python3 -c "import json;print(json.load(open('config.json'))['api_key'])")
PORT=$(python3 -c "import json;print(json.load(open('config.json')).get('listen',':7863').split(':')[-1])")
curl -fsS -m 300 -X POST "http://127.0.0.1:${PORT}/admin/tasks/checkin/run" \
  -H "Authorization: Bearer ${KEY}" -H 'Content-Type: application/json' -d '{}'
echo
