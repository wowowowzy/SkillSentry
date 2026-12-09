#!/bin/bash
# 禁止 skillsecurity-runner 主动发起新连接（只允许它响应 app 的请求）。
# 该规则加在 runner 的网络命名空间内，避免同桥接流量绕过 DOCKER-USER。
set -euo pipefail

PID=$(docker inspect -f '{{.State.Pid}}' skillsecurity-runner 2>/dev/null || true)
if [ -z "$PID" ] || [ "$PID" = "0" ]; then
  exit 0
fi

RULE="-o eth0 -m conntrack --ctstate NEW -j DROP"
if ! nsenter -t "$PID" -n iptables -C OUTPUT $RULE 2>/dev/null; then
  nsenter -t "$PID" -n iptables -I OUTPUT 1 $RULE
fi
