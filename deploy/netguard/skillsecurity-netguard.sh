#!/bin/bash
# 禁止 sandbox runner 主动发起新连接（只允许它响应 app 的请求）。
# 覆盖两个容器：dry-run runner（访客）与 gVisor runner（登录用户）。
# 规则加在各 runner 的网络命名空间内，避免同桥接流量绕过 DOCKER-USER。
set -euo pipefail

RULE="-o eth0 -m conntrack --ctstate NEW -j DROP"

for CONTAINER in skillsecurity-runner skillsecurity-runner-gvisor; do
  PID=$(docker inspect -f '{{.State.Pid}}' "$CONTAINER" 2>/dev/null || true)
  if [ -z "$PID" ] || [ "$PID" = "0" ]; then
    continue
  fi
  if ! nsenter -t "$PID" -n iptables -C OUTPUT $RULE 2>/dev/null; then
    nsenter -t "$PID" -n iptables -I OUTPUT 1 $RULE
  fi
done
