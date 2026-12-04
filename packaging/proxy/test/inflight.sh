#!/bin/bash
# A GET already inside the frozen service when it is killed; the fixed service starts 10 s later.
url=$1; cg=/sys/fs/cgroup/system.slice/demo.service; hook=/usr/local/sbin/nyren-proxy-hook
systemctl reset-failed demo 2>/dev/null; systemctl restart demo; sleep 1
echo 1 > $cg/cgroup.freeze; curl -s -m 60 -o /dev/null -w "in-flight GET: %{http_code} after %{time_total}s\n" $url & sleep 1
$hook freeze demo.service inc-1 >/dev/null 2>&1; sleep 2
echo 1 > $cg/cgroup.kill; echo 0 > $cg/cgroup.freeze; $hook kill demo.service inc-1 >/dev/null 2>&1; sleep 10
systemctl start demo; wait
