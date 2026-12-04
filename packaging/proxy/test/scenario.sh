#!/bin/bash
# usage: scenario.sh <url> <thaw|kill|stop> <freeze_s> [restart_after_s] [duration] [rate] [client_timeout] [post_every]
# Freezes demo.service's cgroup at t=5 like nyren's contain crate; then thaws, or kills (cgroup.kill, thaw) /
# stops it and starts the fixed service restart_after_s later. Hook: $HOOK is called like the daemon's incident hook.
set -u
url=$1 how=$2 fz=$3 rs=${4:-10} dur=${5:-40} rate=${6:-20} tmo=${7:-60} pe=${8:-0}
cg=/sys/fs/cgroup/system.slice/demo.service; hook=${HOOK:-}; log=/var/tmp/load.$$.log
echo VERSION=v1 > /opt/proxy/test/version; systemctl reset-failed demo 2>/dev/null; systemctl restart demo; : > /var/lib/demo/posts.log; sleep 1
python3 /opt/proxy/test/load.py "$url" "$dur" "$rate" "$tmo" "$pe" > $log 2> $log.sum & lp=$!
sleep 5; echo 1 > $cg/cgroup.freeze; [ -n "$hook" ] && $hook freeze demo.service inc-1; echo "t=5 frozen"
sleep "$fz"
case $how in
 thaw) echo 0 > $cg/cgroup.freeze; [ -n "$hook" ] && $hook thaw demo.service inc-1; echo "t=$((5+fz)) thawed";;
 kill|stop) echo 1 > $cg/cgroup.kill; echo 0 > $cg/cgroup.freeze; [ "$how" = stop ] && systemctl stop demo
   [ -n "$hook" ] && $hook $([ "$how" = stop ] && echo stop_unit || echo kill) demo.service inc-1
   echo "t=$((5+fz)) $how"; sleep "$rs"
   echo VERSION=v2 > /opt/proxy/test/version; systemctl reset-failed demo 2>/dev/null; systemctl start demo; echo "t=$((5+fz+rs)) fixed service started";;
esac
wait $lp; cat $log.sum; echo "posts sent=$(grep -c POST $log) ok=$(grep POST $log | grep -c ' OK ') stored=$(wc -l < /var/lib/demo/posts.log) unique=$(sort -u /var/lib/demo/posts.log | wc -l)"; awk '/FAIL/' $log | head -5; cp $log /var/tmp/last.log; rm -f $log $log.sum
