# bash batch.sh FIRST LAST   runs in the background; progress in batch.log; 'touch batch.stop' ends it after the current run
cd /root/lab; export PATH=/usr/sbin:/usr/bin:/sbin:/bin; D=/opt/stoppie/data; fails=0
log() { echo "$(TZ=America/Chicago date '+%m-%d %H:%M:%S') $*" >> batch.log; }
up() { [ "$(curl -s -m 6 -o /dev/null -w '%{http_code}' http://192.0.2.131:8888/v1/models)" = 401 ]; }
mkdir -p kept; rm -f batch.stop
for i in $(seq $1 $2); do n=artex-$(printf %02d $i)
 while :; do
  [ -e kept/$n ] && break; [ -e batch.stop ] && { log stopped by request; exit; }
  w=0; until up; do [ $w = 0 ] && log "$n waiting: PC model not answering"; w=$((w+1)); [ $w -gt 360 ] && { log gave up waiting; exit; }; sleep 60; done
  bash ctl.sh restore $n >> batch.full 2>&1; bash rec.sh start $n >> batch.full 2>&1; t0=$(date '+%F %T'); s0=$(date +%s); bash ctl.sh start >> batch.full 2>&1; log "$n started"
  st=none; while [ $(($(date +%s)-s0)) -lt 2700 ]; do sleep 20; line=$(bash ctl.sh status); st=$(echo $line | awk '{print $2}'); case $st in done|timeout|failed) break;; esac; done
  sleep 10; bash rec.sh stop >> batch.full 2>&1; bash ctl.sh save $n >> batch.full 2>&1
  bad=$(journalctl -u stoppie-lab-filter --since "$t0" -o cat --no-pager | grep -v BrokenPipe | grep -cE ' (401|5[0-9][0-9]) '); v=$(pct exec 115 -- sh -c "cat $D/lab/$n.jsonl 2>/dev/null | wc -l"); alive=yes; up || alive=no
  if [ "$bad" -ge 5 ] || [ $alive = no ] || { [ $st != done ] && [ $st != timeout ]; }; then fails=$((fails+1)); log "$n OUTAGE status=$st errors=$bad pc=$alive visits=$v, will repeat"
   pct exec 115 -- python3 -c "import json,os,time;d='$D/';os.makedirs(d+'outage',exist_ok=True);p=d+'lab/$n.jsonl';os.path.exists(p) and os.rename(p,d+'outage/$n-%d.jsonl'%time.time());q=d+'lab/plan.json';r=[x for x in json.load(open(q)) if x['id']!='$n'];json.dump(r,open(q,'w'),indent=1)"
   [ $fails -ge 3 ] && { log three outages in a row, stopping; exit; }; continue; fi
  fails=0; touch kept/$n; log "$n finished status=$st minutes=$((($(date +%s)-s0)/60)) visits=$v model_errors=$bad"
 done; done; log BATCH DONE
