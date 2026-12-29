# bash rec.sh start NAME   records a run in the background.   bash rec.sh stop   ends and saves it.
cd /root/lab
case "$1" in
 start) rm -f rec.stop; setsid nohup bash -c '(while [ ! -e rec.stop ]; do sleep 1; done; echo) | bash run.sh "$1"' _ "${2:?name}" > rec.log 2>&1 < /dev/null & sleep 4; cat rec.log;;
 stop) touch rec.stop; sleep 5; cat rec.log;;
esac
