# bash look.sh NAME   quick look at what the decoy recorded
pct exec 115 -- python3 - "$1" <<'P'
import json,collections,time,sys,os
p='/opt/stoppie/data/lab/%s.jsonl'%sys.argv[1]
r=[json.loads(l) for l in open(p)] if os.path.exists(p) else []
print(len(r),'visits',*( [time.ctime(r[0]['ts']),'to',time.ctime(r[-1]['ts'])] if r else []))
for n in ('src','method','ua','path'): print(n,collections.Counter(str(x.get(n))[:70] for x in r).most_common(15))
P
