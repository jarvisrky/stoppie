qm guest exec 116 --timeout 60 -- bash -c "$1" | python3 -c "import json,sys; d=json.load(sys.stdin); print(d.get('out-data',''),d.get('err-data',''))"
