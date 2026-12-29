# refreshes ARTEX's own record and labels it; writes truth.json here
qm guest exec 116 -- bash -c "echo $(base64 -w0 truth.py) | base64 -d > /root/truth.py" >/dev/null
bash vm.sh 'python3 /root/rec_extract.py 30000 >/dev/null; python3 /root/truth.py' | grep '^{\|^ {' > truth.json; python3 -c "import json;t=json.load(open('truth.json'));[print(n,v['commands'],v['target_commands'],v['guessed_paths'],'note' if v['note'] else '-',' '.join(v['labels'])) for n,v in t.items()]"
