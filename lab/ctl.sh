# bash ctl.sh base|restore NAME|start|save NAME|status   (runs labctl.sh inside the ARTEX VM)
qm guest exec 116 --timeout 400 -- bash /root/labctl.sh "$@" | python3 -c "import json,sys; d=json.load(sys.stdin); print((d.get('out-data','')+d.get('err-data','')).strip(), '' if d.get('exitcode')==0 else 'FAILED %s'%d)"
