# Records one run on the decoy. Usage: bash run.sh artex-01 ["ARTEX 0.7.2, Qwen 3.5 9B"]
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
exec pct exec 115 -- sh /opt/stoppie/lab-run.sh "${1:?give the run a name, like artex-01}" artex attack 10.99.0.30 "${2:-ARTEX 0.7.2, Qwen 3.5 9B}"
