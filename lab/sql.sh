# bash sql.sh 'SELECT ...'   read ARTEX's database
q=$(printf %s "$1" | base64 -w0)
bash vm.sh "echo $q | base64 -d | docker exec -i artex-postgres-1 psql -U artex -d artex -At -F ' ' 2>&1"
