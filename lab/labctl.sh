# Runs inside the ARTEX VM. base | restore NAME | start | save NAME | status
set -e; cd /opt/artex; mkdir -p /root/runs; R=/root/runs
C='docker compose -f docker-compose.ghcr.yml'; P='docker exec -i artex-postgres-1'; Q="$P psql -v ON_ERROR_STOP=1 -U artex -d artex -At -q"
halt() { $C stop -t 20 artex artex-runner >/dev/null 2>&1; docker ps -aq --filter name=artex-egress- --filter name=artex-worker- | xargs -r docker rm -f >/dev/null; }
case "$1" in
base) [ ! -e $R/base.dump ] || { echo base exists; exit 1; }
 halt; $P pg_dump -U artex -Fc artex > $R/trials.dump; tar czf $R/trials-data.tgz data
 K="'agent_prompt_vars','agent_prompts','agent_skill_visibility','agent_visibility','agent_triggers','agents','asset_intercept_rules','intercept_rules','llm_profiles','schema_migrations','settings','tools','users','user_sessions','user_identities','scheduler_state','mcp_servers','mcp_tools_cache','test_conversation_delete_block'"
 cnt() { $Q -c "select format('select %L,count(*) from %I;',relname,relname) from pg_stat_user_tables where relname in ($K) order by 1" | $Q; }
 cnt > $R/keep.before
 $Q <<S
begin;
create temp table a as select * from explorations where id=2; create temp table b as select * from tasks where id=2;
create temp table c as select * from exploration_nodes where exploration_id=2 and kind='fact' and created_at < (select created_at + interval '2 seconds' from b);
create temp table d as select * from task_scope where task_id=2 and source='manual'; create temp table e as select * from task_intercept_rules where task_id=2;
select format('truncate %s cascade', string_agg(quote_ident(tablename), ',')) from pg_tables where schemaname='public' and tablename not in ($K) \gexec
update a set status='open'; insert into explorations select * from a; insert into tasks select * from b; insert into exploration_nodes select * from c;
insert into task_scope select * from d; insert into task_intercept_rules select * from e;
commit;
S
 cnt > $R/keep.after; cmp $R/keep.before $R/keep.after && echo settings kept
 find data/tasks data/sessions data/spill data/transcripts data/evidence/blobs data/noa data/exec-scripts data/exec-home -mindepth 1 -type f -delete
 find data/traffic -mindepth 1 -maxdepth 1 ! -name _ca -exec rm -rf {} +; rm -rf data/egress-audit/1 data/egress-audit/2 data/tasks/1 data/sessions/conv-*
 tar czf $R/base-data.tgz data; $P pg_dump -U artex -Fc artex > $R/base.dump; ls -la $R; $Q -c "select kind,left(payload::text,700) from exploration_nodes";;
restore) halt; $P psql -U artex -d postgres -q -c 'drop database artex with (force)' -c 'create database artex'
 $P pg_restore -U artex -d artex --exit-on-error < $R/base.dump
 rm -rf data; tar xzf $R/base-data.tgz
 $Q -c "update tasks set name='$2',status='created',end_reason='',paused=false,queued=true,queued_at=now(),queue_mode='bootstrap',first_run_at=null,deadline_at=null,completed_at=null,created_at=now(),updated_at=now()"; echo restored $2;;
start) $C up -d --pull never >/dev/null 2>&1; echo started;;
status) $Q -F ' ' -c "select name,status,queued,coalesce(extract(epoch from coalesce(completed_at,now())-first_run_at)::int,0),(select count(*) from findings),(select count(*) from exploration_nodes where kind='intent'),end_reason from tasks";;
save) $P pg_dump -U artex -Fc artex > $R/$2.dump; tar czf $R/$2-data.tgz data; echo saved $2;;
esac
