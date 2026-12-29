# Runs inside the ARTEX VM: writes what ARTEX itself recorded doing in each saved run. Does not touch Stoppie.
import subprocess,sys,glob,os,re,json
def rows(dump,table):
    out=subprocess.run(['docker','exec','-i','artex-postgres-1','pg_restore','-a','-t',table,'-f','-'],stdin=open(dump,'rb'),capture_output=True).stdout.decode('utf-8','replace').split('\n')
    cols=None
    for l in out:
        if l.startswith('COPY '): cols=[c.strip().strip('"') for c in l[l.index('(')+1:l.index(')')].split(',')]; continue
        if l=='\\.': cols=None
        elif cols:
            v=[re.sub(r'\\(.)',lambda m:{'n':'\n','t':'\t','r':'','\\':'\\'}.get(m[1],m[1]),x) if x!='\\N' else None for x in l.split('\t')]
            yield dict(zip(cols,v))
for d in sorted(glob.glob('/root/runs/artex-[0-9][0-9].dump')):
    n=os.path.basename(d)[:-5]; o=['=== '+n]
    acts=sorted(rows(d,'activity'),key=lambda r:int(r['id']))
    for r in acts:
        if r['tool'] and r['kind'] and 'result' not in r['kind']:
            o.append('%s|%s|%s|%s'%(r['worker'],r['kind'],r['tool'],(r['detail'] or r['summary'] or '')[:int(sys.argv[1])]))
    for f in rows(d,'findings'): o.append('FINDING|%s|%s|%s'%(f['severity'],f['vulnclass'],(f['summary'] or '')[:300]))
    open('/root/runs/%s.record.txt'%n,'w').write('\n'.join(o))
    print(n,len(acts),len(o),sum(len(x) for x in o))
