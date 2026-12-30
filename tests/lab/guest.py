"""The "guest": a counter in memory that also writes to its disk and to an outside log."""
import os,re,signal,sys,time
p,host=sys.argv[1:]; D=os.path.dirname(p)
def g(k):
    m=re.search(rf'^{re.escape(k)} = "(.*)"$',open(p).read(),re.M); return m and m[1]
def s(k,v):
    t=re.sub(rf'^{re.escape(k)} = ".*"\n','',open(p).read(),flags=re.M)
    if v is not None: t+=f'{k} = "{v}"\n'
    open(p,'w').write(t)
f=[0]; signal.signal(10,lambda *_:f.__setitem__(0,1)); signal.signal(12,lambda *_:f.__setitem__(0,2))
c=0; ck=g('checkpoint.vmState')
md=(g('workingDir') or D)
if ck:
    c=int(open(os.path.join(md,ck)).read(20)); s('checkpoint.vmState',None)
def ext(): return D+'/'+re.search(r'"([^"]+)"',[l for l in open(D+'/'+g('scsi0:0.fileName')) if l.startswith('RW')][0])[1]
n=len([x for x in os.listdir(D) if x.endswith('-sesparse.vmdk')])
e=open(ext(),'a')
open(p+'.pid.t','w').write(str(os.getpid())); os.rename(p+'.pid.t',p+'.pid')
o=open('/simlog','a')
while True:
    if f[0]==1:
        f[0]=0; n+=1; b=f'vm-{n:06d}'
        open(f'{D}/{b}.vmdk','w').write(f'RW 100 SESPARSE "{b}-sesparse.vmdk"\nparentFileNameHint="{g("scsi0:0.fileName")}"\n')
        s('scsi0:0.fileName',f'{b}.vmdk'); e.close(); e=open(ext(),'a')
    if f[0]==2:
        e.close()
        with open(md+'/vm-abc.vmss','w') as m: m.write(str(c).ljust(20)); m.write('M'*int(g('memSize'))*1000)
        s('checkpoint.vmState','vm-abc.vmss'); os.remove(p+'.pid'); sys.exit()
    c+=1; e.write(f'{c}\n'); e.flush(); o.write(f'{time.time():.3f} {host} {c}\n'); o.flush(); time.sleep(.01)
