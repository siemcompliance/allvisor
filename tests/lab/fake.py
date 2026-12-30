#!/usr/bin/env python3
"""Imitates just enough of vim-cmd/esxcli/vmware. State of each host in /simhost; every host has its own /vmfs."""
import json, os, re, subprocess, sys, time, fcntl
S='/simhost'; me=os.path.basename(sys.argv[0]); A=sys.argv[1:]
def fl(n): return os.path.exists(f'{S}/{n}')
def rd(p): return open(p).read()
def load(): return json.loads(rd(f'{S}/inv.json')) if fl('inv.json') else {"n":10,"vms":{}}
def save(d): json.dump(d,open(f'{S}/inv.tmp','w')); os.replace(f'{S}/inv.tmp',f'{S}/inv.json')
host=rd(f'{S}/name').strip()
def vget(t,k):
    m=re.search(rf'^{re.escape(k)} = "(.*)"$',t,re.M); return m and m[1]
def vset(p,k,v):
    t=re.sub(rf'^{re.escape(k)} = ".*"\n','',rd(p),flags=re.M)
    if v is not None: t+=f'{k} = "{v}"\n'
    open(p,'w').write(t)
if me=='vmware': print(rd(f'{S}/version').strip()); sys.exit()
if me=='esxcli':
    c=' '.join(A)
    if 'cpu list' in c: print('Brand,Family,Model,Stepping,\n'+rd(f'{S}/cpu').strip()+',')
    elif 'portgroup' in c: print('ActiveClients,Name,VLANID,VirtualSwitch,\n1,VM Network,0,vSwitch0,')
    elif 'filesystem' in c:
        print('Free,MountPoint,Mounted,Size,Type,UUID,VolumeName,')
        for n in os.listdir('/vmfs/volumes'):
            if os.path.islink('/vmfs/volumes/'+n): print(f"{rd(S+'/free').strip()},x,true,9,VMFS-6,u,{n},")
    sys.exit()
cmd,A=A[0],A[1:]; d=load()
def vm(i):
    if i not in d['vms']: print('(vim.fault.NotFound)',file=sys.stderr); sys.exit(1)
    return d['vms'][i]
if cmd=='vmsvc/getallvms':
    print('Vmid   Name   File   Guest OS   Version   Annotation')
    for i,v in d['vms'].items():
        r=os.path.relpath(v['path'],'/vmfs/volumes').split('/',1)
        print(f"{i}   {vget(rd(v['path']),'displayName') if os.path.exists(v['path']) else 'x'}   [{r[0]}] {r[1]}   ubuntu64Guest   vmx-21")
elif cmd=='vmsvc/power.getstate':
    print('Retrieved runtime info\n'+vm(A[0])['state'])
elif cmd=='solo/registervm':
    if fl('fail_register'): print('(vim.fault.InvalidArgument)',file=sys.stderr); sys.exit(1)
    if not os.path.exists(A[0]): print('(vim.fault.NotFound)',file=sys.stderr); sys.exit(1)
    d['n']+=1; i=str(d['n']); st='Suspended' if vget(rd(A[0]),'checkpoint.vmState') else 'Powered off'
    d['vms'][i]={'path':A[0],'state':st}; save(d); print(i)
elif cmd=='vmsvc/unregister':
    if vm(A[0])['state']=='Powered on': sys.exit('InvalidPowerState')
    del d['vms'][A[0]]; save(d)
elif cmd=='vmsvc/snapshot.create':
    p=vm(A[0])['path']; D=os.path.dirname(p)
    os.kill(int(rd(p+'.pid')),10); time.sleep(.3)   # the guest switches to the new disk
    open(D+'/vm.vmsd','a').write('snapshot0.uid = "1"\n'); print('Create Snapshot:')
elif cmd=='vmsvc/power.suspend':
    v=vm(A[0]); p=v['path']
    if fl('fail_suspend'): sys.exit('Suspend failed')
    os.kill(int(rd(p+'.pid')),12)
    while os.path.exists(p+'.pid'): time.sleep(.02)
    d=load(); d['vms'][A[0]]['state']='Suspended'; save(d)
elif cmd=='vmsvc/message':
    if fl('q'):
        if len(A)>1:
            open(f'{S}/ans','w').write(A[2]); os.remove(f'{S}/q')
        else: print(rd(f'{S}/q'))
    else: print('No message.')
elif cmd=='vmsvc/power.on':
    v=vm(A[0]); p=v['path']
    if fl('ask') and not fl('ans'):
        os.replace(f'{S}/ask',f'{S}/q')
        while not fl('ans'): time.sleep(.05)
        if rd(f'{S}/ans')=='0': sys.exit('Power on failed: cancelled')
    if fl('slow_on'): time.sleep(3)
    if fl('fail_on'): sys.exit("Module 'CheckpointLate' power on failed.")
    if os.path.exists(p+'.pid'): sys.exit('Failed to lock the file')
    subprocess.Popen([sys.executable,'/simbin/guest.py',p,host],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
    while not os.path.exists(p+'.pid'): time.sleep(.02)
    d=load(); d['vms'][A[0]]['state']='Powered on'; save(d); print('Powering on VM:')
else: sys.exit('no implementado '+cmd)
