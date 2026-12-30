"""The migrator against two simulated ESXi hosts, over real SSH. Needs Linux, root and sshd. Uses ports 2201 and 2202."""
import os,re,shutil,signal,subprocess,sys,time,pytest
R='/tmp/simesxi'; H=os.path.dirname(os.path.abspath(__file__)); APP=os.path.join(H,'..','app')
OPS=['StrictHostKeyChecking=no','UserKnownHostsFile=/dev/null','LogLevel=ERROR',f'IdentityFile={R}/key']
if os.geteuid() or not os.path.exists('/usr/sbin/sshd'): pytest.skip('needs Linux, root and sshd',allow_module_level=True)
@pytest.fixture
def lab():
    subprocess.run(['pkill','-f','/simbin/guest.py']); shutil.rmtree(R,ignore_errors=True)
    os.makedirs(f'{R}/shared'); os.makedirs('/run/sshd',exist_ok=True)
    subprocess.run(['ssh-keygen','-q','-t','ed25519','-N','','-f',f'{R}/key'],check=True)
    subprocess.run(['ssh-keygen','-q','-t','ed25519','-N','','-f',f'{R}/hk'],check=True)
    open(f'{R}/log','w').close(); ps={}
    for h,port in (('a',2201),('b',2202)):
        d=f'{R}/{h}'; os.makedirs(f'{d}/sim'); os.makedirs(f'{d}/local'); os.makedirs(f'{d}/vol')
        for f,t in (('name',h),('version','VMware ESXi 8.0.3 build-1'),('cpu','Xeon,6,85,7'),('free','99999999999')): open(f'{d}/sim/{f}','w').write(t)
        open(f'{d}/cfg','w').write(f'Port {port}\nHostKey {R}/hk\nAuthorizedKeysFile {R}/key.pub\nStrictModes no\nPidFile none\nUsePAM no\nPermitRootLogin yes\nSetEnv PATH=/simbin:/usr/bin:/bin\n')
        sh=f'''mkdir -p /vmfs /simhost /simbin; touch /simlog; mount --bind {d}/vol /vmfs; mkdir -p /vmfs/volumes
mount --bind {d}/sim /simhost; mount --bind {R}/bin /simbin; mount --bind {R}/log /simlog
mkdir -p /vmfs/volumes/uuid-{h} /vmfs/volumes/uuid-s; mount --bind {d}/local /vmfs/volumes/uuid-{h}; mount --bind {R}/shared /vmfs/volumes/uuid-s
ln -sfn uuid-{h} /vmfs/volumes/local; ln -sfn uuid-s /vmfs/volumes/common
exec /usr/sbin/sshd -D -f {d}/cfg'''
        os.makedirs(f'{R}/bin',exist_ok=True)
        ps[h]=subprocess.Popen(['unshare','-m','sh','-c',sh])
    for t in ('vim-cmd','esxcli','vmware'): shutil.copy(f'{H}/lab/fake.py',f'{R}/bin/{t}'); os.chmod(f'{R}/bin/{t}',0o755)
    shutil.copy(f'{H}/lab/guest.py',f'{R}/bin/guest.py'); time.sleep(1)
    yield ps
    subprocess.run(['pkill','-f','/simbin/guest.py'])
    for p in ps.values(): p.kill()
def ssh(h,c):
    x=['ssh','-p','2201' if h=='a' else '2202']
    for o in OPS: x+=['-o',o]
    r=subprocess.run(x+['root@127.0.0.1',c],capture_output=True,text=True); return r.stdout+r.stderr
def new_vm(ds,extra='',mem=64):
    d=f'/vmfs/volumes/{ds}/my vm'
    vmx=f'displayName = "my vm"\nmemSize = "{mem}"\nscsi0:0.present = "TRUE"\nscsi0:0.fileName = "vm.vmdk"\nethernet0.present = "TRUE"\nethernet0.networkName = "VM Network"\n{extra}'
    ssh('a',f"mkdir '{d}'; cd '{d}'; cat > vm.vmx <<'X'\n{vmx}X\necho 'RW 100 VMFS \"vm-flat.vmdk\"' > vm.vmdk; head -c 3000000 /dev/urandom | base64 > vm-flat.vmdk; echo >> vm-flat.vmdk; vim-cmd solo/registervm '{d}/vm.vmx'; vim-cmd vmsvc/power.on 11")
    time.sleep(.5)
def mig(*x):
    # the port of each host goes in an ssh_config of our own
    open(f'{R}/sc','w').write(''.join(f'Host esxi-{h}\n HostName 127.0.0.1\n Port {p}\n User root\n' for h,p in (('a',2201),('b',2202))))
    w=f'{R}/w'; os.makedirs(w,exist_ok=True); open(f'{w}/ssh','w').write(f'#!/bin/sh\nexec /usr/bin/ssh -F {R}/sc "$@"\n'); os.chmod(f'{w}/ssh',0o755)
    c=[sys.executable,f'{APP}/migrator.py','migrate','--source','esxi-a','--target','esxi-b','--vm','my vm','--journal',f'{R}/journal',*x]
    for o in OPS: c+=['--ssh-option',o]
    r=subprocess.run(c,capture_output=True,text=True,env={**os.environ,'PATH':w+':'+os.environ['PATH']}); print(r.stdout,r.stderr); return r
def reg():
    return [(float(a),b,int(c)) for a,b,c in (l.split() for l in open(f'{R}/log'))]
def continues(hosts):
    r=reg(); assert [x[2] for x in r]==list(range(1,len(r)+1))      # not one step lost or repeated
    v=[];[v.append(x[1]) for x in r if not v or v[-1]!=x[1]]; assert v==hosts
def flag(h,f,t=''): open(f'{R}/{h}/sim/{f}','w').write(t)
UU='Virtual machine message 77:\n msg.uuid.altered\n   0. button.uuid.cancel (Cancel)\n   1. button.uuid.movedTheVM (I Moved It)\n   2. button.uuid.copiedTheVM (I Copied It) [default]\n'
def test_dry_run_changes_nothing(lab):
    new_vm('common'); r=mig(); time.sleep(.3); assert r.returncode==0 and 'othing has been changed' in r.stdout; continues(['a'])
def test_shared(lab):
    new_vm('common'); flag('b','ask',UU); r=mig('--execute'); time.sleep(.5); assert r.returncode==0,r.stdout; continues(['a','b']); assert 'my vm' not in ssh('a','vim-cmd vmsvc/getallvms')
def test_local(lab):
    new_vm('local'); time.sleep(1); r=mig('--execute','--rest-mb','0','--rounds','3'); time.sleep(.5); assert r.returncode==0,r.stdout; continues(['a','b'])
    n=ssh('b',"cd '/vmfs/volumes/local/my vm'; cat vm-flat.vmdk vm-00000?-sesparse.vmdk | grep -E '^[0-9]{1,6}$'").split()
    assert [int(x) for x in n][:len(reg())]==list(range(1,len(n)+1))[:len(reg())] and len(n)>=len(reg())-5
    assert 'vm.vmx.withdrawn' in ssh('a',"ls '/vmfs/volumes/local/my vm'")
@pytest.mark.parametrize('ds',['common','local'])
@pytest.mark.parametrize('failure',['fail_on','fail_register'])
def test_rollback(lab,ds,failure):
    new_vm(ds); flag('b',failure); r=mig('--execute'); time.sleep(.5); assert r.returncode==1 and 'keeps running' in r.stdout,r.stdout
    n=len(reg()); time.sleep(.3); assert len(reg())>n; continues(['a']); assert 'my vm' not in ssh('b','vim-cmd vmsvc/getallvms')
def test_unknown_question_cancels(lab):
    new_vm('common'); flag('b','ask','Virtual machine message 5:\n CPU\n   0. button.cancel (Cancel)\n   1. button.discard (Discard)\n'); r=mig('--execute'); time.sleep(.3); assert 'keeps running' in r.stdout,r.stdout; continues(['a'])
def test_target_falls_while_starting(lab):
    new_vm('common'); flag('b','slow_on')
    import threading
    def cut():
        while 'boot_order' not in (open(f'{R}/journal/my_vm.jsonl').read() if os.path.exists(f'{R}/journal/my_vm.jsonl') else ''): time.sleep(.01)
        time.sleep(.6); subprocess.run(['pkill','-9','-f',f'sshd.*{R}/b/cfg']); subprocess.run(['pkill','-9','-f','sshd-session|sshd: root'])
    threading.Thread(target=cut).start()
    r=mig('--execute'); time.sleep(4); assert r.returncode==2 and 'STOPPED' in r.stdout,r.stdout
    assert len({x[1] for x in reg() if x[0]>time.time()-2})<=1; continues(['a','b'])   # it started on B and A never came back
    assert 'halfway' in mig('--execute').stdout
def test_different_cpu(lab):
    new_vm('common'); flag('b','cpu','Xeon,6,106,6'); r=mig('--execute'); time.sleep(.2); assert r.returncode==1 and 'Different CPUs' in r.stdout; continues(['a'])
def test_does_not_suspend(lab):
    new_vm('common'); flag('a','fail_suspend'); r=mig('--execute'); time.sleep(.3); assert r.returncode==1 and 'keeps running' in r.stdout,r.stdout; continues(['a'])
def test_no_space(lab):
    new_vm('local'); flag('b','free','1000'); r=mig('--execute'); assert r.returncode==1 and 'Not enough space' in r.stdout; continues(['a'])
def test_memory_on_shared_datastore(lab):
    ssh('a','mkdir /vmfs/volumes/uuid-s/mem'); new_vm('local','workingDir = "/vmfs/volumes/uuid-s/mem"\n'); r=mig('--execute'); time.sleep(.3); assert r.returncode==0,r.stdout; continues(['a','b']); assert '.vmss' not in ssh('b',"ls '/vmfs/volumes/local/my vm'")
