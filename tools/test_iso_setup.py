"""Read-only ISO -> RAM setup -> disk install -> disk-only reboot acceptance."""
import subprocess,socket,time,shutil,re,http.client,os,json,hashlib
import qemu_tmp
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];OUT=ROOT/'out'
Q=Path(os.environ.get('QEMU',r'C:\Program Files\qemu\qemu-system-x86_64.exe'))
PORTS=int(os.environ.get("PRISM_TEST_PORTS","0"));SERIAL=14655+PORTS;HTTP=18580+PORTS

def main():
 disk=OUT/'iso-install-test.img'
 # PRISM_ISO_TEST_GIB: the target's size (8 unless given). A large one is a sparse file:
 # only what the install writes takes space on the host.
 gib=int(os.environ.get('PRISM_ISO_TEST_GIB','8'))
 disk.write_bytes(b'')
 if os.name=='nt':subprocess.run(['fsutil','sparse','setflag',str(disk)],check=True,stdout=subprocess.DEVNULL)
 with disk.open('r+b') as f:f.seek(gib*1024**3-1);f.write(bytes(1))
 sentinel=b'UNTOUCHED TARGET DISK'+bytes(512-21)
 with disk.open('r+b') as f:f.write(sentinel)
 variables=OUT/'iso-test-vars.fd';shutil.copyfile(Q.parent/'share/edk2-i386-vars.fd',variables)
 iso=OUT/'media/prismos.iso';before=hashlib.sha256(iso.read_bytes()).digest()
 log=(OUT/'iso-setup-serial.log').open('wb');err=(OUT/'iso-qemu.log').open('wb')
 base=[str(Q),'-machine','q35','-m','2048','-smp','2','-cpu','Nehalem','-drive',f'if=pflash,format=raw,readonly=on,file={Q.parent / "share/edk2-x86_64-code.fd"}','-drive',f'if=pflash,format=raw,file={variables}','-drive',f'format=raw,file={disk},if=none,id=disk0','-device','virtio-blk-pci,drive=disk0,bootindex=1','-netdev',f'user,id=net0,hostfwd=tcp:127.0.0.1:{HTTP}-:80','-device','virtio-net-pci,netdev=net0','-serial',f'tcp:127.0.0.1:{SERIAL},server=on,wait=off','-display','none','-no-reboot']
 process=None;serial=None
 def boot(live):
  nonlocal process,serial
  args=base+(['-drive',f'file={iso},media=cdrom,readonly=on,if=none,id=cd0','-device','ide-cd,drive=cd0,bootindex=2'] if live else [])
  process=qemu_tmp.popen(args,stdout=err,stderr=err,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
  for _ in range(100):
   try:serial=socket.create_connection(('127.0.0.1',SERIAL),1);serial.settimeout(.3);break
   except OSError:time.sleep(.1)
  return pump(40)
 def pump(seconds):
  end=time.monotonic()+seconds;data=b''
  while time.monotonic()<end:
   try:
    b=serial.recv(65536)
    if not b:break
    data+=b;log.write(b);log.flush()
   except socket.timeout:pass
  return data.decode(errors='replace')
 def stop():
  nonlocal serial,process
  if serial:serial.close();serial=None
  if process:
   process.terminate()
   try:process.wait(5)
   except subprocess.TimeoutExpired:process.kill();process.wait()
   process=None
 def step(name,body,expected=200):
  c=http.client.HTTPConnection('127.0.0.1',HTTP,timeout=180)
  c.request('POST','/setup/'+name,body,{'Origin':f'http://127.0.0.1:{HTTP}'})
  r=c.getresponse();data=r.read().decode();c.close();assert r.status==expected,(name,r.status,data)
  return data
 def untouched():
  with disk.open('rb') as f:assert f.read(512)==sentinel,'target changed before install confirmation'
 try:
  text=boot(True);print(text[-1500:],flush=True)
  assert 'live setup in RAM' in text,text[-4000:]
  code=re.search(r'setup code: ([0-9-]+)',text)[1]
  state=step('node',code+'\n');assert 'state: live ' in state,state
  untouched()
  result=step('create',code+'\n'+'0123456789abcdef'*4)
  key=re.search(r'key: (\S+)',result)[1];code=re.search(r'code: (\S+)',result)[1]
  step('name',code+'\niso-install.test');step('local',code+'\n')
  untouched();print('PASS: cluster configuration saved in RAM; physical disk untouched',flush=True)
  step('finish',code+'\n',400);untouched()
  result=step('finish',code+'\nerase');assert 'installed' in result,result
  assert hashlib.sha256(iso.read_bytes()).digest()==before,'ISO changed'
  print('PASS: erase confirmation, partition/format/install and unchanged read-only ISO',flush=True)
  stop();text=boot(False);print(text[-1500:],flush=True)
  assert 'setup mode (locked)' in text,text[-4000:]
  code=re.search(r'setup code: ([0-9-]+)',text)[1]
  step('unlock',code+'\n'+key);pump(8)
  serial.sendall(b'cluster status\r');text=pump(4);assert 'iso-install.test' in text,text
  serial.sendall(b'user list\r');text=pump(4);assert 'admin' in text,text
  print('PASS: disk-only reboot retained cluster name, certificate and admin configuration',flush=True)
 finally:stop();log.close();err.close()
if __name__=='__main__':main()
