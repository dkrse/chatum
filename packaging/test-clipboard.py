#!/usr/bin/env python3
"""Tests copying in a real GNOME: without a screen and in a sandbox, so that neither the clipboard nor
the chat of the user is touched. Needs gnome-shell, dbus-run-session and bwrap.
  packaging/test-clipboard.py [directory with chatum and chatumd]
"""
import sys
if sys.argv[1:2] != ['inside']:
    import os, subprocess
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    programs = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else root + '/target/debug')
    start = ('mkdir -p /run/user/1000; chmod 700 /run/user/1000; mkdir -m 1777 /tmp/.X11-unix; '
             'exec dbus-run-session python3 /tmp/clip.py inside 2> /tmp/errors')
    sys.exit(subprocess.run(
        'timeout 90 bwrap --ro-bind / / --tmpfs /run --bind-try /run/dbus /run/dbus --tmpfs /tmp '
        '--tmpfs /home --dev /dev --proc /proc --unshare-pid --unshare-net --die-with-parent '
        '--setenv XDG_RUNTIME_DIR /run/user/1000'.split()
        + ['--ro-bind', programs, '/tmp/w', '--ro-bind', os.path.abspath(__file__), '/tmp/clip.py',
           'sh', '-c', start]).returncode)
import os,pty,subprocess,time,json,glob,re,fcntl,termios,struct,threading,sys
R='/run/user/1000'; os.makedirs(R,mode=0o700,exist_ok=True); os.environ['XDG_RUNTIME_DIR']=R
H='/home/t'; os.makedirs(H+'/n',exist_ok=True); os.environ['HOME']=H
for v in('WAYLAND_DISPLAY','DISPLAY','XAUTHORITY'): os.environ.pop(v,None)
log=open('/tmp/shell.log','w')
sh=subprocess.Popen(['gnome-shell','--headless','--wayland','--unsafe-mode','--virtual-monitor','1280x720'],stdout=log,stderr=log)
def ev(js):
    r=subprocess.run(['gdbus','call','--session','-d','org.gnome.Shell','-o','/org/gnome/Shell','-m','org.gnome.Shell.Eval',js],capture_output=True,text=True,timeout=10); return r.stdout.strip() or r.stderr.strip()
for _ in range(40):
    time.sleep(.5)
    if "(true, '2')" in ev('1+1'): break
else: print('no shell',open('/tmp/shell.log').read()[-1500:]); sys.exit(1)
def clip():
    ev("globalThis.cr=null; imports.gi.St.Clipboard.get_default().get_text(imports.gi.St.ClipboardType.CLIPBOARD,(c,t)=>{globalThis.cr=t}); 0"); time.sleep(.4); return ev('globalThis.cr')
disp=re.search(r"public X11 display (:\d+)",open('/tmp/shell.log').read()); 
os.environ['DISPLAY']=disp[1] if disp else ':0'; os.environ['WAYLAND_DISPLAY']='wayland-0'
a=glob.glob(R+'/.mutter-X*'); 
if a: os.environ['XAUTHORITY']=a[0]
ps=[]; ids={}
for n,p in(('a',21001),('b',21002)):
    d=f'{H}/{n}'; os.makedirs(d); json.dump({"port":p,"lan_discovery":False,"notifications":False},open(d+'/config.json','w'))
    ps.append(subprocess.Popen(['/tmp/w/chatumd'],env={**os.environ,'CHATUM_HOME':d},stderr=subprocess.DEVNULL))
time.sleep(1.5)
def c(n,*a): return subprocess.run(['/tmp/w/chatum',*a],env={**os.environ,'CHATUM_HOME':f'{H}/{n}'},capture_output=True,text=True)
A,B=c('a','id').stdout.strip(),c('b','id').stdout.strip()
c('a','add','peer',B,'127.0.0.1:21002'); c('b','add','peer',A,'127.0.0.1:21001')
link='https://example.org/'+'y'*150; c('a','send','peer','see '+link+' ok'); time.sleep(3)
failed = []
def check(what, ok):
    print('ok:' if ok else 'FAILED:', what)
    if not ok: failed.append(what)
m,s=pty.openpty(); fcntl.ioctl(s,termios.TIOCSWINSZ,struct.pack('HHHH',24,80,0,0))
t=subprocess.Popen(['/tmp/w/chatum'],env={**os.environ,'CHATUM_HOME':H+'/b','TERM':'xterm-256color'},stdin=s,stdout=s,stderr=s,start_new_session=True); os.close(s)
out=[]
def rd():
    try:
        while True: out.append(os.read(m,65536))
    except OSError: pass
threading.Thread(target=rd,daemon=True).start(); time.sleep(1.5); out.clear()
os.write(m,b'\x1b[<0;30;4M\x1b[<0;30;4m\x1b[<0;30;4M\x1b[<0;30;4m'); time.sleep(2)
txt=re.sub(rb'\x1b\][^\x07]*\x07|\x1b\[[0-9;?]*[a-zA-Z]',b'',b''.join(out)); check('the chat says so', b'Copied.' in txt)
check('double click copies the whole link', clip() == f'(true, \'"{link}"\')')
os.write(m,b'\x1b[<0;28;3M\x1b[<32;31;3M\x1b[<0;31;3m'); time.sleep(1.5); check('dragging', clip() == '(true, \'"see"\')')
os.write(m,b'\x1bOR\x03'); time.sleep(1.5); check('F3 and Ctrl+C',f'see {link} ok' in clip())
os.write(m,b'\x18'); time.sleep(1.5); check('the chat has ended', t.poll() == 0); check('it stays after the end',f'see {link} ok' in clip())
for p in ps+[sh]: p.kill()
sys.exit(1 if failed else 0)
