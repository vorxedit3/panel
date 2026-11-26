#!/usr/bin/env python3
# BlazeNodes Wing - node agent. Runs on each node (Linux + Docker). Python 3.8+, no packages needed.
import http.server, json, os, re, secrets, socket, subprocess, sys, threading, time, urllib.parse, hmac
PORT=int(os.environ.get("WING_PORT",8443)); BIND=os.environ.get("WING_BIND","0.0.0.0"); DATA=os.environ.get("WING_DATA","/var/lib/blazenodes-wing"); os.makedirs(DATA,exist_ok=True)
TF=os.path.join(DATA,"token"); SF=os.path.join(DATA,"state.json")
if not os.path.exists(TF): open(TF,"w").write(secrets.token_hex(24)); os.chmod(TF,0o600)
TOKEN=open(TF).read().strip(); LOCK=threading.Lock()
try: STATE=json.load(open(SF))
except Exception: STATE={}
def save():
    with LOCK: json.dump(STATE,open(SF,"w"))
def sh(args,inp=None,timeout=900):
    r=subprocess.run(args,input=inp,capture_output=True,text=True,timeout=timeout); return r.returncode,(r.stdout+r.stderr).strip()
def cname(sid): return "bn-"+sid
def free_port(start,end):
    used={v.get("ssh_port") for v in STATE.values()}|{v.get("http_port") for v in STATE.values()}
    for p in range(start,end):
        if p in used: continue
        try:
            s=socket.socket(); s.bind(("0.0.0.0",p)); s.close(); return p
        except OSError: continue
    raise RuntimeError("No free ports")
SETUP='''set -e
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq openssh-server sudo curl wget nano ca-certificates iproute2 procps iputils-ping net-tools less >/dev/null
mkdir -p /run/sshd
echo "root:__PASS__" | chpasswd
sed -i 's/^#\\?PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_config
sed -i 's/^#\\?PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config
/usr/sbin/sshd 2>/dev/null || true
echo ok
'''
def provision(sid,image,mem,cpus,hostname,password):
    st=STATE[sid]
    try:
        st["status"]="pulling"; save()
        rc,out=sh(["docker","pull",image])
        if rc: raise RuntimeError("pull failed: "+out[-300:])
        st["status"]="creating"; save()
        cmd="mkdir -p /run/sshd; [ -x /usr/sbin/sshd ] && /usr/sbin/sshd; exec tail -f /dev/null"
        rc,out=sh(["docker","run","-d","--name",cname(sid),"--hostname",hostname,"--init","--restart","unless-stopped","--memory","%dm"%mem,"--memory-swap","%dm"%mem,"--cpus",str(cpus),"--pids-limit","1024",
                   "-p","%d:22"%st["ssh_port"],"-p","%d:80"%st["http_port"],"--label","blazenodes=1",image,"bash","-c",cmd])
        if rc: raise RuntimeError("run failed: "+out[-300:])
        st["status"]="installing"; save()
        rc,out=sh(["docker","exec","-i",cname(sid),"bash","-s"],inp=SETUP.replace("__PASS__",password))
        if rc: raise RuntimeError("setup failed: "+out[-300:])
        st["status"]="ready"; save()
    except Exception as e:
        st["status"]="error"; st["error"]=str(e)[:400]; save()
def docker_states():
    rc,out=sh(["docker","ps","-a","--filter","label=blazenodes=1","--format","{{.Names}}|{{.State}}"],timeout=20)
    m={}
    if rc==0:
        for l in out.splitlines():
            if "|" in l: n,s=l.split("|",1); m[n.strip()]=s.strip()
    return m
def view():
    ds=docker_states(); out=[]
    for sid,st in STATE.items():
        s=st.get("status"); d=ds.get(cname(sid))
        if s=="ready": s="running" if d=="running" else "stopped" if d else "missing"
        out.append(dict(id=sid,status=s,error=st.get("error"),ssh_port=st["ssh_port"],http_port=st["http_port"]))
    return out
TERMS={}
class Term:
    def __init__(s,argv):
        s.id=secrets.token_hex(8); s.buf=[]; s.base=0; s.cv=threading.Condition(); s.alive=True
        s.p=subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,bufsize=0)
        threading.Thread(target=s.read,daemon=True).start()
    def push(s,t):
        with s.cv:
            s.buf.append(t)
            if len(s.buf)>4000: del s.buf[:1000]; s.base+=1000
            s.cv.notify_all()
    def read(s):
        fd=s.p.stdout.fileno()
        while True:
            try: d=os.read(fd,4096)
            except OSError: break
            if not d: break
            s.push(d.decode("utf-8","replace"))
        with s.cv: s.alive=False; s.cv.notify_all()
    def write(s,t): s.p.stdin.write((t+"\n").encode()); s.p.stdin.flush()
    def kill(s):
        try: s.p.kill()
        except Exception: pass
SID=re.compile(r"^[a-f0-9]{8,16}$"); IMG=re.compile(r"^[a-z0-9][a-z0-9._/\-]*(:[A-Za-z0-9._\-]+)?$")
def meminfo():
    try: return int([l for l in open("/proc/meminfo") if l.startswith("MemTotal")][0].split()[1])//1024
    except Exception: return 0
class H(http.server.BaseHTTPRequestHandler):
    protocol_version="HTTP/1.1"
    def send(s,code,obj):
        b=json.dumps(obj).encode(); s.send_response(code); s.send_header("Content-Type","application/json"); s.send_header("Content-Length",str(len(b))); s.end_headers(); s.wfile.write(b)
    def auth(s): return hmac.compare_digest(s.headers.get("Authorization","").replace("Bearer ","").strip(),TOKEN)
    def body(s):
        n=int(s.headers.get("Content-Length",0) or 0)
        try: return json.loads(s.rfile.read(min(n,100000)) or b"{}")
        except Exception: return {}
    def do_GET(s):
        try:
            u=urllib.parse.urlparse(s.path); p=u.path; qs=urllib.parse.parse_qs(u.query)
            if not s.auth(): return s.send(401,{"error":"bad token"})
            if p=="/info":
                rc,out=sh(["docker","version","--format","{{.Server.Version}}"],timeout=15)
                return s.send(200,{"docker":out if rc==0 else None,"docker_error":None if rc==0 else out[:200],"cpus":os.cpu_count(),"memory_mb":meminfo(),"hostname":socket.gethostname(),"servers":len(STATE)})
            if p=="/servers": return s.send(200,view())
            m=re.match(r"^/servers/([a-f0-9]+)/stats$",p)
            if m and m.group(1) in STATE:
                rc,out=sh(["docker","stats","--no-stream","--format","{{json .}}",cname(m.group(1))],timeout=20)
                try: j=json.loads(out); return s.send(200,{"cpu":j.get("CPUPerc"),"mem":j.get("MemUsage"),"memp":j.get("MemPerc")})
                except Exception: return s.send(200,{})
            if p=="/term/stream": return s.stream(qs)
            s.send(404,{"error":"not found"})
        except Exception as e: s.send(500,{"error":str(e)})
    def stream(s,qs):
        t=TERMS.get(qs.get("id",[""])[0])
        if not t: return s.send(404,{"error":"no terminal"})
        pos=int(qs.get("pos",["0"])[0]); s.send_response(200); s.send_header("Content-Type","text/event-stream"); s.send_header("Cache-Control","no-cache"); s.send_header("Connection","close"); s.end_headers(); s.close_connection=True
        try:
            while True:
                with t.cv:
                    if pos<t.base: pos=t.base
                    if pos-t.base>=len(t.buf) and t.alive: t.cv.wait(10)
                    chunks=t.buf[pos-t.base:]; alive=t.alive
                if chunks: pos+=len(chunks); s.wfile.write(("id: %d\ndata: %s\n\n"%(pos,json.dumps("".join(chunks)))).encode())
                elif not alive: s.wfile.write(b"event: end\ndata: {}\n\n"); s.wfile.flush(); return
                else: s.wfile.write(b": ping\n\n")
                s.wfile.flush()
        except Exception: return
    def do_POST(s):
        try:
            p=s.path; b=s.body()
            if not s.auth(): return s.send(401,{"error":"bad token"})
            if p=="/servers":
                sid=str(b.get("id",""));image=str(b.get("image",""));name=re.sub(r"[^a-z0-9-]","",str(b.get("hostname","server")).lower())[:30] or "server"
                mem=int(b.get("memory_mb",512));cpus=float(b.get("cpus",1));pw=str(b.get("password",""))
                if not SID.match(sid) or not IMG.match(image) or not re.match(r"^[A-Za-z0-9]{12,40}$",pw) or not 64<=mem<=262144 or not 0.1<=cpus<=128: return s.send(400,{"error":"invalid parameters"})
                if sid in STATE: return s.send(409,{"error":"exists"})
                with LOCK:
                    ssh=free_port(20000,29000); STATE[sid]={"ssh_port":ssh,"http_port":0,"status":"pulling"}; http_=free_port(ssh+1,29999); STATE[sid]["http_port"]=http_
                save(); threading.Thread(target=provision,args=(sid,image,mem,cpus,name,pw),daemon=True).start()
                return s.send(200,{"ssh_port":ssh,"http_port":http_})
            m=re.match(r"^/servers/([a-f0-9]+)/(start|stop|restart|delete)$",p)
            if m:
                sid,act=m.groups()
                if sid not in STATE: return s.send(404,{"error":"unknown server"})
                if act=="delete":
                    sh(["docker","rm","-f",cname(sid)],timeout=60)
                    with LOCK: STATE.pop(sid,None)
                    save(); return s.send(200,{"ok":True})
                rc,out=sh(["docker",act,cname(sid)],timeout=120)
                return s.send(200 if rc==0 else 400,{"ok":rc==0,"error":None if rc==0 else out[:300]})
            m=re.match(r"^/servers/([a-f0-9]+)/term$",p)
            if m:
                sid=m.group(1)
                if sid not in STATE: return s.send(404,{"error":"unknown server"})
                t=Term(["docker","exec","-i","-e","TERM=xterm-256color","-w","/root",cname(sid),"/bin/bash"]); TERMS[t.id]=t; return s.send(200,{"id":t.id})
            if p in("/term/input","/term/kill"):
                t=TERMS.get(b.get("id"))
                if not t: return s.send(404,{"error":"closed"})
                if p=="/term/kill": t.kill(); TERMS.pop(b.get("id"),None); return s.send(200,{"ok":True})
                try: t.write(str(b.get("data",""))); return s.send(200,{"ok":True})
                except Exception: return s.send(410,{"error":"closed"})
            s.send(404,{"error":"not found"})
        except Exception as e: s.send(500,{"error":str(e)})
    def log_message(s,*a): pass
if __name__=="__main__":
    print("BlazeNodes Wing listening on %s:%d"%(BIND,PORT))
    srv=http.server.ThreadingHTTPServer((BIND,PORT),H); srv.daemon_threads=True
    try: srv.serve_forever()
    except KeyboardInterrupt: pass
