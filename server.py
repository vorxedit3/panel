
import http.server, json, sqlite3, hashlib, hmac, secrets, os, re, socket, time, threading, urllib.request, urllib.error, urllib.parse, mimetypes
from concurrent.futures import ThreadPoolExecutor
HOSTED=os.environ.get("BN_HOSTED")=="1"
BASE=os.path.dirname(os.path.abspath(__file__)); PORT=int(os.environ.get("PORT",8000)); HOST=os.environ.get("HOST","0.0.0.0" if HOSTED else "127.0.0.1")
DATA=os.environ.get("BN_DATA") or os.path.join(os.path.expanduser("~"),".blazenodes-panel"); os.makedirs(DATA,exist_ok=True)
WING_TOKEN_FILE=os.environ.get("BN_WING_TOKEN_FILE","/var/lib/blazenodes-wing/token")
db=sqlite3.connect(os.path.join(DATA,"panel.db"),check_same_thread=False); dblock=threading.Lock()
def q(sql,a=(),commit=False):
    with dblock:
        c=db.execute(sql,a)
        if commit: db.commit()
        return c.fetchall()
def qi(sql,a=()):
    with dblock:
        c=db.execute(sql,a); db.commit(); return c.lastrowid
NCOLS="id,name,location,host,port,https,token,max_servers,enabled,public_host,join_code,join_exp,panel_url"
for t in ["users(name text primary key,display text,salt text,hash text,admin int default 0,max_servers int)",
 "sessions(token text primary key,user text,exp real)",
 "nodes(id integer primary key autoincrement,name text,location text,host text,port int,https int,token text,max_servers int,enabled int default 1,public_host text default '',join_code text default '',join_exp real default 0,panel_url text default '')",
 "images(id integer primary key autoincrement,name text,family text,image text,enabled int default 1)",
 "plans(id integer primary key autoincrement,name text,cpus real,memory_mb int,enabled int default 1)",
 "servers(id text primary key,user text,node_id int,name text,image_name text,plan_name text,ssh_port int,http_port int,pass text,created real)",
 "settings(k text primary key,v text)","logs(ts real,user text,action text)"]: q("create table if not exists "+t,commit=True)
for col,ddl in [("public_host","text default ''"),("join_code","text default ''"),("join_exp","real default 0"),("panel_url","text default ''")]:
    try: q("alter table nodes add column %s %s"%(col,ddl),commit=True)
    except Exception: pass
def setting(k,d=None):
    r=q("select v from settings where k=?",(k,)); return r[0][0] if r else d
def setset(k,v): q("insert or replace into settings values(?,?)",(k,str(v)),True)
if not q("select 1 from images"):
    for n,f,i in [("Ubuntu 24.04 LTS","ubuntu","ubuntu:24.04"),("Ubuntu 22.04 LTS","ubuntu","ubuntu:22.04"),("Debian 13 (Trixie)","debian","debian:13"),("Debian 12 (Bookworm)","debian","debian:12")]:
        q("insert into images(name,family,image) values(?,?,?)",(n,f,i))
    for n,c,m in [("Nano",0.5,512),("Small",1,1024),("Medium",2,2048),("Large",4,4096)]: q("insert into plans(name,cpus,memory_mb) values(?,?,?)",(n,c,m))
    db.commit()
def log(u,a): q("insert into logs values(?,?,?)",(time.time(),u,a),True)
def hp(p,s): return hashlib.pbkdf2_hmac("sha256",p.encode(),bytes.fromhex(s),100000).hex()
KF=os.path.join(DATA,"secret.key")
if not os.path.exists(KF): open(KF,"wb").write(secrets.token_bytes(32)); os.chmod(KF,0o600)
SK=open(KF,"rb").read()
def _ks(n,l): return b"".join(hmac.new(SK,n+i.to_bytes(4,"big"),"sha256").digest() for i in range(l//32+1))[:l]
def enc(s):
    n=secrets.token_bytes(16); b=s.encode(); c=bytes(x^y for x,y in zip(b,_ks(n,len(b)))); return (n+c+hmac.new(SK,n+c,"sha256").digest()).hex()
def dec(h):
    r=bytes.fromhex(h); n,c,t=r[:16],r[16:-32],r[-32:]
    if not hmac.compare_digest(t,hmac.new(SK,n+c,"sha256").digest()): raise ValueError("bad data")
    return bytes(x^y for x,y in zip(c,_ks(n,len(c)))).decode()
FAILS={}
def rate_ok(ip):
    now=time.time(); FAILS[ip]=[t for t in FAILS.get(ip,[]) if now-t<600]; return len(FAILS[ip])<10
class ApiError(Exception): pass
def node_url(n): return "%s://%s:%d"%("https" if n["https"] else "http",n["host"],n["port"])
def node_row(r): return dict(zip(NCOLS.split(","),r))
def get_node(i):
    r=q("select %s from nodes where id=?"%NCOLS,(i,)); return node_row(r[0]) if r else None
def agent(n,method,path,body=None,timeout=15,token=None):
    if not n["host"]: raise ApiError("Waiting for the node to finish installing.")
    tok=token if token is not None else dec(n["token"])
    r=urllib.request.Request(node_url(n)+path,data=json.dumps(body).encode() if body is not None else None,method=method,headers={"Authorization":"Bearer "+tok,"Content-Type":"application/json"})
    try:
        with urllib.request.urlopen(r,timeout=timeout) as x: t=x.read(); return json.loads(t) if t else {}
    except urllib.error.HTTPError as e:
        try: m=json.loads(e.read().decode()).get("error")
        except Exception: m=None
        raise ApiError("Node said: %s"%(m or "HTTP %d"%e.code))
    except Exception as e: raise ApiError("Node unreachable: %s"%getattr(e,"reason",e))
def node_info(n):
    if not n["host"]: return dict(online=False,pending=True,error="Waiting for the install command to finish on the node.")
    try: return dict(online=True,**agent(n,"GET","/info",timeout=4))
    except ApiError as e: return dict(online=False,error=str(e))
def detect_ip():
    if os.environ.get("BN_PUBLIC_HOST"): return os.environ["BN_PUBLIC_HOST"]
    try:
        s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.connect(("10.255.255.255",1)); ip=s.getsockname()[0]; s.close(); return ip
    except Exception: return socket.gethostname()
def auto_local_node():
    if setting("local_node_done")=="1": return
    try:
        if not os.path.exists(WING_TOKEN_FILE): return
        tok=open(WING_TOKEN_FILE).read().strip()
    except Exception: return
    if not tok: return
    port=int(os.environ.get("BN_WING_PORT",8443))
    qi("insert into nodes(name,location,host,port,https,token,max_servers,enabled,public_host) values(?,?,?,?,0,?,?,1,?)",("This machine","Local",os.environ.get("BN_WING_HOST","127.0.0.1"),port,enc(tok),20,detect_ip()))
    setset("local_node_done","1")
auto_local_node()
def user_limit(name):
    r=q("select max_servers from users where name=?",(name,))
    return r[0][0] if r and r[0][0] is not None else int(setting("user_limit","3"))
def live_states(rows):
    by={}
    for r in rows: by.setdefault(r[2],[]).append(r[0])
    out={}
    def work(nid):
        n=get_node(nid)
        if not n: return nid,None
        try: return nid,{s["id"]:s for s in agent(n,"GET","/servers",timeout=5)}
        except ApiError: return nid,None
    if by:
        with ThreadPoolExecutor(8) as ex:
            for nid,m in ex.map(work,list(by)): out[nid]=m
    return out
SCOLS="id,user,node_id,name,image_name,plan_name,ssh_port,http_port,pass,created"
def server_view(r,live,admin=False):
    s=dict(zip(SCOLS.split(","),r)); n=get_node(s["node_id"]); m=live.get(s["node_id"])
    st="node offline" if m is None else (m.get(s["id"]) or {}).get("status","missing"); err=None if not m else (m.get(s["id"]) or {}).get("error")
    out=dict(id=s["id"],name=s["name"],os=s["image_name"],plan=s["plan_name"],node=n["name"] if n else "(deleted)",location=n["location"] if n else "",host=(n["public_host"] or n["host"]) if n else "",ssh_port=s["ssh_port"],http_port=s["http_port"],status=st,error=err,created=s["created"])
    if admin: out["user"]=s["user"]
    return out
def join_command(n):
    if not n["join_code"] or n["join_exp"]<time.time(): return None
    return 'curl -fsSL "%s/node/install.sh?code=%s" | sudo sh'%(n["panel_url"].rstrip("/"),n["join_code"])
def agent_path():
    for p in (os.path.join(BASE,"..","wing","agent.py"),os.path.join(BASE,"wing","agent.py")):
        if os.path.exists(p): return p
INSTALL=r'''#!/bin/sh
# BlazeNodes node installer (generated by your panel). Run as root.
set -e
PANEL="__PANEL__"; CODE="__CODE__"; TOKEN="__TOKEN__"
say(){ printf '\033[1;33m==>\033[0m %s\n' "$1"; }
[ "$(id -u)" = 0 ] || { echo "Please run as root:  curl ... | sudo sh"; exit 1; }
command -v systemctl >/dev/null 2>&1 || { echo "systemd is required."; exit 1; }
if ! command -v python3 >/dev/null 2>&1; then say "Installing Python 3"; (apt-get update -qq && apt-get install -y -qq python3) || dnf install -y python3 || yum install -y python3; fi
if ! command -v curl >/dev/null 2>&1; then (apt-get install -y -qq curl) || dnf install -y curl || yum install -y curl; fi
if ! command -v docker >/dev/null 2>&1; then say "Installing Docker"; curl -fsSL https://get.docker.com | sh; fi
systemctl enable --now docker >/dev/null 2>&1 || true
say "Installing the BlazeNodes Wing agent"
mkdir -p /opt/blazenodes-wing /var/lib/blazenodes-wing
curl -fsSL "$PANEL/node/agent.py" -o /opt/blazenodes-wing/agent.py
printf '%s' "$TOKEN" > /var/lib/blazenodes-wing/token; chmod 600 /var/lib/blazenodes-wing/token
cat > /etc/systemd/system/blazenodes-wing.service <<EOF
[Unit]
Description=BlazeNodes Wing
After=docker.service network-online.target
Requires=docker.service
[Service]
ExecStart=/usr/bin/python3 /opt/blazenodes-wing/agent.py
Restart=always
Environment=WING_PORT=8443
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload; systemctl enable blazenodes-wing >/dev/null 2>&1; systemctl restart blazenodes-wing
if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then say "Opening firewall ports"; ufw allow 8443/tcp >/dev/null; ufw allow 20000:29999/tcp >/dev/null; fi
sleep 2
say "Telling the panel this node is ready"
curl -fsS -X POST "$PANEL/node/register?code=$CODE" >/dev/null && say "Done. Return to the panel: the node should show as Online." || echo "Could not reach the panel at $PANEL. Check the URL and try again."
'''
TERMS={}
class H(http.server.BaseHTTPRequestHandler):
    protocol_version="HTTP/1.1"
    def cip(s): return (s.headers.get("X-Forwarded-For","").split(",")[0].strip() if HOSTED else "") or s.client_address[0]
    def send(s,code,obj):
        b=json.dumps(obj).encode(); s.send_response(code); s.send_header("Content-Type","application/json"); s.send_header("Content-Length",str(len(b))); s.send_header("X-Content-Type-Options","nosniff"); s.end_headers(); s.wfile.write(b)
    def text(s,code,t,ct="text/plain; charset=utf-8"):
        b=t.encode() if isinstance(t,str) else t; s.send_response(code); s.send_header("Content-Type",ct); s.send_header("Content-Length",str(len(b))); s.end_headers(); s.wfile.write(b)
    def tok(s,qs=None): return s.headers.get("Authorization","").replace("Bearer ","").strip() or (qs or {}).get("t",[""])[0]
    def user(s,qs=None):
        r=q("select s.user,u.display,u.admin,s.exp from sessions s join users u on u.name=s.user where s.token=?",(s.tok(qs),))
        return dict(name=r[0][0],display=r[0][1],admin=bool(r[0][2])) if r and r[0][3]>time.time() else None
    def body(s):
        n=int(s.headers.get("Content-Length",0) or 0)
        try: return json.loads(s.rfile.read(min(n,100000)) or b"{}")
        except Exception: return {}
    def relay(s,u,qs):
        t=TERMS.get(u["name"])
        if not t or t["id"]!=qs.get("id",[""])[0]: return s.send(404,{"error":"No such terminal"})
        n=get_node(t["node"])
        if not n: return s.send(404,{"error":"Node removed"})
        try:
            r=urllib.request.Request(node_url(n)+"/term/stream?id=%s&pos=%s"%(t["aid"],qs.get("pos",["0"])[0]),headers={"Authorization":"Bearer "+dec(n["token"])})
            resp=urllib.request.urlopen(r,timeout=60)
        except Exception: return s.send(502,{"error":"Node unreachable"})
        s.send_response(200); s.send_header("Content-Type","text/event-stream"); s.send_header("Cache-Control","no-cache"); s.send_header("X-Accel-Buffering","no"); s.send_header("Connection","close"); s.end_headers(); s.close_connection=True
        try:
            for line in resp: s.wfile.write(line); s.wfile.flush()
        except Exception: pass
    def do_GET(s):
        try:
            pu=urllib.parse.urlparse(s.path); p=pu.path; qs=urllib.parse.parse_qs(pu.query)
            if p=="/healthz": return s.send(200,{"ok":True})
            if p=="/node/agent.py":
                ap=agent_path()
                return s.text(200,open(ap,"rb").read()) if ap else s.text(404,"agent not found")
            if p=="/node/install.sh":
                code=qs.get("code",[""])[0]; r=q("select %s from nodes where join_code=? and join_code!=''"%NCOLS,(code,)); n=node_row(r[0]) if r else None
                if not n or n["join_exp"]<time.time(): return s.text(404,"echo 'This install link is invalid or expired. Generate a new one in the panel.'; exit 1\n")
                return s.text(200,INSTALL.replace("__PANEL__",n["panel_url"].rstrip("/")).replace("__CODE__",code).replace("__TOKEN__",dec(n["token"])))
            if p=="/api/config": return s.send(200,{"hosted":HOSTED,"registration":setting("registration","1")=="1","first_run":not q("select 1 from users limit 1")})
            if p.startswith("/api/"):
                u=s.user(qs)
                if not u: return s.send(401,{"error":"Please log in again."})
                me=u["name"]
                if p=="/api/me": return s.send(200,dict(u,limit=user_limit(me)))
                if p=="/api/catalog":
                    nodes=[node_row(r) for r in q("select %s from nodes where enabled=1 and host!=''"%NCOLS)]
                    with ThreadPoolExecutor(8) as ex: infos=list(ex.map(node_info,nodes))
                    cnt=dict(q("select node_id,count(*) from servers group by node_id"))
                    nl=[dict(id=n["id"],name=n["name"],location=n["location"],online=i["online"],used=cnt.get(n["id"],0),max=n["max_servers"],cpus=i.get("cpus"),memory_mb=i.get("memory_mb")) for n,i in zip(nodes,infos)]
                    return s.send(200,dict(nodes=nl,images=[dict(id=r[0],name=r[1],family=r[2]) for r in q("select id,name,family from images where enabled=1")],plans=[dict(id=r[0],name=r[1],cpus=r[2],memory_mb=r[3]) for r in q("select id,name,cpus,memory_mb from plans where enabled=1")],
                        limit=user_limit(me),count=q("select count(*) from servers where user=?",(me,))[0][0]))
                if p=="/api/servers":
                    rows=q("select %s from servers where user=? order by created desc"%SCOLS,(me,)); live=live_states(rows); return s.send(200,[server_view(r,live) for r in rows])
                if p=="/api/servers/get":
                    rows=q("select %s from servers where id=? and user=?"%SCOLS,(qs.get("id",[""])[0],me))
                    return s.send(200,server_view(rows[0],live_states(rows))) if rows else s.send(404,{"error":"Server not found."})
                if p=="/api/servers/secret":
                    r=q("select pass from servers where id=? and user=?",(qs.get("id",[""])[0],me))
                    return s.send(200,{"password":dec(r[0][0])}) if r else s.send(404,{"error":"Not found"})
                if p=="/api/servers/stats":
                    r=q("select node_id,id from servers where id=? and user=?",(qs.get("id",[""])[0],me)); n=get_node(r[0][0]) if r else None
                    if not n: return s.send(404,{"error":"Not found"})
                    try: return s.send(200,agent(n,"GET","/servers/%s/stats"%r[0][1],timeout=20))
                    except ApiError: return s.send(200,{})
                if p=="/api/activity": return s.send(200,[dict(ts=a,user=b,action=c) for a,b,c in q("select ts,user,action from logs where user=? order by ts desc limit 40",(me,))])
                if p=="/api/term/stream": return s.relay(u,qs)
                if p.startswith("/api/admin/"):
                    if not u["admin"]: return s.send(403,{"error":"Admins only."})
                    if p=="/api/admin/nodes":
                        nodes=[node_row(r) for r in q("select %s from nodes"%NCOLS)]
                        with ThreadPoolExecutor(8) as ex: infos=list(ex.map(node_info,nodes))
                        cnt=dict(q("select node_id,count(*) from servers group by node_id"))
                        return s.send(200,[dict({k:v for k,v in n.items() if k not in("token","join_code","join_exp")},info=i,used=cnt.get(n["id"],0),command=join_command(n),expired=bool(n["join_code"]) and n["join_exp"]<time.time()) for n,i in zip(nodes,infos)])
                    if p=="/api/admin/images": return s.send(200,[dict(id=r[0],name=r[1],family=r[2],image=r[3],enabled=bool(r[4])) for r in q("select id,name,family,image,enabled from images")])
                    if p=="/api/admin/plans": return s.send(200,[dict(id=r[0],name=r[1],cpus=r[2],memory_mb=r[3],enabled=bool(r[4])) for r in q("select id,name,cpus,memory_mb,enabled from plans")])
                    if p=="/api/admin/users":
                        cnt=dict(q("select user,count(*) from servers group by user"))
                        return s.send(200,[dict(name=r[0],display=r[1],admin=bool(r[2]),servers=cnt.get(r[0],0),limit=user_limit(r[0])) for r in q("select name,display,admin,max_servers from users")])
                    if p=="/api/admin/servers":
                        rows=q("select %s from servers order by created desc"%SCOLS); live=live_states(rows); return s.send(200,[server_view(r,live,True) for r in rows])
                    if p=="/api/admin/settings": return s.send(200,{"user_limit":int(setting("user_limit","3")),"registration":setting("registration","1")=="1"})
                return s.send(404,{"error":"Not found"})
            sd=os.path.join(BASE,"static"); f=os.path.normpath(os.path.join(sd,"index.html" if p=="/" else p.lstrip("/")))
            if not f.startswith(sd) or not os.path.isfile(f): return s.send(404,{"error":"Not found"})
            d=open(f,"rb").read(); s.send_response(200); s.send_header("Content-Type",(mimetypes.guess_type(f)[0] or "application/octet-stream")+("; charset=utf-8" if f.endswith((".html",".css",".js")) else "")); s.send_header("Content-Length",str(len(d))); s.send_header("Cache-Control","no-cache"); s.send_header("X-Content-Type-Options","nosniff"); s.end_headers(); s.wfile.write(d)
        except Exception as e:
            try: s.send(500,{"error":"Server error: "+str(e)})
            except Exception: pass
    def delete_server(s,sid,force=False):
        r=q("select node_id from servers where id=?",(sid,)); n=get_node(r[0][0]) if r else None
        if n:
            try: agent(n,"POST","/servers/%s/delete"%sid,{},timeout=60)
            except ApiError as e:
                if not force and "unknown server" not in str(e): raise
        q("delete from servers where id=?",(sid,),True)
    def do_POST(s):
        try:
            p=s.path; b=s.body()
            if p.startswith("/node/register"):
                code=urllib.parse.parse_qs(urllib.parse.urlparse(p).query).get("code",[""])[0]
                r=q("select %s from nodes where join_code=? and join_code!=''"%NCOLS,(code,)); n=node_row(r[0]) if r else None
                if not n or n["join_exp"]<time.time(): return s.send(404,{"error":"Invalid or expired code."})
                ip=s.client_address[0] if not HOSTED else s.cip(); n["host"]=ip; n["port"]=8443; n["https"]=0
                try: agent(n,"GET","/info",timeout=8)
                except ApiError as e: return s.send(400,{"error":"Panel could not reach the node at %s:8443. Open that port. (%s)"%(ip,e)})
                q("update nodes set host=?,port=8443,public_host=case when public_host='' then ? else public_host end,join_code='',join_exp=0 where id=?",(ip,ip,n["id"]),True); return s.send(200,{"ok":True})
            if p in("/api/register","/api/login"):
                ip=s.cip()
                if not rate_ok(ip): return s.send(429,{"error":"Too many attempts. Try again in a few minutes."})
                disp=str(b.get("username","")).strip(); n=disp.lower(); pw=str(b.get("password",""))
                if p=="/api/register":
                    first=not q("select 1 from users limit 1")
                    if not first and setting("registration","1")!="1": return s.send(403,{"error":"Registration is closed by the admin."})
                    if len(n)<3 or len(n)>24 or not n.replace("_","").replace("-","").replace(".","").isalnum(): return s.send(400,{"error":"Username must be 3-24 letters, numbers, _ . or -"})
                    if len(pw)<(8 if HOSTED else 6): return s.send(400,{"error":"Password must be at least %d characters."%(8 if HOSTED else 6)})
                    if q("select 1 from users where name=?",(n,)): return s.send(409,{"error":"That ID is already taken. Try logging in."})
                    salt=secrets.token_hex(16); q("insert into users(name,display,salt,hash,admin) values(?,?,?,?,?)",(n,disp,salt,hp(pw,salt),1 if first else 0),True); log(n,"Created account"+(" (admin)" if first else ""))
                else:
                    r=q("select salt,hash,display from users where name=?",(n,))
                    if not r: FAILS.setdefault(ip,[]).append(time.time()); return s.send(401,{"error":"No account with that ID. Create one first."})
                    if not secrets.compare_digest(r[0][1],hp(pw,r[0][0])): FAILS.setdefault(ip,[]).append(time.time()); log(n,"Failed login"); return s.send(401,{"error":"Wrong password."})
                    disp=r[0][2]; log(n,"Logged in")
                t=secrets.token_hex(24); q("insert into sessions values(?,?,?)",(t,n,time.time()+30*86400),True); return s.send(200,{"token":t,"name":disp})
            u=s.user()
            if not u: return s.send(401,{"error":"Please log in again."})
            me=u["name"]
            if p=="/api/logout": q("delete from sessions where token=?",(s.tok(),),True); return s.send(200,{"ok":True})
            if p=="/api/servers/create":
                name=str(b.get("name","")).strip()
                if not name or len(name)>30 or not all(c.isalnum() or c in "-." for c in name): return s.send(400,{"error":"Name: letters, numbers, - and . only (max 30)."})
                n=get_node(b.get("node_id")); im=q("select name,image from images where id=? and enabled=1",(b.get("image_id"),)); pl=q("select name,cpus,memory_mb from plans where id=? and enabled=1",(b.get("plan_id"),))
                if not n or not n["enabled"] or not n["host"]: return s.send(400,{"error":"Choose an available node."})
                if not im or not pl: return s.send(400,{"error":"Choose an operating system and a plan."})
                if q("select count(*) from servers where user=?",(me,))[0][0]>=user_limit(me): return s.send(400,{"error":"You reached your server limit (%d). Delete one first."%user_limit(me)})
                if q("select count(*) from servers where node_id=?",(n["id"],))[0][0]>=n["max_servers"]: return s.send(400,{"error":"That node is full. Pick another."})
                sid=secrets.token_hex(6); pw=secrets.token_hex(8)+"Aa"
                try: r=agent(n,"POST","/servers",{"id":sid,"image":im[0][1],"memory_mb":pl[0][2],"cpus":pl[0][1],"hostname":name,"password":pw},timeout=20)
                except ApiError as e: return s.send(400,{"error":str(e)})
                q("insert into servers values(?,?,?,?,?,?,?,?,?,?)",(sid,me,n["id"],name,im[0][0],pl[0][0],r["ssh_port"],r["http_port"],enc(pw),time.time()),True); log(me,"Created server %s (%s) on %s"%(name,im[0][0],n["name"]))
                return s.send(200,{"ok":True,"id":sid})
            if p=="/api/servers/action":
                act=b.get("action"); r=q("select node_id,name from servers where id=? and user=?",(b.get("id"),me)); n=get_node(r[0][0]) if r else None
                if not r: return s.send(404,{"error":"Server not found."})
                if act not in("start","stop","restart","delete"): return s.send(400,{"error":"Bad action"})
                try:
                    if act=="delete": s.delete_server(b["id"])
                    else: agent(n,"POST","/servers/%s/%s"%(b["id"],act),{},timeout=120)
                except ApiError as e: return s.send(400,{"error":str(e)})
                log(me,"%s server %s"%(act.capitalize(),r[0][1])); return s.send(200,{"ok":True})
            if p=="/api/term/new":
                r=q("select node_id,id,name from servers where id=? and user=?",(b.get("id"),me)); n=get_node(r[0][0]) if r else None
                if not n: return s.send(404,{"error":"Server not found."})
                old=TERMS.pop(me,None)
                if old:
                    on=get_node(old["node"])
                    try: agent(on,"POST","/term/kill",{"id":old["aid"]},timeout=5)
                    except Exception: pass
                try: a=agent(n,"POST","/servers/%s/term"%r[0][1],{},timeout=15)
                except ApiError as e: return s.send(400,{"error":str(e)})
                tid=secrets.token_hex(8); TERMS[me]={"id":tid,"aid":a["id"],"node":n["id"]}; log(me,"Opened console to "+r[0][2]); return s.send(200,{"id":tid,"host":"root@"+r[0][2]})
            if p in("/api/term/input","/api/term/interrupt"):
                t=TERMS.get(me)
                if not t or t["id"]!=b.get("id"): return s.send(404,{"error":"Console closed"})
                n=get_node(t["node"])
                try:
                    if p.endswith("input"): agent(n,"POST","/term/input",{"id":t["aid"],"data":str(b.get("data",""))},timeout=10)
                    else: agent(n,"POST","/term/kill",{"id":t["aid"]},timeout=10)
                except ApiError as e: return s.send(410,{"error":str(e)})
                return s.send(200,{"ok":True,"restart":True})
            if p.startswith("/api/admin/"):
                if not u["admin"]: return s.send(403,{"error":"Admins only."})
                if p in("/api/admin/nodes/create","/api/admin/nodes/rejoin"):
                    pu=str(b.get("panel_url","")).strip().rstrip("/")
                    if not re.match(r"^https?://[^\s/]+(/.*)?$",pu): return s.send(400,{"error":"Enter the panel address the node can reach, like http://203.0.113.5:8000"})
                    code=secrets.token_urlsafe(18)
                    if p.endswith("rejoin"):
                        q("update nodes set join_code=?,join_exp=?,panel_url=? where id=?",(code,time.time()+3600,pu,b.get("id")),True); nid=b.get("id")
                    else:
                        name=str(b.get("name","")).strip()[:40]
                        if not name: return s.send(400,{"error":"Give the node a name."})
                        try: mx=int(b.get("max_servers") or 20)
                        except ValueError: return s.send(400,{"error":"Limit must be a number."})
                        nid=qi("insert into nodes(name,location,host,port,https,token,max_servers,enabled,join_code,join_exp,panel_url) values(?,?,?,?,0,?,?,1,?,?,?)",(name,str(b.get("location",""))[:40],"",8443,enc(secrets.token_hex(24)),mx,code,time.time()+3600,pu))
                    log(me,"Prepared node install"); return s.send(200,{"ok":True,"id":nid,"command":join_command(get_node(nid))})
                if p=="/api/admin/nodes/test":
                    try: port=int(b.get("port") or 8443)
                    except ValueError: return s.send(400,{"error":"Invalid port."})
                    tok=str(b.get("token","")).strip()
                    if not tok and b.get("id"): tok=dec(get_node(b["id"])["token"])
                    n=dict(host=str(b.get("host","")).strip(),port=port,https=1 if b.get("https") else 0)
                    try: return s.send(200,{"ok":True,"info":agent(n,"GET","/info",timeout=8,token=tok)})
                    except ApiError as e: return s.send(400,{"error":str(e)})
                if p=="/api/admin/nodes/save":
                    host=str(b.get("host","")).strip(); name=str(b.get("name","")).strip()[:40]
                    if not host or not name or any(c in host for c in " /;|&$`'\"<>@"): return s.send(400,{"error":"Enter a node name and a valid host or IP."})
                    try: port=int(b.get("port") or 8443); mx=int(b.get("max_servers") or 20)
                    except ValueError: return s.send(400,{"error":"Port and limit must be numbers."})
                    tok=str(b.get("token","")).strip(); ph=str(b.get("public_host","")).strip()[:100]
                    if b.get("id"):
                        if tok: q("update nodes set token=? where id=?",(enc(tok),b["id"]),True)
                        q("update nodes set name=?,location=?,host=?,port=?,https=?,max_servers=?,enabled=?,public_host=? where id=?",(name,str(b.get("location",""))[:40],host,port,1 if b.get("https") else 0,mx,1 if b.get("enabled",True) else 0,ph,b["id"]),True)
                    else:
                        if not tok: return s.send(400,{"error":"Paste the node token."})
                        qi("insert into nodes(name,location,host,port,https,token,max_servers,enabled,public_host) values(?,?,?,?,?,?,?,1,?)",(name,str(b.get("location",""))[:40],host,port,1 if b.get("https") else 0,enc(tok),mx,ph))
                    log(me,"Saved node "+name); return s.send(200,{"ok":True})
                if p=="/api/admin/nodes/delete":
                    if q("select count(*) from servers where node_id=?",(b.get("id"),))[0][0]: return s.send(400,{"error":"This node still has servers. Delete them first."})
                    q("delete from nodes where id=?",(b.get("id"),),True); log(me,"Removed a node"); return s.send(200,{"ok":True})
                if p=="/api/admin/images/save":
                    name=str(b.get("name","")).strip()[:40]; im=str(b.get("image","")).strip(); fam=str(b.get("family") or "other")[:12]
                    if not name or not re.match(r"^[a-z0-9][a-z0-9._/\-]*(:[A-Za-z0-9._\-]+)?$",im): return s.send(400,{"error":"Enter a name and a valid Docker image like ubuntu:24.04."})
                    if b.get("id"): q("update images set name=?,family=?,image=?,enabled=? where id=?",(name,fam,im,1 if b.get("enabled",True) else 0,b["id"]),True)
                    else: qi("insert into images(name,family,image) values(?,?,?)",(name,fam,im))
                    return s.send(200,{"ok":True})
                if p=="/api/admin/images/delete": q("delete from images where id=?",(b.get("id"),),True); return s.send(200,{"ok":True})
                if p=="/api/admin/plans/save":
                    try: c=float(b.get("cpus")); m=int(b.get("memory_mb"))
                    except (TypeError,ValueError): return s.send(400,{"error":"CPU and memory must be numbers."})
                    name=str(b.get("name","")).strip()[:30]
                    if not name or not 0.1<=c<=128 or not 64<=m<=262144: return s.send(400,{"error":"Name required. CPU 0.1-128, memory 64-262144 MB."})
                    if b.get("id"): q("update plans set name=?,cpus=?,memory_mb=?,enabled=? where id=?",(name,c,m,1 if b.get("enabled",True) else 0,b["id"]),True)
                    else: qi("insert into plans(name,cpus,memory_mb) values(?,?,?)",(name,c,m))
                    return s.send(200,{"ok":True})
                if p=="/api/admin/plans/delete": q("delete from plans where id=?",(b.get("id"),),True); return s.send(200,{"ok":True})
                if p=="/api/admin/settings":
                    try: setset("user_limit",max(0,int(b.get("user_limit"))))
                    except (TypeError,ValueError): return s.send(400,{"error":"Limit must be a number."})
                    setset("registration","1" if b.get("registration") else "0"); return s.send(200,{"ok":True})
                if p=="/api/admin/users/limit":
                    try: v=int(b.get("limit"))
                    except (TypeError,ValueError): return s.send(400,{"error":"Limit must be a number."})
                    q("update users set max_servers=? where name=?",(v,b.get("name")),True); return s.send(200,{"ok":True})
                if p=="/api/admin/users/delete":
                    nm=str(b.get("name",""))
                    if nm==me: return s.send(400,{"error":"You cannot delete yourself."})
                    for (sid,) in q("select id from servers where user=?",(nm,)):
                        try: s.delete_server(sid,True)
                        except Exception: pass
                    q("delete from users where name=?",(nm,)); q("delete from sessions where user=?",(nm,),True); log(me,"Deleted user "+nm); return s.send(200,{"ok":True})
                if p=="/api/admin/servers/delete":
                    try: s.delete_server(str(b.get("id")),bool(b.get("force")))
                    except ApiError as e: return s.send(400,{"error":str(e)+" (use force delete if the node is gone)"})
                    log(me,"Admin deleted server "+str(b.get("id"))); return s.send(200,{"ok":True})
            s.send(404,{"error":"Not found"})
        except Exception as e:
            try: s.send(500,{"error":"Server error: "+str(e)})
            except Exception: pass
    def log_message(s,*a): pass
if __name__=="__main__":
    srv=http.server.ThreadingHTTPServer((HOST,PORT),H); srv.daemon_threads=True
    print("BlazeNodes Panel on %s:%d. The first account created becomes admin."%(HOST,PORT))
    try: srv.serve_forever()
    except KeyboardInterrupt: pass
