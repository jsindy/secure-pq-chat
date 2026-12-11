import http.server,json,os,pathlib,select,ssl,subprocess,sys,tempfile,threading,time
os.umask(0o077)
if len(sys.argv) != 4:
 raise SystemExit("usage: relay_matrix.py DERP_FIXTURE HOST_BIN JOIN_BIN")
fixture, host_bin, join_bin = sys.argv[1:]
openssl = os.environ.get("OPENSSL", "openssl")
def ready(proc,seconds=12):
 if not select.select([proc.stdout],[],[],seconds)[0]:raise RuntimeError("test startup deadline")
 ln=proc.stdout.readline().strip()
 if not ln:raise RuntimeError(proc.stderr.read().decode()[:500])
 return ln
with tempfile.TemporaryDirectory(prefix="tc-native-local.") as td:
 d=pathlib.Path(td); cert=d/"cert.pem"; key=d/"tls.key"; p=d/"pass"; bad=d/"bad"; tok=d/"invite"
 p.write_text("synthetic relay test password\n");bad.write_text("synthetic wrong join password\n")
 subprocess.run([openssl,"req","-x509","-nodes","-newkey","rsa:2048","-days","1","-subj","/CN=localhost","-addext","subjectAltName=IP:127.0.0.1","-keyout",str(key),"-out",str(cert)],check=True,capture_output=True,timeout=10)
 relay=subprocess.Popen([fixture,str(cert),str(key)],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
 host=None; mp=None
 try:
  port=int(ready(relay).rsplit(b":",1)[1])
  class Map(http.server.BaseHTTPRequestHandler):
   def log_message(self,*args):pass
   def do_GET(self):
    b=json.dumps({"Regions":{"301":{"RegionID":301,"Nodes":[{"HostName":"example.invalid","STUNOnly":True},{"HostName":"127.0.0.1","DERPPort":port}]}}}).encode()
    self.send_response(200);self.send_header("Content-Type","application/json");self.send_header("Content-Length",str(len(b)));self.end_headers();self.wfile.write(b)
  mp=http.server.ThreadingHTTPServer(("127.0.0.1",0),Map)
  ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(cert,key)
  mp.socket=ctx.wrap_socket(mp.socket,server_side=True)
  threading.Thread(target=mp.serve_forever,daemon=True).start()
  args=["--relay-map",f"https://127.0.0.1:{mp.server_port}/derpmap.json","--relay-ca-file",str(cert)]
  host=subprocess.Popen([host_bin,"host","--password-file",str(p),*args],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
  invite=ready(host)
  assert invite.startswith(b"tc3.") and len(invite)==148,"invalid generated invite"
  tok.write_bytes(invite+b"\n")
  def join(nick,password,data):
   return subprocess.run([join_bin,"join","--invite-file",str(tok),"--password-file",str(password),"--nick",nick,*args],input=data,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=25)
  wait_secs=int(os.environ.get("RELAY_IDLE_SECONDS","0"))
  if wait_secs:
   assert 0 < wait_secs <= 90
   command=[join_bin,"join","--invite-file",str(tok),"--password-file",str(p),"--nick","first",*args]
   with subprocess.Popen(command,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE) as proc:
    try:
     time.sleep(wait_secs)
     out,err=proc.communicate(b"TAILCAT_NATIVE_LOCAL_ECHO\n",timeout=25)
     s=subprocess.CompletedProcess(command,proc.returncode,out,err)
    finally:
     if proc.poll() is None:proc.kill()
  else:
   s=join("first",p,b"TAILCAT_NATIVE_LOCAL_ECHO\n")
  assert s.returncode==0 and b"TAILCAT_NATIVE_LOCAL_ECHO" in s.stdout,(s.returncode,s.stderr[:450])
  assert b"DERP; hybrid TLS ready" in s.stderr
  r=join("wrong",bad,b"")
  assert r.returncode!=0 and b"TAILCAT_NATIVE_LOCAL_ECHO" not in r.stdout
  r=join("second",p,b"")
  assert r.returncode==0 and b"TAILCAT_NATIVE_LOCAL_ECHO" in r.stdout,(r.returncode,r.stderr[:450])
  # The same nickname should be available again after normal client exit.
  r=join("first",p,b"")
  assert r.returncode==0 and b"TAILCAT_NATIVE_LOCAL_ECHO" in r.stdout,(r.returncode,r.stderr[:450])
  # Presence notices: an active peer sees another peer join and leave without breaking wire compat.
  watcher=subprocess.Popen([join_bin,"join","--invite-file",str(tok),"--password-file",str(p),"--nick","watcher",*args],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
  try:
   assert ready(watcher,12) # history replay confirms watcher is active
   v=join("visitor",p,b"")
   assert v.returncode==0,(v.returncode,v.stderr[:450])
   out,err=watcher.communicate(b"WATCHER_DONE\n",timeout=15)
   assert watcher.returncode==0,(watcher.returncode,err[:450])
   assert b"*: visitor joined" in out and b"*: visitor left" in out,out
  finally:
   if watcher.poll() is None:watcher.kill()
  print("Local DERP: invite-only discovery, hybrid TLS, chat, authorized replay, presence and same-nick rejoin passed.")
 finally:
  if host and host.poll() is None:host.terminate();host.wait(timeout=12)
  if mp:mp.shutdown();mp.server_close()
  if relay.poll() is None:relay.terminate();relay.wait(timeout=8)

