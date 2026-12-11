from pathlib import Path
import os, select, socket, subprocess, sys, tempfile
b = str(Path(sys.argv[1]).resolve())
openssl = sys.argv[2]
os.umask(0o077)
def run(args, **kwargs):
    return subprocess.run(args, capture_output=True, timeout=15, **kwargs)
with tempfile.TemporaryDirectory(prefix="tailcat-c-test.") as tmp:
    d=Path(tmp); client=d/"client"; client.mkdir(); keys=d/"keys"; keys.mkdir(); logs=d/"logs"; logs.mkdir()
    cert=keys/"cert.pem"; tlskey=keys/"tls.key"; owner=keys/"owner.key"; pw=keys/"join"; bad=keys/"other"; unlock=keys/"unlock"
    pw.write_text("synthetic correct join passphrase\n")
    bad.write_text("synthetic not the join passphrase\n")
    unlock.write_text("synthetic distinct log phrase\n")
    assert run([b,"keygen",str(owner)]).returncode == 0
    c=run([openssl,"req","-x509","-nodes","-newkey","rsa:2048","-days","1","-subj","/CN=tailcat.test","-addext","subjectAltName=DNS:tailcat.test","-keyout",str(tlskey),"-out",str(cert)])
    assert c.returncode == 0, c.stderr
    sock=socket.socket(); sock.bind(("127.0.0.1",0)); port=str(sock.getsockname()[1]); sock.close()
    archive=logs/"room.enc"
    host_args=[b,"direct-host",port,"my-room",str(pw),str(cert),str(tlskey),str(archive),str(owner),str(unlock)]
    env={**os.environ,"TAILCAT_BIND_IP":"127.0.0.1"}
    def start():
        hp=subprocess.Popen(host_args,cwd=logs,env=env,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
        if not select.select([hp.stderr],[],[],10)[0] or b"listening" not in hp.stderr.readline():
            hp.kill(); raise RuntimeError("local TCP host failed to start")
        return hp
    def join(input=b"", room="my-room", pwfile=pw, name="tailcat.test"):
        return run([b,"direct-join","127.0.0.1",port,name,room,"bob",str(pwfile),str(cert)],input=input,cwd=client)
    host=start()
    try:
        r=join(b"TAILCAT_C_INTEGRATION_MARKER\n")
        assert r.returncode == 0 and b"TAILCAT_C_INTEGRATION_MARKER" in r.stdout,(r.returncode,r.stdout,r.stderr)
        for options in ({"room":"wrong-room"},{"pwfile":bad},{"name":"other.test"}):
            r=join(**options)
            assert r.returncode != 0 and b"TAILCAT_C_INTEGRATION_MARKER" not in r.stdout,options
        r=run([openssl,"s_client","-connect",f"127.0.0.1:{port}","-tls1_3","-groups","X25519","-CAfile",str(cert),"-verify_return_error"],input=b"")
        assert r.returncode != 0,(r.stdout,r.stderr)
    finally:
        host.terminate(); host.wait(timeout=5); host.stderr.close()
    assert b"TAILCAT_C_INTEGRATION_MARKER" not in archive.read_bytes()
    host=start()
    try:
        r=join()
        assert r.returncode == 0 and b"TAILCAT_C_INTEGRATION_MARKER" in r.stdout,(r.returncode,r.stdout,r.stderr)
        assert not list(client.iterdir()), "client created a file"
    finally:
        host.terminate(); host.wait(timeout=5); host.stderr.close()
print("C hybrid-only handshake, certificate identity, name/password gates, disk ciphertext, restart replay and client no-files checks passed.")

