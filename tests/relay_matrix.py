import http.server, json, os, pathlib, re, select, ssl, subprocess, sys, tempfile, threading, time

os.umask(0o077)
if len(sys.argv) != 4:
    raise SystemExit("usage: relay_matrix.py DERP_FIXTURE HOST_BIN JOIN_BIN")
fixture, host_bin, join_bin = (str(pathlib.Path(p).resolve()) for p in sys.argv[1:])
openssl = os.environ.get("OPENSSL", "openssl")

def ready_line(proc, seconds=12):
    if not select.select([proc.stdout], [], [], seconds)[0]:
        raise RuntimeError("startup deadline waiting for stdout")
    ln = proc.stdout.readline().strip()
    if not ln:
        raise RuntimeError(proc.stderr.read().decode(errors="replace")[:500])
    return ln

def read_until(proc, needle, buf_map, timeout=12):
    buf = buf_map.get(proc, b"")
    if needle in buf:
        return buf
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        rem = max(0.05, deadline - time.monotonic())
        r, _, _ = select.select([proc.stdout], [], [], rem)
        if not r:
            continue
        chunk = os.read(proc.stdout.fileno(), 4096)
        if not chunk:
            break
        buf += chunk
        buf_map[proc] = buf
        if needle in buf:
            return buf
    raise AssertionError(f"timeout waiting for {needle!r}; got {buf!r}")

with tempfile.TemporaryDirectory(prefix="tc4-interop.") as td:
    d = pathlib.Path(td)
    cert = d / "cert.pem"
    key = d / "tls.key"
    pw = d / "pass"
    bad_pw = d / "bad"
    tok = d / "invite"
    host_cwd = d / "host_cwd"; host_cwd.mkdir()
    cli_cwd = d / "cli_cwd"; cli_cwd.mkdir()

    pw.write_text("synthetic v4 relay test password\n")
    bad_pw.write_text("synthetic wrong v4 join password\n")

    subprocess.run([
        openssl, "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "1",
        "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
        "-keyout", str(key), "-out", str(cert)
    ], check=True, capture_output=True, timeout=10)

    relay = subprocess.Popen([fixture, str(cert), str(key)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    host = None
    mp = None
    try:
        port = int(ready_line(relay).rsplit(b":", 1)[1])

        class Map(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args): pass
            def do_GET(self):
                body = json.dumps({"Regions": {"301": {"RegionID": 301, "Nodes": [
                    {"HostName": "example.invalid", "STUNOnly": True},
                    {"HostName": "127.0.0.1", "DERPPort": port, "STUNPort": -1}
                ]}}}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        mp = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Map)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        mp.socket = ctx.wrap_socket(mp.socket, server_side=True)
        threading.Thread(target=mp.serve_forever, daemon=True).start()

        common = ["--relay-map", f"https://127.0.0.1:{mp.server_port}/derpmap.json", "--relay-ca-file", str(cert)]

        host = subprocess.Popen(
            [host_bin, "host", "--password-file", str(pw), *common],
            cwd=host_cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        invite = ready_line(host)
        assert invite.startswith(b"tc4.") and len(invite) == 148, f"invalid tc4 invite: {invite!r}"
        tok.write_bytes(invite + b"\n")

        # 1. Wrong password rejected fail-closed.
        bad_res = subprocess.run(
            [join_bin, "join", "--nick", "wrong", "--invite-file", str(tok), "--password-file", str(bad_pw), *common],
            cwd=cli_cwd, input=b"", stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20
        )
        assert bad_res.returncode != 0, "wrong password accepted"

        # 2. Out-of-band SAS verification hard gate + multi-party channel + separate DM consent
        alice = subprocess.Popen(
            [join_bin, "join", "--nick", "alice", "--invite-file", str(tok), "--password-file", str(pw), *common],
            cwd=cli_cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        bob = subprocess.Popen(
            [host_bin, "join", "--nick", "bob", "--invite-file", str(tok), "--password-file", str(pw), *common],
            cwd=cli_cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        try:
            bufs = {}
            a_out = read_until(alice, b"[UNVERIFIED]", bufs)
            b_out = read_until(bob, b"[UNVERIFIED]", bufs)

            # Before verification: send a channel message and attempt /dm -> MUST NOT leak to unverified peer.
            alice.stdin.write(b"UNVERIFIED_SECRET_SHOULD_NOT_ARRIVE\n/dm bob\n")
            alice.stdin.flush()
            a_blk = read_until(alice, b"verify first", bufs)
            assert b"blocked" in a_blk or b"not verified" in a_blk, a_blk

            # Extract peer IDs and 64-bit SAS codes from both sides (non-pasteable prompt format).
            pat = re.compile(rb"peer (#[0-9a-f]{4}) connected \[UNVERIFIED\] \xe2\x80\x94 your code: ([0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4})")
            ma = pat.search(a_out)
            mb = pat.search(b_out)
            assert ma and mb, (a_out, b_out)
            assert b"/verify " + ma.group(1) + b" " + ma.group(2) not in a_out, "must not print pasteable /verify command"
            bob_id_at_a, sas_a = ma.group(1), ma.group(2)
            alice_id_at_b, sas_b = mb.group(1), mb.group(2)
            assert sas_a == sas_b, (sas_a, sas_b)

            # Wrong SAS must fail closed.
            alice.stdin.write(b"/verify " + bob_id_at_a + b" 0000-0000-0000-0000\n")
            alice.stdin.flush()
            a_fail = read_until(alice, b"verification FAILED", bufs)
            assert b"UNVERIFIED" in a_fail, a_fail

            # Correct out-of-band SAS unlocks both peers and exchanges nicknames & #general Sender Keys.
            alice.stdin.write(b"/verify " + bob_id_at_a + b" " + sas_b + b"\n")
            alice.stdin.flush()
            bob.stdin.write(b"/verify " + alice_id_at_b + b" " + sas_a + b"\n")
            bob.stdin.flush()

            a_v = read_until(alice, b"is bob", bufs)
            b_v = read_until(bob, b"is alice", bufs)
            assert b"UNVERIFIED_SECRET_SHOULD_NOT_ARRIVE" not in b_v, "unverified message leaked!"

            # E2EE #general message after verification.
            alice.stdin.write(b"HELLO_GENERAL_V4\n")
            alice.stdin.flush()
            b_gen = read_until(bob, b"HELLO_GENERAL_V4", bufs)
            assert b"[#general] alice: HELLO_GENERAL_V4" in b_gen, b_gen

            # Open IRC-style multi-party channel #ops.
            alice.stdin.write(b"/join #ops\n")
            alice.stdin.flush()
            bob.stdin.write(b"/join #ops\n")
            bob.stdin.flush()
            time.sleep(0.35)
            bob.stdin.write(b"HELLO_OPS_CHANNEL\n")
            bob.stdin.flush()
            a_ops = read_until(alice, b"HELLO_OPS_CHANNEL", bufs)
            assert b"[#ops] bob: HELLO_OPS_CHANNEL" in a_ops, a_ops

            # Separate DM consent gate: /dm bob -> message before /accept is blocked -> /accept -> DM works!
            alice.stdin.write(b"/dm bob\n")
            alice.stdin.flush()
            read_until(bob, b"wants a PQ E2EE DM", bufs)
            alice.stdin.write(b"PRE_CONSENT_DM_MUST_BLOCK\n")
            alice.stdin.flush()
            a_wait = read_until(alice, b"waiting for peer to /accept", bufs)
            assert b"waiting for peer to /accept" in a_wait

            bob.stdin.write(b"/accept alice\n")
            bob.stdin.flush()
            read_until(alice, b"PQ E2EE DM active with bob", bufs)

            alice.stdin.write(b"E2EE_CONSENTED_DM_V4\n")
            alice.stdin.flush()
            b_dm = read_until(bob, b"E2EE_CONSENTED_DM_V4", bufs)
            assert b"PRE_CONSENT_DM_MUST_BLOCK" not in b_dm
            assert b"[DM @alice] alice: E2EE_CONSENTED_DM_V4" in b_dm, b_dm

            alice.stdin.close()
            bob.stdin.close()
            alice.wait(timeout=10)
            bob.wait(timeout=10)
        finally:
            for p in (alice, bob):
                if p.poll() is None:
                    p.kill()
                    p.wait(timeout=5)

        # 3. Preverified identity (--identity-file + --trusted-peers) auto-authenticates,
        # while a peer with an untrusted/changed key stays strictly UNVERIFIED.
        id_a = d / "a.id"; id_b = d / "b.id"; id_u = d / "u.id"
        pub_a = subprocess.run([join_bin, "keygen-id", str(id_a)], check=True, capture_output=True, text=True).stdout.strip()
        pub_b = subprocess.run([host_bin, "keygen-id", str(id_b)], check=True, capture_output=True, text=True).stdout.strip()
        subprocess.run([join_bin, "keygen-id", str(id_u)], check=True, capture_output=True, text=True)
        tp_a = d / "a.peers"; tp_a.write_text(pub_b + " bob\n")
        tp_b = d / "b.peers"; tp_b.write_text(pub_a + " alice\n")

        pa = subprocess.Popen(
            [join_bin, "join", "--nick", "alice", "--invite-file", str(tok), "--password-file", str(pw),
             "--identity-file", str(id_a), "--trusted-peers", str(tp_a), *common],
            cwd=cli_cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        pb = subprocess.Popen(
            [host_bin, "join", "--nick", "bob", "--invite-file", str(tok), "--password-file", str(pw),
             "--identity-file", str(id_b), "--trusted-peers", str(tp_b), *common],
            cwd=cli_cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        pu = subprocess.Popen(
            [join_bin, "join", "--nick", "mallory", "--invite-file", str(tok), "--password-file", str(pw),
             "--identity-file", str(id_u), *common],
            cwd=cli_cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        try:
            bufs2 = {}
            read_until(pa, b"is bob", bufs2)
            read_until(pb, b"is alice", bufs2)
            read_until(pa, b"[UNVERIFIED]", bufs2)
            time.sleep(0.3)
            pa.stdin.write(b"PREVERIFIED_ONLY_SECRET\n")
            pa.stdin.flush()
            b_got = read_until(pb, b"PREVERIFIED_ONLY_SECRET", bufs2)
            assert b"[#general] alice: PREVERIFIED_ONLY_SECRET" in b_got

            pa.stdin.close(); pb.stdin.close(); pu.stdin.close()
            pa.wait(timeout=10); pb.wait(timeout=10)
            u_out = pu.stdout.read()
            pu.wait(timeout=10)
            assert b"PREVERIFIED_ONLY_SECRET" not in u_out, "untrusted peer received channel plaintext!"
            assert b"alice" not in u_out and b"bob" not in u_out, "untrusted peer received nicknames!"
        finally:
            for p in (pa, pb, pu):
                if p.poll() is None:
                    p.kill()
                    p.wait(timeout=5)

        # Terminate host and inspect host stderr to verify blind-host & zero-IP-logging invariants.
        host.terminate()
        _, host_err = host.communicate(timeout=10)
        for forbidden in (b"alice", b"bob", b"mallory", b"HELLO_GENERAL_V4", b"HELLO_OPS_CHANNEL",
                          b"E2EE_CONSENTED_DM_V4", b"PREVERIFIED_ONLY_SECRET", b"127.0.0.1:"):
            assert forbidden not in host_err, f"host stderr leaked {forbidden!r}: {host_err!r}"
        assert b"P2P" in host_err, f"expected P2P upgrade on loopback, host stderr={host_err!r}"

        # Verify zero disk files written by host or clients.
        assert not list(host_cwd.iterdir()), f"host created files: {list(host_cwd.iterdir())}"
        assert not list(cli_cwd.iterdir()), f"client created files: {list(cli_cwd.iterdir())}"

        print(f"v4 interop matrix ({pathlib.Path(host_bin).name} host <-> {pathlib.Path(join_bin).name} client) PASSED: "
              "tc4 invite, P2P-by-default w/ TLS exporter, hard verification gate, separate DM consent, "
              "E2EE multi-party channels, preverified identities, blind host, zero disk history.")
    finally:
        if host and host.poll() is None:
            host.terminate()
            host.wait(timeout=10)
        if mp:
            mp.shutdown()
            mp.server_close()
        if relay.poll() is None:
            relay.terminate()
            relay.wait(timeout=8)
