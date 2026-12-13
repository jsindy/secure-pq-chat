import base64, http.server, json, os, pathlib, re, select, ssl, stat, subprocess, sys, tempfile, threading, time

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

def wait_for_conditions(procs, predicates, buf_map, timeout=25):
    """Drain stdout from all procs concurrently until all (proc, pred) succeed."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if all(pred(buf_map.get(p, b"")) for p, pred in predicates):
            return
        fds = [p.stdout for p in procs if p.poll() is None or p.stdout is not None]
        open_procs = {p.stdout.fileno(): p for p in procs if p.stdout and not p.stdout.closed}
        if not open_procs:
            break
        rem = min(0.1, max(0.01, deadline - time.monotonic()))
        r, _, _ = select.select(list(open_procs.keys()), [], [], rem)
        for fd in r:
            p = open_procs[fd]
            chunk = os.read(fd, 8192)
            if chunk:
                buf_map[p] = buf_map.get(p, b"") + chunk
    failed = [(i, buf_map.get(p, b"")[-300:]) for i, (p, pred) in enumerate(predicates) if not pred(buf_map.get(p, b""))]
    raise AssertionError(f"timeout waiting for multi-peer conditions; failed={failed!r}")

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
            [host_bin, "host", "--password-file", str(pw), "--no-save", *common],
            cwd=host_cwd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE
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

            # Initiating /close on a DM wipes in-memory DM history on BOTH initiator and remote peer.
            alice.stdin.write(b"/close\n")
            alice.stdin.flush()
            a_closed = read_until(alice, b"closed DM with bob (history wiped)", bufs)
            b_closed = read_until(bob, b"alice closed the DM (history wiped)", bufs)
            assert b"closed DM with bob (history wiped)" in a_closed, a_closed
            assert b"alice closed the DM (history wiped)" in b_closed, b_closed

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

        # 4. Mixed Go + C 20-participant room using #<server_key> + 21st late joiner + DM upgrade
        rk_b64 = base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=")
        assert len(rk_b64) == 43
        share_invite = invite + b"#" + rk_b64
        rk_tok = d / "invite_rk"
        rk_tok.write_bytes(share_invite + b"\n")

        peers20 = []
        bufs4 = {}
        late_peer = None
        try:
            for idx in range(1, 21):
                nick = f"u{idx:02d}"
                bin_path = join_bin if (idx % 2 == 1) else host_bin
                p = subprocess.Popen(
                    [bin_path, "join", "--nick", nick, "--invite-file", str(rk_tok), "--password-file", str(pw), *common],
                    cwd=cli_cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE
                )
                peers20.append((nick, p))

            all_p = [p for _, p in peers20]
            # Wait until peer u01 sees all 19 other peers as [SERVER MEMBER] AND every peer sees u01 as [SERVER MEMBER].
            preds = []
            for idx in range(2, 21):
                target = f"is u{idx:02d} [SERVER MEMBER]".encode()
                preds.append((peers20[0][1], lambda b, t=target: t in b))
            for idx in range(1, 20):
                preds.append((peers20[idx][1], lambda b: b"is u01 [SERVER MEMBER]" in b))
            wait_for_conditions(all_p, preds, bufs4, timeout=30)

            # Give Sender Keys a short moment to settle across all 20 peers, then broadcast from u01 (0 /verify commands!).
            time.sleep(0.35)
            u01 = peers20[0][1]
            u02 = peers20[1][1]
            u01.stdin.write(b"ROOMKEY_BROADCAST_20\n")
            u01.stdin.flush()
            wait_for_conditions(
                all_p,
                [(p, lambda b: b"[#general] u01: ROOMKEY_BROADCAST_20" in b) for _, p in peers20[1:]],
                bufs4, timeout=20
            )

            # Multi-party /join #ops between mixed Go and C room members with 0 /verify commands.
            u01.stdin.write(b"/join #ops\n")
            u01.stdin.flush()
            u02.stdin.write(b"/join #ops\n")
            u02.stdin.flush()
            time.sleep(0.8)
            u02.stdin.write(b"ROOMKEY_OPS_MSG\n")
            u02.stdin.flush()
            wait_for_conditions(all_p, [(u01, lambda b: b"[#ops] u02: ROOMKEY_OPS_MSG" in b)], bufs4, timeout=15)

            # /invite reprints the copy-pasteable shareable invite.
            u01.stdin.write(b"/invite\n")
            u01.stdin.flush()
            wait_for_conditions(all_p, [(u01, lambda b: (b"Share server invite: " + share_invite) in b)], bufs4, timeout=10)

            # 21st late joiner receives new messages only (cannot decrypt earlier ROOMKEY_BROADCAST_20).
            late_peer = subprocess.Popen(
                [join_bin, "join", "--nick", "u21", "--invite-file", str(rk_tok), "--password-file", str(pw), *common],
                cwd=cli_cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE
            )
            all_21 = all_p + [late_peer]
            wait_for_conditions(
                all_21,
                [(u01, lambda b: b"is u21 [SERVER MEMBER]" in b),
                 (late_peer, lambda b: b"is u01 [SERVER MEMBER]" in b)],
                bufs4, timeout=20
            )
            time.sleep(0.35)
            u01.stdin.write(b"/general\nLATE_JOINER_FRESH_MSG\n")
            u01.stdin.flush()
            wait_for_conditions(
                all_21,
                [(late_peer, lambda b: b"[#general] u01: LATE_JOINER_FRESH_MSG" in b)],
                bufs4, timeout=15
            )
            assert b"ROOMKEY_BROADCAST_20" not in bufs4.get(late_peer, b""), "late joiner saw pre-join message!"

            # Strict DM gate: [SERVER MEMBER] CANNOT /dm until upgraded via /verify <peer> <SAS>.
            u01.stdin.write(b"/dm u02\n")
            u01.stdin.flush()
            wait_for_conditions(
                all_21,
                [(u01, lambda b: b"blocked:" in b and b"[SERVER MEMBER]" in b)],
                bufs4, timeout=10
            )
            assert b"wants a PQ E2EE DM" not in bufs4.get(u02, b""), "DM offer leaked from SERVER MEMBER!"

            # Upgrade u01 <-> u02 via /sas + /verify, then /dm + /accept succeeds!
            u01.stdin.write(b"/sas u02\n")
            u01.stdin.flush()
            u02.stdin.write(b"/sas u01\n")
            u02.stdin.flush()
            sas_pat = re.compile(rb"u0[12] \(#[0-9a-f]{4}\) \[SERVER MEMBER\] \| SAS ([0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4})")
            wait_for_conditions(
                all_21,
                [(u01, lambda b: sas_pat.search(b) is not None),
                 (u02, lambda b: sas_pat.search(b) is not None)],
                bufs4, timeout=10
            )
            sas_12 = sas_pat.search(bufs4[u01]).group(1)
            sas_21 = sas_pat.search(bufs4[u02]).group(1)
            assert sas_12 == sas_21, (sas_12, sas_21)

            u01.stdin.write(b"/verify u02 " + sas_21 + b"\n")
            u01.stdin.flush()
            u02.stdin.write(b"/verify u01 " + sas_12 + b"\n")
            u02.stdin.flush()
            wait_for_conditions(
                all_21,
                [(u01, lambda b: b"verified (out-of-band SAS)" in b),
                 (u02, lambda b: b"verified (out-of-band SAS)" in b)],
                bufs4, timeout=10
            )

            u01.stdin.write(b"/dm u02\n")
            u01.stdin.flush()
            wait_for_conditions(all_21, [(u02, lambda b: b"wants a PQ E2EE DM" in b)], bufs4, timeout=10)
            u02.stdin.write(b"/accept u01\n")
            u02.stdin.flush()
            wait_for_conditions(all_21, [(u01, lambda b: b"PQ E2EE DM active with u02" in b)], bufs4, timeout=10)
            u01.stdin.write(b"UPGRADED_DM_SECRET\n")
            u01.stdin.flush()
            wait_for_conditions(all_21, [(u02, lambda b: b"[DM @u01] u01: UPGRADED_DM_SECRET" in b)], bufs4, timeout=10)

            for p in all_21:
                p.stdin.close()
            for p in all_21:
                p.wait(timeout=15)
        finally:
            for _, p in peers20:
                if p.poll() is None:
                    p.kill()
                    p.wait(timeout=5)
            if late_peer and late_peer.poll() is None:
                late_peer.kill()
                late_peer.wait(timeout=5)

        # 5. Negative server-key tests: wrong server key & downgrade (no server key) both fail closed.
        wrong_rk_b64 = base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=")
        while wrong_rk_b64 == rk_b64:
            wrong_rk_b64 = base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=")
        wrong_rk_tok = d / "invite_wrong_rk"
        wrong_rk_tok.write_bytes(invite + b"#" + wrong_rk_b64 + b"\n")

        rk_good = subprocess.Popen(
            [join_bin, "join", "--nick", "goodpeer", "--invite-file", str(rk_tok), "--password-file", str(pw), *common],
            cwd=cli_cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        rk_bad = subprocess.Popen(
            [host_bin, "join", "--nick", "wrongkey", "--invite-file", str(wrong_rk_tok), "--password-file", str(pw), *common],
            cwd=cli_cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        rk_downgrade = subprocess.Popen(
            [host_bin, "join", "--nick", "downgrad", "--invite-file", str(tok), "--password-file", str(pw), *common],
            cwd=cli_cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        try:
            time.sleep(1.0)
            rk_good.stdin.write(b"SECRET_ROOM_ONLY_MSG\n")
            rk_good.stdin.flush()
            rk_bad.stdin.write(b"WRONG_KEY_INJECTION\n")
            rk_bad.stdin.flush()
            rk_downgrade.stdin.write(b"DOWNGRADE_INJECTION\n")
            rk_downgrade.stdin.flush()
            time.sleep(0.8)
            for p in (rk_good, rk_bad, rk_downgrade):
                p.stdin.close()
            good_out = rk_good.stdout.read()
            bad_out = rk_bad.stdout.read()
            down_out = rk_downgrade.stdout.read()
            for p in (rk_good, rk_bad, rk_downgrade):
                p.wait(timeout=10)
            assert b"SECRET_ROOM_ONLY_MSG" not in bad_out and b"goodpeer" not in bad_out, f"wrong server key leaked: {bad_out!r}"
            assert b"SECRET_ROOM_ONLY_MSG" not in down_out and b"goodpeer" not in down_out, f"downgrade peer leaked: {down_out!r}"
            assert b"WRONG_KEY_INJECTION" not in good_out and b"wrongkey" not in good_out, f"wrong key peer injected: {good_out!r}"
            assert b"DOWNGRADE_INJECTION" not in good_out and b"downgrad" not in good_out, f"downgrade peer injected: {good_out!r}"
            assert b"[SERVER MEMBER]" not in good_out and b"[UNVERIFIED]" not in good_out, f"mismatched peers completed handshake: {good_out!r}"
        finally:
            for p in (rk_good, rk_bad, rk_downgrade):
                if p.poll() is None:
                    p.kill()
                    p.wait(timeout=5)

        # 6. Host state persistence + host offline/restart + client auto-reconnect + cross-impl saved client session rejoin
        host_state = d / "host.state"
        cli_sess = d / "client.session"
        host2 = subprocess.Popen(
            [host_bin, "host", "--password-file", str(pw), "--state-file", str(host_state), *common],
            cwd=host_cwd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        host2_resumed = None
        ra = rb = rc_saved = None
        try:
            inv2 = ready_line(host2)
            assert inv2.startswith(b"tc4.") and len(inv2) == 148, inv2
            assert stat.S_IMODE(host_state.stat().st_mode) == 0o600
            assert b"synthetic v4 relay test password" not in host_state.read_bytes(), "host state must never store password!"

            rk2_tok = d / "invite_rk2"
            rk2_tok.write_bytes(inv2 + b"#" + rk_b64 + b"\n")

            ra = subprocess.Popen(
                [join_bin, "join", "--nick", "ra", "--invite-file", str(rk2_tok),
                 "--password-file", str(pw), "--session-file", str(cli_sess), *common],
                cwd=cli_cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE
            )
            rb = subprocess.Popen(
                [host_bin, "join", "--nick", "rb", "--invite-file", str(rk2_tok),
                 "--password-file", str(pw), *common],
                cwd=cli_cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE
            )
            bufs6 = {}
            wait_for_conditions(
                [ra, rb],
                [(ra, lambda b: b"is rb [SERVER MEMBER]" in b),
                 (rb, lambda b: b"is ra [SERVER MEMBER]" in b)],
                bufs6, timeout=15
            )
            # Verify client session file saved with 0600 permissions and ZERO password stored.
            assert cli_sess.exists() and stat.S_IMODE(cli_sess.stat().st_mode) == 0o600
            assert b"synthetic v4 relay test password" not in cli_sess.read_bytes(), "client session must never store password!"

            # Join #ops before host goes offline to verify channel auto-rejoin on reconnect.
            ra.stdin.write(b"/join #ops\n")
            ra.stdin.flush()
            rb.stdin.write(b"/join #ops\n")
            rb.stdin.flush()
            time.sleep(0.3)

            # Take host offline!
            host2.terminate()
            host2.wait(timeout=10)
            host2 = None

            wait_for_conditions(
                [ra, rb],
                [(ra, lambda b: b"disconnected from host" in b),
                 (rb, lambda b: b"disconnected from host" in b)],
                bufs6, timeout=15
            )

            # Resume host using the OPPOSITE binary (cross-impl Go <-> C host state resume!) with same password.
            host2_resumed = subprocess.Popen(
                [join_bin, "host", "--password-file", str(pw), "--state-file", str(host_state), *common],
                cwd=host_cwd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE
            )
            inv2_resumed = ready_line(host2_resumed)
            assert inv2_resumed == inv2, f"resumed host invite mismatch: {inv2_resumed!r} != {inv2!r}"

            # Both clients automatically reconnect, re-verify as [SERVER MEMBER], and re-join #ops!
            wait_for_conditions(
                [ra, rb],
                [(ra, lambda b: b"reconnected as ra" in b),
                 (rb, lambda b: b"reconnected as rb" in b)],
                bufs6, timeout=20
            )
            # Wait for re-handshake after reconnect (count >= 2 occurrences of "is rb/ra [SERVER MEMBER]").
            wait_for_conditions(
                [ra, rb],
                [(ra, lambda b: b.count(b"is rb [SERVER MEMBER]") >= 2),
                 (rb, lambda b: b.count(b"is ra [SERVER MEMBER]") >= 2)],
                bufs6, timeout=15
            )
            time.sleep(0.35)
            ra.stdin.write(b"AFTER_RECONNECT_OPS\n")
            ra.stdin.flush()
            wait_for_conditions(
                [ra, rb],
                [(rb, lambda b: b"[#ops] ra: AFTER_RECONNECT_OPS" in b)],
                bufs6, timeout=15
            )

            # Cross-impl saved client session rejoin: launch OPPOSITE binary using ONLY --session-file + --password-file!
            rc_saved = subprocess.Popen(
                [host_bin, "join", "--session-file", str(cli_sess), "--password-file", str(pw)],
                cwd=cli_cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE
            )
            wait_for_conditions(
                [ra, rb, rc_saved],
                [(rc_saved, lambda b: b"is rb [SERVER MEMBER]" in b),
                 (rb, lambda b: b"is ra#" in b or b.count(b"is ra") >= 3)],
                bufs6, timeout=15
            )
            time.sleep(0.35)
            rb.stdin.write(b"/general\nSAVED_SESSION_REJOIN_OK\n")
            rb.stdin.flush()
            wait_for_conditions(
                [ra, rb, rc_saved],
                [(rc_saved, lambda b: b"[#general] rb: SAVED_SESSION_REJOIN_OK" in b)],
                bufs6, timeout=15
            )

            for p in (ra, rb, rc_saved):
                p.stdin.close()
            for p in (ra, rb, rc_saved):
                p.wait(timeout=10)
        finally:
            for p in (ra, rb, rc_saved, host2, host2_resumed):
                if p and p.poll() is None:
                    p.kill()
                    p.wait(timeout=5)

        # 7. Default passwordless room (zero --password-file on host or client) + cross-impl host resume & saved-session rejoin
        nopw_state = d / "nopw_host.state"
        nopw_sess = d / "nopw_cli.session"
        host_nopw = subprocess.Popen(
            [host_bin, "host", "--state-file", str(nopw_state), *common],
            cwd=host_cwd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        host_nopw_resumed = None
        np_a = np_b = np_rejoin = None
        try:
            inv_np = ready_line(host_nopw)
            assert inv_np.startswith(b"tc4.") and len(inv_np) == 148, inv_np
            rk_np_tok = d / "invite_nopw"
            rk_np_tok.write_bytes(inv_np + b"#" + rk_b64 + b"\n")

            np_a = subprocess.Popen(
                [join_bin, "join", "--nick", "npa", "--invite-file", str(rk_np_tok),
                 "--session-file", str(nopw_sess), *common],
                cwd=cli_cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE
            )
            np_b = subprocess.Popen(
                [host_bin, "join", "--nick", "npb", "--invite-file", str(rk_np_tok), *common],
                cwd=cli_cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE
            )
            bufs7 = {}
            wait_for_conditions(
                [np_a, np_b],
                [(np_a, lambda b: b"is npb [SERVER MEMBER]" in b),
                 (np_b, lambda b: b"is npa [SERVER MEMBER]" in b)],
                bufs7, timeout=15
            )
            time.sleep(0.3)
            np_a.stdin.write(b"PASSWORDLESS_ROOM_OK\n")
            np_a.stdin.flush()
            wait_for_conditions(
                [np_a, np_b],
                [(np_b, lambda b: b"[#general] npa: PASSWORDLESS_ROOM_OK" in b)],
                bufs7, timeout=15
            )

            # Restart passwordless host with opposite binary (zero password flags!) and rejoin saved session without password.
            host_nopw.terminate()
            host_nopw.wait(timeout=10)
            host_nopw = None
            wait_for_conditions(
                [np_a, np_b],
                [(np_a, lambda b: b"disconnected from host" in b),
                 (np_b, lambda b: b"disconnected from host" in b)],
                bufs7, timeout=15
            )
            host_nopw_resumed = subprocess.Popen(
                [join_bin, "host", "--state-file", str(nopw_state), *common],
                cwd=host_cwd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE
            )
            assert ready_line(host_nopw_resumed) == inv_np
            wait_for_conditions(
                [np_a, np_b],
                [(np_a, lambda b: b"reconnected as npa" in b),
                 (np_b, lambda b: b"reconnected as npb" in b)],
                bufs7, timeout=20
            )
            np_rejoin = subprocess.Popen(
                [host_bin, "join", "--session-file", str(nopw_sess)],
                cwd=cli_cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE
            )
            wait_for_conditions(
                [np_a, np_b, np_rejoin],
                [(np_rejoin, lambda b: b"is npb [SERVER MEMBER]" in b)],
                bufs7, timeout=15
            )
            for p in (np_a, np_b, np_rejoin):
                p.stdin.close()
            for p in (np_a, np_b, np_rejoin):
                p.wait(timeout=10)
        finally:
            for p in (np_a, np_b, np_rejoin, host_nopw, host_nopw_resumed):
                if p and p.poll() is None:
                    p.kill()
                    p.wait(timeout=5)

        # 8. Persistent server: same never-expiring invite across cross-impl restarts, and fail-closed state handling
        ps_state = d / "persistent.state"
        ps_args = ["host", "--persistent", "--state-file", str(ps_state), *common]
        ps_sess = d / "persistent_cli.session"
        ps_host = subprocess.Popen([host_bin, *ps_args], cwd=host_cwd, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        ps_resumed = ps_a = ps_b = None
        pw_peers = []
        try:
            ps_inv = ready_line(ps_host)
            raw = base64.urlsafe_b64decode(ps_inv[4:])
            assert raw[1] == 0x02 and raw[4:12] == bytes(8), "persistent invite must set flag 0x02 and zero expiry"
            assert stat.S_IMODE(ps_state.stat().st_mode) == 0o600
            fields = dict(ln.split("=", 1) for ln in ps_state.read_text().splitlines())
            assert fields["persistent"] == "1" and fields["expires"] == "0"
            end = subprocess.run([openssl, "x509", "-inform", "DER", "-noout", "-enddate"], check=True,
                                 input=bytes.fromhex(fields["tls_cert_der"]), capture_output=True, timeout=10).stdout
            assert b"Dec 31 23:59:59 9999 GMT" in end, end

            ps_tok = d / "invite_persistent"
            ps_tok.write_bytes(ps_inv + b"#" + rk_b64 + b"\n")
            ps_a = subprocess.Popen(
                [join_bin, "join", "--nick", "psa", "--channel", "agent", "--invite-file", str(ps_tok), "--session-file", str(ps_sess), *common],
                cwd=cli_cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE
            )
            bufs8 = {}
            # Session file is written only after successful authentication.
            wait_for_conditions([ps_a], [(ps_a, lambda b: ps_sess.exists())], bufs8, timeout=15)
            ps_host.terminate()
            _, ps_err = ps_host.communicate(timeout=10)
            ps_host = None
            assert b"persistent server without a password" in ps_err, ps_err
            wait_for_conditions([ps_a], [(ps_a, lambda b: b"disconnected from host" in b)], bufs8, timeout=15)

            ps_resumed = subprocess.Popen([join_bin, *ps_args], cwd=host_cwd, stdin=subprocess.DEVNULL,
                                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            assert ready_line(ps_resumed) == ps_inv, "persistent invite changed across restart"
            ps_b = subprocess.Popen(
                [host_bin, "join", "--session-file", str(ps_sess), "--nick", "psb", "--channel", "#Agent"],
                cwd=cli_cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE
            )
            wait_for_conditions(
                [ps_a, ps_b],
                [(ps_a, lambda b: b"reconnected as psa" in b and b"is psb [SERVER MEMBER]" in b),
                 (ps_b, lambda b: b"is psa [SERVER MEMBER]" in b)],
                bufs8, timeout=20
            )
            # --channel: both start in #agent without /join (surviving reconnect), with #general still open.
            time.sleep(0.35)
            ps_b.stdin.write(b"START_CHANNEL_MSG\n/general\nSTILL_IN_GENERAL_MSG\n")
            ps_b.stdin.flush()
            ps_a.stdin.write(b"START_CHANNEL_REPLY\n")
            ps_a.stdin.flush()
            wait_for_conditions(
                [ps_a, ps_b],
                [(ps_a, lambda b: b"[#agent] psb: START_CHANNEL_MSG" in b and b"[#general] psb: STILL_IN_GENERAL_MSG" in b),
                 (ps_b, lambda b: b"[#agent] psa: START_CHANNEL_REPLY" in b)],
                bufs8, timeout=15
            )

            # Channel password (from file or /join) separates #agent from the open #agent and other passwords.
            chan_pw = d / "chan_pw"
            chan_pw.write_text("channel password one\n")
            pw_args = ["join", "--channel", "agent", "--no-save", "--invite-file", str(ps_tok), *common]
            for nick, impl, extra in (("pwa", join_bin, ["--channel-password-file", str(chan_pw)]),
                                      ("pwb", host_bin, []), ("pwx", host_bin, [])):
                pw_peers.append(subprocess.Popen([impl, *pw_args, "--nick", nick, *extra], cwd=cli_cwd,
                                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE))
            pwa, pwb, pwx = pw_peers
            everyone = [ps_a, ps_b, *pw_peers]
            wait_for_conditions(everyone, [(p, lambda b, n=n: b"is " + n + b" [SERVER MEMBER]" in b)
                                           for p in pw_peers for n in (b"psa", b"psb")] +
                                [(pwa, lambda b: b"is pwb [SERVER MEMBER]" in b and b"is pwx [SERVER MEMBER]" in b)], bufs8, timeout=20)
            pwb.stdin.write(b"/part #agent\n/join #agent channel password one\n"); pwb.stdin.flush()
            pwx.stdin.write(b"/part #agent\n/join #agent channel password two\n"); pwx.stdin.flush()
            wait_for_conditions(everyone, [(p, lambda b: b"#agent is password-protected" in b) for p in pw_peers], bufs8, timeout=15)
            time.sleep(0.5)
            for p, text in ((pwa, b"CHANNEL_PW_FROM_A"), (pwb, b"CHANNEL_PW_FROM_B"), (pwx, b"CHANNEL_PW_WRONG"), (ps_a, b"OPEN_AGENT_MSG")):
                p.stdin.write(text + b"\n"); p.stdin.flush()
            wait_for_conditions(everyone, [(pwa, lambda b: b"[#agent] pwb: CHANNEL_PW_FROM_B" in b),
                                           (pwb, lambda b: b"[#agent] pwa: CHANNEL_PW_FROM_A" in b),
                                           (ps_b, lambda b: b"OPEN_AGENT_MSG" in b)], bufs8, timeout=15)
            time.sleep(0.5)
            for p in everyone:
                while select.select([p.stdout], [], [], 0)[0] and (chunk := os.read(p.stdout.fileno(), 8192)):
                    bufs8[p] = bufs8.get(p, b"") + chunk
            for p in (ps_a, ps_b, pwx):
                assert b"CHANNEL_PW_FROM" not in bufs8.get(p, b""), "password channel leaked to a member without its password!"
            for p in (pwa, pwb):
                assert b"OPEN_AGENT_MSG" not in bufs8[p] and b"CHANNEL_PW_WRONG" not in bufs8[p], bufs8[p]
            for p in pw_peers:
                assert b"channel password " not in bufs8[p] and b"tc4." not in bufs8[p], "secret printed to piped output!"
            for p in everyone:
                p.stdin.close()
            for p in everyone:
                p.wait(timeout=10)
        finally:
            for p in (ps_host, ps_resumed, ps_a, ps_b, *pw_peers):
                if p and p.poll() is None:
                    p.kill()
                    p.wait(timeout=5)

        good_state = ps_state.read_bytes()
        bad_states = {
            "corrupt": (b"v=1\ngarbage\n", 0o600),
            "empty": (b"", 0o600),
            "insecure": (good_state, 0o644),
            "expiring": (nopw_state.read_bytes(), 0o600),
            "badcert": (good_state.replace(b"tls_cert_der=30", b"tls_cert_der=31"), 0o600),
        }
        for host_impl in (host_bin, join_bin):
            def refused(*extra):
                r = subprocess.run([host_impl, "host", "--persistent", *extra, *common], cwd=host_cwd,
                                   stdin=subprocess.DEVNULL, capture_output=True, timeout=20)
                assert r.returncode != 0 and b"tc4." not in r.stdout, (host_impl, extra, r)
            for name, (data, mode) in bad_states.items():
                bad = d / f"bad_{name}.state"
                bad.write_bytes(data)
                bad.chmod(mode)
                refused("--state-file", str(bad))
                assert bad.read_bytes() == data, f"{name} state file was replaced"
            refused()
            refused("--state-file", str(d / "unused.state"), "--no-save")
            refused("--state-file", str(pw / "unwritable.state"))
            for name in ("", "#", "##x", "has space", "a" * 32, "bad\x1b[m"):
                r = subprocess.run([host_impl, "join", "--nick", "x", "--channel", name, "--invite-file", str(ps_tok), *common],
                                   cwd=cli_cwd, stdin=subprocess.DEVNULL, capture_output=True, timeout=20)
                assert r.returncode != 0 and b"invalid --channel" in r.stderr, (host_impl, name, r)
            short_pw = d / "short_pw"; short_pw.write_text("too short\n")
            open_pw = d / "open_pw"; open_pw.write_text("channel password one\n"); open_pw.chmod(0o644)
            for extra in (["--channel-password-file", str(chan_pw)], ["--channel", "general", "--channel-password-file", str(chan_pw)],
                          ["--channel", "agent", "--channel-password-file", str(short_pw)],
                          ["--channel", "agent", "--channel-password-file", str(open_pw)],
                          ["--channel", "agent", "--channel-password-file", str(d / "missing_pw")]):
                r = subprocess.run([host_impl, "join", "--nick", "x", *extra, "--invite-file", str(ps_tok), *common],
                                   cwd=cli_cwd, stdin=subprocess.DEVNULL, capture_output=True, timeout=20)
                assert r.returncode != 0 and b"relay" not in r.stderr.lower(), (host_impl, extra, r)

        # Terminate host and inspect host stderr to verify blind-host & zero-IP-logging invariants.
        host.terminate()
        _, host_err = host.communicate(timeout=10)
        for forbidden in (b"alice", b"bob", b"mallory", b"u01", b"u21", b"goodpeer",
                          b"HELLO_GENERAL_V4", b"HELLO_OPS_CHANNEL", b"E2EE_CONSENTED_DM_V4",
                          b"PREVERIFIED_ONLY_SECRET", b"ROOMKEY_BROADCAST_20", b"ROOMKEY_OPS_MSG",
                          b"LATE_JOINER_FRESH_MSG", b"UPGRADED_DM_SECRET", b"SECRET_ROOM_ONLY_MSG",
                          b"AFTER_RECONNECT_OPS", b"CHANNEL_PW_FROM", b"OPEN_AGENT_MSG", b"SAVED_SESSION_REJOIN_OK",
                          b"127.0.0.1:"):
            assert forbidden not in host_err, f"host stderr leaked {forbidden!r}: {host_err!r}"
        assert b"P2P" in host_err, f"expected P2P upgrade on loopback, host stderr={host_err!r}"

        # Verify zero disk files written by host or clients.
        assert not list(host_cwd.iterdir()), f"host created files: {list(host_cwd.iterdir())}"
        assert not list(cli_cwd.iterdir()), f"client created files: {list(cli_cwd.iterdir())}"

        print(f"v4 interop matrix ({pathlib.Path(host_bin).name} host <-> {pathlib.Path(join_bin).name} client) PASSED: "
              "tc4 invite, server-key 20+1 peer scaling, fail-closed wrong-key/downgrade, host/client auto-reconnect & saved sessions, persistent invites, startup channel, channel passwords, "
              "P2P-by-default, hard verification gate, separate DM consent, E2EE multi-party channels, preverified identities, blind host, zero disk history.")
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
