from pathlib import Path
import os, shlex, stat, subprocess, sys, tempfile

if len(sys.argv) < 2:
    raise SystemExit("usage: test.py C_BIN [OPENSSL]")

b = str(Path(sys.argv[1]).resolve())
os.umask(0o077)

def run(args, **kwargs):
    return subprocess.run(args, capture_output=True, timeout=15, **kwargs)

with tempfile.TemporaryDirectory(prefix="tailcat-c-v4-test.") as tmp:
    d = Path(tmp)
    # 1. keygen-id creates 0600 file, refuses overwrite, prints 64-char hex Ed25519 pubkey
    id_file = d / "alice.id"
    r = run([b, "keygen-id", str(id_file)])
    assert r.returncode == 0, (r.returncode, r.stderr)
    pub_hex = r.stdout.decode().strip()
    assert len(pub_hex) == 64 and all(c in "0123456789abcdef" for c in pub_hex), pub_hex
    mode = stat.S_IMODE(id_file.stat().st_mode)
    assert mode == 0o600, oct(mode)
    r2 = run([b, "keygen-id", str(id_file)])
    assert r2.returncode != 0, "keygen-id must refuse overwriting existing file"

    # 2. join without --nick in non-TTY must fail closed (no OS username lookup)
    r = run([b, "join"], input=b"")
    assert r.returncode != 0 and b"--nick" in r.stderr, (r.returncode, r.stderr)

    # 3. insecure 0644 secret/identity/trusted-peers files must be rejected fail-closed
    bad_id = d / "bad.id"
    bad_id.write_bytes(id_file.read_bytes())
    os.chmod(bad_id, 0o644)
    r = run([b, "join", "--nick", "alice", "--identity-file", str(bad_id)], input=b"")
    assert r.returncode != 0, "world-readable identity file accepted"

    bad_tp = d / "bad.peers"
    bad_tp.write_text(pub_hex + "\n")
    os.chmod(bad_tp, 0o644)
    r = run([b, "join", "--nick", "alice", "--trusted-peers", str(bad_tp)], input=b"")
    assert r.returncode != 0, "world-readable trusted-peers file accepted"

    # 4. compile & run C tc4 invite unit vector test
    c_dir = Path(__file__).resolve().parent
    inv_bin = d / "relay_invite_test"
    sodium_prefix = os.environ.get("SODIUM_PREFIX")
    if sodium_prefix:
        sodium_flags = [f"-I{sodium_prefix}/include", f"-L{sodium_prefix}/lib", "-lsodium"]
    else:
        sodium_flags = shlex.split(subprocess.check_output(
            [os.environ.get("PKG_CONFIG", "pkg-config"), "--cflags", "--libs", "libsodium"],
            text=True))
    cc_cmd = shlex.split(os.environ.get("CC", "cc")) + [
        "-std=c17", "-Wall", "-Wextra", "-Wconversion", "-Werror",
        str(c_dir / "relay_invite_test.c"), str(c_dir / "relay_invite.c"),
        "-o", str(inv_bin), *sodium_flags]
    rc = run(cc_cmd)
    assert rc.returncode == 0, rc.stderr
    assert run([str(inv_bin)]).returncode == 0

print("C v4 unit & fail-closed checks passed: keygen-id, no-OS-nick gate, 0600 enforcement, tc4 invite vectors.")
