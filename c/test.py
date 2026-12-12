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
    def lib_flags(env_var, pkg_name, brew_name, lib_flag, fallback_prefix=None):
        prefix = os.environ.get(env_var) or fallback_prefix
        if not prefix:
            try:
                return shlex.split(subprocess.check_output(
                    [os.environ.get("PKG_CONFIG", "pkg-config"), "--cflags", "--libs", pkg_name],
                    text=True, stderr=subprocess.DEVNULL))
            except (FileNotFoundError, subprocess.CalledProcessError):
                r_brew = run(["brew", "--prefix", brew_name], text=True)
                if r_brew.returncode == 0:
                    prefix = r_brew.stdout.strip()
        if prefix:
            return [f"-I{prefix}/include", f"-L{prefix}/lib", lib_flag]
        return [lib_flag]

    sodium_flags = lib_flags("SODIUM_PREFIX", "libsodium", "libsodium", "-lsodium")
    cc_cmd = shlex.split(os.environ.get("CC", "cc")) + [
        "-std=c17", "-Wall", "-Wextra", "-Wconversion", "-Werror",
        str(c_dir / "relay_invite_test.c"), str(c_dir / "relay_invite.c"),
        "-o", str(inv_bin), *sodium_flags]
    rc = run(cc_cmd)
    assert rc.returncode == 0, rc.stderr
    assert run([str(inv_bin)]).returncode == 0

    # 5. compile & run C TUI line-editing, history, and focus-notification unit test
    tui_test_c = d / "tui_unit_test.c"
    tui_test_c.write_text(r'''
#include "tui.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void feed(tc_client_ui *ui, const char *s, int *stop, int *eof) {
    tc_ui_feed_tty(ui, (const uint8_t *)s, strlen(s), stop, eof);
}

int main(void) {
    tc_client_ui *ui = calloc(1, sizeof(*ui));
    assert(ui != NULL);
    uint8_t my_id[TC_PEER_ID_LEN] = {1,2,3,4,5,6,7,8};
    tc_ui_init(ui, "alice", my_id, NULL, NULL, NULL, NULL);

    int stop = 0, eof = 0;
    /* Basic typing + left arrow + middle insert */
    feed(ui, "hello world", &stop, &eof);
    assert(strcmp(ui->input, "hello world") == 0 && ui->cursor == 11u);
    feed(ui, "\033[D\033[D\033[D\033[D\033[D", &stop, &eof);
    assert(ui->cursor == 6u);
    feed(ui, "pq ", &stop, &eof);
    assert(strcmp(ui->input, "hello pq world") == 0 && ui->cursor == 9u);

    /* Ctrl-A (Home), Delete (\033[3~), insert H, Ctrl-E (End), Left + Ctrl-D */
    feed(ui, "\x01\033[3~H", &stop, &eof);
    assert(strcmp(ui->input, "Hello pq world") == 0 && ui->cursor == 1u);
    feed(ui, "\x05\033[D\x04", &stop, &eof);
    assert(strcmp(ui->input, "Hello pq worl") == 0 && ui->cursor == 13u && eof == 0);

    /* Word navigation + Alt-D + Ctrl-W */
    feed(ui, "\033[1;5D", &stop, &eof);
    assert(ui->cursor == 9u);
    feed(ui, "\033d", &stop, &eof);
    assert(strcmp(ui->input, "Hello pq ") == 0 && ui->cursor == 9u);
    feed(ui, "\x17", &stop, &eof);
    assert(strcmp(ui->input, "Hello ") == 0 && ui->cursor == 6u);

    /* UTF-8 multi-byte insert, left, backspace, forward delete */
    feed(ui, "caf\xc3\xa9\xe2\x9c\x93", &stop, &eof);
    assert(strcmp(ui->input, "Hello caf\xc3\xa9\xe2\x9c\x93") == 0);
    feed(ui, "\033[D\x7f\033[3~", &stop, &eof);
    assert(strcmp(ui->input, "Hello caf") == 0);

    /* Ctrl-K and Ctrl-U */
    feed(ui, "\033b\x0bworld\033b\x15", &stop, &eof);
    assert(strcmp(ui->input, "world") == 0 && ui->cursor == 0u);

    /* Submit & history Up/Down with draft restoration */
    feed(ui, "\r", &stop, &eof);
    assert(ui->inlen == 0u);
    feed(ui, "second\r", &stop, &eof);
    feed(ui, "draft", &stop, &eof);
    feed(ui, "\033[A", &stop, &eof);
    assert(strcmp(ui->input, "second") == 0);
    feed(ui, "\033[A", &stop, &eof);
    assert(strcmp(ui->input, "world") == 0);
    feed(ui, "\033[B", &stop, &eof);
    assert(strcmp(ui->input, "second") == 0);
    feed(ui, "\033[B", &stop, &eof);
    assert(strcmp(ui->input, "draft") == 0);

    /* Focus out / Focus in tracking and /notify modes */
    assert(ui->focused == 1 && ui->focus_seen == 0);
    feed(ui, "\033[O", &stop, &eof);
    assert(ui->focused == 0 && ui->focus_seen == 1);
    feed(ui, "\033[I", &stop, &eof);
    assert(ui->focused == 1 && ui->focus_seen == 1);
    tc_ui_submit_line(ui, "/notify always", 14u);
    assert(ui->notify_mode == TC_NOTIFY_ALWAYS);
    tc_ui_submit_line(ui, "/notify off", 11u);
    assert(ui->notify_mode == TC_NOTIFY_OFF);
    tc_ui_submit_line(ui, "/notify auto", 12u);
    assert(ui->notify_mode == TC_NOTIFY_AUTO);

    /* Ctrl-D on empty input triggers EOF */
    feed(ui, "\x15", &stop, &eof);
    assert(ui->inlen == 0u);
    feed(ui, "\x04", &stop, &eof);
    assert(eof == 1);

    tc_ui_cleanup(ui);
    free(ui);
    return 0;
}
''')
    tui_bin = d / "tui_unit_test"
    openssl_fallback = None
    if len(sys.argv) >= 3:
        cand = Path(sys.argv[2]).resolve().parent.parent
        if (cand / "include" / "openssl").is_dir():
            openssl_fallback = str(cand)
    openssl_flags = lib_flags("OPENSSL_PREFIX", "libcrypto", "openssl@3", "-lcrypto", openssl_fallback)
    tui_cc = shlex.split(os.environ.get("CC", "cc")) + [
        "-std=c17", "-Wall", "-Wextra", "-Wconversion", "-Werror",
        f"-I{c_dir}",
        str(tui_test_c), str(c_dir / "tui.c"), str(c_dir / "e2ee.c"), str(c_dir / "secret.c"),
        "-o", str(tui_bin), *openssl_flags, *sodium_flags]
    rc2 = run(tui_cc)
    assert rc2.returncode == 0, rc2.stderr
    assert run([str(tui_bin)]).returncode == 0

print("C v4 unit & fail-closed checks passed: keygen-id, no-OS-nick gate, 0600 enforcement, tc4 invite vectors, TUI editing & focus.")
