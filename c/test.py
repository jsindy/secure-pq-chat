from pathlib import Path
import os, pty, select, shlex, stat, subprocess, sys, tempfile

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

    # 5. compile & run C TUI line-editing, history, focus, room-key, and session unit test
    tui_test_c = d / "tui_unit_test.c"
    tui_test_c.write_text(r'''
#include "tui.h"
#include "session.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sodium.h>

static void feed(tc_client_ui *ui, const char *s, int *stop, int *eof) {
    tc_ui_feed_tty(ui, (const uint8_t *)s, strlen(s), stop, eof);
}

typedef struct {
    uint8_t ft[64];
    uint8_t data[64][2048];
    size_t len[64];
    size_t count;
} test_q;

static int test_send_cb(void *ctx, uint8_t ft, const uint8_t *payload, size_t len) {
    test_q *q = (test_q *)ctx;
    if (q->count >= 64u || len > sizeof(q->data[0])) return -1;
    q->ft[q->count] = ft;
    memcpy(q->data[q->count], payload, len);
    q->len[q->count] = len;
    q->count++;
    return 0;
}

static void pump_c_uis(tc_client_ui *a, test_q *qa, const uint8_t pid_a[TC_PEER_ID_LEN],
                       tc_client_ui *b, test_q *qb, const uint8_t pid_b[TC_PEER_ID_LEN]) {
    for (int round = 0; round < 6; round++) {
        size_t na = qa->count;
        qa->count = 0;
        for (size_t i = 0; i < na; i++) {
            uint8_t fwd[2048];
            memcpy(fwd, qa->data[i], qa->len[i]);
            memcpy(fwd, pid_a, TC_PEER_ID_LEN);
            if (qa->ft[i] == 'K') tc_ui_on_pair_hs(b, fwd, qa->len[i]);
            else if (qa->ft[i] == 'P') tc_ui_on_pair_msg(b, fwd, qa->len[i]);
        }
        size_t nb = qb->count;
        qb->count = 0;
        for (size_t i = 0; i < nb; i++) {
            uint8_t fwd[2048];
            memcpy(fwd, qb->data[i], qb->len[i]);
            memcpy(fwd, pid_b, TC_PEER_ID_LEN);
            if (qb->ft[i] == 'K') tc_ui_on_pair_hs(a, fwd, qb->len[i]);
            else if (qb->ft[i] == 'P') tc_ui_on_pair_msg(a, fwd, qb->len[i]);
        }
    }
}

int main(void) {
    tc_client_ui *ui = calloc(1, sizeof(*ui));
    assert(ui != NULL);
    uint8_t my_id[TC_PEER_ID_LEN] = {1,2,3,4,5,6,7,8};
    tc_ui_init(ui, "alice", my_id, NULL, NULL, NULL, NULL, NULL, NULL);
    if (getenv("TC_TEST_TTY") != NULL) {
        assert(ui->active == 1 && ui->tabs[0].count == 6u);
        tc_ui_cleanup(ui);
        free(ui);
        return 0;
    }
    /* Non-TTY init must leave #general empty (no startup banner emitted). */
    assert(ui->active == 0 && ui->tabs[0].count == 0u);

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

    /* Channel passwords typed with /join never enter input history */
    size_t hist_before = ui->hist_count;
    feed(ui, "\x15/join #agent correct horse battery\r", &stop, &eof);
    assert(ui->hist_count == hist_before && ui->inlen == 0u);
    assert(ui->cur_tab == 1u && ui->tabs[1].has_pw && strcmp(ui->tabs[1].name, "#agent") == 0);
    uint8_t first_cid[TC_CHAN_ID_LEN];
    memcpy(first_cid, ui->tabs[1].chan_id, TC_CHAN_ID_LEN);
    const uint8_t other_pw[] = "another password here";
    assert(tc_ui_join_channel(ui, "#agent", other_pw, sizeof(other_pw) - 1u) == 0);
    assert(memcmp(first_cid, ui->tabs[1].chan_id, TC_CHAN_ID_LEN) == 0 && !ui->tabs[2].used);
    assert(tc_ui_join_channel(ui, "#other", other_pw, 15u) == -2 && !ui->tabs[2].used);
    assert(tc_ui_join_channel(ui, "#general", other_pw, sizeof(other_pw) - 1u) == -2);
    feed(ui, "/part #agent\r", &stop, &eof);
    assert(!ui->tabs[1].used && sodium_is_zero(ui->tabs[1].pw_key, 32u) && ui->cur_tab == 0u);

    tc_ui_cleanup(ui);
    free(ui);

    /* Room-key handshake, HMAC proofs, fail-closed negative tests, keyed chan_id */
    tc_local_identity id_a, id_b;
    assert(tc_local_identity_init(&id_a, NULL) == 0);
    assert(tc_local_identity_init(&id_b, NULL) == 0);
    uint8_t raw_a[TC_PREKEY_BUNDLE_LEN], raw_b[TC_PREKEY_BUNDLE_LEN];
    tc_local_identity_encode_bundle(&id_a, raw_a);
    tc_local_identity_encode_bundle(&id_b, raw_b);
    tc_peer_bundle ba, bb;
    assert(tc_parse_verify_prekey_bundle(raw_a, sizeof(raw_a), &ba) == 0);
    assert(tc_parse_verify_prekey_bundle(raw_b, sizeof(raw_b), &bb) == 0);

    uint8_t pid_a[TC_PEER_ID_LEN] = {0x99,1,2,3,4,5,6,7};
    uint8_t pid_b[TC_PEER_ID_LEN] = {0x11,1,2,3,4,5,6,7};
    uint8_t rk[TC_ROOM_KEY_BYTES], wrong_rk[TC_ROOM_KEY_BYTES];
    for (size_t i = 0; i < TC_ROOM_KEY_BYTES; i++) { rk[i] = (uint8_t)(i + 1u); wrong_rk[i] = (uint8_t)(i + 2u); }

    uint8_t cid0[TC_CHAN_ID_LEN], cid1[TC_CHAN_ID_LEN], cid2[TC_CHAN_ID_LEN], cid3[TC_CHAN_ID_LEN];
    tc_compute_channel_id("#general", cid0);
    tc_compute_channel_id_keyed("#general", rk, cid1);
    tc_compute_channel_id_keyed("#General", rk, cid2);
    tc_compute_channel_id_keyed("#general", wrong_rk, cid3);
    assert(memcmp(cid0, cid1, TC_CHAN_ID_LEN) != 0);
    assert(memcmp(cid1, cid2, TC_CHAN_ID_LEN) == 0);
    assert(memcmp(cid1, cid3, TC_CHAN_ID_LEN) != 0);

    /* Channel password: shared Go/C vector; holding the Sender Key is not enough without the password */
    {
        const char *pw = "correct horse battery staple";
        uint8_t pcid[TC_CHAN_ID_LEN], pkey[32], got[TC_CHAN_ID_LEN + 32u];
        char hex[2u * sizeof(got) + 1u];
        assert(tc_derive_channel_password("#Agent", (const uint8_t *)pw, strlen(pw), rk, pcid, pkey) == 0);
        memcpy(got, pcid, sizeof(pcid));
        memcpy(got + sizeof(pcid), pkey, sizeof(pkey));
        sodium_bin2hex(hex, sizeof(hex), got, sizeof(got));
        assert(strcmp(hex, "f62109b7dd645c6f755be58c514561d2ebac2639a4b2bc7bfda5265167f8d20676eb06ded4411fff7170ee62b2a26d4c") == 0);
        tc_sender_chain tx = {0}, snoop, rx;
        assert(tc_sender_chain_rotate(&tx) == 0);
        snoop = tx; rx = tx;
        uint8_t ct[2048], src[TC_PEER_ID_LEN] = {1};
        char nick[TC_NICK_MAX + 1u], text[TC_MSG_MAX + 1u];
        uint32_t kid = 0; uint64_t seq = 0; size_t ctl = 0, nl = 0, tl = 0;
        assert(tc_sender_chain_encrypt(&tx, pcid, src, "alice", 5u, "secret", 6u, &kid, &seq, ct, sizeof(ct), &ctl, pkey) == 0);
        assert(tc_sender_chain_decrypt(&snoop, pcid, src, kid, seq, ct, ctl, nick, &nl, text, sizeof(text), &tl, NULL) != 0);
        assert(tc_sender_chain_decrypt(&rx, pcid, src, kid, seq, ct, ctl, nick, &nl, text, sizeof(text), &tl, pkey) == 0);
        assert(strcmp(text, "secret") == 0);
        rx = snoop;
        assert(tc_sender_chain_encrypt(&snoop, pcid, src, "mal", 3u, "injected", 8u, &kid, &seq, ct, sizeof(ct), &ctl, NULL) == 0);
        assert(tc_sender_chain_decrypt(&rx, pcid, src, kid, seq, ct, ctl, nick, &nl, text, sizeof(text), &tl, pkey) != 0);
    }

    tc_pair_session sa, sb, sw;
    memset(&sa, 0, sizeof(sa)); memset(&sb, 0, sizeof(sb)); memset(&sw, 0, sizeof(sw));
    uint8_t init_m[TC_PAIR_INIT_LEN], ack_m[TC_PAIR_ACK_RK_LEN], conf_m[TC_PAIR_CONFIRM_RK_LEN];
    size_t ack_l = 0, conf_l = 0;
    assert(tc_pair_initiate(&sa, &id_a, pid_a, pid_b, &bb, rk, init_m) == 0);
    assert(tc_pair_respond(&sw, &id_b, pid_b, pid_a, &ba, init_m, sizeof(init_m), wrong_rk, ack_m, sizeof(ack_m), &ack_l) != 0);
    assert(tc_pair_respond(&sw, &id_b, pid_b, pid_a, &ba, init_m, sizeof(init_m), NULL, ack_m, sizeof(ack_m), &ack_l) != 0);
    assert(tc_pair_respond(&sb, &id_b, pid_b, pid_a, &ba, init_m, sizeof(init_m), rk, ack_m, sizeof(ack_m), &ack_l) == 0);
    assert(ack_l == TC_PAIR_ACK_RK_LEN);
    /* Replay rejected */
    assert(tc_pair_respond(&sw, &id_b, pid_b, pid_a, &ba, init_m, sizeof(init_m), rk, ack_m, sizeof(ack_m), &ack_l) != 0);
    /* Downgrade rejected */
    assert(tc_pair_finish_ack(&sa, ack_m, TC_PAIR_ACK_LEN, rk, conf_m, sizeof(conf_m), &conf_l) != 0);
    assert(tc_pair_finish_ack(&sa, ack_m, ack_l, NULL, conf_m, sizeof(conf_m), &conf_l) != 0);
    assert(tc_pair_finish_ack(&sa, ack_m, ack_l, rk, conf_m, sizeof(conf_m), &conf_l) == 0);
    assert(conf_l == TC_PAIR_CONFIRM_RK_LEN);
    assert(tc_pair_finish_confirm(&sb, conf_m, conf_l, rk) == 0);
    assert(memcmp(sa.sas, sb.sas, 8u) == 0);

    /* Room member trust unlocks channels, keeps DM strictly gated */
    sa.room_verified = 1; sb.room_verified = 1;
    assert(tc_pair_can_channel(&sa) == 1 && tc_pair_can_dm(&sa) == 0);
    sa.id_verified = 1;
    assert(tc_pair_can_dm(&sa) == 1);

    tc_pair_session_clear(&sa);
    tc_pair_session_clear(&sb);

    /* DM close wipes in-memory tab history & DM input history on BOTH initiator and recipient */
    {
        tc_trusted_peers tp_a, tp_b;
        memset(&tp_a, 0, sizeof(tp_a));
        memset(&tp_b, 0, sizeof(tp_b));
        memcpy(tp_a.keys[0], id_b.id_pub, 32u); tp_a.count = 1u;
        memcpy(tp_b.keys[0], id_a.id_pub, 32u); tp_b.count = 1u;

        test_q *qa = calloc(1, sizeof(*qa));
        test_q *qb = calloc(1, sizeof(*qb));
        tc_client_ui *ua = calloc(1, sizeof(*ua));
        tc_client_ui *ub = calloc(1, sizeof(*ub));
        assert(qa && qb && ua && ub);

        tc_ui_init(ua, "alice", pid_a, &id_a, &tp_a, NULL, NULL, test_send_cb, qa);
        tc_ui_init(ub, "bob", pid_b, &id_b, &tp_b, NULL, NULL, test_send_cb, qb);

        uint8_t jb[TC_PEER_ID_LEN + TC_PREKEY_BUNDLE_LEN];
        uint8_t ja[TC_PEER_ID_LEN + TC_PREKEY_BUNDLE_LEN];
        memcpy(jb, pid_b, TC_PEER_ID_LEN); memcpy(jb + TC_PEER_ID_LEN, raw_b, TC_PREKEY_BUNDLE_LEN);
        memcpy(ja, pid_a, TC_PEER_ID_LEN); memcpy(ja + TC_PEER_ID_LEN, raw_a, TC_PREKEY_BUNDLE_LEN);
        tc_ui_on_peer_join(ua, jb, sizeof(jb));
        tc_ui_on_peer_join(ub, ja, sizeof(ja));
        pump_c_uis(ua, qa, pid_a, ub, qb, pid_b);

        /* Record #general input history before DM */
        int stop = 0, eof = 0;
        feed(ua, "general_keep_a\r", &stop, &eof);
        feed(ub, "general_keep_b\r", &stop, &eof);

        tc_ui_submit_line(ua, "/dm bob", 7u);
        pump_c_uis(ua, qa, pid_a, ub, qb, pid_b);
        tc_ui_submit_line(ub, "/accept alice", 13u);
        pump_c_uis(ua, qa, pid_a, ub, qb, pid_b);

        /* Exchange DM messages via TTY so DM input history is populated too */
        feed(ua, "C_TOP_SECRET_A\r", &stop, &eof);
        pump_c_uis(ua, qa, pid_a, ub, qb, pid_b);
        feed(ub, "C_TOP_SECRET_B\r", &stop, &eof);
        pump_c_uis(ua, qa, pid_a, ub, qb, pid_b);

        size_t a_dm = ua->cur_tab, b_dm = ub->cur_tab;
        assert(a_dm > 0 && ua->tabs[a_dm].is_dm && ua->tabs[a_dm].count > 0);
        assert(b_dm > 0 && ub->tabs[b_dm].is_dm && ub->tabs[b_dm].count > 0);

        /* Bob types an unsent DM draft */
        feed(ub, "UNSENT_BOB_SECRET", &stop, &eof);
        assert(strcmp(ub->input, "UNSENT_BOB_SECRET") == 0);

        /* Alice initiates /close via TTY */
        feed(ua, "/close\r", &stop, &eof);
        pump_c_uis(ua, qa, pid_a, ub, qb, pid_b);

        /* Both tabs must be completely zeroed in memory and switched to #general */
        assert(ua->cur_tab == 0 && sodium_is_zero((const unsigned char *)&ua->tabs[a_dm], sizeof(ua->tabs[a_dm])) == 1);
        assert(ub->cur_tab == 0 && sodium_is_zero((const unsigned char *)&ub->tabs[b_dm], sizeof(ub->tabs[b_dm])) == 1);
        assert(ub->inlen == 0 && sodium_is_zero((const unsigned char *)ub->input, sizeof(ub->input)) == 1);

        /* DM entries wiped from input history, #general entries preserved */
        assert(ua->hist_count == 1u && ub->hist_count == 1u);
        for (size_t i = 0; i < TC_HIST_MAX; i++) {
            assert(strstr(ua->hist[i], "C_TOP_SECRET") == NULL);
            assert(strstr(ub->hist[i], "C_TOP_SECRET") == NULL);
        }
        feed(ua, "\033[A", &stop, &eof);
        assert(strcmp(ua->input, "general_keep_a") == 0);
        feed(ub, "\033[A", &stop, &eof);
        assert(strcmp(ub->input, "general_keep_b") == 0);

        /* Offline /close still works and wipes DM tab */
        tc_ui_submit_line(ua, "/dm bob", 7u);
        pump_c_uis(ua, qa, pid_a, ub, qb, pid_b);
        size_t off_dm = ua->cur_tab;
        assert(off_dm > 0 && ua->tabs[off_dm].is_dm);
        tc_ui_on_disconnect(ua);
        tc_ui_submit_line(ua, "/close", 6u);
        assert(ua->cur_tab == 0 && sodium_is_zero((const unsigned char *)&ua->tabs[off_dm], sizeof(ua->tabs[off_dm])) == 1);

        tc_ui_cleanup(ua);
        tc_ui_cleanup(ub);
        free(qa); free(qb); free(ua); free(ub);
    }

    tc_local_identity_clear(&id_a);
    tc_local_identity_clear(&id_b);

    /* Session save/load 0600 unit test */
    const char *wire = "tc4.BAAAKgAAAABlU_8QAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8wMTIzNDU2Nzg5Ojs8PT4_QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl9g";
    tc_saved_client_session cs, cs_got;
    memset(&cs, 0, sizeof(cs));
    snprintf(cs.nick, sizeof(cs.nick), "alice");
    assert(tc_invite_format_with_room_key(wire, rk, cs.invite) == 0);
    snprintf(cs.relay_map, sizeof(cs.relay_map), "https://127.0.0.1:9999/derpmap.json");
    cs.relay_only = 1;
    const char *spath = getenv("TC_TEST_SESSION_PATH");
    assert(spath != NULL && tc_save_client_session(spath, &cs) == 0);
    struct stat sst;
    assert(stat(spath, &sst) == 0 && (sst.st_mode & 0777) == 0600);
    tc_relay_invite s_inv;
    uint8_t s_rk[TC_ROOM_KEY_BYTES];
    int s_has_rk = 0;
    assert(tc_load_client_session(spath, 1700000000u, &cs_got, &s_inv, s_rk, &s_has_rk) == 0);
    assert(strcmp(cs_got.nick, "alice") == 0 && s_has_rk == 1 && memcmp(s_rk, rk, TC_ROOM_KEY_BYTES) == 0 && cs_got.relay_only == 1);
    assert(tc_load_client_session(spath, 1700003600u, &cs_got, &s_inv, s_rk, &s_has_rk) != 0);
    assert(chmod(spath, 0644) == 0);
    assert(tc_load_client_session(spath, 1700000000u, &cs_got, &s_inv, s_rk, &s_has_rk) != 0);
    tc_delete_private_file(spath);

    /* Multi-session directory listing, MRU sorting, and require_password flag */
    {
        char sdir[TC_SESSION_PATH_MAX];
        snprintf(sdir, sizeof(sdir), "%s.dir", spath);
        tc_relay_invite inv1 = {0}, inv2 = {0};
        inv1.flags = 0; inv1.region = 42; inv1.expires = 1700003600u;
        inv2.flags = TC_INVITE_FLAG_PASSWORD; inv2.region = 42; inv2.expires = 1700003600u;
        for (size_t i = 0; i < 32u; i++) {
            inv1.host_key[i] = (uint8_t)(i + 1u); inv1.host_cert_pin[i] = (uint8_t)(i + 10u); inv1.admission_secret[i] = (uint8_t)(i + 20u);
            inv2.host_key[i] = (uint8_t)(i + 3u); inv2.host_cert_pin[i] = (uint8_t)(i + 40u); inv2.admission_secret[i] = (uint8_t)(i + 50u);
        }
        char w1[TC_RELAY_INVITE_CHARS + 1], w2[TC_RELAY_INVITE_CHARS + 1];
        assert(tc_invite_encode(&inv1, 1700000000u, w1) == 0);
        assert(tc_invite_encode(&inv2, 1700000000u, w2) == 0);
        char p1[TC_SESSION_PATH_MAX], p2[TC_SESSION_PATH_MAX];
        assert(tc_session_file_path_in_dir(sdir, inv1.host_cert_pin, p1, sizeof(p1)) == 0);
        assert(tc_session_file_path_in_dir(sdir, inv2.host_cert_pin, p2, sizeof(p2)) == 0);
        tc_saved_client_session cs1, cs2;
        memset(&cs1, 0, sizeof(cs1)); memset(&cs2, 0, sizeof(cs2));
        snprintf(cs1.nick, sizeof(cs1.nick), "alice"); snprintf(cs1.invite, sizeof(cs1.invite), "%s", w1); cs1.saved_at = 1000u;
        snprintf(cs2.nick, sizeof(cs2.nick), "bob");   snprintf(cs2.invite, sizeof(cs2.invite), "%s", w2); cs2.saved_at = 2000u;
        assert(tc_save_client_session(p1, &cs1) == 0 && tc_save_client_session(p2, &cs2) == 0);

        tc_saved_client_entry *list = calloc(TC_MAX_SAVED_SESSIONS, sizeof(*list));
        assert(list != NULL);
        size_t cnt = tc_list_client_sessions(sdir, NULL, 1700000000u, list, TC_MAX_SAVED_SESSIONS);
        assert(cnt == 2u);
        assert(strcmp(list[0].session.nick, "bob") == 0 && (list[0].inv.flags & TC_INVITE_FLAG_PASSWORD) != 0);
        assert(strcmp(list[1].session.nick, "alice") == 0 && (list[1].inv.flags & TC_INVITE_FLAG_PASSWORD) == 0);
        for (size_t i = 0; i < cnt; i++) tc_saved_client_entry_clear(&list[i]);
        free(list);
        tc_delete_private_file(p1);
        tc_delete_private_file(p2);
    }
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
        str(c_dir / "relay_invite.c"), str(c_dir / "session.c"),
        "-o", str(tui_bin), *openssl_flags, *sodium_flags]
    rc2 = run(tui_cc)
    assert rc2.returncode == 0, rc2.stderr
    env = dict(os.environ, TC_TEST_SESSION_PATH=str(d / "cli.session"))
    rc3 = run([str(tui_bin)], env=env)
    assert rc3.returncode == 0, (rc3.stdout, rc3.stderr)

    # 6. verify TTY startup banner renders in both color and NO_COLOR modes
    for no_color in (False, True):
        master, slave = pty.openpty()
        try:
            benv = dict(os.environ, TC_TEST_TTY="1")
            if no_color:
                benv["NO_COLOR"] = "1"
            else:
                benv.pop("NO_COLOR", None)
            p = subprocess.Popen([str(tui_bin)], stdin=slave, stdout=slave, stderr=slave, env=benv)
            os.close(slave)
            slave = -1
            out = bytearray()
            while True:
                rlist, _, _ = select.select([master], [], [], 2.0)
                if not rlist:
                    break
                try:
                    chunk = os.read(master, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                out.extend(chunk)
            assert p.wait(timeout=5) == 0
            text = out.decode("utf-8", errors="replace")
            assert "secure-pq-chat" in text and "X25519+ML-KEM-768" in text, repr(text)
            if no_color:
                assert "\033[1;36m" not in text, repr(text)
            else:
                assert "\033[1;36m" in text and "\033[1;37m" in text, repr(text)
        finally:
            if slave >= 0:
                os.close(slave)
            os.close(master)

print("C v4 unit & fail-closed checks passed: keygen-id, no-OS-nick gate, 0600 enforcement, tc4 invite vectors, TUI editing, banner & focus.")
