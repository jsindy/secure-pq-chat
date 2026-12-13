#include "relay_invite.h"
#include <sodium.h>
#include <stddef.h>
#include <string.h>

#define B64_VARIANT sodium_base64_VARIANT_URLSAFE_NO_PADDING
#define KNOWN_FLAGS (TC_INVITE_FLAG_PASSWORD | TC_INVITE_FLAG_PERSISTENT)

int tc_invite_expiry_valid(uint64_t expires, int persistent, uint64_t now) {
    if (persistent) return expires == 0;
    return now > 0 && expires > now && expires - now <= TC_RELAY_INVITE_MAX_FUTURE;
}

static int valid(const tc_relay_invite *i, uint64_t now) {
    return (i->flags & (uint8_t)~KNOWN_FLAGS) == 0 && i->region &&
        tc_invite_expiry_valid(i->expires, (i->flags & TC_INVITE_FLAG_PERSISTENT) != 0, now) &&
        !sodium_is_zero(i->host_key,32) && !sodium_is_zero(i->host_cert_pin,32) &&
        !sodium_is_zero(i->admission_secret,32);
}

int tc_invite_encode(const tc_relay_invite *i, uint64_t now, char out[TC_RELAY_INVITE_CHARS + 1]) {
    if (!i || !out || !valid(i,now)) return -1;
    uint8_t b[108] = {4, i->flags};
    b[2]=(uint8_t)(i->region>>8); b[3]=(uint8_t)i->region;
    for(size_t j=0;j<8;j++) b[11-j]=(uint8_t)(i->expires>>(j*8));
    memcpy(b+12,i->host_key,32); memcpy(b+44,i->host_cert_pin,32); memcpy(b+76,i->admission_secret,32);
    memcpy(out,"tc4.",4);
    sodium_bin2base64(out+4, 145, b, sizeof b, B64_VARIANT);
    sodium_memzero(b,sizeof b);
    return 0;
}

int tc_invite_parse(const char *s, uint64_t now, tc_relay_invite *out) {
    if (!out) return -1;
    memset(out,0,sizeof *out);
    if (!s || strlen(s)!=TC_RELAY_INVITE_CHARS || memcmp(s,"tc4.",4)!=0) return -1;
    uint8_t b[108] = {0};
    size_t n=0;
    const char *end=NULL;
    int ok=sodium_base642bin(b,sizeof b,s+4,144,NULL,&n,&end,B64_VARIANT)==0 &&
           n==sizeof b && end==s+TC_RELAY_INVITE_CHARS && b[0]==4 &&
           (b[1] & (uint8_t)~KNOWN_FLAGS) == 0;
    if (ok) {
        out->flags=b[1];
        out->region=(uint16_t)(((uint16_t)b[2]<<8)|b[3]);
        for(size_t j=4;j<12;j++) out->expires=(out->expires<<8)|b[j];
        memcpy(out->host_key,b+12,32); memcpy(out->host_cert_pin,b+44,32); memcpy(out->admission_secret,b+76,32);
        ok=valid(out,now);
    }
    sodium_memzero(b,sizeof b);
    if(!ok)sodium_memzero(out,sizeof *out);
    return ok?0:-1;
}

int tc_room_key_encode(const uint8_t key[TC_ROOM_KEY_BYTES], char out[TC_ROOM_KEY_CHARS + 1]) {
    if (!key || !out) return -1;
    if (sodium_is_zero(key, TC_ROOM_KEY_BYTES)) return -1;
    sodium_bin2base64(out, TC_ROOM_KEY_CHARS + 1, key, TC_ROOM_KEY_BYTES, B64_VARIANT);
    return 0;
}

int tc_room_key_parse(const char *s, uint8_t out[TC_ROOM_KEY_BYTES]) {
    if (!out) return -1;
    sodium_memzero(out, TC_ROOM_KEY_BYTES);
    if (!s || strlen(s) != TC_ROOM_KEY_CHARS) return -1;
    uint8_t b[TC_ROOM_KEY_BYTES] = {0};
    char reenc[TC_ROOM_KEY_CHARS + 1] = {0};
    size_t n = 0;
    const char *end = NULL;
    int ok = sodium_base642bin(b, sizeof b, s, TC_ROOM_KEY_CHARS, NULL, &n, &end, B64_VARIANT) == 0 &&
             n == TC_ROOM_KEY_BYTES && end == s + TC_ROOM_KEY_CHARS &&
             !sodium_is_zero(b, TC_ROOM_KEY_BYTES);
    if (ok) {
        /* Enforce strict canonical base64url (reject non-zero trailing pad bits). */
        sodium_bin2base64(reenc, sizeof reenc, b, sizeof b, B64_VARIANT);
        ok = (sodium_memcmp(reenc, s, TC_ROOM_KEY_CHARS) == 0);
    }
    if (ok) memcpy(out, b, TC_ROOM_KEY_BYTES);
    sodium_memzero(b, sizeof b);
    sodium_memzero(reenc, sizeof reenc);
    if (!ok) sodium_memzero(out, TC_ROOM_KEY_BYTES);
    return ok ? 0 : -1;
}

int tc_invite_parse_with_room_key(const char *s, uint64_t now, tc_relay_invite *out,
                                  uint8_t room_key_out[TC_ROOM_KEY_BYTES], int *has_room_key_out) {
    if (!out || !room_key_out || !has_room_key_out) return -1;
    sodium_memzero(out, sizeof *out);
    sodium_memzero(room_key_out, TC_ROOM_KEY_BYTES);
    *has_room_key_out = 0;
    if (!s) return -1;
    const char *hash = strchr(s, '#');
    if (!hash) {
        return tc_invite_parse(s, now, out);
    }
    size_t bare_len = (size_t)(hash - s);
    if (bare_len != TC_RELAY_INVITE_CHARS) return -1;
    char bare[TC_RELAY_INVITE_CHARS + 1];
    memcpy(bare, s, TC_RELAY_INVITE_CHARS);
    bare[TC_RELAY_INVITE_CHARS] = '\0';
    int ok = (tc_invite_parse(bare, now, out) == 0) &&
             (tc_room_key_parse(hash + 1, room_key_out) == 0);
    sodium_memzero(bare, sizeof bare);
    if (!ok) {
        sodium_memzero(out, sizeof *out);
        sodium_memzero(room_key_out, TC_ROOM_KEY_BYTES);
        return -1;
    }
    *has_room_key_out = 1;
    return 0;
}

int tc_invite_format_with_room_key(const char bare[TC_RELAY_INVITE_CHARS + 1],
                                   const uint8_t room_key[TC_ROOM_KEY_BYTES],
                                   char out[TC_RELAY_INVITE_WITH_KEY_CHARS + 1]) {
    if (!bare || !room_key || !out || strlen(bare) != TC_RELAY_INVITE_CHARS) return -1;
    char enc[TC_ROOM_KEY_CHARS + 1];
    if (tc_room_key_encode(room_key, enc) != 0) return -1;
    memcpy(out, bare, TC_RELAY_INVITE_CHARS);
    out[TC_RELAY_INVITE_CHARS] = '#';
    memcpy(out + TC_RELAY_INVITE_CHARS + 1, enc, TC_ROOM_KEY_CHARS);
    out[TC_RELAY_INVITE_WITH_KEY_CHARS] = '\0';
    sodium_memzero(enc, sizeof enc);
    return 0;
}

