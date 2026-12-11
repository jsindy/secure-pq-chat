#include "relay_invite.h"
#include <sodium.h>
#include <stddef.h>
#include <string.h>

#define B64_VARIANT sodium_base64_VARIANT_URLSAFE_NO_PADDING
#define MAX_FUTURE UINT64_C(605100)

static int valid(const tc_relay_invite *i, uint64_t now) {
    return now > 0 && i->region && i->expires > now && i->expires - now <= MAX_FUTURE &&
        !sodium_is_zero(i->host_key,32) && !sodium_is_zero(i->host_cert_pin,32) &&
        !sodium_is_zero(i->admission_secret,32);
}

int tc_invite_encode(const tc_relay_invite *i, uint64_t now, char out[TC_RELAY_INVITE_CHARS + 1]) {
    if (!i || !out || !valid(i,now)) return -1;
    uint8_t b[108] = {3,0};
    b[2]=(uint8_t)(i->region>>8); b[3]=(uint8_t)i->region;
    for(size_t j=0;j<8;j++) b[11-j]=(uint8_t)(i->expires>>(j*8));
    memcpy(b+12,i->host_key,32); memcpy(b+44,i->host_cert_pin,32); memcpy(b+76,i->admission_secret,32);
    memcpy(out,"tc3.",4);
    sodium_bin2base64(out+4, 145, b, sizeof b, B64_VARIANT);
    sodium_memzero(b,sizeof b);
    return 0;
}

int tc_invite_parse(const char *s, uint64_t now, tc_relay_invite *out) {
    if (!out) return -1;
    memset(out,0,sizeof *out);
    if (!s || strlen(s)!=TC_RELAY_INVITE_CHARS || memcmp(s,"tc3.",4)!=0) return -1;
    uint8_t b[108] = {0};
    size_t n=0;
    const char *end=NULL;
    int ok=sodium_base642bin(b,sizeof b,s+4,144,NULL,&n,&end,B64_VARIANT)==0 &&
           n==sizeof b && end==s+TC_RELAY_INVITE_CHARS && b[0]==3 && b[1]==0;
    if (ok) {
        out->region=(uint16_t)(((uint16_t)b[2]<<8)|b[3]);
        for(size_t j=4;j<12;j++) out->expires=(out->expires<<8)|b[j];
        memcpy(out->host_key,b+12,32); memcpy(out->host_cert_pin,b+44,32); memcpy(out->admission_secret,b+76,32);
        ok=valid(out,now);
    }
    sodium_memzero(b,sizeof b);
    if(!ok)sodium_memzero(out,sizeof *out);
    return ok?0:-1;
}

