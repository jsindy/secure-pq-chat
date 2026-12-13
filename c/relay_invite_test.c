#include "relay_invite.h"
#include <sodium.h>
#include <string.h>
int main(void) {
    if(sodium_init()<0)return 1;
    const char wire[]="tc4.BAAAKgAAAABlU_8QAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8wMTIzNDU2Nzg5Ojs8PT4_QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl9g";
    char out[TC_RELAY_INVITE_CHARS+1];
    tc_relay_invite i={0},got;
    i.region=42;i.expires=1700003600;
    for(size_t n=0;n<32;n++){i.host_key[n]=(uint8_t)(n+1);i.host_cert_pin[n]=(uint8_t)(n+33);i.admission_secret[n]=(uint8_t)(n+65);}
    if(tc_invite_encode(&i,1700000000,out)||strcmp(wire,out))return 2;
    if(tc_invite_parse(wire,1700000000,&got)||got.region!=i.region||got.expires!=i.expires||
       memcmp(got.host_key,i.host_key,32)||memcmp(got.host_cert_pin,i.host_cert_pin,32)||memcmp(got.admission_secret,i.admission_secret,32))return 3;
    if(!tc_invite_parse(wire,i.expires,&got)||!sodium_is_zero((const unsigned char *)&got,sizeof got))return 4;
    out[25]='!';if(!tc_invite_parse(out,1700000000,&got))return 5;
    memset(i.host_cert_pin,0,32);if(!tc_invite_encode(&i,1700000000,out))return 6;

    /* Room-key invite fragment tests */
    uint8_t rk[TC_ROOM_KEY_BYTES], got_rk[TC_ROOM_KEY_BYTES];
    int has_rk = 0;
    for(size_t n=0;n<TC_ROOM_KEY_BYTES;n++) rk[n]=(uint8_t)(n+100);
    char share[TC_RELAY_INVITE_WITH_KEY_CHARS + 1];
    if(tc_invite_format_with_room_key(wire, rk, share) != 0 || strlen(share) != TC_RELAY_INVITE_WITH_KEY_CHARS) return 7;
    if(tc_invite_parse_with_room_key(share, 1700000000, &got, got_rk, &has_rk) != 0 ||
       !has_rk || memcmp(got_rk, rk, TC_ROOM_KEY_BYTES) != 0 || got.region != 42) return 8;
    if(tc_invite_parse_with_room_key(wire, 1700000000, &got, got_rk, &has_rk) != 0 ||
       has_rk || !sodium_is_zero(got_rk, sizeof got_rk)) return 9;
    /* Non-canonical trailing pad bits in 43rd base64url char must fail closed */
    char bad_share[TC_RELAY_INVITE_WITH_KEY_CHARS + 4];
    memcpy(bad_share, share, sizeof share);
    bad_share[TC_RELAY_INVITE_WITH_KEY_CHARS - 1] = 'B';
    if(tc_invite_parse_with_room_key(bad_share, 1700000000, &got, got_rk, &has_rk) == 0 ||
       has_rk || !sodium_is_zero(got_rk, sizeof got_rk) || !sodium_is_zero((const unsigned char *)&got, sizeof got)) return 10;
    /* All-zero room key must fail closed */
    char zero_share[TC_RELAY_INVITE_WITH_KEY_CHARS + 1];
    memcpy(zero_share, wire, TC_RELAY_INVITE_CHARS);
    zero_share[TC_RELAY_INVITE_CHARS] = '#';
    memset(zero_share + TC_RELAY_INVITE_CHARS + 1, 'A', TC_ROOM_KEY_CHARS);
    zero_share[TC_RELAY_INVITE_WITH_KEY_CHARS] = '\0';
    if(tc_invite_parse_with_room_key(zero_share, 1700000000, &got, got_rk, &has_rk) == 0) return 11;
    /* Truncated / empty fragment must fail closed */
    zero_share[TC_RELAY_INVITE_CHARS + 1] = '\0';
    if(tc_invite_parse_with_room_key(zero_share, 1700000000, &got, got_rk, &has_rk) == 0) return 12;

    /* Optional room-password flag bit (0x01) round-trips; unknown flag bit (0x04) fails closed */
    tc_relay_invite pwi = {0};
    pwi.flags = TC_INVITE_FLAG_PASSWORD;
    pwi.region = 42; pwi.expires = 1700003600;
    for(size_t n=0;n<32;n++){pwi.host_key[n]=(uint8_t)(n+1);pwi.host_cert_pin[n]=(uint8_t)(n+33);pwi.admission_secret[n]=(uint8_t)(n+65);}
    if(tc_invite_encode(&pwi, 1700000000, out) != 0) return 13;
    if(tc_invite_parse(out, 1700000000, &got) != 0 || got.flags != TC_INVITE_FLAG_PASSWORD || got.region != 42) return 14;
    pwi.flags = 0x04u;
    if(tc_invite_encode(&pwi, 1700000000, out) == 0) return 15;

    /* Persistent flag (0x02): shared Go/C vector, valid at any time and only with expires == 0 */
    const char pwire[]="tc4.BAIAKgAAAAAAAAAAAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8wMTIzNDU2Nzg5Ojs8PT4_QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl9g";
    for(uint64_t at=1700000000u;at<=1700000000u+50u*31536000u;at+=50u*31536000u){
        if(tc_invite_parse(pwire, at, &got) != 0 || got.flags != TC_INVITE_FLAG_PERSISTENT || got.expires != 0) return 16;
        if(tc_invite_encode(&got, at, out) != 0 || strcmp(pwire, out) != 0) return 17;
    }
    got.flags |= TC_INVITE_FLAG_PASSWORD;
    if(tc_invite_encode(&got, 1700000000, out) != 0) return 18;
    got.expires = 1700003600;
    if(tc_invite_encode(&got, 1700000000, out) == 0) return 19;
    got.flags = 0; got.expires = 0;
    if(tc_invite_encode(&got, 1700000000, out) == 0) return 20;
    return 0;
}

