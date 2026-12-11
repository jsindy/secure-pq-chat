#include "relay_invite.h"
#include <sodium.h>
#include <string.h>
int main(void) {
    if(sodium_init()<0)return 1;
    const char wire[]="tc3.AwAAKgAAAABlU_8QAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8wMTIzNDU2Nzg5Ojs8PT4_QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl9g";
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
    return 0;
}

