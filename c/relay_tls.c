#include "relay_tls.h"
#include <limits.h>
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#include <string.h>

static SSL_CTX *new_ctx(int server){
    SSL_CTX *ctx=SSL_CTX_new(server?TLS_server_method():TLS_client_method());
    if(!ctx)return NULL;
    if(SSL_CTX_set_min_proto_version(ctx,TLS1_3_VERSION)!=1||
       SSL_CTX_set_max_proto_version(ctx,TLS1_3_VERSION)!=1||
       SSL_CTX_set1_groups_list(ctx,"X25519MLKEM768")!=1||
       SSL_CTX_set_num_tickets(ctx,0)!=1){
        SSL_CTX_free(ctx);return NULL;
    }
    SSL_CTX_set_options(ctx,SSL_OP_NO_TICKET);
    SSL_CTX_set_mode(ctx,SSL_MODE_ENABLE_PARTIAL_WRITE|SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    SSL_CTX_set_session_cache_mode(ctx,SSL_SESS_CACHE_OFF);
    return ctx;
}

SSL_CTX *tc_relay_tls_host_ex(int persistent, uint8_t pin[32], uint8_t ed_seed_out[32],
                              uint8_t *cert_der_out, size_t cert_der_cap, size_t *cert_der_len_out){
    if(!pin)return NULL;
    memset(pin,0,32);
    if(ed_seed_out)memset(ed_seed_out,0,32);
    if(cert_der_len_out)*cert_der_len_out=0;
    ERR_clear_error();
    SSL_CTX *ctx=new_ctx(1);
    uint8_t seed[32];
    EVP_PKEY *key=NULL;
    if(RAND_bytes(seed,(int)sizeof seed)==1){
        key=EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519,NULL,seed,sizeof seed);
    }
    X509 *cert=X509_new();
    BIGNUM *serial=BN_new();
    uint8_t r[16]; unsigned int n=0;
    int ok=ctx&&key&&cert&&serial&&RAND_bytes(r,(int)sizeof r)==1&&
      BN_bin2bn(r,(int)sizeof r,serial)&&!BN_is_zero(serial)&&
      BN_to_ASN1_INTEGER(serial,X509_get_serialNumber(cert))&&
      X509_set_version(cert,2)==1&&X509_set_pubkey(cert,key)==1&&
      X509_gmtime_adj(X509_getm_notBefore(cert),-300)!=NULL&&
      (persistent?ASN1_TIME_set_string(X509_getm_notAfter(cert),"99991231235959Z")==1:
                  X509_gmtime_adj(X509_getm_notAfter(cert),7L*24L*60L*60L)!=NULL);
    if(ok){
        X509_NAME *name=X509_NAME_new();
        ok=name&&X509_NAME_add_entry_by_txt(name,"CN",MBSTRING_ASC,
          (const unsigned char *)"Tailcat relay host",-1,-1,0)==1&&
          X509_set_subject_name(cert,name)==1&&X509_set_issuer_name(cert,name)==1&&
          X509_sign(cert,key,NULL)>0;
        X509_NAME_free(name);
    }
    if(ok)ok=X509_digest(cert,EVP_sha256(),pin,&n)==1&&n==32&&
      SSL_CTX_use_certificate(ctx,cert)==1&&SSL_CTX_use_PrivateKey(ctx,key)==1&&
      SSL_CTX_check_private_key(ctx)==1;
    if(ok&&cert_der_out&&cert_der_len_out){
        int dlen=i2d_X509(cert,NULL);
        if(dlen>0&&(size_t)dlen<=cert_der_cap){
            unsigned char *p=cert_der_out;
            int wlen=i2d_X509(cert,&p);
            if(wlen==dlen)*cert_der_len_out=(size_t)wlen;
            else ok=0;
        }else ok=0;
    }
    if(ok&&ed_seed_out)memcpy(ed_seed_out,seed,32);
    OPENSSL_cleanse(seed,sizeof seed);
    OPENSSL_cleanse(r,sizeof r);BN_free(serial);X509_free(cert);EVP_PKEY_free(key);
    if(!ok){
        memset(pin,0,32);
        if(ed_seed_out)OPENSSL_cleanse(ed_seed_out,32);
        if(cert_der_len_out)*cert_der_len_out=0;
        SSL_CTX_free(ctx);
        return NULL;
    }
    return ctx;
}

SSL_CTX *tc_relay_tls_host(uint8_t pin[32]){
    return tc_relay_tls_host_ex(0,pin,NULL,NULL,0,NULL);
}

SSL_CTX *tc_relay_tls_host_load(const uint8_t ed_seed[32],
                                const uint8_t *cert_der, size_t cert_der_len,
                                uint8_t pin_out[32]){
    if(!ed_seed||!cert_der||cert_der_len==0||cert_der_len>4096u||!pin_out)return NULL;
    memset(pin_out,0,32);
    ERR_clear_error();
    SSL_CTX *ctx=new_ctx(1);
    EVP_PKEY *key=EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519,NULL,ed_seed,32);
    const unsigned char *p=cert_der;
    X509 *cert=d2i_X509(NULL,&p,(long)cert_der_len);
    unsigned int n=0;
    int valid_time=0;
    if(cert){
#if OPENSSL_VERSION_MAJOR >= 4
        valid_time=X509_check_certificate_times(NULL,cert,NULL)==1;
#else
        valid_time=X509_cmp_current_time(X509_get0_notBefore(cert))<0&&
                   X509_cmp_current_time(X509_get0_notAfter(cert))>0;
#endif
    }
    int ok=ctx&&key&&cert&&(size_t)(p-cert_der)==cert_der_len&&valid_time&&
      X509_digest(cert,EVP_sha256(),pin_out,&n)==1&&n==32&&
      SSL_CTX_use_certificate(ctx,cert)==1&&SSL_CTX_use_PrivateKey(ctx,key)==1&&
      SSL_CTX_check_private_key(ctx)==1;
    if(cert)X509_free(cert);
    if(key)EVP_PKEY_free(key);
    if(!ok){memset(pin_out,0,32);SSL_CTX_free(ctx);return NULL;}
    return ctx;
}

static int verify_pin(X509_STORE_CTX *xs,void *arg){
    const uint8_t *want=arg;
    X509 *leaf=X509_STORE_CTX_get0_cert(xs);
    if(!leaf||!want)return 0;
    EVP_PKEY *key=X509_get0_pubkey(leaf);
    uint8_t got[32],zero[32]={0};unsigned int n=0;
#if OPENSSL_VERSION_MAJOR >= 4
    int valid_time=X509_check_certificate_times(NULL,leaf,NULL)==1;
#else
    int before=X509_cmp_current_time(X509_get0_notBefore(leaf));
    int after=X509_cmp_current_time(X509_get0_notAfter(leaf));
    int valid_time=before<0&&after>0;
#endif
    int ok=key&&EVP_PKEY_is_a(key,"ED25519")&&valid_time&&
           CRYPTO_memcmp(want,zero,32)!=0&&X509_digest(leaf,EVP_sha256(),got,&n)==1&&
           n==32&&CRYPTO_memcmp(want,got,32)==0;
    OPENSSL_cleanse(got,sizeof got);
    X509_STORE_CTX_set_error(xs,ok?X509_V_OK:X509_V_ERR_APPLICATION_VERIFICATION);
    return ok;
}

SSL_CTX *tc_relay_tls_join(const uint8_t pin[32]){
    if(!pin)return NULL;
    SSL_CTX *ctx=new_ctx(0);
    if(!ctx)return NULL;
    SSL_CTX_set_verify(ctx,SSL_VERIFY_PEER,NULL);
    SSL_CTX_set_cert_verify_callback(ctx,verify_pin,(void *)pin);
    return ctx;
}

int tc_relay_tls_is_hybrid(SSL *ssl){
    if(!ssl||!SSL_is_init_finished(ssl)||SSL_version(ssl)!=TLS1_3_VERSION)return 0;
    long id=SSL_get_negotiated_group(ssl);
    if(id<=0||id>INT_MAX)return 0;
    const char *name=SSL_group_to_name(ssl,(int)id);
    return name&&strcmp(name,"X25519MLKEM768")==0;
}

int tc_relay_tls_export_p2p_key(SSL *ssl, uint8_t out[32]){
    static const char label[] = "EXPORTER-tailcat-v4-p2p";
    if(!ssl||!out||!tc_relay_tls_is_hybrid(ssl))return -1;
    return SSL_export_keying_material(ssl, out, 32, label, sizeof(label)-1u, NULL, 0, 0)==1 ? 0 : -1;
}

