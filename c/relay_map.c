#include "relay_map.h"
#include <arpa/inet.h>
#include <curl/curl.h>
#include <json-c/json.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAP_LIMIT (1024u * 1024u)
struct buffer { char *data; size_t len; };

static size_t write_map(char *data,size_t size,size_t nmemb,void *arg) {
    struct buffer *b=arg;
    if(size && nmemb>(MAP_LIMIT-b->len)/size)return 0;
    size_t n=size*nmemb;
    memcpy(b->data+b->len,data,n);
    b->len+=n;return n;
}

static int member(json_object *o,const char *name,enum json_type t,json_object **v) {
    return o && json_object_is_type(o,json_type_object) &&
        json_object_object_get_ex(o,name,v) && json_object_is_type(*v,t);
}

static int same_name(const char *s,size_t n) {
    if(!s||!n||n>=TC_RELAY_HOST_CHARS||strlen(s)!=n||s[0]=='.'||s[n-1]=='.')return 0;
    for(size_t i=0;i<n;i++){
        unsigned char c=(unsigned char)s[i];
        if(!((c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='.'||c=='-'))return 0;
    }
    return 1;
}

int tc_relay_map_parse(const char *data,size_t n,uint16_t region,tc_relay_endpoint *out) {
    if(!out)return -1;
    memset(out,0,sizeof *out);
    if(!data||!n||n>MAP_LIMIT||!region)return -1;
    struct json_tokener *tok=json_tokener_new_ex(16);
    if(!tok)return -1;
    json_tokener_set_flags(tok,JSON_TOKENER_STRICT);
    json_object *root=json_tokener_parse_ex(tok,data,(int)n);
    enum json_tokener_error status=json_tokener_get_error(tok);
    size_t used=json_tokener_get_parse_end(tok);
    json_tokener_free(tok);
    while(used<n&&(data[used]==' '||data[used]=='\t'||data[used]=='\r'||data[used]=='\n'))used++;
    int rc=-1;
    json_object *regions=NULL,*r=NULL,*nodes=NULL,*v=NULL;
    char key[6];(void)snprintf(key,sizeof key,"%u",(unsigned)region);
    if(status==json_tokener_success&&used==n&&member(root,"Regions",json_type_object,&regions)&&
       member(regions,key,json_type_object,&r)&&member(r,"Nodes",json_type_array,&nodes)){
        size_t count=json_object_array_length(nodes);
        if(count>16u)count=16u;
        for(size_t i=0;i<count;i++){
            json_object *node=json_object_array_get_idx(nodes,i);
            if(member(node,"STUNOnly",json_type_boolean,&v)&&json_object_get_boolean(v))continue;
            if(!member(node,"HostName",json_type_string,&v))continue;
            const char *host=json_object_get_string(v);
            int hlen=json_object_get_string_len(v);
            if(hlen<1||!same_name(host,(size_t)hlen))continue;
            if(member(node,"CertName",json_type_string,&v)){
                const char *certname=json_object_get_string(v);
                if(certname && *certname && strcmp(certname,host)!=0)continue;
            }
            int64_t port=443;
            if(member(node,"DERPPort",json_type_int,&v)){
                int64_t vport=json_object_get_int64(v);
                if(vport)port=vport;
            }
            if(port<1||port>65535)continue;
            int64_t sport=3478;
            if(member(node,"STUNPort",json_type_int,&v)){
                int64_t vs=json_object_get_int64(v);
                if(vs<0)sport=0;
                else if(vs>=1&&vs<=65535)sport=vs;
            }
            out->port=(uint16_t)port;
            out->stun_port=(uint16_t)sport;
            memcpy(out->host,host,(size_t)hlen+1);
            if(member(node,"IPv4",json_type_string,&v)){
                const char *s=json_object_get_string(v);
                struct in_addr ia;
                if(s&&strlen(s)<sizeof(out->ipv4)&&inet_pton(AF_INET,s,&ia)==1)
                    memcpy(out->ipv4,s,strlen(s)+1);
            }
            if(member(node,"IPv6",json_type_string,&v)){
                const char *s=json_object_get_string(v);
                struct in6_addr ia6;
                if(s&&strlen(s)<sizeof(out->ipv6)&&inet_pton(AF_INET6,s,&ia6)==1)
                    memcpy(out->ipv6,s,strlen(s)+1);
            }
            rc=0;break;
        }
    }
    if(root)json_object_put(root);
    return rc;
}

int tc_relay_map_https(const char *url,const char *ca_file,uint16_t region,tc_relay_endpoint *out) {
    if(!out)return -1;
    memset(out,0,sizeof *out);
    if(!url||strncmp(url,"https://",8)!=0||(ca_file&&!*ca_file))return -1;
    CURL *curl=curl_easy_init();
    if(!curl)return -1;
    struct buffer b={.data=malloc(MAP_LIMIT),.len=0};
    int rc=-1;long status=0;
    if(b.data&&
       curl_easy_setopt(curl,CURLOPT_URL,url)==CURLE_OK&&
       curl_easy_setopt(curl,CURLOPT_PROTOCOLS_STR,"https")==CURLE_OK&&
       curl_easy_setopt(curl,CURLOPT_FOLLOWLOCATION,0L)==CURLE_OK&&
       curl_easy_setopt(curl,CURLOPT_SSLVERSION,(long)CURL_SSLVERSION_TLSv1_2)==CURLE_OK&&
       curl_easy_setopt(curl,CURLOPT_SSL_VERIFYPEER,1L)==CURLE_OK&&
       curl_easy_setopt(curl,CURLOPT_SSL_VERIFYHOST,2L)==CURLE_OK&&
       curl_easy_setopt(curl,CURLOPT_NOSIGNAL,1L)==CURLE_OK&&
       curl_easy_setopt(curl,CURLOPT_TIMEOUT_MS,8000L)==CURLE_OK&&
       curl_easy_setopt(curl,CURLOPT_CONNECTTIMEOUT_MS,4000L)==CURLE_OK&&
       curl_easy_setopt(curl,CURLOPT_WRITEFUNCTION,write_map)==CURLE_OK&&
       curl_easy_setopt(curl,CURLOPT_WRITEDATA,&b)==CURLE_OK&&
       (!ca_file||(curl_easy_setopt(curl,CURLOPT_CAINFO,ca_file)==CURLE_OK&&
                   curl_easy_setopt(curl,CURLOPT_CAPATH,NULL)==CURLE_OK))&&
       curl_easy_perform(curl)==CURLE_OK&&
       curl_easy_getinfo(curl,CURLINFO_RESPONSE_CODE,&status)==CURLE_OK&&status==200){
        rc=tc_relay_map_parse(b.data,b.len,region,out);
    }
    free(b.data);
    curl_easy_cleanup(curl);
    return rc;
}

