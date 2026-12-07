/* Standalone opt-in IPv4 guard primitive. Does not manage routes or SCM. */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <fwpmu.h>
#include <stdint.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ownership.h"
#include "coverage.h"

/* Windows SDK 10.0.16299 fwpmu.h GUIDs omitted by the MinGW headers. */
static const GUID connect_v4={0xc38d57d1,0x05a7,0x4c33,{0x90,0x4f,0x7f,0xbc,0xee,0xe6,0x0e,0x82}};
static const GUID remote_ip={0xb235ae9a,0x1d64,0x49b8,{0xa4,0x4c,0x5f,0xf3,0xd9,0x09,0x50,0x45}};
static const GUID local_interface={0x4cd62a49,0x59c3,0x4969,{0xb7,0xf3,0xbd,0xa5,0xd3,0x28,0x90,0xa4}};
/* FWPM_SUBLAYER_FLAG_PERSISTENT and FWPM_FILTER_FLAG_PERSISTENT. */
enum { persistent_layer=1, persistent_filter=1 };
static const GUID layer_key={0xd84eb8f1,0xaf14,0x4d97,{0x9b,0xd6,0x04,0xb5,0xe1,0x20,0x84,0x38}};
static const GUID filter_key={0x91e0a98d,0x1f84,0x4edf,{0xa0,0x75,0xde,0xd3,0xa1,0xec,0x35,0xb9}};
static const BYTE marker[]="marko.capture.guard.ipv4.v1";
static const wchar_t title[]=L"Marko capture IPv4 guard v1";

static bool guid_equal(const GUID *a,const GUID *b) { return memcmp(a,b,sizeof(*a))==0; }
static bool marked(FWP_BYTE_BLOB b) { return b.size==sizeof(marker) && b.data && memcmp(b.data,marker,b.size)==0; }
static bool named(const wchar_t *s) { return s && wcscmp(s,title)==0; }

static enum ownership inspect_layer(HANDLE engine) {
    FWPM_SUBLAYER0 *x=NULL;
    DWORD rc=FwpmSubLayerGetByKey0(engine,&layer_key,&x);
    if (rc==(DWORD)FWP_E_SUBLAYER_NOT_FOUND) return ABSENT;
    if (rc!=0 || !x) return FOREIGN;
    bool owned=guid_equal(&x->subLayerKey,&layer_key) && named(x->displayData.name)
        && !x->providerKey && x->flags==persistent_layer
        && x->weight==0x7f20 && marked(x->providerData);
    FwpmFreeMemory0((void **)&x);
    return owned ? OWNED : FOREIGN;
}

static bool prefix_condition(const FWPM_FILTER_CONDITION0 *c,FWP_V4_ADDR_AND_MASK net) {
    const FWP_V4_ADDR_AND_MASK *p=c->conditionValue.v4AddrMask;
    return guid_equal(&c->fieldKey,&remote_ip)
        && c->matchType==FWP_MATCH_EQUAL && c->conditionValue.type==FWP_V4_ADDR_MASK
        && p && p->addr==net.addr && p->mask==net.mask;
}
static bool interface_condition(const FWPM_FILTER_CONDITION0 *c,UINT64 luid) {
    return guid_equal(&c->fieldKey,&local_interface)
        && c->matchType==FWP_MATCH_NOT_EQUAL && c->conditionValue.type==FWP_UINT64
        && c->conditionValue.uint64 && *c->conditionValue.uint64==luid;
}
static enum ownership inspect_filter(HANDLE engine,FWP_V4_ADDR_AND_MASK net,UINT64 luid) {
    FWPM_FILTER0 *x=NULL;
    DWORD rc=FwpmFilterGetByKey0(engine,&filter_key,&x);
    if (rc==(DWORD)FWP_E_FILTER_NOT_FOUND) return ABSENT;
    if (rc!=0 || !x) return FOREIGN;
    bool owned=guid_equal(&x->filterKey,&filter_key) && named(x->displayData.name)
        && guid_equal(&x->layerKey,&connect_v4)
        && guid_equal(&x->subLayerKey,&layer_key) && !x->providerKey
        && x->flags==persistent_filter && marked(x->providerData)
        && x->action.type==FWP_ACTION_BLOCK && x->weight.type==FWP_UINT8 && x->weight.uint8==15
        && x->numFilterConditions==2 && x->filterCondition
        && ((prefix_condition(x->filterCondition,net) && interface_condition(x->filterCondition+1,luid))
          || (interface_condition(x->filterCondition,luid) && prefix_condition(x->filterCondition+1,net)));
    FwpmFreeMemory0((void **)&x);
    return owned ? OWNED : FOREIGN;
}
static DWORD add(HANDLE engine,FWP_V4_ADDR_AND_MASK net,UINT64 luid) {
    const FWP_BYTE_BLOB data={sizeof(marker),(BYTE *)marker};
    FWPM_SUBLAYER0 sl={0};
    sl.subLayerKey=layer_key;
    sl.displayData.name=(wchar_t *)title;
    sl.flags=persistent_layer;
    sl.weight=0x7f20;
    sl.providerData=data;
    DWORD rc=FwpmSubLayerAdd0(engine,&sl,NULL);
    if (rc) return rc;
    FWPM_FILTER_CONDITION0 conditions[2]={0};
    conditions[0].fieldKey=remote_ip;
    conditions[0].matchType=FWP_MATCH_EQUAL;
    conditions[0].conditionValue.type=FWP_V4_ADDR_MASK;
    conditions[0].conditionValue.v4AddrMask=&net;
    conditions[1].fieldKey=local_interface;
    conditions[1].matchType=FWP_MATCH_NOT_EQUAL;
    conditions[1].conditionValue.type=FWP_UINT64;
    conditions[1].conditionValue.uint64=&luid;
    FWPM_FILTER0 f={0};
    f.filterKey=filter_key;
    f.displayData.name=(wchar_t *)title;
    f.flags=persistent_filter;
    f.providerData=data;
    f.layerKey=connect_v4;
    f.subLayerKey=layer_key;
    f.weight.type=FWP_UINT8;
    f.weight.uint8=15;
    f.action.type=FWP_ACTION_BLOCK;
    f.filterCondition=conditions;
    f.numFilterConditions=2;
    return FwpmFilterAdd0(engine,&f,NULL,NULL);
}
static bool decimal(const char *s) {
    if (!*s) return false;
    for (;*s;s++) if (*s<'0'||*s>'9') return false;
    return true;
}
int main(int argc,char **argv) {
    if (argc!=5 || (strcmp(argv[1],"install") && strcmp(argv[1],"remove") && strcmp(argv[1],"inspect"))) {
        fputs("explicit operation, network IPv4 address, prefix length, and TUN LUID required\n",stderr);
        return 2;
    }
    const bool inspect_only=!strcmp(argv[1],"inspect");
    enum operation op=!strcmp(argv[1],"install") ? INSTALL : REMOVE;
    if (!inspect_only && op==INSTALL && !production_install_supported()) {
        fputs("WFP install disabled: no IPv6 coverage or verified outer-flow identity\n",stderr);
        return 3;
    }
    IN_ADDR addr;
    if (!decimal(argv[3]) || strlen(argv[3])>2 || !decimal(argv[4]) ||
        InetPtonA(AF_INET,argv[2],&addr)!=1) return 2;
    unsigned bits=(unsigned)strtoul(argv[3],NULL,10);
    char *end;
    errno=0;
    UINT64 luid=strtoull(argv[4],&end,10);
    if (!luid || errno || *end || bits<1 || bits>32) return 2;
    FWP_V4_ADDR_AND_MASK net={ntohl(addr.S_un.S_addr),UINT32_MAX<<(32-bits)};
    if ((net.addr & net.mask)!=net.addr) return 2;
    HANDLE engine=NULL;
    DWORD rc=FwpmEngineOpen0(NULL,RPC_C_AUTHN_WINNT,NULL,NULL,&engine);
    if (rc) goto out;
    rc=FwpmTransactionBegin0(engine,inspect_only ? 1u : 0u); /* FWPM_TXN_READ_ONLY */
    if (rc) goto out;
    if (inspect_only) {
        rc=(inspect_layer(engine)==OWNED && inspect_filter(engine,net,luid)==OWNED)
            ? 0 : ERROR_ACCESS_DENIED;
    } else switch (decide(op,inspect_layer(engine),inspect_filter(engine,net,luid))) {
    case DENY: rc=ERROR_ACCESS_DENIED; break;
    case NOOP: break;
    case ADD:
        rc=add(engine,net,luid);
        if (!rc && (inspect_layer(engine)!=OWNED || inspect_filter(engine,net,luid)!=OWNED))
            rc=ERROR_INVALID_DATA;
        break;
    case REMOVE_OWNED:
        rc=FwpmFilterDeleteByKey0(engine,&filter_key);
        if (!rc) rc=FwpmSubLayerDeleteByKey0(engine,&layer_key);
        if (!rc && (inspect_layer(engine)!=ABSENT || inspect_filter(engine,net,luid)!=ABSENT))
            rc=ERROR_INVALID_DATA;
        break;
    }
    if (!rc) rc=FwpmTransactionCommit0(engine);
    if (rc) FwpmTransactionAbort0(engine);
out:
    if (engine) FwpmEngineClose0(engine);
    if (rc) fprintf(stderr,"WFP operation did not complete: 0x%08lx\n",(unsigned long)rc);
    return rc ? 1 : 0;
}
