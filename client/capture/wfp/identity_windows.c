/* Read-only evidence collector. No filtering engine is opened. */
#include <windows.h>
#include <aclapi.h>
#include <fwpmu.h>
#include <stdio.h>
#include <stdlib.h>
#include "identity_plan.h"

struct collected_image {
    HANDLE file;
    wchar_t path[32768];
    char *path_utf8;
    char *app_hex;
    struct image_observation obs;
    bool acl_read;
    bool dacl_present;
};

static void release(struct collected_image *x) {
    if (x->file != INVALID_HANDLE_VALUE) CloseHandle(x->file);
    free(x->path_utf8);
    free(x->app_hex);
}

static void collect(struct collected_image *x,const wchar_t *requested) {
    x->file=CreateFileW(requested,FILE_READ_ATTRIBUTES|READ_CONTROL,FILE_SHARE_READ,
        NULL,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,NULL);
    if(x->file==INVALID_HANDLE_VALUE) return;
    FILE_ID_INFO id={0};
    if(GetFileInformationByHandleEx(x->file,FileIdInfo,&id,sizeof(id))) {
        x->obs.volume=id.VolumeSerialNumber;
        memcpy(x->obs.file_id,id.FileId.Identifier,sizeof(x->obs.file_id));
    }
    FILE_ATTRIBUTE_TAG_INFO attr={0};
    if(GetFileInformationByHandleEx(x->file,FileAttributeTagInfo,&attr,sizeof(attr)) &&
        (attr.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT))
        x->obs.resolved_without_alias=REFUTED;
    FILE_STANDARD_INFO standard={0};
    if(GetFileInformationByHandleEx(x->file,FileStandardInfo,&standard,sizeof(standard)) &&
        standard.NumberOfLinks>1)
        x->obs.resolved_without_alias=REFUTED;

    PSID owner=NULL;
    PACL dacl=NULL;
    PSECURITY_DESCRIPTOR sd=NULL;
    if(GetSecurityInfo(x->file,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,
        &owner,NULL,&dacl,NULL,&sd)==ERROR_SUCCESS && sd) {
        x->acl_read=true;
        x->dacl_present=dacl!=NULL;
        /* A NULL DACL grants access. A present DACL alone proves nothing
         * about effective access, inheritance, or writable parents. */
        if(!dacl) x->obs.admin_protected=REFUTED;
    }
    if(sd) LocalFree(sd);
    DWORD n=GetFinalPathNameByHandleW(x->file,x->path,32768,FILE_NAME_NORMALIZED|VOLUME_NAME_DOS);
    if(!n || n>=32768) return;
    int bytes=WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,x->path,-1,NULL,0,NULL,NULL);
    if(bytes>0 && (x->path_utf8=malloc((size_t)bytes)) &&
        WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,x->path,-1,x->path_utf8,bytes,NULL,NULL))
        x->obs.final_path=x->path_utf8;
    if(x->obs.resolved_without_alias==REFUTED) return;
    FWP_BYTE_BLOB *app=NULL;
    if(FwpmGetAppIdFromFileName0(x->path,&app)==0 && app && app->data && app->size && app->size<=65536) {
        x->app_hex=malloc(2u*app->size+1u);
        if(x->app_hex) {
            static const char hex[]="0123456789abcdef";
            for(UINT32 i=0;i<app->size;++i) {
                x->app_hex[2u*i]=hex[app->data[i]>>4];
                x->app_hex[2u*i+1u]=hex[app->data[i]&15];
            }
            x->app_hex[2u*app->size]=0;
            x->obs.app_id=x->app_hex;
        }
    }
    if(app) FwpmFreeMemory0((void **)&app);
}

int wmain(int argc,wchar_t **argv) {
    if(argc!=3) {
        fputs("expected explicit forward and comparison executable paths\n",stderr);
        return 2;
    }
    struct collected_image *images=calloc(2,sizeof(*images));
    if(!images) return 2;
    for(unsigned i=0;i<2;++i) {
        collect(images+i,argv[i+1]);
        const struct collected_image *x=images+i;
        printf("%s: final_path=%s volume=%llu app_id_collected=%u acl_read=%u dacl_present=%u alias_proof=%d protection_proof=%d\n",
            i ? "comparison" : "forward",x->obs.final_path ? x->obs.final_path : "(unknown)",
            (unsigned long long)x->obs.volume,(unsigned)(x->obs.app_id!=NULL),
            (unsigned)x->acl_read,(unsigned)x->dacl_present,
            x->obs.resolved_without_alias,x->obs.admin_protected);
    }
    /* Explicit candidates are not an authoritative inventory. */
    enum identity_result r=identity_plan(images[0].obs,&images[1].obs,1,UNVERIFIED);
    printf("identity_result=%d (no bypass authorized)\n",r);
    for(unsigned i=0;i<2;++i) release(images+i);
    free(images);
    return r==ID_MODEL_DISTINCT ? 0 : 1;
}
