/* Metadata-only Mono host: no game methods invoked and no JIT compilation of game methods. */
#include <mono/jit/jit.h>
#include <mono/metadata/assembly.h>
#include <mono/metadata/class.h>
#include <mono/metadata/metadata.h>
#include <mono/metadata/loader.h>
#include <mono/metadata/row-indexes.h>
#include <mono/metadata/tokentype.h>
#include <mono/metadata/mono-config.h>
#include <mono/utils/mono-publib.h>
#include <stdint.h>
/* Mono 6.8 exports this API but its installed public headers omit the declaration.
 * Use the verified assembly-qualified format value (3), preserving the ABI. */
extern char *mono_type_get_name_full(MonoType *type, int format);
#define CK_MONO_TYPE_NAME_FORMAT_ASSEMBLY_QUALIFIED 3
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int relevant(const char *s) {
    return strstr(s,"BfsJob") || strstr(s,"AStarJob") || strstr(s,"VisualSmoothFollow") ||
           strstr(s,"PathFind") || strstr(s,"PetWalk") || strstr(s,"JobChunkProducer");
}
static void emit(MonoMethod *m, const char *origin, unsigned token) {
    if(!m) return;
    MonoClass *cl=mono_method_get_class(m);
    if(!cl) return;
    char *owner=mono_type_get_name_full(mono_class_get_type(cl),CK_MONO_TYPE_NAME_FORMAT_ASSEMBLY_QUALIFIED);
    if(!owner) return;
    if(!relevant(owner)) { mono_free(owner); return; }
    MonoMethodSignature *sig=mono_method_signature(m);
    if(!sig) {mono_free(owner);return;}
    void *iter=NULL; MonoType *p;
    printf("%s\t%08x\t%s::%s(",origin,token,owner,mono_method_get_name(m));
    int first=1;
    while((p=mono_signature_get_params(sig,&iter))) {
        char *n=mono_type_get_name_full(p,CK_MONO_TYPE_NAME_FORMAT_ASSEMBLY_QUALIFIED);
        printf("%s%s",first?"":"|",n?n:"<UNRESOLVED>");
        first=0;
        if(n)mono_free(n);
    }
    puts(")"); fflush(stdout); mono_free(owner);
}
int main(int argc,char **argv) {
    if(argc!=4)return 2;
    mono_config_parse(NULL); mono_set_assemblies_path(argv[1]);
    if(!mono_jit_init_version("metadata-only","v4.0.30319"))return 3;
    MonoImageOpenStatus status;
    MonoAssembly *ass=mono_assembly_open_full(argv[2],&status,1);
    if(!ass){fprintf(stderr,"assembly metadata load failed: %d\n",status);return 4;}
    MonoImage *im=mono_assembly_get_image(ass);
    int table=strcmp(argv[3],"spec")==0?MONO_TABLE_METHODSPEC:MONO_TABLE_METHOD;
    uint32_t prefix=table==MONO_TABLE_METHODSPEC?MONO_TOKEN_METHOD_SPEC:MONO_TOKEN_METHOD_DEF;
    int rows=mono_image_get_table_rows(im,table);
    if(rows<0||rows>200000)return 5;
    for(int i=1;i<=rows;i++) {
        uint32_t token=prefix|(uint32_t)i;
        MonoMethod *m=mono_get_method(im,token,NULL);
        emit(m,argv[3],token);
    }
    return 0;
}
