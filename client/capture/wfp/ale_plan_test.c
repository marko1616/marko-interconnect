#include "ale_plan.h"
#include <assert.h>
int main(void) {
    struct ale_candidate p[2];
    assert(!ale_candidates(0,p));
    assert(ale_candidates(17,p));
    for(unsigned i=0;i<2;++i){
        struct ale_facts physical={i?IPV6:IPV4,42,"core-image",true};
        struct ale_facts tunnel=physical; tunnel.classifier_luid=17;
        struct ale_facts same_image_wg=physical;
        struct ale_facts kernel=physical; kernel.app_id=NULL;
        struct ale_facts no_metadata=physical; no_metadata.interface_observed=false;
        assert(ale_classify(p+i,physical)==ALE_BLOCK);
        assert(ale_classify(p+i,same_image_wg)==ALE_BLOCK);
        assert(ale_classify(p+i,tunnel)==ALE_BYPASS);
        assert(ale_classify(p+i,no_metadata)==ALE_UNPROVEN);
        assert(ale_classify(p+(1-i),physical)==ALE_UNPROVEN);
        assert(!ale_distinct_application(physical,same_image_wg));
        assert(!ale_distinct_application(physical,kernel));
        struct ale_facts dedicated=physical; dedicated.app_id="dedicated-image";
        assert(ale_distinct_application(physical,dedicated));
    }
}
