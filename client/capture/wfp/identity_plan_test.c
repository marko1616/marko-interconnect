#include "identity_plan.h"
#include <assert.h>
int main(void) {
    struct image_observation forward={"C:\\Protected\\forward.exe","forward-app",1,{1},VERIFIED,VERIFIED};
    struct image_observation wg={"C:\\Protected\\wg.exe","wg-app",1,{2},VERIFIED,VERIFIED};
    struct image_observation others[]={wg,wg};
    assert(identity_plan(forward,others,2,VERIFIED)==ID_MODEL_DISTINCT);
    assert(identity_plan(forward,others,2,UNVERIFIED)==ID_INCOMPLETE);
    others[1]=forward; /* Second process of same program. */
    assert(identity_plan(forward,others,2,VERIFIED)==ID_SHARED);
    others[1]=wg;
    others[1].final_path="c:\\protected\\FORWARD.EXE";
    assert(identity_plan(forward,others,2,VERIFIED)==ID_SHARED);
    others[1]=wg;
    others[1].app_id=forward.app_id;
    assert(identity_plan(forward,others,2,VERIFIED)==ID_SHARED);
    others[1]=wg;
    others[1].file_id[0]=1; /* Same volume/file ID despite distinct path/app ID. */
    assert(identity_plan(forward,others,2,VERIFIED)==ID_ALIAS);
    others[1]=wg;
    others[1].resolved_without_alias=UNVERIFIED;
    assert(identity_plan(forward,others,2,VERIFIED)==ID_ALIAS);
    others[1]=wg;
    others[1].app_id=NULL;
    assert(identity_plan(forward,others,2,VERIFIED)==ID_INCOMPLETE);
    others[1]=wg;
    forward.admin_protected=UNVERIFIED;
    assert(identity_plan(forward,others,2,VERIFIED)==ID_INCOMPLETE);
    /* Native evidence can include identity and a DACL yet still lack
       verified effective access and authoritative instance inventory. */
    forward.resolved_without_alias=UNVERIFIED;
    assert(identity_plan(forward,others,2,UNVERIFIED)==ID_INCOMPLETE);
    forward.admin_protected=REFUTED;
    assert(identity_plan(forward,others,2,VERIFIED)==ID_INCOMPLETE);
}
