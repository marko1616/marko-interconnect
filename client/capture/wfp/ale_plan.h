#ifndef MARKO_ALE_PLAN_H
#define MARKO_ALE_PLAN_H
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include "coverage.h"

enum ale_layer { ALE_CONNECT4, ALE_CONNECT6 };
enum ale_result { ALE_BLOCK, ALE_BYPASS, ALE_UNPROVEN };
struct ale_candidate {
    enum ale_layer layer;
    uint64_t tun_luid;
};
struct ale_facts {
    enum family family;
    uint64_t classifier_luid;
    const char *app_id; /* Opaque fixture ID, not a process name or PID. */
    bool interface_observed;
};
static inline bool ale_candidates(uint64_t tun, struct ale_candidate out[2]) {
    if (!tun) return false;
    out[0]=(struct ale_candidate){ALE_CONNECT4,tun};
    out[1]=(struct ale_candidate){ALE_CONNECT6,tun};
    return true;
}
static inline enum ale_result ale_classify(const struct ale_candidate *c, struct ale_facts f) {
    if ((f.family==IPV4 ? ALE_CONNECT4 : ALE_CONNECT6)!=c->layer ||
        !f.interface_observed || !f.classifier_luid) return ALE_UNPROVEN;
    return f.classifier_luid==c->tun_luid ? ALE_BYPASS : ALE_BLOCK;
}
/* Equal identities are not evidence of separation. Missing identity is not
 * evidence either (including kernel-originated traffic). */
static inline bool ale_distinct_application(struct ale_facts a, struct ale_facts b) {
    return a.app_id && *a.app_id && b.app_id && *b.app_id && strcmp(a.app_id,b.app_id)!=0;
}
#endif
