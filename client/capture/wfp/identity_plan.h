#ifndef MARKO_IDENTITY_PLAN_H
#define MARKO_IDENTITY_PLAN_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* This offline contract consumes observations, not user-declared trust flags.
 * The Windows diagnostic collects partial evidence; no allow-rule consumer exists. */
enum proof { UNVERIFIED, VERIFIED, REFUTED };
struct image_observation {
    const char *final_path; /* Stable, normalized path supplied by observer. */
    const char *app_id;     /* Canonical opaque token, not a PID. */
    uint64_t volume;
    unsigned char file_id[16];
    enum proof resolved_without_alias;
    enum proof admin_protected;
};
enum identity_result { ID_INCOMPLETE, ID_ALIAS, ID_SHARED, ID_MODEL_DISTINCT };
static inline bool observed(struct image_observation x) {
    static const unsigned char zero[16]={0};
    return x.final_path && *x.final_path && x.app_id && *x.app_id && x.volume &&
        memcmp(x.file_id,zero,sizeof(zero))!=0;
}
static inline unsigned char ascii_fold(unsigned char c) {
    return c>='A' && c<='Z' ? (unsigned char)(c+'a'-'A') : c;
}
static inline bool path_equal(const char *a,const char *b) {
    while (*a && ascii_fold(*a)==ascii_fold(*b)) { ++a; ++b; }
    return ascii_fold(*a)==ascii_fold(*b);
}
static inline enum identity_result identity_plan(struct image_observation forward,
    const struct image_observation *others,size_t count,enum proof inventory_complete) {
    if (!observed(forward) || !others || !count || inventory_complete!=VERIFIED ||
        forward.admin_protected!=VERIFIED) return ID_INCOMPLETE;
    if (forward.resolved_without_alias!=VERIFIED) return ID_ALIAS;
    for (size_t i=0;i<count;++i) {
        struct image_observation x=others[i];
        if (!observed(x)) return ID_INCOMPLETE;
        if (x.resolved_without_alias!=VERIFIED) return ID_ALIAS;
        if (path_equal(x.final_path,forward.final_path) || !strcmp(x.app_id,forward.app_id))
            return ID_SHARED;
        if (x.volume==forward.volume && !memcmp(x.file_id,forward.file_id,sizeof(x.file_id)))
            return ID_ALIAS;
    }
    return ID_MODEL_DISTINCT; /* Program identity only; NOT permission to bypass. */
}
#endif
