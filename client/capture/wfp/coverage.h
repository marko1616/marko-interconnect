#ifndef MARKO_WFP_COVERAGE_H
#define MARKO_WFP_COVERAGE_H
#include <stdbool.h>

enum family { IPV4, IPV6 };
enum outcome { NO_MATCH, BLOCK, UNKNOWN };

static inline enum outcome scoped_ale_match(enum family family, bool within_prefix,
                                            bool luid_known, bool on_tun) {
    if (family != IPV4 || !within_prefix) return NO_MATCH;
    if (!luid_known) return UNKNOWN;
    return on_tun ? NO_MATCH : BLOCK;
}

/* IPv4 and IPv6 are both required. The currently implemented primitive has
 * only ALE_AUTH_CONNECT_V4, no authenticated application identity, and no
 * tunnel/interface binding evidence. Not caller-overridable. */
static inline bool production_install_supported(void) {
    return scoped_ale_match(IPV6,true,true,false)==BLOCK;
}
#endif
