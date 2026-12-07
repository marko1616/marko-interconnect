#ifndef MARKO_WFP_OWNERSHIP_H
#define MARKO_WFP_OWNERSHIP_H
#include <stdbool.h>
enum ownership { ABSENT, OWNED, FOREIGN };
enum operation { INSTALL, REMOVE };
enum decision { NOOP, ADD, REMOVE_OWNED, DENY };
static inline enum decision decide(enum operation op, enum ownership layer, enum ownership filter) {
    if (layer == FOREIGN || filter == FOREIGN || ((layer == ABSENT) != (filter == ABSENT)))
        return DENY;
    if (op == INSTALL) return layer == OWNED ? NOOP : ADD;
    return layer == OWNED ? REMOVE_OWNED : NOOP;
}
#endif
