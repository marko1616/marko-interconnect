#include "coverage.h"
#include <assert.h>
#include <stdio.h>

int main(void) {
    struct scenario {
        const char *label;
        enum family family;
        bool within_prefix, luid_known, on_tun;
        enum outcome want, current;
    } rows[] = {
        {"direct v4 within scope", IPV4,true,true,false,BLOCK,BLOCK},
        {"direct v4 outside scope", IPV4,false,true,false,BLOCK,NO_MATCH},
        {"direct v6", IPV6,true,true,false,BLOCK,NO_MATCH},
        {"Wintun v4", IPV4,true,true,true,NO_MATCH,NO_MATCH},
        {"Wintun v6", IPV6,true,true,true,NO_MATCH,NO_MATCH},
        {"WG private v4 within scope", IPV4,true,true,false,NO_MATCH,BLOCK},
        {"WG private v6", IPV6,true,true,false,NO_MATCH,NO_MATCH},
        {"WG transport v4 within scope", IPV4,true,true,false,NO_MATCH,BLOCK},
        {"WG transport v6", IPV6,true,true,false,NO_MATCH,NO_MATCH},
        {"dial outer v4 within scope", IPV4,true,true,false,NO_MATCH,BLOCK},
        {"dial outer v6", IPV6,true,true,false,NO_MATCH,NO_MATCH},
        {"direct v4 missing interface metadata", IPV4,true,false,false,BLOCK,UNKNOWN},
    };
    for (unsigned i=0;i<sizeof(rows)/sizeof(*rows);++i) {
        const struct scenario r=rows[i];
        enum outcome actual=scoped_ale_match(r.family,r.within_prefix,r.luid_known,r.on_tun);
        assert(actual==r.current);
        printf("%s: %s\n",r.label,actual==r.want ? "model matches intent" : "coverage gap");
    }
    assert(!production_install_supported());
}
