#include "ownership.h"
#include <assert.h>
int main(void) {
    for (int op = INSTALL; op <= REMOVE; ++op) {
        for (int layer = ABSENT; layer <= FOREIGN; ++layer) {
            for (int filter = ABSENT; filter <= FOREIGN; ++filter) {
                enum decision got=decide(op,layer,filter);
                if (layer!=filter || layer==FOREIGN) assert(got==DENY);
                else if (layer==ABSENT) assert(got==(op==INSTALL ? ADD : NOOP));
                else assert(got==(op==INSTALL ? NOOP : REMOVE_OWNED));
            }
        }
    }
    return 0;
}
