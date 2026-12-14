/* Host-side proof: the krw path works end to end against a fake kernel. */
#include <stdio.h>

#include "Sim.h"

int main(void) {
    int rc = sim_selftest();
    sim_release();
    printf("%s\n", rc == 0 ? "krw path: OK" : "krw path: FAILED");
    return rc;
}
