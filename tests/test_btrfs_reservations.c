/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "../native/btrfs_reader.c"
#include <stdio.h>

#define REQUIRE(expr) do { if(!(expr)) { \
    fprintf(stderr,"Btrfs superblock reservation line %u: %s\n", \
            (unsigned)__LINE__,#expr);return 1; \
} } while(0)

int main(void)
{
    const uint64_t unit=65536,base=32*unit,mirror=UINT64_C(64)<<20;
    Stripe copies[2]={{.device=1,.physical=8*unit+base},
                      {.device=1,.physical=mirror-unit}};
    Mapping m={.logical=base,.length=8*unit,.stripe_length=unit,.flags=0x24,
               .stripe=copies,.stripes=2};
    uint64_t slot=0;
    REQUIRE(tx_safe_slot(&m,base,m.length,unit,&slot)==IFS_FS_OK && slot==base);
    REQUIRE(tx_safe_slot(&m,base,m.length,unit+4096,&slot)==IFS_FS_OK &&
            slot==base+2*unit);
    REQUIRE(tx_safe_slot(&m,base+unit,unit,4096,&slot)==IFS_FS_NO_SPACE);
    REQUIRE(tx_safe_slot(&m,base+unit-4096,8192,8192,&slot)==IFS_FS_NO_SPACE);
    REQUIRE(tx_safe_slot(&m,base+2*unit,unit,unit,&slot)==IFS_FS_OK && slot==base+2*unit);
    copies[0].physical=(UINT64_C(256)<<30)-2*unit;
    REQUIRE(tx_safe_slot(&m,base,m.length,2*unit,&slot)==IFS_FS_OK &&
            slot==base+3*unit);
    REQUIRE(tx_safe_slot(&m,base-1,unit,unit,&slot)==IFS_FS_CORRUPT);
    REQUIRE(tx_safe_slot(&m,base,UINT64_MAX,unit,&slot)==IFS_FS_CORRUPT);
    copies[0].physical=UINT64_MAX-unit;
    REQUIRE(tx_safe_slot(&m,base,unit,unit,&slot)==IFS_FS_CORRUPT);
    copies[0].physical=base;
    m.flags=0x84;
    REQUIRE(tx_safe_slot(&m,base,m.length,unit,&slot)==IFS_FS_NO_SPACE);
    m.flags=4;m.stripes=1;copies[0].physical=15*unit;
    REQUIRE(tx_safe_slot(&m,base,m.length,unit,&slot)==IFS_FS_OK && slot==base+unit);
    puts("Native Btrfs mirror reservations PASS");
    return 0;
}
