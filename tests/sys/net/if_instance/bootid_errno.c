#include <net/if_instance_error.h>
int
main(void)
{
 if (if_instance_bootid_error(ENXIO) != EAGAIN) return 1;
 if (if_instance_bootid_error(0) != 0) return 2;
 if (if_instance_bootid_error(EIO) != EIO) return 3;
 return 0;
}
