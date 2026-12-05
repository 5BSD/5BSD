#include <sys/types.h>
#include <stddef.h>
#include <net/if.h>
#include <sys/sockio.h>
_Static_assert(sizeof(struct if_instance_req) == IFNAMSIZ + 24, "unexpected ioctl ABI size");
_Static_assert(offsetof(struct if_instance_req, ifir_bootid) == IFNAMSIZ, "boot ID offset");
_Static_assert(offsetof(struct if_instance_req, ifir_instance_hi) == IFNAMSIZ + 16, "generation offset");
_Static_assert(SIOCGIFINSTANCE != SIOCIFDESTROYINSTANCE, "ioctl numbers conflict");
int main(void) { return 0; }
