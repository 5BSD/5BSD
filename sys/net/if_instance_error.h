/* Shared error mapping for the conditional-interface identity operation. */
#ifndef _NET_IF_INSTANCE_ERROR_H_
#define _NET_IF_INSTANCE_ERROR_H_
#include <sys/errno.h>
static inline int
if_instance_bootid_error(int error)
{
	return (error == ENXIO ? EAGAIN : error);
}
#endif
