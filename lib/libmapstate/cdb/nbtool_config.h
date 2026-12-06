/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * Build NetBSD's cdb reader and writer (contrib/netbsd-cdb) into
 * libmapstate without local changes to their portable code: the files
 * take their tool-build path (HAVE_NBTOOL_CONFIG_H), which uses plain
 * division instead of <sys/bitops.h>, and is told that <sys/endian.h>
 * exists.  NetBSD declares mi_vector_hash() in <stdlib.h>; it is declared
 * here.  Every name is given a libmapstate prefix, so the static archive
 * exports none of them either (the shared object's Version.map hides
 * everything but mapstate_*).
 */

#ifndef _MAPSTATE_NBTOOL_CONFIG_H_
#define	_MAPSTATE_NBTOOL_CONFIG_H_

#define	HAVE_SYS_ENDIAN_H	1

#define	cdbr_open		_mapstate_cdbr_open
#define	cdbr_open_mem		_mapstate_cdbr_open_mem
#define	cdbr_entries		_mapstate_cdbr_entries
#define	cdbr_get		_mapstate_cdbr_get
#define	cdbr_find		_mapstate_cdbr_find
#define	cdbr_close		_mapstate_cdbr_close
#define	cdbw_open		_mapstate_cdbw_open
#define	cdbw_put		_mapstate_cdbw_put
#define	cdbw_put_data		_mapstate_cdbw_put_data
#define	cdbw_put_key		_mapstate_cdbw_put_key
#define	cdbw_stable_seeder	_mapstate_cdbw_stable_seeder
#define	cdbw_output		_mapstate_cdbw_output
#define	cdbw_close		_mapstate_cdbw_close
#define	mi_vector_hash		_mapstate_mi_vector_hash

#include <sys/types.h>
#include <stdint.h>

void	mi_vector_hash(const void *, size_t, uint32_t, uint32_t[3]);

#endif /* !_MAPSTATE_NBTOOL_CONFIG_H_ */
