# SPDX-License-Identifier: BSD-2-Clause
WORLDPACKAGE=	mapstate
PKG_SETS=	minimal
SUBPACKAGES=	dbg dev
# LMDB (libprivatelmdb) is OpenLDAP-licensed (/usr/share/licenses/lmdb);
# the rest of the mapped-state library is BSD-2-Clause.
PKG_LICENSES=	OPENLDAP BSD2CLAUSE
PKG_LICENSELOGIC= multi

.include <bsd.pkg.mk>
