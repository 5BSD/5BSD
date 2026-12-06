# SPDX-License-Identifier: BSD-2-Clause
WORLDPACKAGE=	mapstate-tests
SUBPACKAGES=	dbg
PKG_SETS=	tests
# The tests are BSD-2-Clause; they build LMDB's own test programs
# (contrib/lmdb/mtest*.c), which are OpenLDAP-licensed.
PKG_LICENSES=	BSD2CLAUSE OPENLDAP
PKG_LICENSELOGIC= multi

PKG_DEPS.mapstate-tests+=	atf kyua set-base mapstate

.include <bsd.pkg.mk>
