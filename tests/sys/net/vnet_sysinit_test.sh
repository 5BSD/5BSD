#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Kory Heard
#
# Lock order of VNET destructor deregistration against vnet destruction
# (sys/net/vnet.c).
#
# vnet_destroy() takes ifnet_detach_sx, then vnet_sysinit_sxlock, and runs
# the destructors.  vnet_deregister_sysuninit(), run when a module with a
# VNET_SYSUNINIT is unloaded, used to take vnet_sysinit_sxlock and
# vnet_sxlock first and let the destructor take ifnet_detach_sx
# (if_clone_detach()): the reverse order, and an ABBA deadlock with a vnet
# destroyed at the same time
# (2026-12-19-oes-kldunload-event-vnet-destroy-if-clone-detach-panic.md).
#
# The pin reads witness(4).  It destroys a vnet with if_disc loaded, so the
# destructor runs under vnet_destroy() and ifnet_detach_sx ->
# vnet_sysinit_sxlock -> vnet_sxlock is established (a vnet jail without
# processes is destroyed in jail_remove(2) itself; were it deferred, any
# earlier vnet destruction of the boot establishes the same order), then
# unloads if_disc.  The old order shows as a reversal between
# ifnet_detach_sx and vnet_sxlock or vnet_sysinit_sxlock that was not
# listed before the case.
#
# wg(4) and geneve(4) detach their cloners from every vnet in their module
# unload; they take ifnet_detach_sx before the vnet list lock too.  The case
# loads and unloads each of them after if_disc, so that an old order in
# their unload shows as a new reversal as well.
#
# Limits: witness reports a pair once per boot, so the case must run before
# any other unload of these modules in the same boot.  The plane refuses a
# late kldload, so the case runs only on a plane-off guest (PLANE_OFF=1)
# and skips with DEFERRED_PLANEOFF_TIER elsewhere; none of the three
# modules may be preloaded.

reversals()
{
	sysctl -n debug.witness.badstacks | \
	    grep '^Lock order reversal between' | \
	    grep '"ifnet_detach_sx"' | \
	    grep -E '"vnet_sxlock"|"vnet_sysinit_sxlock"' | sort
}

atf_test_case cloner_unload_lock_order cleanup
cloner_unload_lock_order_head()
{
	atf_set "descr" \
	    "Unloading a VIMAGE cloner takes ifnet_detach_sx before the vnet locks"
	atf_set "require.user" "root"
}

cloner_unload_lock_order_body()
{
	if [ "$(sysctl -i -n kern.features.vimage)" != 1 ]; then
		atf_skip "This test requires VIMAGE"
	fi
	if [ "$(sysctl -i -n debug.witness.watch)" != 1 ]; then
		atf_skip "witness(4) is not enabled"
	fi
	for m in if_disc if_wg if_geneve; do
		if kldstat -q -n ${m}; then
			atf_skip "DEFERRED_GUEST_SETUP: ${m} is loaded; it must not be preloaded"
		fi
	done

	reversals > before

	kldload if_disc || atf_skip "DEFERRED_PLANEOFF_TIER: kldload if_disc refused (the plane refuses a late kldload)"
	touch loaded_if_disc

	atf_check -o save:jid jail -ic vnet persist path=/ \
	    name=vnet_sysinit_cloner
	atf_check jail -r "$(cat jid)"

	atf_check kldunload if_disc
	rm loaded_if_disc

	for m in if_wg if_geneve; do
		atf_check kldload ${m}
		touch loaded_${m}
		atf_check kldunload ${m}
		rm loaded_${m}
	done

	reversals > after
	if ! cmp -s before after; then
		comm -13 before after
		atf_fail "New ifnet_detach_sx / vnet lock-order reversal"
	fi
}

cloner_unload_lock_order_cleanup()
{
	jail -r vnet_sysinit_cloner 2>/dev/null
	for m in if_disc if_wg if_geneve; do
		if [ -f loaded_${m} ]; then
			kldunload ${m}
		fi
	done
	return 0
}

atf_init_test_cases()
{
	atf_add_test_case cloner_unload_lock_order
}
