/*	$OpenBSD: pf_if.c,v 1.114 2026/09/08 18:42:14 bluhm Exp $ */

/*
 * Copyright 2005 Henning Brauer <henning@openbsd.org>
 * Copyright 2005 Ryan McBride <mcbride@openbsd.org>
 * Copyright (c) 2001 Daniel Hartmeier
 * Copyright (c) 2003 Cedric Berger
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 *    - Redistributions of source code must retain the above copyright
 *      notice, this list of conditions and the following disclaimer.
 *    - Redistributions in binary form must reproduce the above
 *      copyright notice, this list of conditions and the following
 *      disclaimer in the documentation and/or other materials provided
 *      with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
 * FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * COPYRIGHT HOLDERS OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
 * BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
 * LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
 * CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN
 * ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/mbuf.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/pool.h>
#include <sys/syslog.h>

#include <net/if.h>
#include <net/if_var.h>

#include <netinet/in.h>
#include <netinet/ip.h>

#include <net/pfvar.h>

#include <netinet/ip_icmp.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>

#ifdef INET6
#include <netinet/ip6.h>
#include <netinet/icmp6.h>
#endif /* INET6 */

#include <net/pfvar_priv.h>

#define isupper(c)	((c) >= 'A' && (c) <= 'Z')
#define islower(c)	((c) >= 'a' && (c) <= 'z')
#define isalpha(c)	(isupper(c)||islower(c))

PF_VNET_DEFINE(struct pfi_kif *, pfi_all); /* 5BSD: VNET */
struct pool		  pfi_addr_pl;
PF_VNET_DEFINE(struct pfi_ifhead, pfi_ifs); /* 5BSD: VNET */
PF_VNET_DEFINE(long, pfi_update) = 1; /* 5BSD: VNET */
PF_VNET_DEFINE(struct pfr_addr *, pfi_buffer); /* 5BSD: VNET */
PF_VNET_DEFINE(int, pfi_buffer_cnt); /* 5BSD: VNET */
PF_VNET_DEFINE(int, pfi_buffer_max); /* 5BSD: VNET */

void		 pfi_kif_update(struct pfi_kif *);
void		 pfi_dynaddr_update(struct pfi_dynaddr *dyn);
void		 pfi_table_update(struct pfr_ktable *, struct pfi_kif *,
		    u_int8_t, int);
void		 pfi_kifaddr_update(void *);
void		 pfi_instance_add(struct ifnet *, u_int8_t, int);
void		 pfi_address_add(struct sockaddr *, sa_family_t, u_int8_t);
int		 pfi_if_compare(struct pfi_kif *, struct pfi_kif *);
int		 pfi_skip_if(const char *, struct pfi_kif *);
int		 pfi_unmask(void *);
void		 pfi_group_change(const char *);

RB_PROTOTYPE(pfi_ifhead, pfi_kif, pfik_tree, pfi_if_compare);
RB_GENERATE(pfi_ifhead, pfi_kif, pfik_tree, pfi_if_compare);

#define PFI_BUFFER_MAX		0x10000
#define PFI_MTYPE		M_PF

/*
 * 5BSD: kif epoch.  pf_test() and pf_test_eth() read an interface's kif
 * (ifp->if_pf_kif) without PF_LOCK, inside the net epoch of the packet
 * path, and use it until they return: pf_counters_inc() writes its
 * counters after PF_UNLOCK().  OpenBSD's pf_test() runs under the net lock
 * that its interface detach takes; 5BSD's packet path holds only the net
 * epoch.  So a kif taken off pfi_ifs is freed after that epoch
 * (NET_EPOCH_CALL), not at once.  struct pfi_kif is also the
 * DIOCIGETIFACES record and keeps its size: the epoch context follows it
 * in the same allocation.
 */
struct pfi_kif_mem {
	struct pfi_kif		pkm_kif;	/* first: one allocation */
	struct epoch_context	pkm_epoch;
	bool			pkm_unlinked;	/* (PF_LOCK) off pfi_ifs */
};
#define	PFI_KIF_MEM(kif)	__containerof((kif), struct pfi_kif_mem, \
				    pkm_kif)

static void
pfi_kif_free_epoch(epoch_context_t ctx)
{
	struct pfi_kif_mem *pkm;

	pkm = __containerof(ctx, struct pfi_kif_mem, pkm_epoch);
	free(pkm, PFI_MTYPE, sizeof(*pkm));
}

/*
 * 5BSD: kif epoch.  True once pfi_kif_unref() has taken kif off pfi_ifs.
 * It is freed after the net epoch: only a packet that read it before may
 * still use it, and nothing may take a reference to it.
 */
int
pfi_kif_unlinked(struct pfi_kif *kif)
{
	PF_ASSERT_LOCKED();

	return (PFI_KIF_MEM(kif)->pkm_unlinked);
}

struct pfi_kif *
pfi_kif_alloc(const char *kif_name, int mflags)
{
	struct pfi_kif_mem *pkm;	/* 5BSD: kif epoch */
	struct pfi_kif *kif;

	pkm = malloc(sizeof(*pkm), PFI_MTYPE, mflags|M_ZERO);
	if (pkm == NULL)
		return (NULL);
	kif = &pkm->pkm_kif;
	strlcpy(kif->pfik_name, kif_name, sizeof(kif->pfik_name));
	kif->pfik_tzero = gettime();
	TAILQ_INIT(&kif->pfik_dynaddrs);

	if (!strcmp(kif->pfik_name, "any")) {
		/* both so it works in the ioctl and the regular case */
		kif->pfik_flags |= PFI_IFLAG_ANY;
		kif->pfik_flags_new |= PFI_IFLAG_ANY;
	}

	return (kif);
}

void
pfi_kif_free(struct pfi_kif *kif)
{
	if (kif == NULL)
		return;

	if (kif->pfik_rules || kif->pfik_states || kif->pfik_routes ||
	     kif->pfik_srcnodes || kif->pfik_flagrefs)
		panic("kif is still alive");

	free(PFI_KIF_MEM(kif), PFI_MTYPE, sizeof(struct pfi_kif_mem));
}

void
pfi_initialize(void)
{
	/*
	 * The first time we arrive here is during kernel boot,
	 * when if_attachsetup() for the first time. No locking
	 * is needed in this case, because it's granted there
	 * is a single thread, which sets pfi_all global var.
	 */
	if (pfi_all != NULL)	/* already initialized */
		return;

	pool_init(&pfi_addr_pl, sizeof(struct pfi_dynaddr), 0, IPL_SOFTNET, 0,
	    "pfiaddrpl", NULL);
	pfi_buffer_max = 64;
	pfi_buffer = mallocarray(pfi_buffer_max, sizeof(*pfi_buffer),
	    PFI_MTYPE, M_WAITOK);

	pfi_all = pfi_kif_alloc(IFG_ALL, M_WAITOK);

	if (RB_INSERT(pfi_ifhead, &pfi_ifs, pfi_all) != NULL)
		panic("IFG_ALL kif found already");
}

/* 5BSD: VNET - release the interface table of a vnet that goes away. */
void	pfi_vnet_fini(void);
void
pfi_vnet_fini(void)
{
	struct pfi_kif	*kif;

	PF_LOCK();
	while ((kif = RB_MIN(pfi_ifhead, &pfi_ifs)) != NULL) {
		RB_REMOVE(pfi_ifhead, &pfi_ifs, kif);
		if (kif->pfik_ifp != NULL)
			kif->pfik_ifp->if_pf_kif = NULL;
		if (kif->pfik_group != NULL)
			kif->pfik_group->ifg_pf_kif = NULL;
		/* The pfil hooks are gone and their epoch is over. */
		free(PFI_KIF_MEM(kif), PFI_MTYPE, sizeof(struct pfi_kif_mem));
	}
	pfi_all = NULL;
	free(pfi_buffer, PFI_MTYPE, pfi_buffer_max * sizeof(*pfi_buffer));
	pfi_buffer = NULL;
	pfi_buffer_max = 0;
	PF_UNLOCK();
}

struct pfi_kif *
pfi_kif_find(const char *kif_name)
{
	struct pfi_kif_cmp	 s;

	PF_ASSERT_LOCKED();

	memset(&s, 0, sizeof(s));
	strlcpy(s.pfik_name, kif_name, sizeof(s.pfik_name));
	return (RB_FIND(pfi_ifhead, &pfi_ifs, (struct pfi_kif *)&s));
}

struct pfi_kif *
pfi_kif_get(const char *kif_name, struct pfi_kif **prealloc)
{
	struct pfi_kif		*kif;

	PF_ASSERT_LOCKED();

	if ((kif = pfi_kif_find(kif_name)))
		return (kif);

	/* create new one */
	if ((prealloc == NULL) || (*prealloc == NULL)) {
		kif = pfi_kif_alloc(kif_name, M_NOWAIT);
		if (kif == NULL)
			return (NULL);
	} else {
		kif = *prealloc;
		*prealloc = NULL;
	}

	RB_INSERT(pfi_ifhead, &pfi_ifs, kif);
	return (kif);
}

void
pfi_kif_ref(struct pfi_kif *kif, enum pfi_kif_refs what)
{
	PF_ASSERT_LOCKED();
	KASSERT(!PFI_KIF_MEM(kif)->pkm_unlinked);	/* 5BSD: kif epoch */

	switch (what) {
	case PFI_KIF_REF_RULE:
		kif->pfik_rules++;
		break;
	case PFI_KIF_REF_STATE:
		kif->pfik_states++;
		break;
	case PFI_KIF_REF_ROUTE:
		kif->pfik_routes++;
		break;
	case PFI_KIF_REF_SRCNODE:
		kif->pfik_srcnodes++;
		break;
	case PFI_KIF_REF_FLAG:
		kif->pfik_flagrefs++;
		break;
	default:
		panic("pfi_kif_ref with unknown type");
	}
}

void
pfi_kif_unref(struct pfi_kif *kif, enum pfi_kif_refs what)
{
	if (kif == NULL)
		return;

	PF_ASSERT_LOCKED();
	KASSERT(!PFI_KIF_MEM(kif)->pkm_unlinked);	/* 5BSD: kif epoch */

	switch (what) {
	case PFI_KIF_REF_NONE:
		break;
	case PFI_KIF_REF_RULE:
		if (kif->pfik_rules <= 0) {
			DPFPRINTF(LOG_ERR,
			    "pfi_kif_unref (%s): rules refcount <= 0",
			    kif->pfik_name);
			return;
		}
		kif->pfik_rules--;
		break;
	case PFI_KIF_REF_STATE:
		if (kif->pfik_states <= 0) {
			DPFPRINTF(LOG_ERR,
			    "pfi_kif_unref (%s): state refcount <= 0",
			    kif->pfik_name);
			return;
		}
		kif->pfik_states--;
		break;
	case PFI_KIF_REF_ROUTE:
		if (kif->pfik_routes <= 0) {
			DPFPRINTF(LOG_ERR,
			    "pfi_kif_unref (%s): route refcount <= 0",
			    kif->pfik_name);
			return;
		}
		kif->pfik_routes--;
		break;
	case PFI_KIF_REF_SRCNODE:
		if (kif->pfik_srcnodes <= 0) {
			DPFPRINTF(LOG_ERR,
			    "pfi_kif_unref (%s): src-node refcount <= 0",
			    kif->pfik_name);
			return;
		}
		kif->pfik_srcnodes--;
		break;
	case PFI_KIF_REF_FLAG:
		if (kif->pfik_flagrefs <= 0) {
			DPFPRINTF(LOG_ERR,
			    "pfi_kif_unref (%s): flags refcount <= 0",
			    kif->pfik_name);
			return;
		}
		kif->pfik_flagrefs--;
		break;
	default:
		panic("pfi_kif_unref (%s) with unknown type", kif->pfik_name);
	}

	if (kif->pfik_ifp != NULL || kif->pfik_group != NULL || kif == pfi_all)
		return;
	if (kif->pfik_nifp != 0)	/* 5BSD: names */
		return;

	if (kif->pfik_rules || kif->pfik_states || kif->pfik_routes ||
	    kif->pfik_srcnodes || kif->pfik_flagrefs)
		return;

	RB_REMOVE(pfi_ifhead, &pfi_ifs, kif);
	/* 5BSD: kif epoch.  A packet in pf_test() may still use it. */
	PFI_KIF_MEM(kif)->pkm_unlinked = true;
	NET_EPOCH_CALL(pfi_kif_free_epoch, &PFI_KIF_MEM(kif)->pkm_epoch);
}

int
pfi_kif_match(struct pfi_kif *rule_kif, struct pfi_kif *packet_kif)
{
	return (pfi_kif_match_ifp(rule_kif, packet_kif, NULL));	/* 5BSD: names */
}

/*
 * 5BSD: names.  Interfaces sharing a name share packet_kif, whose
 * pfik_ifp is only the first of them: ifp, when the caller knows it, is
 * the interface the packet is on, for its groups and flags.
 */
int
pfi_kif_match_ifp(struct pfi_kif *rule_kif, struct pfi_kif *packet_kif,
    struct ifnet *ifp)
{
	struct ifg_list	*p;

	if (rule_kif == NULL || rule_kif == packet_kif)
		return (1);

	if (ifp == NULL || ifp->if_pf_kif != (caddr_t)packet_kif)	/* 5BSD */
		ifp = packet_kif->pfik_ifp;

	if (rule_kif->pfik_group != NULL && ifp != NULL)	/* 5BSD */
		CK_STAILQ_FOREACH(p, &ifp->if_groups, ifgl_next) /* 5BSD */
			if (p->ifgl_group == rule_kif->pfik_group)
				return (1);

	if (rule_kif->pfik_flags & PFI_IFLAG_ANY && ifp &&
	    !(ifp->if_flags & IFF_LOOPBACK))
		return (1);

	return (0);
}

/*
 * 5BSD: existing.  pf_fbsd_attach_existing() attaches the interfaces a VNET
 * had before pf: only while ifp is still on this VNET's list, checked
 * under PF_LOCK.  The departure handler runs after the unlink and takes
 * PF_LOCK, so whatever is attached before it is detached by it.  (The
 * arrival handler runs before the interface is linked and cannot check.)
 */
static void	pfi_attach_ifnet_cond(struct ifnet *, int);

void
pfi_attach_ifnet(struct ifnet *ifp)
{
	pfi_attach_ifnet_cond(ifp, 0);
}

void
pfi_attach_ifnet_existing(struct ifnet *ifp)
{
	pfi_attach_ifnet_cond(ifp, 1);
}

static void
pfi_attach_ifnet_cond(struct ifnet *ifp, int existing)
{
	struct pfi_kif		*kif;
	struct task		*t;

	/* 5BSD: names.  A dying interface gets no kif (it may be past its
	 * departure handler, which would not detach it again). */
	if (ifp->if_flags & IFF_DYING)
		return;
	/* 5BSD: PF_LOCK is not sleepable; allocate before taking it. */
	t = malloc(sizeof(*t), PFI_MTYPE, M_WAITOK);
	PF_LOCK();
	pfi_initialize();
	/*
	 * 5BSD: existing.  Gone from this VNET meanwhile, or attached
	 * already (by the arrival handler, here or in the VNET it moved to).
	 */
	if (existing && (ifp->if_vnet != curvnet || !obsd_if_linked(ifp) ||
	    ifp->if_pf_kif != NULL)) {
		PF_UNLOCK();
		free(t, PFI_MTYPE, sizeof(*t));
		return;
	}
	pfi_update++;
	if ((kif = pfi_kif_get(ifp->if_xname, NULL)) == NULL)
		panic("%s: pfi_kif_get failed", __func__);

	/*
	 * 5BSD: names.  FreeBSD can give two interfaces one name (one
	 * returned from a removed VNET jail next to a renamed one); OpenBSD
	 * cannot.  As in FreeBSD pf, both use the kif of the name, so rules
	 * naming it match either; the first keeps the address hook.  Count
	 * the others so the kif outlives them.
	 */
	if (kif->pfik_ifp != NULL) {
		if (kif->pfik_ifp != ifp && ifp->if_pf_kif != (caddr_t)kif) {
			kif->pfik_nifp++;
			ifp->if_pf_kif = (caddr_t)kif;
		}
		PF_UNLOCK();
		free(t, PFI_MTYPE, sizeof(*t));
		return;
	}

	kif->pfik_ifp = ifp;
	ifp->if_pf_kif = (caddr_t)kif;

	task_set(t, pfi_kifaddr_update, kif);
	if_addrhook_add(ifp, t);
	kif->pfik_ah_cookie = t;

	/*
	 * 5BSD: an interface that arrives in its groups (moved into this
	 * vnet, or created before pf) skips as they do: pfi_xcommit() does
	 * this for interfaces joining a group ("set skip on epair").
	 */
	{
		struct epoch_tracker et;
		struct ifg_list *g;
		struct pfi_kif *gkif;

		NET_EPOCH_ENTER(et);
		CK_STAILQ_FOREACH(g, &ifp->if_groups, ifgl_next) {
			gkif = (struct pfi_kif *)g->ifgl_group->ifg_pf_kif;
			if (gkif != NULL &&
			    ISSET(gkif->pfik_flags, PFI_IFLAG_SKIP)) {
				SET(kif->pfik_flags, PFI_IFLAG_SKIP);
				SET(kif->pfik_flags_new, PFI_IFLAG_SKIP);
			}
		}
		NET_EPOCH_EXIT(et);
	}

	pfi_kif_update(kif);
	PF_UNLOCK();
}

static void	pfi_detach_ifnet_cond(struct ifnet *, int);

void
pfi_detach_ifnet(struct ifnet *ifp)
{
	pfi_detach_ifnet_cond(ifp, 0);
}

/*
 * 5BSD: rename.  keep: leave ifp pointing at its kif, which the caller
 * holds and replaces (pfi_rename_ifnet()).
 */
static void
pfi_detach_ifnet_cond(struct ifnet *ifp, int keep)
{
	struct pfi_kif		*kif;
	struct task		*t, *nt;
	struct ifnet		*nifp;

	/* 5BSD: names.  A hook for an interface that may take over the kif. */
	nt = malloc(sizeof(*nt), PFI_MTYPE, M_WAITOK);
	PF_LOCK();
	/*
	 * 5BSD: existing.  Read the kif under PF_LOCK: an attach of an
	 * existing interface that found it still linked stores the kif
	 * under the lock, after the unlink that precedes this handler.
	 */
	if ((kif = (struct pfi_kif *)ifp->if_pf_kif) == NULL) {
		PF_UNLOCK();
		free(nt, PFI_MTYPE, sizeof(*nt));
		return;
	}
	/* 5BSD: names.  This interface shares the kif of its name. */
	if (kif->pfik_ifp != ifp) {
		if (!keep)
			ifp->if_pf_kif = NULL;
		if (kif->pfik_nifp > 0)
			kif->pfik_nifp--;
		pfi_kif_unref(kif, PFI_KIF_REF_NONE);
		PF_UNLOCK();
		free(nt, PFI_MTYPE, sizeof(*nt));
		return;
	}
	/*
	 * 5BSD: names.  Another detach of this interface is between taking
	 * the hook and finishing (PF_LOCK is dropped below); it completes it.
	 */
	if (kif->pfik_ah_cookie == NULL) {
		PF_UNLOCK();
		free(nt, PFI_MTYPE, sizeof(*nt));
		return;
	}
	pfi_update++;
	t = kif->pfik_ah_cookie;
	kif->pfik_ah_cookie = NULL;
	if_addrhook_del(ifp, t);
	/*
	 * 5BSD: the address hook runs on a task queue, not synchronously as
	 * on OpenBSD; wait for a running one (it takes PF_LOCK) before the
	 * kif can go.  The kif stays: it still names this interface.
	 */
	PF_UNLOCK();
	taskq_del_barrier(systq, t);
	free(t, PFI_MTYPE, sizeof(*t));
	PF_LOCK();

	pfi_kif_update(kif);

	kif->pfik_ifp = NULL;
	if (!keep && ifp->if_pf_kif == (caddr_t)kif)	/* 5BSD: existing */
		ifp->if_pf_kif = NULL;
	/* 5BSD: names.  Another interface with this name takes the kif over. */
	if (kif->pfik_nifp > 0 &&
	    (nifp = obsd_if_find_pfkif(kif, ifp)) != NULL) {
		kif->pfik_nifp--;
		kif->pfik_ifp = nifp;
		task_set(nt, pfi_kifaddr_update, kif);
		if_addrhook_add(nifp, nt);
		kif->pfik_ah_cookie = nt;
		nt = NULL;
		pfi_kif_update(kif);
	}
	pfi_kif_unref(kif, PFI_KIF_REF_NONE);
	PF_UNLOCK();
	if (nt != NULL)
		free(nt, PFI_MTYPE, sizeof(*nt));
}

/*
 * 5BSD: rename.  FreeBSD interfaces can be renamed.  Move the interface to
 * the kif of its new name; the old name's dynamic addresses and tables are
 * emptied, as if that interface had been detached.
 */
void
pfi_rename_ifnet(struct ifnet *ifp, const char *old_name)
{
	struct pfi_kif		*kif, *okif;

	/*
	 * Packets keep arriving on ifp meanwhile.  Between the detach and
	 * the attach it would have no kif, and pf_test() would drop them
	 * ("kif == NULL"); OpenBSD renames under the net lock.  Hold the old
	 * kif and leave ifp on it until the attach moves it to the new one.
	 */
	PF_LOCK();
	if ((okif = (struct pfi_kif *)ifp->if_pf_kif) != NULL)
		pfi_kif_ref(okif, PFI_KIF_REF_FLAG);
	PF_UNLOCK();
	pfi_detach_ifnet_cond(ifp, 1);
	PF_LOCK();
	pfi_update++;
	if ((kif = pfi_kif_find(old_name)) != NULL)
		pfi_kif_update(kif);
	PF_UNLOCK();
	pfi_attach_ifnet(ifp);
	PF_LOCK();
	if (okif != NULL) {
		/* Not attached again (dying): no kif, as after a detach. */
		if (ifp->if_pf_kif == (caddr_t)okif)
			ifp->if_pf_kif = NULL;
		pfi_kif_unref(okif, PFI_KIF_REF_FLAG);
	}
	PF_UNLOCK();
}

void
pfi_attach_ifgroup(struct ifg_group *ifg)
{
	struct pfi_kif	*kif;

	PF_LOCK();
	pfi_initialize();
	pfi_update++;
	if ((kif = pfi_kif_get(ifg->ifg_group, NULL)) == NULL)
		panic("%s: pfi_kif_get failed", __func__);

	/*
	 * 5BSD: a group of this name that is unlinked but not yet detached
	 * (see pfi_detach_ifgroup()) gives the kif up; it is freed only after
	 * its detach, which needs PF_LOCK.
	 */
	if (kif->pfik_group != NULL && kif->pfik_group != ifg)
		kif->pfik_group->ifg_pf_kif = NULL;
	kif->pfik_group = ifg;
	ifg->ifg_pf_kif = (caddr_t)kif;
	PF_UNLOCK();
}

void
pfi_detach_ifgroup(struct ifg_group *ifg)
{
	struct pfi_kif	*kif;

	PF_LOCK();
	if ((kif = (struct pfi_kif *)ifg->ifg_pf_kif) == NULL) {
		PF_UNLOCK();
		return;
	}
	pfi_update++;
	ifg->ifg_pf_kif = NULL;
	/*
	 * 5BSD: FreeBSD detaches a group after it is unlinked and the net
	 * epoch has passed: a new group with this name may have the kif.
	 */
	if (kif->pfik_group == ifg) {
		kif->pfik_group = NULL;
		pfi_kif_unref(kif, PFI_KIF_REF_NONE);
	}
	PF_UNLOCK();
}

void
pfi_group_change(const char *group)
{
	struct pfi_kif		*kif;

	pfi_update++;
	if ((kif = pfi_kif_get(group, NULL)) == NULL)
		panic("%s: pfi_kif_get failed", __func__);

	pfi_kif_update(kif);
}

void
pfi_group_delmember(const char *group)
{
	PF_LOCK();
	pfi_group_change(group);
	pfi_xcommit();
	PF_UNLOCK();
}

void
pfi_group_addmember(const char *group)
{
	PF_LOCK();
	pfi_group_change(group);	
	pfi_xcommit();
	PF_UNLOCK();
}

int
pfi_match_addr(struct pfi_dynaddr *dyn, struct pf_addr *a, sa_family_t af)
{
	switch (af) {
	case AF_INET:
		switch (dyn->pfid_acnt4) {
		case 0:
			return (0);
		case 1:
			return (pf_match_addr(0, &dyn->pfid_addr4,
			    &dyn->pfid_mask4, a, AF_INET));
		default:
			return (pfr_match_addr(dyn->pfid_kt, a, AF_INET));
		}
		break;
#ifdef INET6
	case AF_INET6:
		switch (dyn->pfid_acnt6) {
		case 0:
			return (0);
		case 1:
			return (pf_match_addr(0, &dyn->pfid_addr6,
			    &dyn->pfid_mask6, a, AF_INET6));
		default:
			return (pfr_match_addr(dyn->pfid_kt, a, AF_INET6));
		}
		break;
#endif /* INET6 */
	default:
		return (0);
	}
}

int
pfi_dynaddr_setup(struct pf_addr_wrap *aw, sa_family_t af, int wait)
{
	struct pfi_dynaddr	*dyn;
	char			 tblname[PF_TABLE_NAME_SIZE];
	struct pf_ruleset	*ruleset = NULL;
	int			 rv = 0;

	if (aw->type != PF_ADDR_DYNIFTL)
		return (0);
	if ((dyn = pool_get(&pfi_addr_pl, wait|PR_LIMITFAIL|PR_ZERO)) == NULL)
		return (1);

	if (!strcmp(aw->v.ifname, "self"))
		dyn->pfid_kif = pfi_kif_get(IFG_ALL, NULL);
	else
		dyn->pfid_kif = pfi_kif_get(aw->v.ifname, NULL);
	if (dyn->pfid_kif == NULL) {
		rv = 1;
		goto _bad;
	}
	pfi_kif_ref(dyn->pfid_kif, PFI_KIF_REF_RULE);

	dyn->pfid_net = pfi_unmask(&aw->v.a.mask);
	if (af == AF_INET && dyn->pfid_net == 32)
		dyn->pfid_net = 128;
	strlcpy(tblname, aw->v.ifname, sizeof(tblname));
	if (aw->iflags & PFI_AFLAG_NETWORK)
		strlcat(tblname, ":network", sizeof(tblname));
	if (aw->iflags & PFI_AFLAG_BROADCAST)
		strlcat(tblname, ":broadcast", sizeof(tblname));
	if (aw->iflags & PFI_AFLAG_PEER)
		strlcat(tblname, ":peer", sizeof(tblname));
	if (aw->iflags & PFI_AFLAG_NOALIAS)
		strlcat(tblname, ":0", sizeof(tblname));
	if (dyn->pfid_net != 128)
		snprintf(tblname + strlen(tblname),
		    sizeof(tblname) - strlen(tblname), "/%d", dyn->pfid_net);
	if ((ruleset = pf_find_or_create_ruleset(PF_RESERVED_ANCHOR)) == NULL) {
		rv = 1;
		goto _bad;
	}

	if ((dyn->pfid_kt = pfr_attach_table(ruleset, tblname, wait)) == NULL) {
		rv = 1;
		goto _bad;
	}

	dyn->pfid_kt->pfrkt_flags |= PFR_TFLAG_ACTIVE;
	dyn->pfid_iflags = aw->iflags;
	dyn->pfid_af = af;

	TAILQ_INSERT_TAIL(&dyn->pfid_kif->pfik_dynaddrs, dyn, entry);
	aw->p.dyn = dyn;
	pfi_kif_update(dyn->pfid_kif);
	return (0);

_bad:
	if (dyn->pfid_kt != NULL)
		pfr_detach_table(dyn->pfid_kt);
	if (ruleset != NULL)
		pf_remove_if_empty_ruleset(ruleset);
	if (dyn->pfid_kif != NULL)
		pfi_kif_unref(dyn->pfid_kif, PFI_KIF_REF_RULE);
	pool_put(&pfi_addr_pl, dyn);
	return (rv);
}

void
pfi_kif_update(struct pfi_kif *kif)
{
	struct ifg_list		*ifgl;
	struct pfi_dynaddr	*p;
	struct epoch_tracker	 et;	/* 5BSD */

	/*
	 * 5BSD: the interface's groups and addresses (pfi_instance_add(),
	 * group members in pfi_table_update()) are CK lists freed after the
	 * net epoch.  Nothing below sleeps: PF_LOCK is held.
	 */
	NET_EPOCH_ENTER(et);
	/* update all dynaddr */
	TAILQ_FOREACH(p, &kif->pfik_dynaddrs, entry)
		pfi_dynaddr_update(p);

	/* again for all groups kif is member of */
	if (kif->pfik_ifp != NULL)
		CK_STAILQ_FOREACH(ifgl, &kif->pfik_ifp->if_groups, ifgl_next) { /* 5BSD */
			struct pfi_kif *gkif =
			    (struct pfi_kif *)ifgl->ifgl_group->ifg_pf_kif;

			/*
			 * 5BSD: names.  FreeBSD interfaces can be named after
			 * groups ("ifconfig epair0a name epair"), so a group's
			 * kif may be an interface's, and interfaces may be in
			 * each other's groups.  A group kif's own dynamic
			 * addresses are all that needs refreshing; following
			 * its interface's groups would recurse without end.
			 */
			if (gkif != NULL && gkif != kif)
				TAILQ_FOREACH(p, &gkif->pfik_dynaddrs, entry)
					pfi_dynaddr_update(p);
		}
	NET_EPOCH_EXIT(et);	/* 5BSD */
}

void
pfi_dynaddr_update(struct pfi_dynaddr *dyn)
{
	struct pfi_kif		*kif;
	struct pfr_ktable	*kt;

	if (dyn == NULL || dyn->pfid_kif == NULL || dyn->pfid_kt == NULL)
		panic("pfi_dynaddr_update");

	kif = dyn->pfid_kif;
	kt = dyn->pfid_kt;

	if (kt->pfrkt_larg != pfi_update) {
		/* this table needs to be brought up-to-date */
		pfi_table_update(kt, kif, dyn->pfid_net, dyn->pfid_iflags);
		kt->pfrkt_larg = pfi_update;
	}
	pfr_dynaddr_update(kt, dyn);
}

void
pfi_table_update(struct pfr_ktable *kt, struct pfi_kif *kif, u_int8_t net, int flags)
{
	int			 e, size2 = 0;
	struct ifg_member	*ifgm;

	pfi_buffer_cnt = 0;

	if (kif->pfik_ifp != NULL)
		pfi_instance_add(kif->pfik_ifp, net, flags);
	else if (kif->pfik_group != NULL)
		CK_STAILQ_FOREACH(ifgm, &kif->pfik_group->ifg_members, ifgm_next) /* 5BSD */
			pfi_instance_add(ifgm->ifgm_ifp, net, flags);

	if ((e = pfr_set_addrs(&kt->pfrkt_t, pfi_buffer, pfi_buffer_cnt, &size2,
	    NULL, NULL, NULL, 0, PFR_TFLAG_ALLMASK)))
		DPFPRINTF(LOG_ERR,
		    "pfi_table_update: cannot set %d new addresses "
		    "into table %s: %d", pfi_buffer_cnt, kt->pfrkt_name, e);
}

void
pfi_instance_add(struct ifnet *ifp, u_int8_t net, int flags)
{
	struct ifaddr	*ifa;
	int		 got4 = 0, got6 = 0;
	int		 net2, af;

	if (ifp == NULL)
		return;
	CK_STAILQ_FOREACH(ifa, &ifp->if_addrhead, ifa_link) { /* 5BSD */
		if (ifa->ifa_addr == NULL)
			continue;
		af = ifa->ifa_addr->sa_family;
		if (af != AF_INET && af != AF_INET6)
			continue;
		if ((flags & PFI_AFLAG_BROADCAST) && af == AF_INET6)
			continue;
		if ((flags & PFI_AFLAG_BROADCAST) &&
		    !(ifp->if_flags & IFF_BROADCAST))
			continue;
		if ((flags & PFI_AFLAG_PEER) &&
		    !(ifp->if_flags & IFF_POINTOPOINT))
			continue;
		if ((flags & PFI_AFLAG_NETWORK) && af == AF_INET6 &&
		    IN6_IS_ADDR_LINKLOCAL(
		    &((struct sockaddr_in6 *)ifa->ifa_addr)->sin6_addr))
			continue;
		if (flags & PFI_AFLAG_NOALIAS) {
			if (af == AF_INET && got4)
				continue;
			if (af == AF_INET6 && got6)
				continue;
		}
		if (af == AF_INET)
			got4 = 1;
		else if (af == AF_INET6)
			got6 = 1;
		net2 = net;
		if (net2 == 128 && (flags & PFI_AFLAG_NETWORK)) {
			if (af == AF_INET)
				net2 = pfi_unmask(&((struct sockaddr_in *)
				    ifa->ifa_netmask)->sin_addr);
			else if (af == AF_INET6)
				net2 = pfi_unmask(&((struct sockaddr_in6 *)
				    ifa->ifa_netmask)->sin6_addr);
		}
		if (af == AF_INET && net2 > 32)
			net2 = 32;
		if (flags & PFI_AFLAG_BROADCAST)
			pfi_address_add(ifa->ifa_broadaddr, af, net2);
		else if (flags & PFI_AFLAG_PEER)
			pfi_address_add(ifa->ifa_dstaddr, af, net2);
		else
			pfi_address_add(ifa->ifa_addr, af, net2);
	}
}

void
pfi_address_add(struct sockaddr *sa, sa_family_t af, u_int8_t net)
{
	struct pfr_addr	*p;
	int		 i;

	if (pfi_buffer_cnt >= pfi_buffer_max) {
		int		 new_max = pfi_buffer_max * 2;

		if (new_max > PFI_BUFFER_MAX) {
			DPFPRINTF(LOG_ERR,
			    "pfi_address_add: address buffer full (%d/%d)",
			    pfi_buffer_cnt, PFI_BUFFER_MAX);
			return;
		}
		p = mallocarray(new_max, sizeof(*pfi_buffer), PFI_MTYPE,
		    M_DONTWAIT);
		if (p == NULL) {
			DPFPRINTF(LOG_ERR,
			    "pfi_address_add: no memory to grow buffer "
			    "(%d/%d)", pfi_buffer_cnt, PFI_BUFFER_MAX);
			return;
		}
		memcpy(p, pfi_buffer, pfi_buffer_max * sizeof(*pfi_buffer));
		/* no need to zero buffer */
		free(pfi_buffer, PFI_MTYPE, pfi_buffer_max * sizeof(*pfi_buffer));
		pfi_buffer = p;
		pfi_buffer_max = new_max;
	}
	if (af == AF_INET && net > 32)
		net = 128;
	p = pfi_buffer + pfi_buffer_cnt++;
	memset(p, 0, sizeof(*p));
	p->pfra_af = af;
	p->pfra_net = net;
	if (af == AF_INET)
		p->pfra_ip4addr = ((struct sockaddr_in *)sa)->sin_addr;
	else if (af == AF_INET6) {
		p->pfra_ip6addr = ((struct sockaddr_in6 *)sa)->sin6_addr;
		if (IN6_IS_SCOPE_EMBED(&p->pfra_ip6addr))
			p->pfra_ip6addr.s6_addr16[1] = 0;
	}
	/* mask network address bits */
	if (net < 128)
		((caddr_t)p)[p->pfra_net/8] &= ~(0xFF >> (p->pfra_net%8));
	for (i = (p->pfra_net+7)/8; i < sizeof(p->pfra_u); i++)
		((caddr_t)p)[i] = 0;
}

void
pfi_dynaddr_remove(struct pf_addr_wrap *aw)
{
	if (aw->type != PF_ADDR_DYNIFTL || aw->p.dyn == NULL ||
	    aw->p.dyn->pfid_kif == NULL || aw->p.dyn->pfid_kt == NULL)
		return;

	TAILQ_REMOVE(&aw->p.dyn->pfid_kif->pfik_dynaddrs, aw->p.dyn, entry);
	pfi_kif_unref(aw->p.dyn->pfid_kif, PFI_KIF_REF_RULE);
	aw->p.dyn->pfid_kif = NULL;
	pfr_detach_table(aw->p.dyn->pfid_kt);
	aw->p.dyn->pfid_kt = NULL;
	pool_put(&pfi_addr_pl, aw->p.dyn);
	aw->p.dyn = NULL;
}

void
pfi_dynaddr_copyout(struct pf_addr_wrap *aw)
{
	int cnt;

	if (aw->type != PF_ADDR_DYNIFTL || aw->p.dyn == NULL ||
	    aw->p.dyn->pfid_kif == NULL)
		return;
	cnt = aw->p.dyn->pfid_acnt4 + aw->p.dyn->pfid_acnt6;
	aw->p.dyn = NULL;	/* 5BSD: no kernel address to userland */
	aw->p.dyncnt = cnt;
}

void
pfi_kifaddr_update(void *v)
{
	struct pfi_kif		*kif = (struct pfi_kif *)v;

	NET_ASSERT_LOCKED();

	PF_LOCK();
	pfi_update++;
	pfi_kif_update(kif);
	PF_UNLOCK();
}

int
pfi_if_compare(struct pfi_kif *p, struct pfi_kif *q)
{
	return (strncmp(p->pfik_name, q->pfik_name, IFNAMSIZ));
}

void
pfi_update_status(const char *name, struct PF_KTAG(pf_status) *pfs) /* 5BSD: VNET */
{
	struct pfi_kif		*p;
	struct pfi_kif_cmp	 key;
	struct ifg_member	 p_member, *ifgm;
	CK_STAILQ_HEAD(, ifg_member) ifg_members;	/* 5BSD */
	struct epoch_tracker	 et;	/* 5BSD */
	int			 i, j, k;

	if (*name == '\0' && pfs == NULL) {
		RB_FOREACH(p, pfi_ifhead, &pfi_ifs) {
			memset(p->pfik_packets, 0, sizeof(p->pfik_packets));
			memset(p->pfik_bytes, 0, sizeof(p->pfik_bytes));
			p->pfik_tzero = gettime();
		}
		return;
	}

	strlcpy(key.pfik_name, name, sizeof(key.pfik_name));
	p = RB_FIND(pfi_ifhead, &pfi_ifs, (struct pfi_kif *)&key);
	if (p == NULL) {
		return;
	}
	NET_EPOCH_ENTER(et);	/* 5BSD: the group's member list */
	if (p->pfik_group != NULL) {
		memcpy(&ifg_members, &p->pfik_group->ifg_members,
		    sizeof(ifg_members));
	} else {
		/* build a temporary list for p only */
		memset(&p_member, 0, sizeof(p_member));
		p_member.ifgm_ifp = p->pfik_ifp;
		CK_STAILQ_INIT(&ifg_members);	/* 5BSD */
		CK_STAILQ_INSERT_TAIL(&ifg_members, &p_member, ifgm_next);
	}
	if (pfs) {
		memset(pfs->pcounters, 0, sizeof(pfs->pcounters));
		memset(pfs->bcounters, 0, sizeof(pfs->bcounters));
	}
	CK_STAILQ_FOREACH(ifgm, &ifg_members, ifgm_next) { /* 5BSD */
		if (ifgm->ifgm_ifp == NULL)
			continue;
		p = (struct pfi_kif *)ifgm->ifgm_ifp->if_pf_kif;
		if (p == NULL)		/* 5BSD: a dying member has none */
			continue;

		/* just clear statistics */
		if (pfs == NULL) {
			memset(p->pfik_packets, 0, sizeof(p->pfik_packets));
			memset(p->pfik_bytes, 0, sizeof(p->pfik_bytes));
			p->pfik_tzero = gettime();
			continue;
		}
		for (i = 0; i < 2; i++)
			for (j = 0; j < 2; j++)
				for (k = 0; k < 2; k++) {
					pfs->pcounters[i][j][k] +=
						p->pfik_packets[i][j][k];
					pfs->bcounters[i][j] +=
						p->pfik_bytes[i][j][k];
				}
	}
	NET_EPOCH_EXIT(et);	/* 5BSD */
}

void
pfi_get_ifaces(const char *name, struct pfi_kif *buf, int *size)
{
	struct pfi_kif	*p;
	int		 n = 0;

	RB_FOREACH(p, pfi_ifhead, &pfi_ifs) {
		if (pfi_skip_if(name, p))
			continue;
		if (n >= *size)
			break;
		n++;
		if (!p->pfik_tzero)
			p->pfik_tzero = gettime();
		memcpy(buf, p, sizeof(*buf));
		/* 5BSD: no kernel addresses to userland. */
		memset(&buf->pfik_tree, 0, sizeof(buf->pfik_tree));
		buf->pfik_ah_cookie = NULL;
		buf->pfik_ifp = NULL;
		buf->pfik_group = NULL;
		TAILQ_INIT(&buf->pfik_dynaddrs);
		buf->pfik_dynaddrs.tqh_last = NULL;
		buf++;
	}
	*size = n;
}

int
pfi_skip_if(const char *filter, struct pfi_kif *p)
{
	struct ifg_list	*i;
	int		 n;

	PF_ASSERT_LOCKED();

	if (filter == NULL || !*filter)
		return (0);
	if (!strcmp(p->pfik_name, filter))
		return (0);	/* exact match */
	n = strlen(filter);
	if (n < 1 || n >= IFNAMSIZ)
		return (1);	/* sanity check */
	if (filter[n-1] >= '0' && filter[n-1] <= '9')
		return (1);     /* group names may not end in a digit */
	if (p->pfik_ifp != NULL) {
		struct epoch_tracker et;	/* 5BSD: a CK list */

		NET_EPOCH_ENTER(et);
		CK_STAILQ_FOREACH(i, &p->pfik_ifp->if_groups, ifgl_next) /* 5BSD */
			if (!strncmp(i->ifgl_group->ifg_group, filter, IFNAMSIZ))
				break;
		NET_EPOCH_EXIT(et);
		if (i != NULL)
			return (0);	/* iface is in group "filter" */
	}
	return (1);
}

int
pfi_set_flags(const char *name, int flags)
{
	struct pfi_kif	*p;
	size_t	n;

	PF_ASSERT_LOCKED();

	if (name != NULL && name[0] != '\0') {
		p = pfi_kif_find(name);
		if (p == NULL) {
			n = strlen(name);
			if (n < 1 || n >= IFNAMSIZ)
				return (EINVAL);

			if (!isalpha(name[0]))
				return (EINVAL);

			p = pfi_kif_get(name, NULL);
			if (p != NULL) {
				p->pfik_flags_new = p->pfik_flags | flags;
				/*
				 * We use pfik_flagrefs counter as an
				 * indication whether the kif has been created
				 * on behalf of 'pfi_set_flags()' or not.
				 */
				KASSERT(p->pfik_flagrefs == 0);
				if (ISSET(p->pfik_flags_new, PFI_IFLAG_SKIP))
					pfi_kif_ref(p, PFI_KIF_REF_FLAG);
			} else
				panic("%s pfi_kif_get() returned NULL\n",
				    __func__);
		} else {
			/*
			 * pf.conf may accidentally contain two set skip on ...
			 * statements. For example:
			 *     set skip lo
			 *     set skip lo
			 * We need to grab reference only when skip flag is
			 * set to avoid tripping assert pfi_clear_flags()
			 */
			if (ISSET(flags, PFI_IFLAG_SKIP) &&
			    !ISSET(p->pfik_flags_new, PFI_IFLAG_SKIP) &&
			    !ISSET(p->pfik_flags, PFI_IFLAG_SKIP))
				pfi_kif_ref(p, PFI_KIF_REF_FLAG);

			p->pfik_flags_new = p->pfik_flags | flags;
		}
	} else {
		RB_FOREACH(p, pfi_ifhead, &pfi_ifs)
			p->pfik_flags_new = p->pfik_flags | flags;
	}

	return (0);
}

int
pfi_clear_flags(const char *name, int flags)
{
	struct pfi_kif	*p, *w;

	PF_ASSERT_LOCKED();

	if (name != NULL && name[0] != '\0') {
		p = pfi_kif_find(name);
		if (p != NULL) {
			p->pfik_flags_new = p->pfik_flags & ~flags;

			KASSERT((p->pfik_flagrefs == 0) ||
			    (p->pfik_flagrefs == 1));

			if (!ISSET(p->pfik_flags_new, PFI_IFLAG_SKIP) &&
			    (p->pfik_flagrefs == 1))
				pfi_kif_unref(p, PFI_KIF_REF_FLAG);
		} else
			return (ESRCH);

	} else
		RB_FOREACH_SAFE(p, pfi_ifhead, &pfi_ifs, w) {
			p->pfik_flags_new = p->pfik_flags & ~flags;

			KASSERT((p->pfik_flagrefs == 0) ||
			    (p->pfik_flagrefs == 1));

			if (!ISSET(p->pfik_flags_new, PFI_IFLAG_SKIP) &&
			    (p->pfik_flagrefs == 1))
				pfi_kif_unref(p, PFI_KIF_REF_FLAG);
		}

	return (0);
}

void
pfi_xcommit(void)
{
	struct pfi_kif	*p, *gkif;
	struct ifg_list	*g;
	struct ifnet	*ifp;
	size_t n;
	struct epoch_tracker et;	/* 5BSD */

	PF_ASSERT_LOCKED();

	NET_EPOCH_ENTER(et);	/* 5BSD: the interfaces' group lists */
	RB_FOREACH(p, pfi_ifhead, &pfi_ifs) {
		p->pfik_flags = p->pfik_flags_new;
		n = strlen(p->pfik_name);
		ifp = p->pfik_ifp;
		/*
		 * if kif is backed by existing interface, then we must use
		 * skip flags found in groups. We use pfik_flags_new, otherwise
		 * we would need to do two RB_FOREACH() passes: the first to
		 * commit group changes the second to commit flag changes for
		 * interfaces.
		 */
		if (ifp != NULL)
			CK_STAILQ_FOREACH(g, &ifp->if_groups, ifgl_next) { /* 5BSD */
				gkif =
				    (struct pfi_kif *)g->ifgl_group->ifg_pf_kif;
				/*
				 * 5BSD: a new group is on if_groups before
				 * group_attach_event gives it a kif.
				 */
				if (gkif == NULL)
					continue;
				p->pfik_flags |= gkif->pfik_flags_new;
			}
	}
	NET_EPOCH_EXIT(et);	/* 5BSD */
}

/* from pf_print_state.c */
int
pfi_unmask(void *addr)
{
	struct pf_addr *m = addr;
	int i = 31, j = 0, b = 0;
	u_int32_t tmp;

	while (j < 4 && m->addr32[j] == 0xffffffff) {
		b += 32;
		j++;
	}
	if (j < 4) {
		tmp = ntohl(m->addr32[j]);
		for (i = 31; tmp & (1 << i); --i)
			b++;
	}
	return (b);
}

