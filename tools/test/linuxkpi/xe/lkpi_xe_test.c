/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

/*
 * LinuxKPI checks for the Xe preparation work.  Run in an isolated guest.
 * No GPU is required; the PCI cases use bhyve's dummy device.
 *
 * The module's load handler runs every case and fails the load on the first
 * failure.  See lkpi_xe_test.h for how the other files of the module plug in.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/kernel.h>
#include <sys/limits.h>
#include <sys/malloc.h>
#include <sys/module.h>
#include <sys/proc.h>
#include <sys/smp.h>

#include <linux/bitmap.h>
#include <linux/cleanup.h>
#include <linux/completion.h>
#include <linux/pci.h>
#include <linux/i2c.h>
#include <linux/mempool.h>
#include <linux/percpu.h>
#include <linux/pm_runtime.h>
#include <linux/rbtree_augmented.h>
#include <linux/slab.h>
#include <linux/workqueue.h>
#include <linux/xarray.h>

#include "lkpi_xe_test.h"

#define	CHECK(e)	LKPI_CHECK(e)

#ifdef LKPI_XE_TEST_RED
/*
 * Built against the headers of 64b07efbc3e, which lack the cached forms
 * of the augmented tree calls.  These are the same operations on that
 * tree's rb_insert_augmented() and rb_erase_augmented().
 */
static inline void
rb_erase_augmented_cached(struct rb_node *node, struct rb_root_cached *root,
    const struct rb_augment_callbacks *callbacks)
{
	if (root->rb_leftmost == node)
		root->rb_leftmost = rb_next(node);
	rb_erase_augmented(node, &root->rb_root, callbacks);
}

static inline struct rb_node *
rb_add_augmented_cached(struct rb_node *node, struct rb_root_cached *tree,
    bool (*less)(struct rb_node *, const struct rb_node *),
    const struct rb_augment_callbacks *callbacks)
{
	struct rb_node **link = &tree->rb_root.rb_node;
	struct rb_node *parent = NULL;
	bool leftmost = true;

	while (*link != NULL) {
		parent = *link;
		if (less(node, parent)) {
			link = &parent->rb_left;
		} else {
			link = &parent->rb_right;
			leftmost = false;
		}
	}
	rb_link_node(node, parent, link);
	if (leftmost)
		tree->rb_leftmost = node;
	rb_insert_augmented(node, &tree->rb_root, callbacks);
	return (leftmost ? node : NULL);
}
#endif /* LKPI_XE_TEST_RED */

static MALLOC_DEFINE(M_LKPITEST, "lkpitest", "LinuxKPI Xe test");

static struct device testdev;

/*
 * Case selection, for runs against a kernel in which a case is known to
 * fail or panic.  Two kernel environment variables (kenv(1), set before
 * the module is loaded) hold case names separated by spaces:
 * debug.lkpi_xe_test.skip names cases to leave out, and
 * debug.lkpi_xe_test.only, when set, leaves out every case it does not
 * name (a case inside an area needs the area named too, for example
 * "work work_basic").  A skipped case prints a line, and a run that
 * skipped anything ends with "LKPI XE TEST PARTIAL", never with the PASS
 * line.
 */
static int skipped;

static bool
test_env_names(const char *var, const char *name, bool unset)
{
	char *env, *p;
	size_t len;
	bool found;

	env = kern_getenv(var);
	if (env == NULL)
		return (unset);
	len = strlen(name);
	found = false;
	for (p = env; !found && (p = strstr(p, name)) != NULL; p += len)
		found = (p == env || p[-1] == ' ') &&
		    (p[len] == '\0' || p[len] == ' ');
	freeenv(env);
	return (found);
}

bool
lkpi_xe_test_skip(const char *name)
{
	bool skip;

	skip = test_env_names("debug.lkpi_xe_test.skip", name, false) ||
	    !test_env_names("debug.lkpi_xe_test.only", name, true);
	if (skip) {
		skipped++;
		printf("LKPI SKIP %s\n", name);
	}
	return (skip);
}

int
lkpi_xe_test_skipped(void)
{
	return (skipped);
}

#define	RUN(name, fn) do {						\
	if (error == 0 && !lkpi_xe_test_skip(name))			\
		error = fn();						\
} while (0)

/*
 * Bitmap, XArray, runtime-PM and conditional-guard cases kept from the
 * import.  The PCI, system-sleep and I2C cases that stood beside them are in
 * lkpi_xe_test_pci.c.
 */
static int releases;

static void
test_put(struct device *dev)
{
	releases++;
	if (!IS_ERR_OR_NULL(dev))
		pm_runtime_put(dev);
}

DEFINE_GUARD(test_pm, struct device *, pm_runtime_get_noresume(_T), test_put(_T))
DEFINE_GUARD_COND(test_pm, _ioctl, pm_runtime_resume_and_get(_T), _RET >= 0)

static int
guarded_ioctl(struct device *dev)
{
	ACQUIRE(test_pm_ioctl, pm)(dev);
	return (ACQUIRE_ERR(test_pm_ioctl, &pm));
}

static int
test_kept(void)
{
	struct xarray xa;
	struct device *dev = &testdev;
	void *outbuf[4] = { NULL, NULL, NULL, &xa };
	void *zero = xa_mk_value(0), *one = xa_mk_value(1);
	unsigned long index, bits[4] = { 1, 2, 4, 8 }, other[2] = { 0, 0 };
	uint32_t id, cursor;
	int error = 0;

	xa_init_flags(&xa, XA_FLAGS_ALLOC1);
	/* A shift beyond the bitmap must not overwrite either sentinel. */
	bitmap_shift_left(bits + 1, bits + 1, 3 * BITS_PER_LONG, BITS_PER_LONG);
	CHECK(bits[0] == 1 && bits[1] == 0 && bits[2] == 4 && bits[3] == 8);
	bits[1] = 2;
	bitmap_shift_right(bits + 1, bits + 1, 2 * BITS_PER_LONG, BITS_PER_LONG);
	CHECK(bits[0] == 1 && bits[1] == 0 && bits[2] == 4);
	bitmap_shift_left(bits, bits, BITS_PER_LONG + 1, 2 * BITS_PER_LONG);
	CHECK(bits[0] == 0 && bits[1] == 2);
	bitmap_shift_right(bits, bits, BITS_PER_LONG + 1, 2 * BITS_PER_LONG);
	CHECK(bits[0] == 1 && bits[1] == 0);
	bitmap_write(bits, 0xd7, BITS_PER_LONG - 4, 8);
	CHECK(bitmap_read(bits, BITS_PER_LONG - 4, 8) == 0xd7);
	CHECK(bitmap_read(bits, BITS_PER_LONG, BITS_PER_LONG) == 0xd);
	bitmap_set_value8(other, 0x1ff, 0);
	CHECK(other[0] == 0xff);
	bitmap_zero(other, 2 * BITS_PER_LONG);
	other[1] = BIT(BITS_PER_LONG - 2);
	CHECK(bitmap_weighted_or(bits, other, other, 2 * BITS_PER_LONG - 1) == 1);
	CHECK(bits[1] == other[1]);
	printf("LKPI BITMAP TEST PASS\n");
	CHECK(xa_insert(&xa, 1, zero, GFP_KERNEL) == 0);
	CHECK(radix_tree_tag_set(&xa.xa_head, 1, 1) == zero);
	CHECK(xa_insert(&xa, 7, NULL, GFP_KERNEL) == 0);
	CHECK(xa_insert(&xa, 4097, one, GFP_KERNEL) == 0);
	CHECK(xa_insert(&xa, UINT_MAX, &xa, GFP_KERNEL) == 0);
	CHECK(radix_tree_tag_set(&xa.xa_head, UINT_MAX, 1) == &xa);
	CHECK(xa_extract(&xa, outbuf, 1, UINT_MAX, 2, XA_PRESENT) == 2);
	CHECK(outbuf[0] == zero && outbuf[1] == one && outbuf[2] == NULL);
	CHECK(xa_extract(&xa, outbuf, 0, UINT_MAX, 3, 1) == 2);
	CHECK(outbuf[0] == zero && outbuf[1] == &xa && outbuf[3] == &xa);
	CHECK(xa_extract(&xa, outbuf, 2, 4096, 3, XA_PRESENT) == 0);
	CHECK(xa_extract(&xa, outbuf, 0, UINT_MAX, 0, XA_PRESENT) == 0);
	CHECK(radix_tree_tag_clear(&xa.xa_head, 1, 1) == zero);
	index = 0;
	CHECK(xa_find(&xa, &index, UINT_MAX, 1) == &xa && index == UINT_MAX);
	CHECK(xa_erase(&xa, UINT_MAX) == &xa);
	CHECK(!radix_tree_tagged(&xa.xa_head, 1));
	CHECK(xa_cmpxchg(&xa, 1, one, NULL, GFP_KERNEL) == zero);
	CHECK(xa_cmpxchg(&xa, 1, zero, NULL, GFP_KERNEL) == zero);
	CHECK(xa_insert(&xa, 1, one, GFP_KERNEL) == 0);
	cursor = 4;
	CHECK(xa_alloc_cyclic(&xa, &id, one, XA_LIMIT(2, 4), &cursor,
	    GFP_KERNEL) == 0 && id == 4 && cursor == 5);
	CHECK(xa_alloc_cyclic(&xa, &id, one, XA_LIMIT(2, 4), &cursor,
	    GFP_KERNEL) == 1 && id == 2 && cursor == 3);
	CHECK(xa_alloc(&xa, &id, one, XA_LIMIT(3, 3), GFP_KERNEL) == 0);
	CHECK(xa_alloc_cyclic(&xa, &id, one, XA_LIMIT(2, 4), &cursor,
	    GFP_KERNEL) == -EBUSY && cursor == 3);
	CHECK(xa_alloc(&xa, &id, one, XA_LIMIT(UINT_MAX, UINT_MAX),
	    GFP_KERNEL) == 0 && id == UINT_MAX);
	CHECK(xa_alloc(&xa, &id, one, XA_LIMIT(UINT_MAX, UINT_MAX),
	    GFP_KERNEL) == -EBUSY);
	/* AMDGPU clears a stale owner but reserves the PASID until fence completion. */
	CHECK(xa_store(&xa, 3, NULL, GFP_KERNEL) == one);
	CHECK(xa_load(&xa, 3) == NULL);
	CHECK(xa_cmpxchg(&xa, 3, NULL, one, GFP_KERNEL) == NULL);
	CHECK(xa_load(&xa, 3) == NULL);
	CHECK(xa_alloc(&xa, &id, one, XA_LIMIT(3, 3), GFP_KERNEL) == -EBUSY);
	xa_erase(&xa, 3);
	CHECK(xa_alloc(&xa, &id, one, XA_LIMIT(3, 3), GFP_KERNEL) == 0);
	xa_destroy(&xa);
	cursor = UINT_MAX;
	CHECK(xa_alloc_cyclic(&xa, &id, one, xa_limit_32b, &cursor,
	    GFP_KERNEL) == 0 && id == UINT_MAX && cursor == 0);
	CHECK(xa_alloc_cyclic(&xa, &id, one, xa_limit_32b, &cursor,
	    GFP_KERNEL) == 1 && id == 1 && cursor == 2);
	lkpi_pm_runtime_init_active(dev);
	pm_runtime_put(dev);
	CHECK(pm_runtime_get_if_in_use(dev) == 0);
	CHECK(pm_runtime_get_if_active(dev) == 1);
	CHECK(pm_runtime_get_if_in_use(dev) == 1);
	CHECK(atomic_read(&dev->power.usage_count) == 2);
	pm_runtime_put(dev);
	pm_runtime_put_noidle(dev);
	dev->power.runtime_status = RPM_SUSPENDED;
	CHECK(pm_runtime_get_if_active(dev) == 0);
	CHECK(pm_runtime_resume_and_get(dev) < 0);
	CHECK(guarded_ioctl(dev) == -EAGAIN && releases == 0);
	CHECK(atomic_read(&dev->power.usage_count) == 0);
	dev->power.runtime_status = RPM_ACTIVE;
	CHECK(guarded_ioctl(dev) == 0 && releases == 1);
	CHECK(atomic_read(&dev->power.usage_count) == 0);
	CHECK(pm_runtime_resume_and_get(dev) == 0);
	CHECK(atomic_read(&dev->power.usage_count) == 1);
	pm_runtime_put(dev);
out:
	xa_destroy(&xa);
	mtx_destroy(&xa.xa_lock);
	return (error);
}

/*
 * A fixed-seed generator, so that a failure can be reproduced.
 */
static uint32_t rnd_state;

static uint32_t
rnd(void)
{
	rnd_state ^= rnd_state << 13;
	rnd_state ^= rnd_state >> 17;
	rnd_state ^= rnd_state << 5;
	return (rnd_state);
}

/*
 * Augmented red-black tree.
 *
 * Each node is in two trees.  Tree A keeps the largest "last" of the subtree
 * (RB_DECLARE_CALLBACKS_MAX) and is filled the way Linux callers do it: the
 * values on the path are widened on the way down, before
 * rb_insert_augmented().  Every other insertion leaves the path alone and
 * the new node's value wrong, which the tree must also repair.  Tree B keeps
 * the number of nodes in the subtree (RB_DECLARE_CALLBACKS with its own
 * compute function) and uses the cached-root entry points.
 *
 * After every insertion and removal each node's value is compared with a
 * recomputation from scratch, and the tree's order and parent links are
 * checked.
 */
struct tnode {
	struct rb_node	rb;
	struct rb_node	rb2;
	u_long		start;
	u_long		last;
	u_long		subtree_last;
	u_int		count;
	bool		linked;
};

#define	TNODE_LAST(n)	((n)->last)
RB_DECLARE_CALLBACKS_MAX(static, tmax, struct tnode, rb, u_long, subtree_last,
    TNODE_LAST);

static bool
tcount_compute(struct tnode *n, bool exit)
{
	u_int c = 1;

	if (n->rb2.rb_left != NULL)
		c += rb_entry(n->rb2.rb_left, struct tnode, rb2)->count;
	if (n->rb2.rb_right != NULL)
		c += rb_entry(n->rb2.rb_right, struct tnode, rb2)->count;
	if (exit && n->count == c)
		return (true);
	n->count = c;
	return (false);
}
RB_DECLARE_CALLBACKS(static, tcount, struct tnode, rb2, count, tcount_compute);

struct tverify {
	u_int	nodes;
	u_int	bad;
};

static u_long
tmax_verify(struct rb_node *rb, struct rb_node *parent, u_long lo, u_long hi,
    struct tverify *tv)
{
	struct tnode *n;
	u_long m, sub;

	if (rb == NULL)
		return (0);
	n = rb_entry(rb, struct tnode, rb);
	tv->nodes++;
	if (rb_parent(rb) != parent || n->start < lo || n->start > hi ||
	    !n->linked)
		tv->bad++;
	m = n->last;
	sub = tmax_verify(rb->rb_left, rb, lo, n->start, tv);
	m = MAX(m, sub);
	sub = tmax_verify(rb->rb_right, rb, n->start, hi, tv);
	m = MAX(m, sub);
	if (n->subtree_last != m)
		tv->bad++;
	return (m);
}

static u_int
tcount_verify(struct rb_node *rb, struct rb_node *parent, u_long lo, u_long hi,
    struct tverify *tv)
{
	struct tnode *n;
	u_int c;

	if (rb == NULL)
		return (0);
	n = rb_entry(rb, struct tnode, rb2);
	tv->nodes++;
	if (rb_parent(rb) != parent || n->start < lo || n->start > hi)
		tv->bad++;
	c = 1 + tcount_verify(rb->rb_left, rb, lo, n->start, tv);
	c += tcount_verify(rb->rb_right, rb, n->start, hi, tv);
	if (n->count != c)
		tv->bad++;
	return (c);
}

static struct rb_root troot;
static struct rb_root_cached troot2;

/* True if both trees hold exactly "expect" nodes and every value is right. */
static bool
trees_ok(u_int expect)
{
	struct tverify tv = { 0, 0 };
	struct tverify tv2 = { 0, 0 };

	(void)tmax_verify(troot.rb_node, NULL, 0, ULONG_MAX, &tv);
	(void)tcount_verify(troot2.rb_root.rb_node, NULL, 0, ULONG_MAX, &tv2);
	if (troot2.rb_leftmost != rb_first(&troot2.rb_root))
		tv2.bad++;
	if (tv.bad != 0 || tv2.bad != 0 || tv.nodes != expect ||
	    tv2.nodes != expect) {
		printf("LKPI rbtree: max tree %u nodes %u bad, count tree "
		    "%u nodes %u bad, expected %u nodes\n", tv.nodes, tv.bad,
		    tv2.nodes, tv2.bad, expect);
		return (false);
	}
	return (true);
}

static bool
tnode_less(struct rb_node *a, const struct rb_node *b)
{
	return (rb_entry(a, struct tnode, rb2)->start <
	    rb_entry(b, const struct tnode, rb2)->start);
}

/* Returns true if the node was rotated above its parent: it has two children. */
static bool
tnode_insert(struct tnode *n, bool widen)
{
	struct rb_node **link = &troot.rb_node, *parent = NULL;
	struct rb_node *first;
	struct tnode *t;

	while (*link != NULL) {
		parent = *link;
		t = rb_entry(parent, struct tnode, rb);
		if (widen && t->subtree_last < n->last)
			t->subtree_last = n->last;
		link = n->start < t->start ? &parent->rb_left :
		    &parent->rb_right;
	}
	n->subtree_last = widen ? n->last : ULONG_MAX;
	rb_link_node(&n->rb, parent, link);
	rb_insert_augmented(&n->rb, &troot, &tmax);

	n->count = 0xdead;
	first = rb_add_augmented_cached(&n->rb2, &troot2, tnode_less, &tcount);
	if ((first != NULL) != (rb_first(&troot2.rb_root) == &n->rb2))
		n->count = 0;		/* make trees_ok() fail */
	n->linked = true;
	return (n->rb.rb_left != NULL && n->rb.rb_right != NULL);
}

/* Returns true if the node had two children in the max tree. */
static bool
tnode_erase(struct tnode *n)
{
	bool two;

	two = n->rb.rb_left != NULL && n->rb.rb_right != NULL;
	rb_erase_augmented(&n->rb, &troot, &tmax);
	rb_erase_augmented_cached(&n->rb2, &troot2, &tcount);
	n->linked = false;
	return (two);
}

static void
tnode_set(struct tnode *n, u_long start, u_long last)
{
	memset(n, 0, sizeof(*n));
	n->start = start;
	n->last = last;
}

#define	TNODES	2048

static int
test_rbtree(void)
{
	struct tnode *nodes, *n, t[7];
	u_int i, linked, zigzag, twochild;
	int error = 0;

	nodes = malloc(sizeof(*nodes) * TNODES, M_LKPITEST, M_WAITOK | M_ZERO);
	troot = RB_ROOT;
	troot2 = RB_ROOT_CACHED;

	/*
	 * Zig-zag insertion: 7 goes to the right of 5, which is the left
	 * child of 10, and is rotated to the top.  First with the new
	 * node's value (8) the smallest of the three: the caller's widening
	 * on the way down changes nothing, and the new root must report 200.
	 *
	 * Red on 64b07efbc3e in the max tree: after the rotation that code
	 * recomputed the old parent 5, found its value unchanged at 9, and
	 * stopped, so the new root 7 kept its own 8.  (With a parent whose
	 * value the widening had changed, the old code went on to the root
	 * and the max tree came out right; this case must not be weakened
	 * to that.)  The count tree is wrong there as well.
	 */
	tnode_set(&t[0], 10, 200);
	tnode_set(&t[1], 5, 9);
	tnode_set(&t[2], 7, 8);
	(void)tnode_insert(&t[0], true);
	(void)tnode_insert(&t[1], true);
	LKPI_CHECK(tnode_insert(&t[2], true));
	LKPI_CHECK(troot.rb_node == &t[2].rb);
	LKPI_CHECK(t[2].subtree_last == 200 && t[1].subtree_last == 9);
	LKPI_CHECK(trees_ok(3));
	for (i = 0; i < 3; i++)
		(void)tnode_erase(&t[i]);
	LKPI_CHECK(trees_ok(0));
	/*
	 * Then with the new node's value the largest: the caller widened 5
	 * and 10 to 100 on the way down, and both end as leaves below 7.
	 */
	tnode_set(&t[0], 10, 11);
	tnode_set(&t[1], 5, 6);
	tnode_set(&t[2], 7, 100);
	(void)tnode_insert(&t[0], true);
	(void)tnode_insert(&t[1], true);
	LKPI_CHECK(tnode_insert(&t[2], true));
	LKPI_CHECK(troot.rb_node == &t[2].rb && trees_ok(3));
	LKPI_CHECK(t[2].subtree_last == 100 && t[1].subtree_last == 6 &&
	    t[0].subtree_last == 11);
	for (i = 0; i < 3; i++)
		(void)tnode_erase(&t[i]);
	LKPI_CHECK(trees_ok(0));

	/*
	 * Two-child removal.  40 holds the largest value and its successor
	 * 50 is not its child; then 20, whose successor 30 is its child.
	 */
	tnode_set(&t[0], 40, 1000);
	tnode_set(&t[1], 20, 900);
	tnode_set(&t[2], 60, 61);
	tnode_set(&t[3], 10, 11);
	tnode_set(&t[4], 30, 31);
	tnode_set(&t[5], 50, 51);
	tnode_set(&t[6], 70, 71);
	for (i = 0; i < 7; i++) {
		(void)tnode_insert(&t[i], (i & 1) == 0);
		LKPI_CHECK(trees_ok(i + 1));
	}
	LKPI_CHECK(troot.rb_node == &t[0].rb);
	LKPI_CHECK(t[0].rb.rb_right == &t[2].rb && t[2].rb.rb_left == &t[5].rb);
	LKPI_CHECK(tnode_erase(&t[0]) && trees_ok(6));
	LKPI_CHECK(rb_entry(troot.rb_node, struct tnode, rb)->subtree_last ==
	    900);
	LKPI_CHECK(t[1].rb.rb_right == &t[4].rb);
	LKPI_CHECK(tnode_erase(&t[1]) && trees_ok(5));
	LKPI_CHECK(rb_entry(troot.rb_node, struct tnode, rb)->subtree_last ==
	    71);
	for (i = 2; i < 7; i++) {
		(void)tnode_erase(&t[i]);
		LKPI_CHECK(trees_ok(6 - i));
	}

	/* Random fill, random churn, random drain. */
	rnd_state = 0x9e3779b9;
	linked = zigzag = twochild = 0;
	for (i = 0; i < TNODES; i++) {
		n = &nodes[i];
		n->start = rnd() % 10000;
		n->last = n->start + rnd() % 500;
		if (tnode_insert(n, (i & 1) == 0))
			zigzag++;
		linked++;
		LKPI_CHECK(trees_ok(linked));
	}
	for (i = 0; i < 2 * TNODES; i++) {
		n = &nodes[rnd() % TNODES];
		if (n->linked) {
			if (tnode_erase(n))
				twochild++;
			linked--;
		} else {
			n->start = rnd() % 10000;
			n->last = n->start + rnd() % 500;
			if (tnode_insert(n, (i & 1) == 0))
				zigzag++;
			linked++;
		}
		LKPI_CHECK(trees_ok(linked));
	}
	for (i = 0; i < TNODES; i++) {
		n = &nodes[i];
		if (!n->linked)
			continue;
		if (tnode_erase(n))
			twochild++;
		linked--;
		LKPI_CHECK(trees_ok(linked));
	}
	LKPI_CHECK(linked == 0 && RB_EMPTY_ROOT(&troot) &&
	    RB_EMPTY_ROOT(&troot2.rb_root) && troot2.rb_leftmost == NULL);
	/* The sequence must have exercised both hard cases repeatedly. */
	LKPI_CHECK(zigzag >= 32 && twochild >= 32);
	printf("LKPI RBTREE TEST PASS (%u zig-zag inserts, %u two-child "
	    "erases)\n", zigzag, twochild);
out:
	free(nodes, M_LKPITEST);
	return (error);
}

#ifdef LKPI_XE_TEST_RED
/*
 * The allocator of 64b07efbc3e has no __alloc_percpu() and its
 * per_cpu_ptr() has no type.  The per-CPU change is a reuse of UMA, not a
 * defect fix, so a red build leaves the case out and says so.
 */
static int
test_percpu(void)
{
	skipped++;
	printf("LKPI SKIP percpu (red build)\n");
	return (0);
}
#else /* !LKPI_XE_TEST_RED */
/*
 * Per-CPU memory.
 */
struct pc_big {
	char	pad[100];
} __aligned(64);

/* A small object with members, and one that needs the large path. */
struct pc_small {
	uint32_t	first;
	uint8_t		odd[3];
	uint64_t	last;
};

struct pc_large {
	uint64_t	first;
	char		pad[3 * PAGE_SIZE];
	uint8_t		odd[3];
	uint64_t	last;
};

static uint8_t
pc_byte(u_int i, int cpu)
{
	return (i * 31 + cpu * 7 + 1);
}

/* Every byte of every CPU's copy has the expected value. */
static bool
pc_all(void *h, size_t size, bool zero, u_int i)
{
	const uint8_t *p;
	size_t j;
	int cpu;

	for (cpu = 0; cpu <= mp_maxid; cpu++) {
		p = per_cpu_ptr((uint8_t *)h, cpu);
		for (j = 0; j < size; j++) {
			if (p[j] != (zero ? 0 : pc_byte(i, cpu)))
				return (false);
		}
	}
	return (true);
}

static int
test_percpu(void)
{
	/* Sizes on both sides of every zone boundary, and past a page. */
	static const size_t sizes[] = {
		1, 8, 9, 24, 25, 56, 57, 120, 121, 1000, 2040, 2041,
		PAGE_SIZE, 3 * PAGE_SIZE + 5
	};
	void *h[nitems(sizes)] = { NULL };
	struct pc_big *big = NULL;
	uint64_t *ctr = NULL, *p;
	struct pc_small *small = NULL, *sp;
	struct pc_large *large = NULL, *lp;
	void *paged = NULL, *mid[10] = { NULL };
	size_t align;
	u_int i, round;
	int cpu, error = 0;
	bool ok;

	LKPI_CHECK(__alloc_percpu(0, 8) == NULL);
	LKPI_CHECK(__alloc_percpu(8, 3) == NULL);
	LKPI_CHECK(__alloc_percpu(8, 2 * PAGE_SIZE) == NULL);
	free_percpu(NULL);

	ctr = alloc_percpu(uint64_t);
	LKPI_CHECK(ctr != NULL);
	for (cpu = 0; cpu <= mp_maxid; cpu++) {
		p = per_cpu_ptr(ctr, cpu);
		LKPI_CHECK(*p == 0 && ((uintptr_t)p & 7) == 0);
		LKPI_CHECK(cpu == 0 || p != per_cpu_ptr(ctr, cpu - 1));
		*p = 0x1000 + cpu;
	}
	for (cpu = 0; cpu <= mp_maxid; cpu++)
		LKPI_CHECK(*per_cpu_ptr(ctr, cpu) == 0x1000 + cpu);
	p = get_cpu_ptr(ctr);
	ok = p == per_cpu_ptr(ctr, curcpu) && p == this_cpu_ptr(ctr) &&
	    *p == 0x1000 + curcpu;
	put_cpu_ptr(ctr);
	LKPI_CHECK(ok);

	big = alloc_percpu(struct pc_big);
	LKPI_CHECK(big != NULL);
	for (cpu = 0; cpu <= mp_maxid; cpu++)
		LKPI_CHECK(((uintptr_t)per_cpu_ptr(big, cpu) & 63) == 0);
	LKPI_CHECK(pc_all(big, sizeof(*big), true, 0));

	paged = __alloc_percpu(24, PAGE_SIZE);
	LKPI_CHECK(paged != NULL);
	for (cpu = 0; cpu <= mp_maxid; cpu++)
		LKPI_CHECK(((uintptr_t)per_cpu_ptr((char *)paged, cpu) &
		    (PAGE_SIZE - 1)) == 0);

	/*
	 * Alignments between a cache line and a page, where the private
	 * zones' own item alignment is relied on, each with a small object
	 * and with one as large as its alignment.  2048 with either size
	 * does not fit the largest zone and takes the large path.
	 */
	for (i = 0, align = 128; align <= 2048; i += 2, align <<= 1) {
		mid[i] = __alloc_percpu(24, align);
		mid[i + 1] = __alloc_percpu(align, align);
		LKPI_CHECK(mid[i] != NULL && mid[i + 1] != NULL);
		for (cpu = 0; cpu <= mp_maxid; cpu++) {
			LKPI_CHECK(((uintptr_t)per_cpu_ptr((char *)mid[i],
			    cpu) & (align - 1)) == 0);
			LKPI_CHECK(((uintptr_t)per_cpu_ptr((char *)mid[i + 1],
			    cpu) & (align - 1)) == 0);
		}
		LKPI_CHECK(pc_all(mid[i], 24, true, 0));
		LKPI_CHECK(pc_all(mid[i + 1], align, true, 0));
	}

	/*
	 * The address of a member of the handle is a handle for that member:
	 * per_cpu_ptr(&h->member, cpu) == &per_cpu_ptr(h, cpu)->member, at
	 * even and odd offsets and one past the end, for a small object and
	 * for a large one.
	 *
	 * Red on ceae55a0961, where bit 0 of a handle was a tag: a page
	 * fault in lkpi_percpu_large_ptr() at the first check below (an odd
	 * offset in a small object set the bit; an even offset in a large
	 * one kept it and read beyond the record).
	 */
	small = alloc_percpu(struct pc_small);
	large = alloc_percpu(struct pc_large);
	LKPI_CHECK(small != NULL && large != NULL);
	for (cpu = 0; cpu <= mp_maxid; cpu++) {
		sp = per_cpu_ptr(small, cpu);
		LKPI_CHECK(per_cpu_ptr(&small->odd[1], cpu) == &sp->odd[1]);
		LKPI_CHECK(per_cpu_ptr(&small->last, cpu) == &sp->last);
		LKPI_CHECK(per_cpu_ptr(small + 1, cpu) == sp + 1);
		lp = per_cpu_ptr(large, cpu);
		LKPI_CHECK(per_cpu_ptr(&large->odd[1], cpu) == &lp->odd[1]);
		LKPI_CHECK(per_cpu_ptr(&large->odd[0], cpu) == &lp->odd[0]);
		LKPI_CHECK(per_cpu_ptr(&large->last, cpu) == &lp->last);
		LKPI_CHECK(per_cpu_ptr(large + 1, cpu) == lp + 1);
		LKPI_CHECK(cpu == 0 || (char *)lp >=
		    (char *)(per_cpu_ptr(large, cpu - 1) + 1));
		/* Written through the member handle, read through the object. */
		*per_cpu_ptr(&large->last, cpu) = 0x7000 + cpu;
		*per_cpu_ptr(&large->odd[2], cpu) = 0x40 + cpu;
		*per_cpu_ptr(&small->last, cpu) = 0x9000 + cpu;
	}
	for (cpu = 0; cpu <= mp_maxid; cpu++) {
		lp = per_cpu_ptr(large, cpu);
		LKPI_CHECK(lp->last == 0x7000 + cpu &&
		    lp->odd[2] == (uint8_t)(0x40 + cpu) && lp->first == 0);
		LKPI_CHECK(per_cpu_ptr(small, cpu)->last == 0x9000 + cpu);
	}
	/* A small handle is still told from a large one once large ones exist. */
	for (cpu = 0; cpu <= mp_maxid; cpu++)
		LKPI_CHECK(*per_cpu_ptr(ctr, cpu) == 0x1000 + cpu);

	/*
	 * All sizes live at once, each copy filled with its own pattern: no
	 * two copies overlap.  The second round reuses the freed memory,
	 * which must come back zeroed.
	 */
	for (round = 0; round < 2; round++) {
		for (i = 0; i < nitems(sizes); i++) {
			h[i] = __alloc_percpu(sizes[i], 8);
			LKPI_CHECK(h[i] != NULL);
			LKPI_CHECK(pc_all(h[i], sizes[i], true, i));
			for (cpu = 0; cpu <= mp_maxid; cpu++)
				memset(per_cpu_ptr((uint8_t *)h[i], cpu),
				    pc_byte(i, cpu), sizes[i]);
		}
		for (i = 0; i < nitems(sizes); i++)
			LKPI_CHECK(pc_all(h[i], sizes[i], false, i));
		for (i = 0; i < nitems(sizes); i++) {
			free_percpu(h[i]);
			h[i] = NULL;
		}
	}
	for (cpu = 0; cpu <= mp_maxid; cpu++)
		LKPI_CHECK(*per_cpu_ptr(ctr, cpu) == 0x1000 + cpu);
	LKPI_CHECK(pc_all(big, sizeof(*big), true, 0));
	printf("LKPI PERCPU TEST PASS\n");
out:
	for (i = 0; i < nitems(sizes); i++)
		free_percpu(h[i]);
	for (i = 0; i < nitems(mid); i++)
		free_percpu(mid[i]);
	free_percpu(large);
	free_percpu(small);
	free_percpu(paged);
	free_percpu(big);
	free_percpu(ctr);
	return (error);
}
#endif /* !LKPI_XE_TEST_RED */

/*
 * Work items shared by the mempool and workqueue cases.
 */
static struct workqueue_struct *test_wq;	/* runs the work under test */
static struct workqueue_struct *p_wq, *s_wq, *d_wq;	/* helper threads */
static atomic_t hits;
static struct delayed_work dwork;
static struct work_struct work;

static void
count_work(struct work_struct *w __unused)
{
	atomic_inc(&hits);
}

/*
 * Mempool.  The allocator below has a budget, so that it can be made to
 * fail at a chosen call.
 */
static int mp_budget = -1;	/* allocations left; -1: unlimited */
static int mp_allocs, mp_frees;
static bool mp_notify;		/* signal mp_called on a failed call */
static bool mp_free_refills;	/* a free gives the allocator one more */
static struct completion mp_called;
static mempool_t *mp_refill_pool;
static void *mp_refill_elem;	/* freed to mp_refill_pool by a failed call */

static void *
mp_alloc(gfp_t gfp __unused, void *data __unused)
{
	void *elem;

	if (mp_budget == 0) {
		if (mp_notify)
			complete(&mp_called);
		if (mp_refill_elem != NULL) {
			elem = mp_refill_elem;
			mp_refill_elem = NULL;
			mempool_free(elem, mp_refill_pool);
		}
		return (NULL);
	}
	if (mp_budget > 0)
		mp_budget--;
	mp_allocs++;
	return (malloc(16, M_LKPITEST, M_WAITOK));
}

static void
mp_free(void *elem, void *data __unused)
{
	mp_frees++;
	if (mp_free_refills)
		mp_budget = 1;
	free(elem, M_LKPITEST);
}

static mempool_t mp_pool;
static struct work_struct mp_waiter;
static struct completion mp_waiter_done;
static void *mp_waiter_res;

static void
mp_waiter_fn(struct work_struct *w __unused)
{
	mp_waiter_res = mempool_alloc(&mp_pool, GFP_KERNEL);
	complete(&mp_waiter_done);
}

static int
test_mempool(void)
{
	mempool_t pool = { 0 }, *created = NULL, *dirty = NULL;
	mempool_t *a_pool = NULL, *b_pool = NULL;	/* where a and b go back */
	void *a = NULL, *b = NULL, *r;
	int error = 0;

	init_completion(&mp_called);
	init_completion(&mp_waiter_done);
	mp_allocs = mp_frees = 0;
	mp_budget = -1;

	/*
	 * A pool in memory that is not zeroed.  mempool_create() gets its
	 * pool from kmalloc(), which on an INVARIANTS kernel hands out
	 * memory filled with a pattern, and mempool_init() is given a block
	 * filled with ones.
	 *
	 * Red on ceae55a0961 with INVARIANTS: the first mempool_create()
	 * panics, "lock ... already initialized", because the pool lock was
	 * initialised without MTX_NEW.  This block comes first so that the
	 * panic names it.
	 */
	created = mempool_create(2, mp_alloc, mp_free, NULL);
	LKPI_CHECK(created != NULL && mempool_initialized(created));
	LKPI_CHECK(mp_allocs == 2);
	r = mempool_alloc(created, GFP_KERNEL);
	LKPI_CHECK(r != NULL);
	mempool_free(r, created);
	mempool_destroy(created);
	created = NULL;
	LKPI_CHECK(mp_allocs == mp_frees);
	created = mempool_create_kmalloc_pool(1, 32);
	LKPI_CHECK(created != NULL);
	mempool_destroy(created);
	created = NULL;
	dirty = kmalloc(sizeof(*dirty), GFP_KERNEL);
	LKPI_CHECK(dirty != NULL);
	memset(dirty, 0xff, sizeof(*dirty));
	LKPI_CHECK(mempool_init(dirty, 1, mp_alloc, mp_free, NULL) == 0);
	mempool_exit(dirty);
	/* And again in the same memory, dirtied once more. */
	memset(&dirty->lock, 0xff, sizeof(dirty->lock));
	LKPI_CHECK(mempool_init(dirty, 1, mp_alloc, mp_free, NULL) == 0);
	mempool_exit(dirty);
	LKPI_CHECK(mp_allocs == mp_frees);
	mp_allocs = mp_frees = 0;

	/*
	 * a4a656a1a8c: a pool that was never initialised, or whose
	 * initialisation failed, holds no lock.  mempool_exit() must leave it
	 * alone, and it must be possible to initialise it afterwards; exit
	 * destroys the lock, so a pool can go round more than once.
	 */
	mempool_exit(&pool);
	LKPI_CHECK(mempool_init(&pool, -1, mp_alloc, mp_free, NULL) == -EINVAL);
	LKPI_CHECK(!mempool_initialized(&pool) && mp_allocs == 0);
	mempool_exit(&pool);
	mp_budget = 2;
	LKPI_CHECK(mempool_init(&pool, 4, mp_alloc, mp_free, NULL) == -ENOMEM);
	LKPI_CHECK(!mempool_initialized(&pool));
	LKPI_CHECK(mp_allocs == 2 && mp_frees == 2);
	mempool_exit(&pool);
	LKPI_CHECK(mp_frees == 2);
	mp_budget = 0;
	created = mempool_create(1, mp_alloc, mp_free, NULL);
	LKPI_CHECK(created == NULL);
	mp_budget = -1;
	LKPI_CHECK(mempool_init(&pool, 4, mp_alloc, mp_free, NULL) == 0);
	LKPI_CHECK(mempool_initialized(&pool) && mp_allocs == 6);
	mempool_exit(&pool);
	LKPI_CHECK(!mempool_initialized(&pool) && mp_frees == 6);
	mempool_exit(&pool);
	LKPI_CHECK(mempool_init_kmalloc_pool(&pool, 2, 16) == 0);
	mempool_exit(&pool);
	mempool_exit(&pool);
	LKPI_CHECK(mp_frees == 6);

	/* The reserve serves min_nr allocations when the allocator fails. */
	LKPI_CHECK(mempool_init(&mp_pool, 2, mp_alloc, mp_free, NULL) == 0);
	mp_budget = 0;
	a = mempool_alloc(&mp_pool, GFP_NOWAIT);
	b = mempool_alloc(&mp_pool, GFP_NOWAIT);
	a_pool = b_pool = &mp_pool;
	LKPI_CHECK(a != NULL && b != NULL && a != b);
	LKPI_CHECK(mempool_alloc(&mp_pool, GFP_NOWAIT) == NULL);
	LKPI_CHECK(mempool_alloc_preallocated(&mp_pool) == NULL);
	LKPI_CHECK(mp_allocs == 8 && mp_frees == 6);

	/*
	 * A sleeping allocation waits for an element.  The waiter's failed
	 * allocator call signals mp_called; only then is b given back.  The
	 * waiter is then either asleep or about to check the reserve, and
	 * gets b in both cases.  Before the fix it got NULL at once.
	 */
	INIT_WORK(&mp_waiter, mp_waiter_fn);
	mp_notify = true;
	LKPI_CHECK(queue_work(p_wq, &mp_waiter));
	wait_for_completion(&mp_called);
	mempool_free(b, &mp_pool);
	b_pool = NULL;
	wait_for_completion(&mp_waiter_done);
	mp_notify = false;
	/* The waiter holds b now, if it got anything. */
	if (mp_waiter_res == b)
		b_pool = &mp_pool;
	LKPI_CHECK(mp_waiter_res == b);
	mempool_free(a, &mp_pool);
	mempool_free(b, &mp_pool);
	a_pool = b_pool = NULL;
	LKPI_CHECK(mp_frees == 6);
	mempool_exit(&mp_pool);
	LKPI_CHECK(mp_allocs == 8 && mp_frees == 8);

	/*
	 * A free that completes between the failed allocator call and the
	 * sleep must not be missed.  With min_nr 0 the pool holds nothing,
	 * so the freed element goes back to the allocator, and the waiter can
	 * only learn of it from the generation count.  The free is made from
	 * inside the failing allocator call, which is exactly that window.
	 * A lost wakeup shows as this call never returning.
	 */
	mp_budget = -1;
	LKPI_CHECK(mempool_init(&pool, 0, mp_alloc, mp_free, NULL) == 0);
	LKPI_CHECK(mempool_initialized(&pool));
	a = mempool_alloc(&pool, GFP_KERNEL);
	a_pool = &pool;
	LKPI_CHECK(a != NULL);
	mp_budget = 0;
	LKPI_CHECK(mempool_alloc(&pool, GFP_NOWAIT) == NULL);
	mp_refill_pool = &pool;
	mp_refill_elem = a;
	mp_free_refills = true;
	/* The allocator gives a back from inside this call. */
	a_pool = NULL;
	r = mempool_alloc(&pool, GFP_KERNEL);
	mp_free_refills = false;
	a = r;
	a_pool = r != NULL ? &pool : NULL;
	LKPI_CHECK(r != NULL && mp_refill_elem == NULL);
	mp_budget = -1;
	mempool_free(r, &pool);
	a_pool = NULL;
	mempool_exit(&pool);
	LKPI_CHECK(mp_allocs == 10 && mp_frees == 10);
	printf("LKPI MEMPOOL TEST PASS\n");
out:
	/*
	 * Leave nothing behind on a failure either: give back what is held,
	 * then take down every pool (mempool_exit() of a pool that is not
	 * initialised does nothing).
	 */
	mp_budget = -1;
	mp_notify = false;
	mp_free_refills = false;
	if (mp_refill_elem != NULL && mp_refill_pool != NULL) {
		mempool_free(mp_refill_elem, mp_refill_pool);
		mp_refill_elem = NULL;
	}
	if (a != NULL && a_pool != NULL)
		mempool_free(a, a_pool);
	if (b != NULL && b_pool != NULL)
		mempool_free(b, b_pool);
	mempool_exit(&mp_pool);
	mempool_exit(&pool);
	if (dirty != NULL) {
		if (error != 0)
			mempool_exit(dirty);
		kfree(dirty);
	}
	mempool_destroy(created);
	return (error);
}

/*
 * Workqueue: disable depth and the return values of enable.
 */
static int
test_work_basic(void)
{
	int error = 0, h;

	h = atomic_read(&hits);
	disable_work_sync(&work);
	disable_work_sync(&work);
	LKPI_CHECK(!schedule_work(&work) && !enable_work(&work));
	LKPI_CHECK(!schedule_work(&work) && enable_work(&work));
	LKPI_CHECK(!enable_work(&work) && schedule_work(&work));
	flush_work(&work);
	LKPI_CHECK(atomic_read(&hits) == h + 1);
	LKPI_CHECK(schedule_delayed_work(&dwork, 30 * hz));
	LKPI_CHECK(disable_delayed_work_sync(&dwork));
	LKPI_CHECK(!schedule_delayed_work(&dwork, 0));
	LKPI_CHECK(enable_delayed_work(&dwork) &&
	    schedule_delayed_work(&dwork, 30 * hz));
	flush_delayed_work(&dwork);
	LKPI_CHECK(atomic_read(&hits) == h + 2);
	/* An item at rest has nothing to flush or cancel. */
	LKPI_CHECK(!flush_work(&work) && !cancel_work(&work) &&
	    !cancel_work_sync(&work));
out:
	return (error);
}

/*
 * af309d3f6cc: cancel a work item while its first queue_work() is in
 * progress on another CPU.  A fresh item has no workqueue pointer until
 * queue_work() stores one, and a cancel that sees the item queued before
 * that used to follow the NULL pointer.
 *
 * The helper queues the item once and then sets p_done; the main thread
 * cancels the item over and over until it sees p_done, so some cancel
 * overlaps the queueing.  This is a race, made likely by repetition; the
 * failure on the old code is a NULL dereference.  The loop is ended by the
 * helper's handshake, not by time.
 */
static struct work_struct fresh, p_work;
static atomic_t p_done;

static void
p_fn(struct work_struct *w __unused)
{
	(void)queue_work(test_wq, &fresh);
	atomic_set(&p_done, 1);
}

static int
test_work_first_publication(void)
{
	int error = 0, h, i;

	if (mp_ncpus < 2) {
		printf("LKPI NOTE: one CPU, first-publication race not run\n");
		return (0);
	}
	INIT_WORK(&p_work, p_fn);
	for (i = 0; i < 5000; i++) {
		INIT_WORK(&fresh, count_work);
		atomic_set(&p_done, 0);
		LKPI_CHECK(queue_work(p_wq, &p_work));
		while (atomic_read(&p_done) == 0) {
			if ((i & 1) == 0)
				(void)cancel_work(&fresh);
			else
				(void)cancel_work_sync(&fresh);
		}
		(void)cancel_work_sync(&fresh);
		LKPI_CHECK(!work_pending(&fresh));
		/* Nothing may run after the synchronous cancel returned. */
		h = atomic_read(&hits);
		flush_workqueue(test_wq);
		LKPI_CHECK(atomic_read(&hits) == h);
	}
out:
	flush_work(&p_work);
	cancel_work_sync(&fresh);
	return (error);
}

/*
 * 204159b8ff6: a disable must be serialised with a submission that is
 * already under way, so that no callback starts after
 * disable_delayed_work_sync() has returned.
 *
 * A delayed work's submission is serialised by its timer mutex, which the
 * test can hold.  With the mutex held, a submitter (s_fn) and then a
 * disabler (d_fn) are started on their own threads, each confirmed by a
 * handshake, and both run into the mutex.  On the old code the submitter
 * had by then read "not disabled" and the disabler had raised the count,
 * both outside the mutex, so when the disabler got the mutex first it
 * returned and the submitter then queued the callback.  The disabler
 * samples the callback count when its disable returns; the test drains the
 * workqueue and requires that count unchanged.
 *
 * The one thing no handshake can show is that a helper has executed the
 * few instructions between its "started" signal and the mutex.  A round
 * trip through another thread (n_fn) is put after each start for that.  If
 * a helper were slower than the round trip, the old code would escape
 * detection in that iteration; the fixed code passes regardless.
 */
static struct work_struct s_work, d_work, n_work;
static struct completion s_done, d_done;
static atomic_t s_started, d_started, n_done, d_hits;

static void
s_fn(struct work_struct *w __unused)
{
	atomic_set(&s_started, 1);
	(void)queue_delayed_work(test_wq, &dwork, 0);
	complete(&s_done);
}

static void
d_fn(struct work_struct *w __unused)
{
	atomic_set(&d_started, 1);
	(void)disable_delayed_work_sync(&dwork);
	atomic_set(&d_hits, atomic_read(&hits));
	complete(&d_done);
}

static void
n_fn(struct work_struct *w __unused)
{
	atomic_set(&n_done, 1);
}

static void
spin_until(atomic_t *flag)
{
	while (atomic_read(flag) == 0)
		cpu_spinwait();
}

static void
round_trip(void)
{
	atomic_set(&n_done, 0);
	(void)queue_work(p_wq, &n_work);
	spin_until(&n_done);
}

static int
test_work_disable_ordered(void)
{
	int error = 0, i;

	if (mp_ncpus < 2) {
		printf("LKPI NOTE: one CPU, ordered disable case not run\n");
		return (0);
	}
	INIT_WORK(&s_work, s_fn);
	INIT_WORK(&d_work, d_fn);
	INIT_WORK(&n_work, n_fn);
	init_completion(&s_done);
	init_completion(&d_done);
	for (i = 0; i < 200; i++) {
		atomic_set(&s_started, 0);
		atomic_set(&d_started, 0);
		mtx_lock(&dwork.timer.mtx);
		(void)queue_work(s_wq, &s_work);
		spin_until(&s_started);
		round_trip();
		(void)queue_work(d_wq, &d_work);
		spin_until(&d_started);
		round_trip();
		mtx_unlock(&dwork.timer.mtx);
		wait_for_completion(&s_done);
		wait_for_completion(&d_done);
		flush_workqueue(test_wq);
		LKPI_CHECK(atomic_read(&hits) == atomic_read(&d_hits));
		LKPI_CHECK(!queue_delayed_work(test_wq, &dwork, 0));
		LKPI_CHECK(enable_delayed_work(&dwork));
	}
out:
	flush_work(&s_work);
	flush_work(&d_work);
	flush_work(&n_work);
	return (error);
}

/*
 * The same property for both kinds of work under a producer that never
 * stops submitting.  After the synchronous disables return, the workqueue
 * is drained, so a callback that was published late has run by the time
 * the count is compared; nothing depends on the scheduler.
 */
static struct work_struct producer;
static struct completion prod_started;
static atomic_t prod_stop;

static void
produce(struct work_struct *w __unused)
{
	complete(&prod_started);
	while (atomic_read(&prod_stop) == 0) {
		(void)queue_work(test_wq, &work);
		(void)queue_delayed_work(test_wq, &dwork, 0);
	}
}

static int
test_work_disable_stress(void)
{
	int count, error = 0, i;

	INIT_WORK(&producer, produce);
	init_completion(&prod_started);
	atomic_set(&prod_stop, 0);
	if (!queue_work(p_wq, &producer))
		return (EINVAL);
	wait_for_completion(&prod_started);
	for (i = 0; i < 1000; i++) {
		(void)disable_work_sync(&work);
		(void)disable_delayed_work_sync(&dwork);
		count = atomic_read(&hits);
		flush_workqueue(test_wq);
		LKPI_CHECK(atomic_read(&hits) == count);
		LKPI_CHECK(!queue_work(test_wq, &work));
		LKPI_CHECK(!queue_delayed_work(test_wq, &dwork, 0));
		LKPI_CHECK(enable_work(&work));
		LKPI_CHECK(enable_delayed_work(&dwork));
	}
out:
	atomic_set(&prod_stop, 1);
	flush_work(&producer);
	return (error);
}

/*
 * A zero-delay queue_delayed_work() on a delayed work whose callback is
 * running makes the executor call it again; that second call may free the
 * delayed work.  The first call holds still (handshake) while the main
 * thread queues, so the re-queue takes that path for certain.  The second
 * call destroys the timer mutex and frees the work.
 *
 * This is not a pin for the round-1 change to that path (the submitter let
 * go of the timer mutex only after the executor could run the second
 * call): the first callback is released only after the submitter has
 * returned, so the code before that change passes too, and no module can
 * hold the submitter inside the window.  What the case does check is that
 * the re-queue is accepted, that the callback runs exactly twice, and,
 * on an INVARIANTS kernel, that the mutex is not owned when the second call
 * destroys it.
 */
static struct completion rq_in_cb, rq_go, rq_freed;
static atomic_t rq_runs;

static void
rq_fn(struct work_struct *w)
{
	struct delayed_work *dw = to_delayed_work(w);

	if (atomic_inc_return(&rq_runs) == 1) {
		complete(&rq_in_cb);
		wait_for_completion(&rq_go);
		return;
	}
	mtx_destroy(&dw->timer.mtx);
	kfree(dw);
	complete(&rq_freed);
}

static int
test_work_requeue_running(void)
{
	struct delayed_work *dw;
	int error = 0;
	bool again;

	init_completion(&rq_in_cb);
	init_completion(&rq_go);
	init_completion(&rq_freed);
	atomic_set(&rq_runs, 0);
	dw = kzalloc(sizeof(*dw), GFP_KERNEL);
	INIT_DELAYED_WORK(dw, rq_fn);
	if (!queue_delayed_work(test_wq, dw, 0)) {
		mtx_destroy(&dw->timer.mtx);
		kfree(dw);
		return (EINVAL);
	}
	wait_for_completion(&rq_in_cb);
	again = queue_delayed_work(test_wq, dw, 0);
	/* dw belongs to the callback from here on. */
	complete(&rq_go);
	if (again)
		wait_for_completion(&rq_freed);
	flush_workqueue(test_wq);
	if (!again) {
		mtx_destroy(&dw->timer.mtx);
		kfree(dw);
	}
	LKPI_CHECK(again && atomic_read(&rq_runs) == 2);
out:
	return (error);
}

static int
test_work(void)
{
	int error, before;

	INIT_WORK(&work, count_work);
	INIT_DELAYED_WORK(&dwork, count_work);
	error = 0;
	before = skipped;
	RUN("work_basic", test_work_basic);
	RUN("work_first_publication", test_work_first_publication);
	RUN("work_disable_ordered", test_work_disable_ordered);
	RUN("work_disable_stress", test_work_disable_stress);
	RUN("work_requeue_running", test_work_requeue_running);
	cancel_work_sync(&work);
	cancel_delayed_work_sync(&dwork);
	flush_workqueue(test_wq);
	mtx_destroy(&dwork.timer.mtx);
	/* PASS only for the whole area; five sub-cases. */
	if (error == 0 && skipped == before)
		printf("LKPI WORK TEST PASS\n");
	else if (error == 0)
		printf("LKPI WORK TEST %s (%d of 5 sub-cases skipped)\n",
		    skipped - before == 5 ? "NOT RUN" : "PARTIAL",
		    skipped - before);
	return (error);
}

static int
test_event(module_t mod __unused, int event, void *arg __unused)
{
	int error;

	if (event != MOD_LOAD)
		return (0);
	linux_set_current(curthread);

	test_wq = create_singlethread_workqueue("lkpi_xe_t");
	p_wq = create_singlethread_workqueue("lkpi_xe_p");
	s_wq = create_singlethread_workqueue("lkpi_xe_s");
	d_wq = create_singlethread_workqueue("lkpi_xe_d");

	error = 0;
	skipped = 0;
	RUN("rbtree", test_rbtree);
	RUN("percpu", test_percpu);
	RUN("mempool", test_mempool);
	RUN("work", test_work);
	RUN("kept", test_kept);
	RUN("headers", lkpi_xe_test_headers);
#ifndef LKPI_XE_TEST_RED
	RUN("sysfs", lkpi_xe_test_sysfs);
	RUN("debug", lkpi_xe_test_debug);
#endif
	RUN("pci", lkpi_xe_test_pci);

	destroy_workqueue(d_wq);
	destroy_workqueue(s_wq);
	destroy_workqueue(p_wq);
	destroy_workqueue(test_wq);
	if (error == 0 && skipped != 0)
		printf("LKPI XE TEST PARTIAL (%d skipped)\n", skipped);
	else if (error == 0)
		printf("LKPI XE TEST PASS\n");
	return (error);
}

static moduledata_t testmod = { "lkpi_xe_test", test_event, NULL };
DECLARE_MODULE(lkpi_xe_test, testmod, SI_SUB_DRIVERS, SI_ORDER_ANY);
MODULE_DEPEND(lkpi_xe_test, linuxkpi, 1, 1, 1);
MODULE_DEPEND(lkpi_xe_test, lindebugfs, 1, 1, 1);
