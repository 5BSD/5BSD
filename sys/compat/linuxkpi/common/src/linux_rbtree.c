/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Lutz Bichler (Lutz.Bichler@gmail.com)
 * Copyright (c) 2026 Kory Heard
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice unmodified, this list of conditions, and the following
 *    disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

/*
 * Augmented red-black trees for LinuxKPI, on <sys/tree.h>.
 *
 * LinuxKPI's struct rb_node is a <sys/tree.h> entry.  The plain tree
 * (linux_root, generated in linux_compat.c) has no augmentation.  This file
 * generates the insert and remove balancing code a second time, over the same
 * node layout, with the tree.h augmentation hook switched on.  tree.h applies
 * the hook to every node whose subtree changed, children before parents,
 * through all rotations and through the successor swap of a two-child removal.
 *
 * The hook has to reach the caller's callbacks, and tree.h passes it only the
 * node.  The generated functions all take the tree head as a parameter named
 * "head", so the head type used here carries the callbacks next to a pointer
 * to the caller's root, and the hook names "head".  If tree.h ever renames
 * that parameter this file stops compiling; it cannot silently lose the hook.
 * For the same reason RB_AUGMENT_CHECK is defined before any header is
 * included: a tree.h that had already been included would have defined it
 * as "no augmentation", and the definition below would then be a
 * redefinition error.
 */
#define	RB_AUGMENT_CHECK(x)	(lkpi_rb_augment(head, (x)), 1)

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/tree.h>

#include <linux/rbtree_augmented.h>

struct lkpi_rb_aug_root {
	struct rb_root				*root;
	const struct rb_augment_callbacks	*callbacks;
};

/* <linux/rbtree.h> replaced tree.h's RB_ROOT() with Linux's initialiser. */
#undef RB_ROOT
#define	RB_ROOT(head)	((head)->root->rb_node)

/*
 * Recompute one node from its children.  propagate() stops before its second
 * argument, so naming the parent limits it to this node.  It does not report
 * whether the value changed, so the walk towards the root never stops early
 * (RB_AUGMENT_CHECK above always answers "changed").
 */
static inline void
lkpi_rb_augment(struct lkpi_rb_aug_root *head, struct rb_node *node)
{
	head->callbacks->propagate(node, rb_parent(node));
}

RB_GENERATE_INSERT_COLOR(lkpi_rb_aug_root, rb_node, __entry, static)
RB_GENERATE_REMOVE_COLOR(lkpi_rb_aug_root, rb_node, __entry, static)
RB_GENERATE_REMOVE(lkpi_rb_aug_root, rb_node, __entry, static)

void
lkpi_rb_insert_augmented(struct rb_node *node, struct rb_root *root,
    const struct rb_augment_callbacks *callbacks)
{
	struct lkpi_rb_aug_root aug = { root, callbacks };
	struct lkpi_rb_aug_root *head = &aug;
	struct rb_node *parent;

	MPASS(callbacks != NULL && callbacks->propagate != NULL);

	/*
	 * This is the tail of tree.h's RB_INSERT_FINISH; the first half was
	 * done by the caller in rb_link_node().
	 *
	 * Rebalancing recomputes the nodes it rotates down, with one
	 * exception: when the new node is rotated above its parent and the
	 * parent ends as a leaf again, tree.h leaves the parent alone,
	 * because for tree.h's own callers its value cannot have changed.
	 * A Linux caller may already have widened the values along the path
	 * it descended, the parent's included, so recompute the parent here.
	 * Where no such rotation happened the parent is an ancestor of the
	 * node and the walk below computes it again, after the node.
	 */
	/*
	 * The new node is a leaf: give it its own value first.  A caller
	 * need not have initialised the augmented member, and the rotations
	 * and the parent's recomputation below read it.
	 */
	lkpi_rb_augment(head, node);
	parent = rb_parent(node);
	if (parent != NULL) {
		(void)lkpi_rb_aug_root_RB_INSERT_COLOR(head, parent, node);
		lkpi_rb_augment(head, parent);
	}
	for (; node != NULL; node = rb_parent(node))
		lkpi_rb_augment(head, node);
}

void
lkpi_rb_erase_augmented(struct rb_node *node, struct rb_root *root,
    const struct rb_augment_callbacks *callbacks)
{
	struct lkpi_rb_aug_root aug = { root, callbacks };

	MPASS(callbacks != NULL && callbacks->propagate != NULL);

	(void)lkpi_rb_aug_root_RB_REMOVE(&aug, node);
}
