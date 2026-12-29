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
 * Augmented red-black trees for LinuxKPI.
 *
 * A caller keeps one extra value per node that summarises the node's whole
 * subtree (for example the largest interval end below it).  The entry points
 * here keep that value correct on every node after an insertion or a removal,
 * including on the nodes that rebalancing moves.
 *
 * The implementation is FreeBSD's <sys/tree.h> rank-balanced tree with its
 * augmentation hook (see linux_rbtree.c).  The hook recomputes one node from
 * its children and is applied bottom-up to every node whose subtree changed.
 * Only the "propagate" callback is used for that; "copy" and "rotate" are
 * generated because consumers may name them, but nothing here calls them.
 */

#ifndef	_LINUXKPI_LINUX_RBTREE_AUGMENTED_H_
#define	_LINUXKPI_LINUX_RBTREE_AUGMENTED_H_

#include <linux/rbtree.h>

/*
 * propagate(node, stop): recompute the augmented value of node and then of
 *     each ancestor in turn, ending before stop (NULL: through the root).
 *     It may end early at a node whose value did not change.
 * copy(old, new): give new the augmented value of old.
 * rotate(old, new): new takes the place of old as the root of a subtree and
 *     old becomes a child of new: new inherits old's value and old is
 *     recomputed.
 */
struct rb_augment_callbacks {
	void	(*propagate)(struct rb_node *node, struct rb_node *stop);
	void	(*copy)(struct rb_node *old, struct rb_node *new);
	void	(*rotate)(struct rb_node *old, struct rb_node *new);
};

/*
 * Generate the three callbacks and the callbacks object rbname for nodes of
 * type rbstruct, linked through member rbfield, with the augmented value in
 * member rbaugmented.
 *
 * rbcompute(rbstruct *node, bool exit) recomputes the node's augmented value
 * from the node itself and its children.  When exit is true and the value
 * turns out unchanged it returns true; otherwise it stores the value and
 * returns false.
 */
#define	RB_DECLARE_CALLBACKS(rbstatic, rbname, rbstruct, rbfield,	\
	    rbaugmented, rbcompute)					\
static inline void							\
rbname##_propagate(struct rb_node *rb, struct rb_node *stop)		\
{									\
	for (; rb != stop; rb = rb_parent(rb)) {			\
		if (rbcompute(rb_entry(rb, rbstruct, rbfield), true))	\
			return;						\
	}								\
}									\
									\
static inline void							\
rbname##_copy(struct rb_node *rb_old, struct rb_node *rb_new)		\
{									\
	rb_entry(rb_new, rbstruct, rbfield)->rbaugmented =		\
	    rb_entry(rb_old, rbstruct, rbfield)->rbaugmented;		\
}									\
									\
static inline void							\
rbname##_rotate(struct rb_node *rb_old, struct rb_node *rb_new)		\
{									\
	rbname##_copy(rb_old, rb_new);					\
	(void)rbcompute(rb_entry(rb_old, rbstruct, rbfield), false);	\
}									\
									\
rbstatic const struct rb_augment_callbacks rbname = {			\
	.propagate = rbname##_propagate,				\
	.copy = rbname##_copy,						\
	.rotate = rbname##_rotate,					\
}

/*
 * As above for the common case where the augmented value is the maximum, over
 * the node's subtree, of a scalar of type rbtype that rbcompute(node) yields
 * for one node.
 */
#define	RB_DECLARE_CALLBACKS_MAX(rbstatic, rbname, rbstruct, rbfield,	\
	    rbtype, rbaugmented, rbcompute)				\
static inline bool							\
rbname##_compute_max(rbstruct *rb_self, bool exit)			\
{									\
	struct rb_node *rb_kid[2] = {					\
		rb_self->rbfield.rb_left, rb_self->rbfield.rb_right	\
	};								\
	rbtype rb_best = rbcompute(rb_self);				\
	int rb_i;							\
									\
	for (rb_i = 0; rb_i < 2; rb_i++) {				\
		if (rb_kid[rb_i] != NULL && rb_best <			\
		    rb_entry(rb_kid[rb_i], rbstruct, rbfield)->rbaugmented) \
			rb_best = rb_entry(rb_kid[rb_i], rbstruct,	\
			    rbfield)->rbaugmented;			\
	}								\
	if (exit && rb_self->rbaugmented == rb_best)			\
		return (true);						\
	rb_self->rbaugmented = rb_best;					\
	return (false);							\
}									\
									\
RB_DECLARE_CALLBACKS(rbstatic, rbname, rbstruct, rbfield, rbaugmented,	\
    rbname##_compute_max)

void	lkpi_rb_insert_augmented(struct rb_node *node, struct rb_root *root,
	    const struct rb_augment_callbacks *callbacks);
void	lkpi_rb_erase_augmented(struct rb_node *node, struct rb_root *root,
	    const struct rb_augment_callbacks *callbacks);

/*
 * The node must already be linked with rb_link_node().  The caller may or may
 * not have adjusted the augmented values on the way down; every node whose
 * subtree changed is recomputed either way.
 */
#define	rb_insert_augmented(node, root, callbacks)			\
	lkpi_rb_insert_augmented((node), (root), (callbacks))
#define	rb_erase_augmented(node, root, callbacks)			\
	lkpi_rb_erase_augmented((node), (root), (callbacks))

static inline void
rb_insert_augmented_cached(struct rb_node *node, struct rb_root_cached *root,
    bool leftmost, const struct rb_augment_callbacks *callbacks)
{
	if (leftmost)
		root->rb_leftmost = node;
	lkpi_rb_insert_augmented(node, &root->rb_root, callbacks);
}

static inline void
rb_erase_augmented_cached(struct rb_node *node, struct rb_root_cached *root,
    const struct rb_augment_callbacks *callbacks)
{
	if (root->rb_leftmost == node)
		root->rb_leftmost = rb_next(node);
	lkpi_rb_erase_augmented(node, &root->rb_root, callbacks);
}

/*
 * Link the node at the place less() selects and insert it.  Returns the node
 * when it became the leftmost one, else NULL.
 */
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
			link = &RB_LEFT(parent, __entry);
		} else {
			link = &RB_RIGHT(parent, __entry);
			leftmost = false;
		}
	}
	rb_link_node(node, parent, link);
	rb_insert_augmented_cached(node, tree, leftmost, callbacks);
	return (leftmost ? node : NULL);
}

#endif	/* _LINUXKPI_LINUX_RBTREE_AUGMENTED_H_ */
