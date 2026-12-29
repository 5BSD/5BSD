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
 * The recomputation after an insertion or a removal always runs up to the
 * root, one indirect call per level, where Linux often stops earlier.
 */

#ifndef	_LINUXKPI_LINUX_RBTREE_AUGMENTED_H_
#define	_LINUXKPI_LINUX_RBTREE_AUGMENTED_H_

#include <linux/rbtree.h>

/*
 * propagate(node, limit): recompute the augmented value of node and then of
 *     each ancestor in turn, ending before limit (NULL: through the root).
 *     It may end early at a node whose value did not change.
 * copy(from, to): give "to" the augmented value of "from".
 * rotate(down, up): "up" takes the place of "down" as the root of a subtree
 *     and "down" becomes a child of "up": "up" inherits the value of "down"
 *     and "down" is recomputed.
 *
 * Only propagate is called by this implementation, and it must do what is
 * said above and nothing else: a hand-written set of callbacks whose copy
 * or rotate has effects of its own does not get them.
 */
struct rb_augment_callbacks {
	void	(*propagate)(struct rb_node *node, struct rb_node *limit);
	void	(*copy)(struct rb_node *from, struct rb_node *to);
	void	(*rotate)(struct rb_node *down, struct rb_node *up);
};

/*
 * Generate the three callbacks and the callbacks object _cbs, with storage
 * class _storage, for nodes of type _type that are linked through their
 * member _link and keep the augmented value in their member _value.
 *
 * _recompute(_type *node, bool may_stop) recomputes the node's augmented
 * value from the node itself and its children.  When may_stop is true and
 * the value turns out unchanged it returns true; otherwise it stores the
 * value and returns false.
 */
#define	RB_DECLARE_CALLBACKS(_storage, _cbs, _type, _link, _value,	\
	    _recompute)							\
static inline void							\
_cbs##_propagate(struct rb_node *lkpi_node, struct rb_node *lkpi_limit)	\
{									\
	for (; lkpi_node != lkpi_limit; lkpi_node = rb_parent(lkpi_node)) { \
		if (_recompute(rb_entry(lkpi_node, _type, _link), true))	\
			return;						\
	}								\
}									\
									\
static inline void							\
_cbs##_copy(struct rb_node *lkpi_from, struct rb_node *lkpi_to)		\
{									\
	rb_entry(lkpi_to, _type, _link)->_value =			\
	    rb_entry(lkpi_from, _type, _link)->_value;			\
}									\
									\
static inline void							\
_cbs##_rotate(struct rb_node *lkpi_down, struct rb_node *lkpi_up)	\
{									\
	_cbs##_copy(lkpi_down, lkpi_up);				\
	(void)_recompute(rb_entry(lkpi_down, _type, _link), false);	\
}									\
									\
_storage const struct rb_augment_callbacks _cbs = {			\
	.propagate = _cbs##_propagate,					\
	.copy = _cbs##_copy,						\
	.rotate = _cbs##_rotate,					\
}

/*
 * As above for the common case where the augmented value is the maximum,
 * over the node's subtree, of a scalar of type _scalar that _own(node)
 * yields for one node.
 */
#define	RB_DECLARE_CALLBACKS_MAX(_storage, _cbs, _type, _link, _scalar,	\
	    _value, _own)						\
static inline bool							\
_cbs##_compute_max(_type *lkpi_self, bool lkpi_may_stop)		\
{									\
	struct rb_node *lkpi_kid[2] = {					\
		lkpi_self->_link.rb_left, lkpi_self->_link.rb_right	\
	};								\
	_scalar lkpi_best = _own(lkpi_self);				\
	int lkpi_i;							\
									\
	for (lkpi_i = 0; lkpi_i < 2; lkpi_i++) {			\
		if (lkpi_kid[lkpi_i] != NULL && lkpi_best <		\
		    rb_entry(lkpi_kid[lkpi_i], _type, _link)->_value)	\
			lkpi_best = rb_entry(lkpi_kid[lkpi_i], _type,	\
			    _link)->_value;				\
	}								\
	if (lkpi_may_stop && lkpi_self->_value == lkpi_best)		\
		return (true);						\
	lkpi_self->_value = lkpi_best;					\
	return (false);							\
}									\
									\
RB_DECLARE_CALLBACKS(_storage, _cbs, _type, _link, _value,		\
    _cbs##_compute_max)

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
