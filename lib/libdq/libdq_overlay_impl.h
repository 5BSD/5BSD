/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * libdq's overlay (internal): the state shared by libdq_overlay.c (the
 * view and its answers), libdq_overlay_index.c (the index log) and
 * libdq_overlay_copy.c (copy-up and the copy pool).  Not part of the
 * library's interface: the symbols are hidden.  See libdq(3), "Overlays",
 * and confine-and-learning-mode.md 5.3.
 */

#ifndef _LIBDQ_OVERLAY_IMPL_H_
#define	_LIBDQ_OVERLAY_IMPL_H_

#include <sys/types.h>
#include <sys/queue.h>
#include <sys/stat.h>

#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>

#include "libdq.h"

/* The staging names the view never shows (5.3.3, L5). */
#define	OVL_TMPDIR		".confine-tmp"

/*
 * The flags that refuse an entry's creation or removal in a directory:
 * the overlay clears them around its own entries there (a copy-up's
 * rename, a filler) and records them in the intent (i_pflags).
 */
#define	OVL_NOENTRY_FLAGS	(SF_IMMUTABLE | UF_IMMUTABLE | SF_APPEND | \
	UF_APPEND)

/*
 * The identity of a lower node as the index records it (5.3.3 step 3):
 * accept's conflict check compares the live node with it.
 */
struct ovl_base {
	uint64_t	b_dev;
	uint64_t	b_ino;
	uint64_t	b_gen;
	uint64_t	b_size;
	int64_t		b_mtime_sec;
	int64_t		b_ctime_sec;
	int32_t		b_mtime_nsec;
	int32_t		b_ctime_nsec;
	uint32_t	b_mode;
	uint32_t	b_uid;
	uint32_t	b_gid;
	uint32_t	b_flags;
	uint32_t	b_hashed;		/* b_sha256 is set */
	int32_t		b_atime_nsec;
	int64_t		b_atime_sec;		/* a copy-up's times are set
						   again after a crash */
	uint8_t		b_sha256[32];
};

/* What the index says of one view path (the in-memory map). */
#define	OVL_E_WHITEOUT		0x0001	/* the lower name is not the view's */
#define	OVL_E_COPYUP		0x0002	/* upper derives from lower (e_cbase) */
#define	OVL_E_REDIRECT		0x0004	/* a directory's lower part: e_origin */
#define	OVL_E_PENDING		0x0008	/* a mutation's placeholder is in upper:
					   the view shows the lower name */
#define	OVL_E_BYREDIRECT	0x0010	/* the whiteout of a redirected source:
					   not a deletion of its own */
#define	OVL_E_TRANSIENT		0x0020	/* a hidden name a mutation made in upper
					   for the kernel's verdict */

struct ovl_entry {
	struct ovl_entry *e_next;	/* hash chain */
	char		*e_path;	/* view path, absolute, normalized */
	uint32_t	 e_hash;
	uint32_t	 e_flags;	/* OVL_E_* */
	uint32_t	 e_pending;	/* OVL_E_PENDING: holders */
	struct ovl_base	 e_wbase;	/* WHITEOUT */
	struct ovl_base	 e_cbase;	/* COPYUP */
	struct ovl_base	 e_obase;	/* REDIRECT: the origin's */
	char		*e_origin;	/* REDIRECT: lower path, absolute */
};

struct ovl_map {
	struct ovl_entry **m_tab;
	size_t		 m_size;	/* a power of two */
	size_t		 m_count;
};

/* A notice for the review (an index record, reported by changes). */
struct ovl_notice {
	STAILQ_ENTRY(ovl_notice) n_link;
	uint32_t	 n_code;	/* DQ_OVERLAY_N_*; o_gone: 0 */
	char		*n_path;
	struct ovl_base	 n_base;	/* o_gone: the origin's identity */
};

/* An index record queued for the appender (5.3.6, R6-2). */
struct ovl_rec {
	STAILQ_ENTRY(ovl_rec) r_link;
	uint32_t	 r_type;
	uint32_t	 r_len;		/* payload bytes */
	uint64_t	 r_seq;		/* assigned at enqueue */
	unsigned char	*r_payload;
	int		 r_error;	/* the batch's write or fsync errno */
	atomic_bool	 r_done;	/* durable (or failed: r_error) */
};

/*
 * An intent as the index replays it (5.3.6).  Every node an intent's step
 * makes visible in upper is made first under a random name in
 * OVL_TMPDIR, and the intent records that name and the node's identity
 * before the node is renamed into place: reconciliation then tells "never
 * placed" (still in the temporaries) from "placed" and "consumed" (gone
 * from both), and removes only nodes of the recorded identity.
 */
struct ovl_intent {
	LIST_ENTRY(ovl_intent) i_link;
	uint64_t	 i_seq;
	uint32_t	 i_type;	/* OVL_R_COPYUP_INTENT or OVL_R_MUT_INTENT */
	uint32_t	 i_op;		/* DQ_ROP_*, or OVL_OP_REDIRECT */
	uint32_t	 i_flags;	/* OVL_I_* */
	uint32_t	 i_kind;	/* copy-up: S_IFMT of the node */
	char		*i_path;	/* view path */
	char		*i_path2;	/* rename and link: the second name */
	char		*i_origin;	/* redirect: the lower origin */
	char		*i_ph[2];	/* placeholders made (view paths) */
	char		*i_phtmp[2];	/* their names in OVL_TMPDIR */
	uint32_t	 i_phkind[2];	/* their S_IFMT */
	char		*i_fill;	/* a filler's view path (5.3.4), or NULL */
	struct ovl_base	 i_base;	/* the source's lower identity; a
					   copy-up's, with the copy's hash */
	struct ovl_base	 i_base2;	/* the target's lower identity */
	uint64_t	 i_udev;	/* the source's upper node (rename, */
	uint64_t	 i_uino;	/* link): what the target must be;
					   a copy-up: the copy's identity */
	uint64_t	 i_phdev[2];	/* the placeholders' identities */
	uint64_t	 i_phino[2];
	char		*i_ctmp;	/* a copy-up: the copy's name in
					   OVL_TMPDIR */
	uint32_t	 i_pflags;	/* the flags of a copy-up's upper
					   parent, or of a filler's directory,
					   cleared around the overlay's own
					   entry there (M4); 0 if none */
	bool		 i_filled;	/* RENAME_FILL: an OVL_R_FILL record
					   names the fill copy */
	uint64_t	 i_fdev;	/* its identity (i_ctmp: its name in */
	uint64_t	 i_fino;	/* OVL_TMPDIR) */
};
#define	OVL_I_LOWER		0x0001	/* the source had a lower node */
#define	OVL_I_LOWER2		0x0002	/* the target had a lower node */
#define	OVL_I_MADECOPY		0x0004	/* redirect: step 1 made the copy */
#define	OVL_I_DIR		0x0008	/* the source is a directory */
#define	OVL_I_TRIAL		0x0010	/* RENAME_FILL: the kernel's verdict
					   only, never filled (O-2: a rename
					   across host mounts it allows is
					   EXDEV) */

/* Index record types (5.3.6); the values are the on-disk format. */
#define	OVL_R_HEADER		1
#define	OVL_R_COPYUP_INTENT	2
#define	OVL_R_COPYUP_COMMIT	3
#define	OVL_R_COPYUP_ABORT	4
#define	OVL_R_MUT_INTENT	5
#define	OVL_R_MUT_COMMIT	6
#define	OVL_R_MUT_ABORT		7
#define	OVL_R_DIR_REDIRECT	8
#define	OVL_R_NOTICE		9
#define	OVL_R_SEAL		10	/* reserved for CF3 */
#define	OVL_R_FILL		11	/* a RENAME_FILL's copy, complete in
					   the temporaries (5.3.4, M2) */

#define	OVL_OP_REDIRECT		0x100	/* a MUT_INTENT's directory redirect */
#define	OVL_OP_RENAME_FILL	0x101	/* a MUT_INTENT's rename of a lower
					   non-directory: a placeholder is
					   renamed for the kernel's verdict,
					   then filled with the lower content */

/* A served directory (every object the overlay mints is one). */
struct ovl_obj {
	LIST_ENTRY(ovl_obj) ob_link;
	atomic_uint	 ob_refs;	/* the list's, and each user's */
	uint64_t	 ob_id;
	char		*ob_path;	/* view path, under o_objlock */
	struct dq_ident_file ob_ident;	/* the presented identity */
	pthread_mutex_t	 ob_mtx;	/* the snapshot and the surrogate */
	struct ovl_snap	*ob_snap;	/* READDIR snapshot, NULL until read */
	int		 ob_lockfd;	/* meta/locks surrogate, -1 until a lock */
};

/* One merged directory entry of a READDIR snapshot (5.3.2). */
struct ovl_dent {
	uint64_t	 d_fileno;
	uint8_t		 d_type;
	char		*d_name;
};
struct ovl_snap {
	struct ovl_dent	*s_ents;
	size_t		 s_n;
};

/* A copy job of the pool (5.3.8, R5-M3, R6-2). */
struct ovl_waiter {
	STAILQ_ENTRY(ovl_waiter) w_link;
	void		*w_ev;		/* a copy of the event: re-resolved */
	size_t		 w_evlen;
};
/*
 * A rename's fill (5.3.4, M2): the placeholder renamed to the target
 * holds no content yet; a copy thread fills it from the lower source and
 * answers the rename.  Meanwhile both names are pending (the view shows
 * them as before the rename) and the job, in o_jobs under both names,
 * holds every event on them (ovl_rfill_attach).
 */
struct ovl_fill {
	struct ovl_intent f_in;		/* the RENAME_FILL intent, recorded;
					   owns i_path, i_path2 */
	char		 f_lrel[PATH_MAX];	/* the source's lower path */
	struct stat	 f_lst;		/* its lstat at the verdict */
	void		*f_ev;		/* the rename's event: answered by the
					   fill, never resolved again */
};
struct ovl_job {
	TAILQ_ENTRY(ovl_job) j_link;	/* the FIFO */
	LIST_ENTRY(ovl_job) j_hlink;	/* running or queued, by path */
	char		*j_path;	/* the view path copied up (a fill:
					   the rename's target) */
	char		*j_path2;	/* a fill: the rename's source */
	struct ovl_fill	*j_fill;	/* a fill, or NULL: a copy-up */
	STAILQ_HEAD(, ovl_waiter) j_waiters;	/* under o_copylock */
};

struct dq_overlay {
	int		 o_q;
	int		 o_lowerfd;
	int		 o_upperfd;
	int		 o_metafd;
	int		 o_devfd;	/* R/dev, or -1 */
	int		 o_indexfd;
	uint32_t	 o_flags;	/* DQ_OVERLAY_F_* */
	char		*o_lower_real;
	char		*o_upper_real;
	char		*o_dev_real;
	dev_t		 o_rootdev;	/* the lower root's st_dev */
	atomic_bool	 o_reconciled;	/* TO12 */
	atomic_bool	 o_ended;	/* a policy END */

	dq_overlay_policy_fn *o_policy;
	void		*o_policy_arg;
	int		(*o_actor)(void *, const struct dq_overlay_mut *);
	void		*o_actor_arg;
	int		(*o_ensure)(void *, dev_t);
	void		*o_ensure_arg;
	void		(*o_crash)(void *, int);
	void		*o_crash_arg;
	char		**o_interps;	/* Linux brands' PT_INTERP paths */

	/* The index map (whiteouts, copy-ups, redirects, pending names). */
	pthread_rwlock_t o_idxlock;
	struct ovl_map	 o_map;
	LIST_HEAD(, ovl_intent) o_intents;	/* replayed, not yet decided */
	STAILQ_HEAD(, ovl_notice) o_notices;
	STAILQ_HEAD(, ovl_notice) o_gone;	/* origins of redirected
						   directories removed since */

	/* The appender (5.3.6, R6-2). */
	pthread_mutex_t	 o_appmtx;
	pthread_cond_t	 o_appcv;	/* records queued, or stop */
	pthread_cond_t	 o_donecv;	/* a batch durable */
	STAILQ_HEAD(, ovl_rec) o_appq;
	uint64_t	 o_nextseq;
	bool		 o_appstop;
	bool		 o_apprun;
	pthread_t	 o_appthr;

	/* Namespace mutations (5.3.4, 5.3.8). */
	pthread_rwlock_t o_renamelock;	/* directory renames exclusive */
	pthread_mutex_t	 o_dirmtx;	/* the per-directory lock table */
	struct ovl_dirlock *o_dirlocks;

	/* Served directories, and their locks' owners (dq_serve_file). */
	struct dq_serve_state *o_lockstate;
	pthread_mutex_t	 o_objlock;
	LIST_HEAD(, ovl_obj) o_objs;

	/* Mirrors made (ensure), by device. */
	pthread_mutex_t	 o_mirmtx;
	dev_t		*o_mirrored;
	size_t		 o_nmirrored, o_capmirrored;

	/* The copy pool (5.3.8). */
	pthread_mutex_t	 o_copylock;
	pthread_cond_t	 o_copycv;
	TAILQ_HEAD(, ovl_job) o_jobq;
	LIST_HEAD(, ovl_job) o_jobs;
	pthread_t	*o_copythr;
	int		 o_ncopythr;
	bool		 o_copystop;
	atomic_uint	 o_nfills;	/* fill jobs in o_jobs: events look
					   for theirs only when non-zero */

	/*
	 * The requester's groups for the walk's search checks (H5): RESOLVE
	 * carries none before ux-6, so a uid's login groups, the last uid's
	 * kept.
	 */
	pthread_mutex_t	 o_grpmtx;
	uid_t		 o_grpuid;
	gid_t		 o_grpgid;
	int		 o_ngrp;	/* -1: none kept */
	gid_t		*o_grp;
};

/* The per-directory lock (5.3.8): exclusive for a mutation in it. */
struct ovl_dirlock {
	struct ovl_dirlock *dl_next;
	char		*dl_path;
	unsigned	 dl_refs;	/* under o_dirmtx */
	pthread_mutex_t	 dl_mtx;
};

__BEGIN_DECLS
/* The map (libdq_overlay_index.c). */
struct ovl_entry *ovl_map_get(struct ovl_map *m, const char *path) __hidden;
struct ovl_entry *ovl_map_add(struct ovl_map *m, const char *path) __hidden;
void	ovl_map_del(struct ovl_map *m, const char *path) __hidden;
void	ovl_map_gc(struct ovl_map *m, const char *path) __hidden;
int	ovl_map_rekey(struct ovl_map *m, const char *from, const char *to)
	    __hidden;
void	ovl_map_drop_under(struct ovl_map *m, const char *dir) __hidden;
void	ovl_map_free(struct ovl_map *m) __hidden;
bool	ovl_path_under(const char *path, const char *dir) __hidden;

/* The index log. */
int	ovl_index_open(struct dq_overlay *o) __hidden;
void	ovl_index_close(struct dq_overlay *o) __hidden;
int	ovl_index_append(struct dq_overlay *o, uint32_t type,
	    const void *payload, size_t len, uint64_t *seqp) __hidden;
int	ovl_index_reconcile(struct dq_overlay *o) __hidden;
int	ovl_entrydir(struct dq_overlay *o, const char *entry, int *dfdp,
	    u_long *fp) __hidden;
void	ovl_entrydir_restore(int dfd, u_long flags) __hidden;
void	ovl_base_from_stat(struct ovl_base *b, const struct stat *st)
	    __hidden;
int	ovl_rec_intent(struct dq_overlay *o, struct ovl_intent *in)
	    __hidden;
int	ovl_rec_mut_commit(struct dq_overlay *o, const struct ovl_intent *in)
	    __hidden;
int	ovl_rec_abort(struct dq_overlay *o, const struct ovl_intent *in)
	    __hidden;
int	ovl_rec_copyup_commit(struct dq_overlay *o,
	    const struct ovl_intent *in, const struct stat *ust) __hidden;
int	ovl_rec_fill(struct dq_overlay *o, const struct ovl_intent *in)
	    __hidden;
int	ovl_rec_notice(struct dq_overlay *o, uint32_t code, const char *path)
	    __hidden;
void	ovl_apply_commit(struct dq_overlay *o, const struct ovl_intent *in)
	    __hidden;
void	ovl_intent_free(struct ovl_intent *in) __hidden;

/* Copy-up (libdq_overlay_copy.c). */
int	ovl_copy_start(struct dq_overlay *o) __hidden;
void	ovl_copy_stop(struct dq_overlay *o) __hidden;
int	ovl_copy_enqueue(struct dq_overlay *o, const char *vpath,
	    const struct dq_event *ev) __hidden;
struct ovl_job *ovl_rfill_register(struct dq_overlay *o, struct ovl_fill *f)
	    __hidden;
int	ovl_rfill_queue(struct dq_overlay *o, struct ovl_job *j) __hidden;
void	ovl_rfill_cancel(struct dq_overlay *o, struct ovl_job *j) __hidden;
bool	ovl_rfill_held(struct dq_overlay *o, const char *path,
	    const char *path2, bool ancestors) __hidden;
int	ovl_rfill_attach(struct dq_overlay *o, const char *path,
	    const char *path2, bool ancestors, const struct dq_event *ev)
	    __hidden;
void	ovl_rfill_run(struct dq_overlay *o, struct ovl_fill *f) __hidden;
void	ovl_rfill_free(struct ovl_fill *f) __hidden;
int	ovl_copy_make(struct dq_overlay *o, const char *lrel,
	    const char *vpath, int tfd, char *tname, size_t tlen,
	    struct stat *lstp, struct stat *tstp, struct ovl_base *b,
	    int *lfdp, int *ufdp) __hidden;
int	ovl_copyup_dir(struct dq_overlay *o, const char *vpath) __hidden;
int	ovl_copyup_parents(struct dq_overlay *o, const char *vpath) __hidden;
int	ovl_copyup_node(struct dq_overlay *o, const char *vpath,
	    bool content) __hidden;
int	ovl_sha256_fd(int fd, uint8_t out[32]) __hidden;
int	ovl_meta_equal(int lfd, const struct stat *lst, int ufd,
	    const struct stat *ust, bool size) __hidden;

/* The view (libdq_overlay.c), for the copy pool and the index. */
struct ovl_node {
	bool		 n_exists;
	bool		 n_upper;	/* the name is in upper */
	bool		 n_lower;	/* a lower node shows (or is merged) */
	bool		 n_ldir;	/* the lower part is a directory source */
	bool		 n_redirect;	/* the lower part is a redirect origin */
	bool		 n_lname;	/* a lower node has this name (shown,
					   merged or shadowed by upper): a
					   removal or replacement whites it
					   out; n_lst and n_lrel describe it */
	struct stat	 n_ust;		/* upper lstat */
	struct stat	 n_lst;		/* lower lstat */
	dev_t		 n_hostdev;	/* the host mount it belongs to (D4) */
	char		 n_lrel[PATH_MAX];	/* lower path below "/" */
};
int	ovl_node_get(struct dq_overlay *o, const char *vpath,
	    struct ovl_node *n) __hidden;
const char *ovl_urel(const char *vpath) __hidden;
int	ovl_upper_dir(struct dq_overlay *o, const char *vpath, int *dfdp)
	    __hidden;
int	ovl_resolve_event(struct dq_overlay *o, const struct dq_event *ev)
	    __hidden;
int	ovl_resolve_answer(struct dq_overlay *o, const struct dq_event *ev)
	    __hidden;
void	ovl_crashpoint(struct dq_overlay *o, int point) __hidden;
struct ovl_dirlock *ovl_dirlock_take(struct dq_overlay *o,
	    const char *path) __hidden;
void	ovl_dirlock_drop(struct dq_overlay *o, struct ovl_dirlock *dl)
	    __hidden;
void	ovl_refresh_dir(struct dq_overlay *o, const char *vpath,
	    uint32_t note) __hidden;
__END_DECLS

#endif /* !_LIBDQ_OVERLAY_IMPL_H_ */
