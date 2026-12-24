/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 1999-2006, 2016-2017 Robert N. M. Watson
 * All rights reserved.
 *
 * This software was developed by Robert Watson for the TrustedBSD Project.
 *
 * Portions of this software were developed by BAE Systems, the University of
 * Cambridge Computer Laboratory, and Memorial University under DARPA/AFRL
 * contract FA8650-15-C-7558 ("CADETS"), as part of the DARPA Transparent
 * Computing (TC) research program.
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
 * Developed by the TrustedBSD Project.
 *
 * ACL system calls and other functions common across different ACL types.
 * Type-specific routines go into subr_acl_<type>.c.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/sysproto.h>
#include <sys/capsicum.h>
#include <sys/fcntl.h>
#include <sys/kernel.h>
#include <sys/malloc.h>
#include <sys/mount.h>
#include <sys/vnode.h>
#include <sys/dqres.h>
#include <dev/dq/dq.h>
#include <sys/lock.h>
#include <sys/mutex.h>
#include <sys/namei.h>
#include <sys/file.h>
#include <sys/filedesc.h>
#include <sys/proc.h>
#include <sys/acl.h>
#include <sys/sdt.h>

#include <security/audit/audit.h>
#include <security/mac/mac_framework.h>

SDT_PROVIDER_DECLARE(vfs);
SDT_PROVIDER_DECLARE(fd);
SDT_PROBE_DECLARE(fd, , , refused);
/* Operation boundaries; see tools/test/system-tracing/COVERAGE-THIRTEENTH. */
SDT_PROBE_DEFINE2(vfs, , , acl__get__start,
    "struct vnode *", "acl_type_t");
SDT_PROBE_DEFINE3(vfs, , , acl__get__done,
    "struct vnode *", "acl_type_t", "int");
SDT_PROBE_DEFINE2(vfs, , , acl__check__start,
    "struct vnode *", "acl_type_t");
SDT_PROBE_DEFINE3(vfs, , , acl__check__done,
    "struct vnode *", "acl_type_t", "int");
SDT_PROBE_DEFINE3(vfs, , , setacl, "acl_type_t", "struct ucred *", "int");
SDT_PROBE_DEFINE2(vfs, , , rmacl, "acl_type_t", "int");

CTASSERT(ACL_MAX_ENTRIES >= OLDACL_MAX_ENTRIES);

MALLOC_DEFINE(M_ACL, "acl", "Access Control Lists");

static int	kern___acl_aclcheck_path(struct thread *td, const char *path,
		    acl_type_t type, struct acl *aclp, int follow);
static int	kern___acl_delete_path(struct thread *td, const char *path,
		    acl_type_t type, int follow);
static int	kern___acl_get_path(struct thread *td, const char *path,
		    acl_type_t type, struct acl *aclp, int follow);
static int	kern___acl_set_path(struct thread *td, const char *path,
		    acl_type_t type, const struct acl *aclp, int follow);
static int	vacl_set_acl(struct thread *td, struct vnode *vp,
		    acl_type_t type, const struct acl *aclp);
static int	vacl_get_acl(struct thread *td, struct vnode *vp,
		    acl_type_t type, struct acl *aclp);
static int	vacl_aclcheck(struct thread *td, struct vnode *vp,
		    acl_type_t type, const struct acl *aclp);

int
acl_copy_oldacl_into_acl(const struct oldacl *source, struct acl *dest)
{
	int i;

	if (source->acl_cnt < 0 || source->acl_cnt > OLDACL_MAX_ENTRIES)
		return (EINVAL);

	bzero(dest, sizeof(*dest));

	dest->acl_cnt = source->acl_cnt;
	dest->acl_maxcnt = ACL_MAX_ENTRIES;

	for (i = 0; i < dest->acl_cnt; i++) {
		dest->acl_entry[i].ae_tag = source->acl_entry[i].ae_tag;
		dest->acl_entry[i].ae_id = source->acl_entry[i].ae_id;
		dest->acl_entry[i].ae_perm = source->acl_entry[i].ae_perm;
	}

	return (0);
}

int
acl_copy_acl_into_oldacl(const struct acl *source, struct oldacl *dest)
{
	int i;

	if (source->acl_cnt > OLDACL_MAX_ENTRIES)
		return (EINVAL);

	bzero(dest, sizeof(*dest));

	dest->acl_cnt = source->acl_cnt;

	for (i = 0; i < dest->acl_cnt; i++) {
		dest->acl_entry[i].ae_tag = source->acl_entry[i].ae_tag;
		dest->acl_entry[i].ae_id = source->acl_entry[i].ae_id;
		dest->acl_entry[i].ae_perm = source->acl_entry[i].ae_perm;
	}

	return (0);
}

/*
 * At one time, "struct ACL" was extended in order to add support for NFSv4
 * ACLs.  Instead of creating compatibility versions of all the ACL-related
 * syscalls, they were left intact.  It's possible to find out what the code
 * calling these syscalls (libc) expects basing on "type" argument - if it's
 * either ACL_TYPE_ACCESS_OLD or ACL_TYPE_DEFAULT_OLD (which previously were
 * known as ACL_TYPE_ACCESS and ACL_TYPE_DEFAULT), then it's the "struct
 * oldacl".  If it's something else, then it's the new "struct acl".  In the
 * latter case, the routines below just copyin/copyout the contents.  In the
 * former case, they copyin the "struct oldacl" and convert it to the new
 * format.
 */
int
acl_copyin(const void *user_acl, struct acl *kernel_acl, acl_type_t type)
{
	int error;
	struct oldacl old;

	switch (type) {
	case ACL_TYPE_ACCESS_OLD:
	case ACL_TYPE_DEFAULT_OLD:
		error = copyin(user_acl, &old, sizeof(old));
		if (error != 0)
			break;
		error = acl_copy_oldacl_into_acl(&old, kernel_acl);
		break;

	default:
		error = copyin(user_acl, kernel_acl, sizeof(*kernel_acl));
		if (kernel_acl->acl_maxcnt != ACL_MAX_ENTRIES)
			return (EINVAL);
	}

	return (error);
}

int
acl_copyout(const struct acl *kernel_acl, void *user_acl, acl_type_t type)
{
	uint32_t am;
	int error;
	struct oldacl old;

	switch (type) {
	case ACL_TYPE_ACCESS_OLD:
	case ACL_TYPE_DEFAULT_OLD:
		error = acl_copy_acl_into_oldacl(kernel_acl, &old);
		if (error != 0)
			break;

		error = copyout(&old, user_acl, sizeof(old));
		break;

	default:
		error = fueword32((char *)user_acl +
		    offsetof(struct acl, acl_maxcnt), &am);
		if (error == -1)
			return (EFAULT);
		if (am != ACL_MAX_ENTRIES)
			return (EINVAL);

		error = copyout(kernel_acl, user_acl, sizeof(*kernel_acl));
	}

	return (error);
}

/*
 * Convert "old" type - ACL_TYPE_{ACCESS,DEFAULT}_OLD - into its "new"
 * counterpart.  It's required for old (pre-NFSv4 ACLs) libc to work
 * with new kernel.  Fixing 'type' for old binaries with new libc
 * is being done in lib/libc/posix1e/acl_support.c:_acl_type_unold().
 */
int
acl_type_unold(int type)
{
	switch (type) {
	case ACL_TYPE_ACCESS_OLD:
		return (ACL_TYPE_ACCESS);

	case ACL_TYPE_DEFAULT_OLD:
		return (ACL_TYPE_DEFAULT);

	default:
		return (type);
	}
}

/*
 * These calls wrap the real vnode operations, and are called by the syscall
 * code once the syscall has converted the path or file descriptor to a vnode
 * (unlocked).  The aclp pointer is assumed still to point to userland, so
 * this should not be consumed within the kernel except by syscall code.
 * Other code should directly invoke VOP_{SET,GET}ACL.
 */

/*
 * Given a vnode, set its ACL.
 */
static int
vacl_set_acl(struct thread *td, struct vnode *vp, acl_type_t type,
    const struct acl *aclp)
{
	struct acl *inkernelacl;
	struct mount *mp;
	int error;

	AUDIT_ARG_VALUE(type);
	inkernelacl = acl_alloc(M_WAITOK);
	error = acl_copyin(aclp, inkernelacl, type);
	if (error != 0)
		goto out;
	error = vn_start_write(vp, &mp, V_WAIT | V_PCATCH);
	if (error != 0)
		goto out;
	vn_lock(vp, LK_EXCLUSIVE | LK_RETRY);
	AUDIT_ARG_VNODE1(vp);
#ifdef MAC
	error = mac_vnode_check_setacl(td->td_ucred, vp, type, inkernelacl);
	if (error != 0)
		goto out_unlock;
#endif
	error = VOP_SETACL(vp, acl_type_unold(type), inkernelacl,
	    td->td_ucred, td);
#ifdef MAC
	if (error == 0)
		mac_vnode_notify_setacl(td->td_ucred, vp, type);
out_unlock:
#endif
	VOP_UNLOCK(vp);
	vn_finished_write(mp);
out:
	acl_free(inkernelacl);
	SDT_PROBE3(vfs, , , setacl, type, td->td_ucred, error);
	return (error);
}

/*
 * Given a vnode, get its ACL.
 */
static int
vacl_get_acl(struct thread *td, struct vnode *vp, acl_type_t type,
    struct acl *aclp)
{
	struct acl *inkernelacl;
	int error;

	AUDIT_ARG_VALUE(type);
	SDT_PROBE2(vfs, , , acl__get__start, (vp), (type));
	inkernelacl = acl_alloc(M_WAITOK | M_ZERO);
	vn_lock(vp, LK_EXCLUSIVE | LK_RETRY);
	AUDIT_ARG_VNODE1(vp);
#ifdef MAC
	error = mac_vnode_check_getacl(td->td_ucred, vp, type);
	if (error != 0)
		goto out;
#endif
	error = VOP_GETACL(vp, acl_type_unold(type), inkernelacl,
	    td->td_ucred, td);

#ifdef MAC
out:
#endif
	VOP_UNLOCK(vp);
	if (error == 0)
		error = acl_copyout(inkernelacl, aclp, type);
	acl_free(inkernelacl);
	SDT_PROBE3(vfs, , , acl__get__done, (vp), (type), (error));
	return (error);
}

/*
 * Given a vnode, delete its ACL.
 */
static int
vacl_delete(struct thread *td, struct vnode *vp, acl_type_t type)
{
	struct mount *mp;
	int error;

	AUDIT_ARG_VALUE(type);
	error = vn_start_write(vp, &mp, V_WAIT | V_PCATCH);
	if (error != 0)
		return (error);
	vn_lock(vp, LK_EXCLUSIVE | LK_RETRY);
	AUDIT_ARG_VNODE1(vp);
#ifdef MAC
	error = mac_vnode_check_deleteacl(td->td_ucred, vp, type);
	if (error != 0)
		goto out;
#endif
	error = VOP_SETACL(vp, acl_type_unold(type), 0, td->td_ucred, td);
#ifdef MAC
out:
#endif
	VOP_UNLOCK(vp);
	vn_finished_write(mp);
	SDT_PROBE2(vfs, , , rmacl, type, error);
	return (error);
}

/*
 * Given a vnode, check whether an ACL is appropriate for it
 *
 * XXXRW: No vnode lock held so can't audit vnode state...?
 */
static int
vacl_aclcheck(struct thread *td, struct vnode *vp, acl_type_t type,
    const struct acl *aclp)
{
	struct acl *inkernelacl;
	int error;

	SDT_PROBE2(vfs, , , acl__check__start, (vp), (type));
	inkernelacl = acl_alloc(M_WAITOK);
	error = acl_copyin(aclp, inkernelacl, type);
	if (error != 0)
		goto out;
	error = VOP_ACLCHECK(vp, acl_type_unold(type), inkernelacl,
	    td->td_ucred, td);
out:
	acl_free(inkernelacl);
	SDT_PROBE3(vfs, , , acl__check__done, (vp), (type), (error));
	return (error);
}

/*
 * syscalls -- convert the path/fd to a vnode, and call vacl_whatever.  Don't
 * need to lock, as the vacl_ code will get/release any locks required.
 */

/*
 * Given a file path, get an ACL for it
 */
int
sys___acl_get_file(struct thread *td, struct __acl_get_file_args *uap)
{

	return (kern___acl_get_path(td, uap->path, uap->type, uap->aclp,
	    FOLLOW));
}

/*
 * Given a file path, get an ACL for it; don't follow links.
 */
int
sys___acl_get_link(struct thread *td, struct __acl_get_link_args *uap)
{

	return(kern___acl_get_path(td, uap->path, uap->type, uap->aclp,
	    NOFOLLOW));
}

static int
kern___acl_get_path_dqimpl(struct thread *td, const char *path, acl_type_t type,
    struct acl *aclp, int follow)
{
	struct nameidata nd;
	int error;

	NDINIT(&nd, LOOKUP, follow | AUDITVNODE1, UIO_USERSPACE, path);
	error = namei(&nd);
	if (error == 0) {
		error = vacl_get_acl(td, nd.ni_vp, type, aclp);
		vrele(nd.ni_vp);
		NDFREE_PNBUF(&nd);
	}
	return (error);
}

/*
 * DescriptorQueue (ux-9, C20; D208): a name an attached process's
 * controller answered with a served object (FD).  The path forms run the
 * object's own fo_acl, as the descriptor forms do (without their O_PATH
 * refusal, which a path never meets); the object is bound for the call
 * only and installed nowhere.
 */
static int
acl_path_dqserved(struct thread *td, struct dq_intent *di, int op,
    acl_type_t type, struct acl *aclp)
{
	struct file *fp;
	int error;

	if (dqres_ident(di, DQ_RESOLVE_FD) == NULL)
		return (EIO);
	error = dqres_take_file_raw(td, di, FREAD, &fp);
	if (error != 0)
		return (error);
	error = fo_acl(fp, op, type, aclp, td);
	fdrop(fp, td);
	return (error);
}

/*
 * DescriptorQueue (stage 1c, D126/D127): the lookup intent of a
 * user-supplied path, DQ_ROP_ACL; kernel callers pass kernel-space paths and
 * are not marked.  Entries recorded in sys/dev/dq/dq_resolve_ledger.txt.
 */
static int
kern___acl_get_path(struct thread *td, const char *path, acl_type_t type,
    struct acl *aclp, int follow)
{
	struct dq_intent dqi;
	int dqerror;

	if (!(true) || !DQRES_ATTACHED_TD(td))
		return (kern___acl_get_path_dqimpl(td, path, type, aclp, follow));
	dq_intent_enter_served(td, &dqi, DQ_ROP_ACL, DQI_USER,
	    DQ_RACCEPT(DQ_RESOLVE_FD));
	dq_intent_slot(&dqi, 0, path, UIO_USERSPACE, AT_FDCWD);
	dqerror = kern___acl_get_path_dqimpl(td, path, type, aclp, follow);
	DQRES_SERVED(td, &dqi, dqerror, acl_path_dqserved(td, &dqi,
	    FO_ACL_GET, type, aclp));
	dq_intent_leave(td, &dqi);
	return (dqerror);
}

/*
 * Given a file path, set an ACL for it.
 */
int
sys___acl_set_file(struct thread *td, struct __acl_set_file_args *uap)
{

	return(kern___acl_set_path(td, uap->path, uap->type, uap->aclp,
	    FOLLOW));
}

/*
 * Given a file path, set an ACL for it; don't follow links.
 */
int
sys___acl_set_link(struct thread *td, struct __acl_set_link_args *uap)
{

	return(kern___acl_set_path(td, uap->path, uap->type, uap->aclp,
	    NOFOLLOW));
}

static int
kern___acl_set_path_dqimpl(struct thread *td, const char *path,
    acl_type_t type, const struct acl *aclp, int follow)
{
	struct nameidata nd;
	int error;

	NDINIT(&nd, LOOKUP, follow | AUDITVNODE1, UIO_USERSPACE, path);
	error = namei(&nd);
	if (error == 0) {
		error = vacl_set_acl(td, nd.ni_vp, type, aclp);
		vrele(nd.ni_vp);
		NDFREE_PNBUF(&nd);
	}
	return (error);
}

/*
 * DescriptorQueue (stage 1c, D126/D127): the lookup intent of a
 * user-supplied path, DQ_ROP_ACL; kernel callers pass kernel-space paths and
 * are not marked.  Entries recorded in sys/dev/dq/dq_resolve_ledger.txt.
 */
static int
kern___acl_set_path(struct thread *td, const char *path,
    acl_type_t type, const struct acl *aclp, int follow)
{
	struct dq_intent dqi;
	int dqerror;

	if (!(true) || !DQRES_ATTACHED_TD(td))
		return (kern___acl_set_path_dqimpl(td, path, type, aclp, follow));
	/* 5BSD: a write for standing rules (SR-W 1.3). */
	dq_intent_enter_served(td, &dqi, DQ_ROP_ACL, DQI_USER | DQI_WRITE,
	    DQ_RACCEPT(DQ_RESOLVE_FD));
	dq_intent_slot(&dqi, 0, path, UIO_USERSPACE, AT_FDCWD);
	dqerror = kern___acl_set_path_dqimpl(td, path, type, aclp, follow);
	DQRES_SERVED(td, &dqi, dqerror, acl_path_dqserved(td, &dqi,
	    FO_ACL_SET, type, __DECONST(struct acl *, aclp)));
	dq_intent_leave(td, &dqi);
	return (dqerror);
}

/*
 * The ACL operations of a vnode file.  Each vacl_* helper locks the vnode
 * and runs its own MAC check and audit record.
 */
int
vn_acl(struct file *fp, int op, int type, struct acl *aclp, struct thread *td)
{

	switch (op) {
	case FO_ACL_GET:
		return (vacl_get_acl(td, fp->f_vnode, type, aclp));
	case FO_ACL_SET:
		return (vacl_set_acl(td, fp->f_vnode, type, aclp));
	case FO_ACL_DELETE:
		return (vacl_delete(td, fp->f_vnode, type));
	case FO_ACL_CHECK:
		return (vacl_aclcheck(td, fp->f_vnode, type, aclp));
	default:
		return (EINVAL);
	}
}

/*
 * The __acl_*_fd(2) family.  Get and check accept an O_PATH descriptor; set
 * and delete refuse one with EBADF, after refusing a descriptor with no
 * vnode with EINVAL, which invfo_acl gives for get and check.
 */
static int
kern_acl_fd(struct thread *td, int fd, const cap_rights_t *rightsp, int op,
    acl_type_t type, struct acl *aclp)
{
	struct file *fp;
	int error;

	AUDIT_ARG_FD(fd);
	error = fget(td, fd, rightsp, &fp);
	if (error != 0)
		return (error);
	error = 0;
	if (op == FO_ACL_SET || op == FO_ACL_DELETE)
		error = getvnode_fp(fp, false);
	if (error != 0)
		SDT_PROBE4(fd, , , refused, "acl", fp, 0, error);
	else
		error = fo_acl(fp, op, type, aclp, td);
	fdrop(fp, td);
	return (error);
}

/*
 * Given a file descriptor, get an ACL for it.
 */
int
sys___acl_get_fd(struct thread *td, struct __acl_get_fd_args *uap)
{
	cap_rights_t rights;

	return (kern_acl_fd(td, uap->filedes,
	    cap_rights_init_one(&rights, CAP_ACL_GET), FO_ACL_GET, uap->type,
	    uap->aclp));
}

/*
 * Given a file descriptor, set an ACL for it.
 */
int
sys___acl_set_fd(struct thread *td, struct __acl_set_fd_args *uap)
{
	cap_rights_t rights;

	return (kern_acl_fd(td, uap->filedes,
	    cap_rights_init_one(&rights, CAP_ACL_SET), FO_ACL_SET, uap->type,
	    uap->aclp));
}

/*
 * Given a file path, delete an ACL from it.
 */
int
sys___acl_delete_file(struct thread *td, struct __acl_delete_file_args *uap)
{

	return (kern___acl_delete_path(td, uap->path, uap->type, FOLLOW));
}

/*
 * Given a file path, delete an ACL from it; don't follow links.
 */
int
sys___acl_delete_link(struct thread *td, struct __acl_delete_link_args *uap)
{

	return (kern___acl_delete_path(td, uap->path, uap->type, NOFOLLOW));
}

static int
kern___acl_delete_path_dqimpl(struct thread *td, const char *path,
    acl_type_t type, int follow)
{
	struct nameidata nd;
	int error;

	NDINIT(&nd, LOOKUP, follow, UIO_USERSPACE, path);
	error = namei(&nd);
	if (error == 0) {
		error = vacl_delete(td, nd.ni_vp, type);
		vrele(nd.ni_vp);
		NDFREE_PNBUF(&nd);
	}
	return (error);
}

/*
 * DescriptorQueue (stage 1c, D126/D127): the lookup intent of a
 * user-supplied path, DQ_ROP_ACL; kernel callers pass kernel-space paths and
 * are not marked.  Entries recorded in sys/dev/dq/dq_resolve_ledger.txt.
 */
static int
kern___acl_delete_path(struct thread *td, const char *path,
    acl_type_t type, int follow)
{
	struct dq_intent dqi;
	int dqerror;

	if (!(true) || !DQRES_ATTACHED_TD(td))
		return (kern___acl_delete_path_dqimpl(td, path, type, follow));
	/* 5BSD: a write for standing rules (SR-W 1.3). */
	dq_intent_enter_served(td, &dqi, DQ_ROP_ACL, DQI_USER | DQI_WRITE,
	    DQ_RACCEPT(DQ_RESOLVE_FD));
	dq_intent_slot(&dqi, 0, path, UIO_USERSPACE, AT_FDCWD);
	dqerror = kern___acl_delete_path_dqimpl(td, path, type, follow);
	DQRES_SERVED(td, &dqi, dqerror, acl_path_dqserved(td, &dqi,
	    FO_ACL_DELETE, type, NULL));
	dq_intent_leave(td, &dqi);
	return (dqerror);
}

/*
 * Given a file descriptor, delete an ACL from it.
 */
int
sys___acl_delete_fd(struct thread *td, struct __acl_delete_fd_args *uap)
{
	cap_rights_t rights;

	return (kern_acl_fd(td, uap->filedes,
	    cap_rights_init_one(&rights, CAP_ACL_DELETE), FO_ACL_DELETE,
	    uap->type, NULL));
}

/*
 * Given a file path, check an ACL for it.
 */
int
sys___acl_aclcheck_file(struct thread *td, struct __acl_aclcheck_file_args *uap)
{

	return (kern___acl_aclcheck_path(td, uap->path, uap->type, uap->aclp,
	    FOLLOW));
}

/*
 * Given a file path, check an ACL for it; don't follow links.
 */
int
sys___acl_aclcheck_link(struct thread *td, struct __acl_aclcheck_link_args *uap)
{
	return (kern___acl_aclcheck_path(td, uap->path, uap->type, uap->aclp,
	    NOFOLLOW));
}

static int
kern___acl_aclcheck_path_dqimpl(struct thread *td, const char *path, acl_type_t type,
    struct acl *aclp, int follow)
{
	struct nameidata nd;
	int error;

	NDINIT(&nd, LOOKUP, follow, UIO_USERSPACE, path);
	error = namei(&nd);
	if (error == 0) {
		error = vacl_aclcheck(td, nd.ni_vp, type, aclp);
		vrele(nd.ni_vp);
		NDFREE_PNBUF(&nd);
	}
	return (error);
}

/*
 * DescriptorQueue (stage 1c, D126/D127): the lookup intent of a
 * user-supplied path, DQ_ROP_ACL; kernel callers pass kernel-space paths and
 * are not marked.  Entries recorded in sys/dev/dq/dq_resolve_ledger.txt.
 */
static int
kern___acl_aclcheck_path(struct thread *td, const char *path, acl_type_t type,
    struct acl *aclp, int follow)
{
	struct dq_intent dqi;
	int dqerror;

	if (!(true) || !DQRES_ATTACHED_TD(td))
		return (kern___acl_aclcheck_path_dqimpl(td, path, type, aclp, follow));
	dq_intent_enter_served(td, &dqi, DQ_ROP_ACL, DQI_USER,
	    DQ_RACCEPT(DQ_RESOLVE_FD));
	dq_intent_slot(&dqi, 0, path, UIO_USERSPACE, AT_FDCWD);
	dqerror = kern___acl_aclcheck_path_dqimpl(td, path, type, aclp, follow);
	DQRES_SERVED(td, &dqi, dqerror, acl_path_dqserved(td, &dqi,
	    FO_ACL_CHECK, type, aclp));
	dq_intent_leave(td, &dqi);
	return (dqerror);
}

/*
 * Given a file descriptor, check an ACL for it.
 */
int
sys___acl_aclcheck_fd(struct thread *td, struct __acl_aclcheck_fd_args *uap)
{
	cap_rights_t rights;

	return (kern_acl_fd(td, uap->filedes,
	    cap_rights_init_one(&rights, CAP_ACL_CHECK), FO_ACL_CHECK,
	    uap->type, uap->aclp));
}

struct acl *
acl_alloc(int flags)
{
	struct acl *aclp;

	aclp = malloc(sizeof(*aclp), M_ACL, flags);
	if (aclp == NULL)
		return (NULL);

	aclp->acl_maxcnt = ACL_MAX_ENTRIES;

	return (aclp);
}

void
acl_free(struct acl *aclp)
{

	free(aclp, M_ACL);
}
