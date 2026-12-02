#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
#
# What a read-only nullfs mount refuses, and what it passes to the lower
# file system (confine-and-learning-mode.md, pins CF0-4 and CF0-24, with
# K1), and the privlocks option, which keeps the advisory locks taken
# through a read-only mount on the nullfs vnode (K1).
# The lower directory is the tests user's, under a 0755 directory in
# /var/tmp so that user can reach it.  /var/tmp, on the root file system:
# the guests' /tmp is a tmpfs, and a mount on a tmpfs directory that the
# test unmounts sets a lock order the shutdown unmount of /tmp reverses.
# The calls a shell cannot make by descriptor are nullfs_ro_helper's.
# When the lower file system has no ACLs (UFS mounted without acls,
# tmpfs), the lower is a vnode-backed md(4) UFS mounted with acls.
#

HELPER=$(atf_get_srcdir)/nullfs_ro_helper

# The state the cleanup undoes lives in the work directory.
nr_setup()
{
	local base kind md

	base=$(mktemp -d /var/tmp/nullfs_ro.XXXXXX) || atf_fail "mktemp"
	base=$(realpath "$base")
	echo "$base" > base
	chmod 0755 "$base"
	mkdir "$base/lower" "$base/mnt"
	kind=$("$HELPER" aclkind "$base/lower")
	if [ "$kind" = none ]; then
		atf_check -e ignore dd if=/dev/zero of="$base/ufs.img" bs=1m \
		    count=32
		md=$(mdconfig -a -t vnode -f "$base/ufs.img") ||
		    atf_fail "mdconfig"
		echo "$md" > md
		atf_check -o ignore newfs -U "/dev/$md"
		atf_check mount -o acls "/dev/$md" "$base/lower"
	fi
	chown tests:tests "$base/lower"
	chmod 0755 "$base/lower"
	printf 'lower\n' > "$base/lower/f"
	chown tests:tests "$base/lower/f"
	chmod 0644 "$base/lower/f"
	LOWER=$base/lower
	MNT=$base/mnt
}

nr_mount()
{

	atf_check mount -t nullfs -o "$1" "$LOWER" "$MNT"
}

nr_mounts_under()
{

	mount -p | awk -v b="$1/" 'index($2, b) == 1 { print $2 }' | sort -r
}

# Every mount under the base directory, including any a failed check left
# (a refusal that did not happen), the md(4) disk, then the directory.
nr_cleanup()
{
	local base m n

	[ -f base ] || return 0
	base=$(cat base)
	case "$base" in
	/var/tmp/nullfs_ro.*) ;;
	*) return 0 ;;
	esac
	# Stacked mounts share a mount point: unmount until none is left
	# (each pass removes at least one, or the loop ends).
	while m=$(nr_mounts_under "$base") && [ -n "$m" ]; do
		n=0
		for m in $m; do
			umount -f "$m" && n=$((n + 1))
		done
		[ $n -gt 0 ] || break
	done
	[ -f md ] && mdconfig -d -u "$(cat md)" || true
	rm -rf "$base"
}

#
# CF0-4 with K1: through "-o ro", fchmod on a read-only descriptor, and
# extended attribute and ACL writes by descriptor and by path, are EROFS,
# and the lower file is unchanged (null_setattr, null_setextattr,
# null_deleteextattr, null_setacl).  Without privlocks a flock or fcntl
# lock taken through the mount is still a lock on the lower vnode
# (null_advlock).  A delete never reaches the fallback of
# extattr_delete_vp (a set of NULL after EOPNOTSUPP): the read-only
# refusal comes first.
#
atf_test_case cf0_4_ro_metadata cleanup
cf0_4_ro_metadata_head()
{
	atf_set "descr" "CF0-4 with K1: a read-only nullfs refuses fchmod," \
	    "extattr and ACL writes (EROFS); its advisory locks are the lower" \
	    "file's without privlocks"
	atf_set "require.user" "root"
}
cf0_4_ro_metadata_body()
{
	nr_setup
	atf_check -o inline:"ok\n" "$HELPER" setextattr "$LOWER/f" keep k
	nr_mount ro
	atf_check -o inline:"EROFS\n" "$HELPER" -u tests fchmod "$MNT/f"
	atf_check -o inline:"EROFS\n" "$HELPER" -u tests setextattr-fd \
	    "$MNT/f" cf0 v
	atf_check -o inline:"EROFS\n" "$HELPER" -u tests setextattr \
	    "$MNT/f" cf0 v
	atf_check -o inline:"ENOATTR\n" "$HELPER" getextattr "$LOWER/f" cf0
	atf_check -o inline:"EROFS\n" "$HELPER" -u tests delextattr-fd \
	    "$MNT/f" keep
	atf_check -o inline:"EROFS\n" "$HELPER" -u tests delextattr \
	    "$MNT/f" keep
	atf_check -o inline:"k\n" "$HELPER" getextattr "$LOWER/f" keep
	# Reads still pass through.
	atf_check -o inline:"k\n" "$HELPER" -u tests getextattr "$MNT/f" keep
	atf_check -o inline:"EROFS\n" "$HELPER" -u tests setacl-fd "$MNT/f"
	atf_check -o inline:"EROFS\n" "$HELPER" -u tests setacl "$MNT/f"
	atf_check -o inline:"no\n" "$HELPER" aclhas "$LOWER/f"
	# The lower holder's lock conflicts with one taken through the mount.
	atf_check -o inline:"EAGAIN\n" "$HELPER" lock flock "$LOWER/f" \
	    flock "$MNT/f"
	atf_check -o inline:"EAGAIN\n" "$HELPER" lock wr "$LOWER/f" \
	    rd "$MNT/f"
	atf_check -o inline:"EAGAIN\n" "$HELPER" lock rd "$MNT/f" \
	    wr "$LOWER/f"
	# A read-write nullfs still writes through: the refusal is ro's.
	atf_check umount "$MNT"
	nr_mount rw
	atf_check -o inline:"ok\n" "$HELPER" -u tests setextattr-fd \
	    "$MNT/f" cf0 v
	atf_check -o inline:"v\n" "$HELPER" getextattr "$LOWER/f" cf0
	atf_check -o inline:"ok\n" "$HELPER" -u tests setacl-fd "$MNT/f"
	atf_check -o inline:"yes\n" "$HELPER" aclhas "$LOWER/f"
}
cf0_4_ro_metadata_cleanup()
{
	nr_cleanup
}

#
# CF0-24: through "-o ro,nounixbypass" a listening socket of the lower
# file system is not reached (the nullfs vnode has no socket bound:
# ECONNREFUSED) and no name can be bound (EROFS).
#
atf_test_case cf0_24_nounixbypass cleanup
cf0_24_nounixbypass_head()
{
	atf_set "descr" "CF0-24: through ro,nounixbypass a lower listening" \
	    "socket is ECONNREFUSED and bind is EROFS"
	atf_set "require.user" "root"
}
cf0_24_nounixbypass_body()
{
	local line

	nr_setup
	mkfifo in out
	"$HELPER" listen "$LOWER/sock" < in > out &
	exec 3> in
	exec 4< out
	read line <&4
	[ "$line" = listening ] || atf_fail "the lower listener: $line"
	# Writable by the tests user, so connect gets past VOP_ACCESS.
	chmod 0777 "$LOWER/sock"
	nr_mount ro,nounixbypass
	atf_check -o inline:"ECONNREFUSED\n" "$HELPER" -u tests connect \
	    "$MNT/sock"
	atf_check -o inline:"EROFS\n" "$HELPER" -u tests bind "$MNT/new"
	# The lower socket itself still answers.
	atf_check -o inline:"ok\n" "$HELPER" -u tests connect "$LOWER/sock"
	exec 3>&-
	exec 4<&-
	wait
}
cf0_24_nounixbypass_cleanup()
{
	nr_cleanup
}

#
# privlocks (K1): advisory locks through the mount are the nullfs vnode's
# own, so they exclude each other but not the lower file's.  The option is
# accepted only on a read-only mount, at mount and at update.
#
atf_test_case privlocks_requires_ro cleanup
privlocks_requires_ro_head()
{
	atf_set "descr" "privlocks: refused (EINVAL) on a read-write mount" \
	    "and on an update that makes a privlocks mount read-write"
	atf_set "require.user" "root"
}
privlocks_requires_ro_body()
{
	nr_setup
	atf_check -s not-exit:0 -e match:"Invalid argument" \
	    mount -t nullfs -o privlocks "$LOWER" "$MNT"
	atf_check -s not-exit:0 -e match:"Invalid argument" \
	    mount -t nullfs -o rw,privlocks "$LOWER" "$MNT"
	nr_mount ro,privlocks
	atf_check -s not-exit:0 -e match:"Invalid argument" \
	    mount -u -o rw "$MNT"
	# Still read-only (as on dev, where the update is EOPNOTSUPP and no
	# update can clear MNT_RDONLY), and still private (on dev the option is
	# ignored and the lower holder blocks the mirror).
	atf_check -o match:"read-only" sh -c "mount | grep -F ' on $MNT '"
	atf_check -o inline:"ok\n" "$HELPER" lock flock "$LOWER/f" \
	    flock "$MNT/f"
}
privlocks_requires_ro_cleanup()
{
	nr_cleanup
}

#
# The update check refuses only an explicit read-write request (review 1,
# N2): a privlocks layer made read-only by the nmount(2) flag has no "ro"
# option, and mountd(8)'s export update of it (its own f_flags, "update",
# "export") must still succeed.  Passes on dev too: it guards the check.
#
atf_test_case privlocks_export_update cleanup
privlocks_export_update_head()
{
	atf_set "descr" "privlocks: mountd's export update of a layer made" \
	    "read-only by the MNT_RDONLY flag succeeds; rw is still refused"
	atf_set "require.user" "root"
}
privlocks_export_update_body()
{
	nr_setup
	atf_check -o inline:"ok\n" "$HELPER" nmount-privlocks "$LOWER" "$MNT"
	atf_check -o match:"read-only" sh -c "mount | grep -F ' on $MNT '"
	atf_check -o inline:"ok\nok\n" "$HELPER" export-update "$MNT"
	atf_check -o match:"read-only" sh -c "mount | grep -F ' on $MNT '"
}
privlocks_export_update_cleanup()
{
	nr_cleanup
}

atf_test_case privlocks_private cleanup
privlocks_private_head()
{
	atf_set "descr" "privlocks: locks through the mount conflict with" \
	    "each other and not with the lower file's"
	atf_set "require.user" "root"
}
privlocks_private_body()
{
	nr_setup
	nr_mount ro,privlocks
	# Two processes through the mount.
	atf_check -o inline:"EAGAIN\n" "$HELPER" lock flock "$MNT/f" \
	    flock "$MNT/f"
	atf_check -o inline:"EAGAIN\n" "$HELPER" lock exlock "$MNT/f" \
	    exlock "$MNT/f"
	atf_check -o inline:"EAGAIN\n" "$HELPER" lock flock "$MNT/f" \
	    rd "$MNT/f"
	# A lower holder and a mount holder, both ways.
	atf_check -o inline:"ok\n" "$HELPER" lock flock "$LOWER/f" \
	    flock "$MNT/f"
	atf_check -o inline:"ok\n" "$HELPER" lock flock "$MNT/f" \
	    flock "$LOWER/f"
	atf_check -o inline:"ok\n" "$HELPER" lock wr "$LOWER/f" \
	    rd "$MNT/f"
	atf_check -o inline:"ok\n" "$HELPER" lock rd "$MNT/f" \
	    wr "$LOWER/f"
	atf_check -o inline:"ok\n" "$HELPER" lock exlock "$LOWER/f" \
	    exlock "$MNT/f"
	atf_check -o inline:"ok\n" "$HELPER" lock exlock "$MNT/f" \
	    exlock "$LOWER/f"
	# A second read-only mount without the option is still the lower's.
	mkdir "$(cat base)/mnt2"
	atf_check mount -t nullfs -o ro "$LOWER" "$(cat base)/mnt2"
	atf_check -o inline:"EAGAIN\n" "$HELPER" lock flock "$LOWER/f" \
	    flock "$(cat base)/mnt2/f"
	atf_check -o inline:"ok\n" "$HELPER" lock flock "$MNT/f" \
	    flock "$(cat base)/mnt2/f"
}
privlocks_private_cleanup()
{
	nr_cleanup
}

#
# Remote locks (F_SETLK_REMOTE, and the NFS lock manager's VOP_ADVLOCKASYNC)
# are held by a system id, not an open file, so nothing would keep the null
# vnode that held them alive: privlocks refuses them (EOPNOTSUPP) instead of
# dropping them when the vnode is recycled.  The close-then-check shape
# (review 1, N1): a remote lock is taken (or refused), its descriptor
# closed, and a conflicting lock is tried; on a plain read-only layer the
# remote lock outlives the close, as on dev.  nocache recycles the null
# vnode at its last release.
#
atf_test_case privlocks_remote cleanup
privlocks_remote_head()
{
	atf_set "descr" "privlocks: a remote (F_SETLK_REMOTE) lock request" \
	    "through the mount is refused (EOPNOTSUPP); through a plain" \
	    "read-only mount it is the lower file's and outlives its descriptor"
	atf_set "require.user" "root"
}
privlocks_remote_body()
{
	nr_setup
	nr_mount ro,privlocks,nocache
	atf_check -o inline:"EOPNOTSUPP\nok\n" "$HELPER" remote-close "$MNT/f"
	atf_check -o inline:"EOPNOTSUPP\n" "$HELPER" remote "$MNT/f" "$MNT/f"
	atf_check umount "$MNT"
	nr_mount ro,nocache
	atf_check -o inline:"ok\nEAGAIN\n" "$HELPER" remote-close "$MNT/f"
	atf_check -o inline:"EAGAIN\n" "$HELPER" remote "$LOWER/f" "$MNT/f"
}
privlocks_remote_cleanup()
{
	nr_cleanup
}

atf_test_case privlocks_lifetime cleanup
privlocks_lifetime_head()
{
	atf_set "descr" "privlocks: a flock holds until the last descriptor" \
	    "of its open file closes, an O_EXLOCK until its open closes"
	atf_set "require.user" "root"
}
privlocks_lifetime_body()
{
	nr_setup
	nr_mount ro,privlocks
	atf_check -o inline:"EAGAIN\nEAGAIN\nok\nEAGAIN\nok\n" \
	    "$HELPER" lifetime "$MNT/f"
}
privlocks_lifetime_cleanup()
{
	nr_cleanup
}

#
# A forced unmount of a privlocks mount purges the locks of its vnodes at
# reclaim (vop_stdadvlockpurge), which wakes an F_SETLKW sleeper with
# EINTR; under WITNESS and INVARIANTS (GENERIC) without a report or a
# panic.  Without privlocks the sleeper waits on the lower vnode, and the
# holder's lock outlives the unmount (its close reaches deadfs): the case
# times out there.
#
atf_test_case privlocks_forced_unmount cleanup
privlocks_forced_unmount_head()
{
	atf_set "descr" "privlocks: a forced unmount wakes an F_SETLKW" \
	    "sleeper (EINTR)"
	atf_set "require.user" "root"
	atf_set "require.progs" "dtrace"
}
privlocks_forced_unmount_body()
{
	kldstat -q -m dtrace || atf_fail "dtrace is not loaded: preload" \
	    "dtraceall (a late kldload is refused)"
	nr_setup
	nr_mount ro,privlocks
	atf_check -o inline:"EINTR\n" "$HELPER" purge "$MNT/f" "$MNT"
}
privlocks_forced_unmount_cleanup()
{
	nr_cleanup
}

atf_init_test_cases()
{
	atf_add_test_case cf0_4_ro_metadata
	atf_add_test_case cf0_24_nounixbypass
	atf_add_test_case privlocks_requires_ro
	atf_add_test_case privlocks_export_update
	atf_add_test_case privlocks_private
	atf_add_test_case privlocks_remote
	atf_add_test_case privlocks_lifetime
	atf_add_test_case privlocks_forced_unmount
}
