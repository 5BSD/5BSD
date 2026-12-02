#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
#
# What a read-only nullfs mount refuses, and what it passes to the lower
# file system (confine-and-learning-mode.md, pins CF0-4 and CF0-24).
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
		echo "$base/lower" >> mounts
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
	echo "$MNT" >> mounts
}

nr_cleanup()
{
	local base

	if [ -f mounts ]; then
		tail -r mounts | while read m; do
			umount -f "$m" || true
		done
	fi
	[ -f md ] && mdconfig -d -u "$(cat md)" || true
	if [ -f base ]; then
		base=$(cat base)
		case "$base" in
		/var/tmp/nullfs_ro.*) rm -rf "$base" ;;
		esac
	fi
}

#
# CF0-4: through "-o ro", fchmod on a read-only descriptor is EROFS
# (null_setattr), but an extended attribute and an ACL set through a
# descriptor reach the lower file (null_bypass), and a flock or fcntl lock
# taken through the mount is a lock on the lower vnode (null_advlock).
#
atf_test_case cf0_4_ro_metadata cleanup
cf0_4_ro_metadata_head()
{
	atf_set "descr" "CF0-4: a read-only nullfs refuses fchmod but passes" \
	    "extattr and ACL writes and advisory locks to the lower file"
	atf_set "require.user" "root"
}
cf0_4_ro_metadata_body()
{
	nr_setup
	nr_mount ro
	atf_check -o inline:"EROFS\n" "$HELPER" -u tests fchmod "$MNT/f"
	atf_check -o inline:"ok\n" "$HELPER" -u tests setextattr-fd \
	    "$MNT/f" cf0 v
	atf_check -o inline:"v\n" "$HELPER" getextattr "$LOWER/f" cf0
	atf_check -o inline:"no\n" "$HELPER" aclhas "$LOWER/f"
	atf_check -o inline:"ok\n" "$HELPER" -u tests setacl-fd "$MNT/f"
	atf_check -o inline:"yes\n" "$HELPER" aclhas "$LOWER/f"
	# The lower holder's lock conflicts with one taken through the mount.
	atf_check -o inline:"EAGAIN\n" "$HELPER" lock flock "$LOWER/f" \
	    flock "$MNT/f"
	atf_check -o inline:"EAGAIN\n" "$HELPER" lock wr "$LOWER/f" \
	    rd "$MNT/f"
	atf_check -o inline:"EAGAIN\n" "$HELPER" lock rd "$MNT/f" \
	    wr "$LOWER/f"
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

atf_init_test_cases()
{
	atf_add_test_case cf0_4_ro_metadata
	atf_add_test_case cf0_24_nounixbypass
}
