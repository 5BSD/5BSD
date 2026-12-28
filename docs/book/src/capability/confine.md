# confine: Running Untrusted Commands

Some commands should not be trusted with the system but have to be run
anyway: an installer piped from the network, a build script from an
unfamiliar project, a tool someone sent. `confine` runs such a command in a
*session*. The command and everything it starts see the host's file systems
and run as the caller, with the caller's limits and audit identity. Every
change they make lands in staging that only the session can see, and the
host does not change. When the session ends, the changes stay in staging
until they are rejected.

A session is assembled from parts of the base system that exist on their
own: a jail with its own network stack, read-only nullfs mounts of the
host, a [Descriptor Broker](descriptor-servers.md) that serves a
copy-on-write view, and [supervision](supervision.md) of every process in
the session. confine adds the policy (what is hidden, what is flagged, which
host sockets are reachable) and the session's life cycle.

The manual pages are confine(1) for the command, BSDConfine(8) for the
daemon and its declared differences, confine.ucl(5) for the configuration,
and confine(7) for the overview.

## Quick start

Root may run sessions without any configuration. Other users may run them
only after the administrator sets `max_sessions_uid` in `/etc/confine.ucl`:
each session makes root-owned objects (mounts, two jails, a dq(4) queue, a
ZFS dataset) that no per-user limit charges to its caller.

```sh
# cat /etc/confine.ucl
max_sessions_uid = 2;
allow_groups = ["staff"];
```

The staging root must be a file system of its own, mounted `nosuid`. On a ZFS
root:

```sh
# zfs create -o mountpoint=/var/db/confine -o setuid=off \
    zroot/var/db/confine
```

Then, as a member of `staff`:

```sh
$ fetch -o - https://example.org/install.sh | confine -- sh
confine: session 9f2c41d07a6e4b3f8c15e0a2d7b96f41
$ confine list
9f2c41d07a6e4b3f8c15e0a2d7b96f41 1001 ended sh
$ confine reject 9f2c41d07a6e4b3f8c15e0a2d7b96f41
```

The installer read its script through the pipe, wrote where it liked, and
left the host as it was. `confine list` shows each session's id, user,
state (`running`, `ended` or `aborted`) and command. `confine reject`
removes an ended session's staging, and `confine stop` aborts a running one.

## How a session is built

| Part | Role |
|---|---|
| confine(1) | The client. It holds no privilege: it sends the request, relays the terminal and reports the end. |
| BSDConfine(8) | The daemon: a unit of `/Capabilities/System/Confine.cap`, started on demand by switchboard(8) when a client opens `org.5bsd.Confine`. It runs as root, outside capability mode. Before it starts any thread it forks a single-threaded spawner, which forks one controller per session. |
| controller | One per session. It makes the mounts and the jails, owns the session's dq(4) queue, and answers every lookup of the session's processes from the overlay. |
| overlay | The copy-on-write view (libdq(3), "Overlays"): the host below, staging above. A file is copied up the first time it is opened for writing, a removed host name is whited out in the overlay's index, and a renamed host directory is redirected. |
| actor | A process in a second jail at the session's root. It makes every namespace change in staging with one `*at` call on one name, never following a symbolic link, as the caller, so the kernel decides each change as it would on the host. It never executes anything. |
| signaller | A process in the session's jail that sends the session's signals. |

The client and daemon speak the FIDL protocol `bsd.confine.v1`. Its schema
is installed as `/usr/share/fidl/confine.fidl`, and its bindings are a
private library, so there is no libconfine API for other programs.

The steps of one session:

1. confine(1) sends the command, the caller's environment and working
   directory, its descriptors 0, 1 and 2, and its audit token.
2. The daemon opens the caller's process from the token with
   `pdopentoken(2)` and checks that the token and the process are the same
   execution the kernel stamped on the request. It then reads the caller's
   credential, groups, login class, audit state, limits and MAC label, and
   checks the token again. A caller that is jailed, supervised (which
   includes no-new-privileges), in capability mode, carrying a non-default
   MAC label, or not allowed by the configuration is refused with `EPERM`.
   So is any caller while Veriexec enforces.
3. The controller creates `/var/db/confine/<sid>`, where `<sid>` is 128
   random bits, and on ZFS a dataset of its own for the staged changes. It
   mounts the session's root: a read-only nullfs of the host's `/`
   (`nounixbypass`, `privlocks`), a devfs with the `devfsrules_confine`
   ruleset, the session's own fdescfs, and staging, `nosuid`. Further host
   mounts are mirrored at their own paths when the session first reaches
   them.
4. It creates the session's jail at that root with an owning descriptor:
   its own network stack with only a loopback interface, its own System V IPC
   namespaces, the host's hostname and securelevel, `enforce_statfs=2`, and no
   child jails.
5. The first process takes the caller's audit state, names the caller as its
   responsible process (`responsibility_set(2)`), enters the jail, and takes
   the caller's limits, session, login name, pseudo-terminal, login class
   settings, MAC label and finally user and group IDs. It is then attached to
   the session's queue and executes the command.
6. When the first process exits, or the last one with `--wait-all`, the jail
   is removed, which kills whatever is left in it. Every descendant is
   reaped, and every mount under the session's root is unmounted.

## What a session sees

The host's tree, with some names hidden: absent (`ENOENT`) and never listed.
These are always hidden, for every caller:

- the staging root;
- every other jail's tree (`other_jails`);
- the `.confine-sock` directory at the root of each host file system.

These are hidden only when the caller could read them on the host, because
hiding what the kernel refuses anyway changes nothing. The defaults are in
`/etc/defaults/confine-review.ucl`:

| Class | Default names |
|---|---|
| `caller_secrets`, relative to the caller's home | `.ssh/id_*`, `.ssh/*.key`, `.gnupg`, `.aws`, `.config/gcloud`, `.azure`, `.netrc`, `.docker/config.json`, `.kube/config`, `.password-store`, browser profiles (`.mozilla`, `.librewolf`, `.config/chromium`, `.config/google-chrome`, `.config/BraveSoftware`, `.config/vivaldi`) |
| `host_secrets` | `/etc/ssh/ssh_host_*_key`, `/etc/ssl/private`, `/boot/entropy`, `/var/db/confine`, `/var/crash`, `/etc/confine.ucl`, `/usr/local/etc/confine`, `/root` (except to root) |
| `other_homes` | the home directory of every account whose user ID is at least `minuid` of pw.conf(5) (1000 without it), other than the caller's |

A hidden directory hides everything under it, even after the session
renames a directory above it. `confine --expose path` lifts these classes
for one subtree. When a session ends, confine(1) lists each hidden name a
lookup reached, with the `--expose` option that would show it.

Reads of the `system_credentials` class (`/etc/master.passwd`,
`/etc/spwd.db`) stay visible but are flagged. Each flagged read and each
hidden name reached is recorded in the session's index as a review notice.

Beyond names:

- Host processes are invisible and cannot be signalled. Host devices other
  than the basic ones are absent, and host System V IPC is out of reach.
- Only the host sockets the configuration allows can be connected to; by
  default only `/var/run/log`. Each is reached through a hard link the
  controller makes on the socket's own file system, and is linked again
  when its daemon makes it again. Every other host socket answers
  `ECONNREFUSED`.
- The discovery route of libservice(3) is absent.
- Set-user-ID programs run without their privilege for a non-root caller,
  so crontab(1), at(1), passwd(1), lpr(1) and su(1) do not work.
- `SSH_AUTH_SOCK`, `GPG_AGENT_INFO` and `DBUS_SESSION_BUS_ADDRESS` are
  dropped from the environment.

Every difference a program can observe has its own error, listed in
BSDConfine(8) under DECLARED DIFFERENCES. For example: a rename across host
mounts is `EXDEV`; a descriptor setter on an unmodified host file is
`EROFS`; a host FIFO cannot be opened (`EACCES`); an executable for the Linux
ABI is refused (`ENOEXEC`); a host mount other than `/` reports `.` as its
source in mount(8) and df(1).

## The terminal and the exit status

The caller's descriptors 0, 1 and 2 go to the session's first process. A
pipe is read byte for byte, and a file is written as with a shell
redirection. When any of them is a terminal, the session gets a
pseudo-terminal of its own with the caller's modes and window size, and
confine(1) relays it. Every second interrupt (`^C` or `^\`) asks whether to
stop the session: a session's lookups are never interrupted, so this is how
a hung session is always ended.

confine(1) exits with the first process's status, or 128 plus the signal
number when a signal ended it. It exits 125 when confine or the session
failed before the command ran, or the session was aborted; 126 when the
command could not be executed; and 127 when it was not found.

## When things fail

A controller that dies, or is stopped with `confine stop`, takes its jails
and their processes with it. This is the one exception to the rule that a
Broker's death does not kill the processes it supervised. Its queue then
fails every lookup with `EIO`, and the daemon unmounts what was left and
marks the session `aborted`. When the daemon itself exits, its controllers
die with it, and at its next start every session that was running is marked
aborted and its mounts are removed.

## Configuration

`/etc/confine.ucl` (confine.ucl(5)) is re-read for every request. Every key
is optional, and an unknown key is an error.

| Key | Meaning |
|---|---|
| `max_sessions_uid` | sessions one non-root user may run at once; unset, non-root requests are refused |
| `max_sessions` | sessions at once in all; unset, no bound |
| `allow_users`, `allow_groups` | when either is set, a non-root caller must be listed |
| `staging_root` | default `/var/db/confine`; read only at daemon start |
| `devfs_ruleset` | default `devfsrules_confine` |
| `mirror_exclude` | file system types never mirrored (devfs and fdescfs never are) |
| `mirror_include` | paths of other jails that are mirrored and visible after all |
| `unix_allow_default` | host sockets a session may connect to; default `/var/run/log` |
| `hidden` | replaces `caller_secrets` or `host_secrets`; a `caller_secrets` list must keep `.ssh/id_*` and `.ssh/*.key` |
| `flagged` | replaces `system_credentials` |
| `environment` | `drop`: variables a session does not inherit |

## Security considerations

- A session's processes run as the caller, so the kernel's permissions still
  decide what they may read. A session can read whatever the caller can read
  that is not hidden.
- Hidden classes match names. A hidden file stays readable through another
  name the host gives it, such as a hard link or a symbolic link outside the
  hidden tree, unless that name is hidden too.
- A session never changes the host's files, but it uses CPU, memory and disk
  within the caller's limits, can send to the allowed sockets, and fills
  staging, which belongs to root. This is why non-root sessions are off by
  default.
- Staging holds whatever the command wrote, which may include secrets it was
  given. Back-up and indexing tools should not descend into
  `/var/db/confine` (use `-xdev`).
- A host user who owns a directory on the path of a host mount can end
  another user's session: by replacing that directory with a link between
  the controller's walk and the mount, they make the session's mirror of
  the mount land elsewhere, and any misplaced mirror ends the session. The
  session fails closed and never sees the other file system's content.

## What is not there yet

This version runs, lists, stops and rejects sessions. Reviewing and
accepting a session's changes into the host, a learning mode that drafts a
policy from what a session did, and network modes other than `none` are
planned. Until then, root can inspect a session's staged files under
`/var/db/confine/<sid>/upper` before rejecting it.
