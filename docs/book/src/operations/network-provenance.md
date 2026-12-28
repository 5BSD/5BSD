# Network Stack Provenance

5BSD's packet filter and network stack are a hybrid. The packet filter is
OpenBSD's; the network stack under it is FreeBSD's; a 5BSD layer joins the
two, keeps the FreeBSD pf features that OpenBSD lacks, and changes the
FreeBSD stack and tools where 5BSD follows OpenBSD. This chapter records
which part comes from where, which differences are deliberate, and how to
bring each side forward. Keep it current: every change that moves code
between these columns, or adds a deliberate difference, updates this page.

The per-file detail lives next to the code:

- `contrib/openbsd-pf/README.5BSD`: the OpenBSD import (revision, contents)
  and every 5BSD edit to the vendor files, grouped by marker.
- `contrib/openbsd-pf/UPSTREAM.json`: the OpenBSD snapshot identity and the
  git tree ID of every imported subtree.
- `tests/sys/netpfil/pf/README.5BSD`: what happened to each FreeBSD pf test.
- `tests/sys/netpfil/integration/README`: the 5BSD seam tests (VNET
  /dev/pf, host-owned limits, per-VNET quotas, capability plane, cloners,
  jail option, rdomains, sockets, securelevel, consumers, DTrace, bridge).

## Where each part comes from

| Part | Origin | Location |
|---|---|---|
| pf kernel: pf.c, pf_ioctl.c, pf_norm.c, pf_table.c, pf_lb.c, pf_if.c, pf_ruleset.c, pf_osfp.c, pf_syncookies.c, radix, pflog, pflow, pfsync | OpenBSD | `contrib/openbsd-pf/sys/net` |
| pfctl, authpf, ftp-proxy, tftp-proxy, pflogd, tcpdump | OpenBSD | `contrib/openbsd-pf/{sbin,usr.sbin}`; pflogd glue in `sbin/pflogd/pflogd_5bsd.[ch]` (libpcap activation, 32-bit savefile header, `-p` pidfile) |
| pf(4), pflog(4), pflow(4), pfsync(4), divert(4), pf.conf(5), pf.os(5), pfctl(8) | OpenBSD, with marked 5BSD sections | `contrib/openbsd-pf/share/man`, `contrib/openbsd-pf/sbin/pfctl` |
| OpenBSD regress suites | OpenBSD, verbatim | `contrib/openbsd-pf/regress` |
| Compatibility layer, pfil(9) hooks, VNET, ioctl dispatch, DTrace provider | 5BSD | `sys/netpfil/openbsd-pf` |
| Userland compatibility for the OpenBSD tools | 5BSD | `sys/netpfil/openbsd-pf/user` |
| otelpfd(8): pf status (`DIOCGETSTATUS`, OpenBSD `struct pf_status`) as OpenTelemetry metrics | 5BSD consumer of the OpenBSD ioctl ABI | `usr.sbin/otelpfd` |
| IPv4, IPv6, TCP, UDP, SCTP protocol stacks | FreeBSD | `sys/netinet`, `sys/netinet6` |
| Routing (FIBs, nexthops), route(4) sockets, netlink | FreeBSD | `sys/net`, `sys/net/route`, `sys/netlink` |
| ifnet, if_clone, pfil(9), VNET, loopback, epair, bridge, carp, vlan | FreeBSD, with 5BSD changes listed below | `sys/net`, `sys/netinet` |
| dummynet(4) and dnctl(8) | FreeBSD | `sys/netpfil/dummynet`, `sbin/dnctl` |
| ifconfig, route, ping, netstat, vmstat | FreeBSD, with OpenBSD behaviour added | `sbin`, `usr.bin` |
| FreeBSD pf, libpfctl, pf netlink, pflowctl, IPFW, IPFilter, ipdivert(4), ALTQ | FreeBSD, retired | none (see `ObsoleteFiles.inc`) |

The OpenBSD import is pinned to the revision in `README.5BSD` (OpenBSD
8.0-current as of 2026-10-10). The FreeBSD side follows `dev`'s upstream
sync with `freebsd/main`.

## How the two are joined

The OpenBSD sources are compiled almost unchanged.
`sys/netpfil/openbsd-pf/openbsd_compat.h` is force-included into every
vendor file and maps OpenBSD's kernel interfaces (mutexes, rwlocks, SMR,
pools, timeouts, tasks, mbuf and interface helpers) onto FreeBSD's.
`pf_freebsd.c` attaches pf to pfil(9) per VNET and dispatches the
`/dev/pf` ioctls. A packet pf refuses is reported to pfil as
`PFIL_DROPPED` (the sender gets `EACCES`, and pfil counts the drop), and
a passed packet pf took over (dummynet, divert, route-to, af-to) as
`PFIL_CONSUMED`. Where the layer cannot express a difference, the vendor
file has a one-line edit with a marker comment:

| Marker | Meaning |
|---|---|
| `5BSD: m_tag` | OpenBSD's per-packet `struct pkthdr_pf` lives in an mbuf tag (`PACKET_TAG_PF`), so `MSIZE` stays 256 |
| `5BSD: VNET` | OpenBSD globals made per-VNET |
| `5BSD: VNET quotas` | per-VNET pool quotas: `DIOCSETLIMIT` compares a new limit with the current VNET's own items (`pool_nout()`); `pf_state_expires()` scales a jail's default adaptive timeouts (`pf_quota_adaptive()`) |
| `5BSD: DTrace` | SDT probe sites (dtrace_pf(4)) |
| `5BSD: jail` | the 5BSD `jail` rule option |
| `5BSD: dummynet` | `dnpipe`/`dnqueue` (FreeBSD pf feature) |
| `5BSD: sctp` | SCTP tracking, multihoming, `allow-related` (FreeBSD pf feature) |
| `5BSD: ether` | layer-2 `ether` rules (FreeBSD pf feature) |
| `5BSD: rename` | FreeBSD interfaces can be renamed; `pfi_rename_ifnet()` moves the interface to the kif of its new name (glue listens to `ifnet_rename_event`), holding the old kif until then so that arriving packets always find one |
| `5BSD: names` | FreeBSD can give two interfaces one name (a VNET jail's interface returning next to a renamed one); they share the kif of the name, as in FreeBSD pf, counted in `pfik_nifp`; groups, flags and `urpf-failed` are judged on the packet's own interface (`pf_pdesc.ifp`) |
| `5BSD: kif epoch` | the packet path takes no OpenBSD `NET_LOCK` and reads its interface's kif without `PF_LOCK`, inside the net epoch: a kif taken off pf's table is freed after the net epoch (`NET_EPOCH_CALL`), no state may refer to it, and a stale kif's `pfik_ifp` may be NULL |
| `5BSD: rule epoch` | `pf_test()` keeps using the rule, anchor rule and ruleset it matched after `PF_UNLOCK()` (OpenBSD relies on `NET_LOCK`): removed rules and anchors are freed after the net epoch (`pool_put_epoch()`, pools initialised with `PR_EPOCH`), while what a removed rule held is released at once, so a stale rule's table pointer may be NULL |
| `5BSD: state epoch` | a packet that matched a state keeps using the state's scrub, source node and match rule items without a pf lock (OpenBSD relies on `NET_LOCK`): the purge and source node kills free those items, and expired source nodes, after the net epoch (`pool_put_epoch()`) |
| `5BSD: table lock` | table counters are updated after `PF_UNLOCK()` (OpenBSD holds the shared `NET_LOCK`): `pfr_update_stats()` runs under a read hold of the global `pf_lock` (once per packet), which every table change takes for writing |
| `5BSD: rule snapshot` | a `DIOCGETRULES` snapshot is checked by a per-ruleset 64-bit generation as well as the version, which `PF_CHANGE_GET_TICKET` and a later commit can bring back after its rules were freed |
| `5BSD` | other small adaptations, listed in `README.5BSD` |

`grep -rn '5BSD' contrib/openbsd-pf/sys contrib/openbsd-pf/sbin` lists every
vendor edit. Keep each one minimal and marked; the logic of an extension
goes in its own file in `sys/netpfil/openbsd-pf` (`pf_dummynet.c`,
`pf_sctp.c`, `pf_ether.c`, `pf_jail.c`, `pf_divert.c`, `pf_quota.c`).

## 5BSD extensions to OpenBSD PF

| Feature | From | Notes |
|---|---|---|
| `jail <name\|jid>` rule option | 5BSD | matches the jail of the local socket; re-resolved on jail events |
| `dnpipe`, `dnqueue` | FreeBSD pf | dummynet(4) shaping, also on route-to (an outbound pipe chosen during route-to is deferred to the next hop), on match rules for stateless passes and on reassembled IPv6 (refragmented after dummynet); pfsync states take their rule's pipes; packets bridged across members pass unshaped (shape them with `ether` rules); dummynet is preloaded from the loader defaults, like pf and DTrace (late loads go through the SystemExtension broker) |
| af-to states float under `if-bound`; af-to through dummynet, min-ttl and no DF after reassembly | 5BSD (FreeBSD pf behaviour) | `5BSD: af-to` in `contrib/openbsd-pf/sys/net/pf.c` |
| `ether` rules | FreeBSD pf | separate layer-2 ruleset on the link-layer pfil hooks; `pfctl -s ethernet`, `-F ethernet`; ioctls `DIOC*ETHRULE*`; bridged frames leaving a member with `net.link.bridge.pfil_layer2=1` (5BSD name of FreeBSD's `net.link.bridge.ipfw`) |
| SCTP, multihoming, `allow-related`, `sctp.*` timeouts | FreeBSD pf | association tracking with verification tags; extra states for INIT/ASCONF addresses |
| Per-VNET pf | 5BSD | each VNET jail has its own rules, states, tables and interfaces; jails without their own VNET cannot open `/dev/pf`; pool limits are host-owned; pflog, pfsync and pflow cannot move between VNETs (`IFKF_NOVMOVE`, `sys/net/if.c`) |
| Per-VNET pool quotas | 5BSD | each VNET counts its own states, src nodes, fragments, tables, table entries, delayed packets and anchors in the shared pools and is refused at its own limit (the host's budget is its own); a VNET jail's limit is the host's scaled by the host-only `net.pf.vnet_limit_pct`, shared with its descendant VNET jails; all jails together are capped at `net.pf.vnet_total_pct` of the host's limits (fragments also by the mbuf clusters the host leaves); a jail's default adaptive timeouts scale with its states limit; removing a VNET jail removes its vnet's states (`pf_jail_removed()`, without a pfsync clear), so a jail left dying by its TCP connections does not hold the shared quota; tag, queue and route label ids per VNET; `net.pf.vnet_{count,limit,refused}`, `net.pf.vnet_total_{count,limit,refused}`; glue `pf_quota.c`, owner trailer in `pool_get()`/`pool_put()` (`openbsd_compat.c`) |
| `DIOCBINDJAIL` | 5BSD | moves an unused `/dev/pf` descriptor to a descendant jail's VNET; BSDNetwork uses it so system.Network.PF serves the caller's own states |
| pfsync IPv6 peers (`5BSD: pfsync6`) | FreeBSD feature, 5BSD code | IPv6 unicast or ff12::f0 peers; messages unchanged, IPv6 header with hop limit 255; `SIOC[GS]ETPFSYNC6` |
| pfsync CARP demotion (`5BSD: carp`) | OpenBSD design on FreeBSD carp | OpenBSD's carp-group counts drive `net.inet.carp.demotion` through `net.pfsync.carp_demotion_factor`; glue `pf_pfsync.c` |
| divert-to, divert-reply, divert-packet | OpenBSD semantics on FreeBSD sockets | `SO_BINDANY`, `IP_RECVDSTPORT`; OpenBSD divert(4) sockets are the only divert interface (ipdivert(4) retired) |
| FreeBSD DTrace contracts | dev (FreeBSD pf era) | limiter, table, syncookie and pfsync probes kept with the same names |

## FreeBSD stack changed to follow OpenBSD

| Change | Where |
|---|---|
| Routing domains (`rdomain`, `rtable`) built on FIBs; `SO_RTABLE` | `sys/net`, `sbin/ifconfig`, `sbin/route` (see [Routing Domains](rdomains.md)) |
| Loopback MTU 32768 and LRO/TSO on lo(4) | `sys/net/if_loop.c` |
| A looped-back packet starts afresh for pf, as OpenBSD's `if_input_local()` resets `pkthdr_pf`: pf's packet tag goes with the other non-persistent tags, except on pf's synproxy SYN to a local server (`PF_XTAG_LOOP`) | `sys/net/if_loop.c` (`if_simloop()`) |
| An af-to packet for an address of this host that FreeBSD's `ip_forward()` would not forward (link-local) is delivered through `ip_output()`, as OpenBSD's `ip_forward()` routes it to the local address | `sys/netpfil/openbsd-pf/openbsd_net.c` (`obsd_ip_forward()`) |
| ng_ether(4) detaches the node of a lagg(4) port (`IFT_IEEE8023ADLAG`) destroyed while in the lagg; FreeBSD skipped it and the node's shutdown wrote into the freed ifnet | `sys/netgraph/ng_ether.c` |
| vether(4) | `sys/net` |
| "egress" interface group from the default routes of FIB 0, per VNET | `sys/net/if_egress.c` |
| ifconfig status in OpenBSD's format; `nd6 options` only with `-v` | `sbin/ifconfig` |
| SIOCSIFADDR/SIOCSIFNETMASK/SIOCSIFBRDADDR with OpenBSD semantics; contiguous netmasks; point-to-point address without a peer (no EDESTADDRREQ) | `sys/netinet/in.c` |
| First IPv6 address on an IPv6-disabled interface is tentative and gets DAD; inet6 point-to-point addresses may share a destination | `sys/netinet6/in6.c` |
| ifconfig: `prefixlen` for inet, `netmask` for inet6, non-contiguous masks rejected, no derived /31–/32 broadcast shown, `--> 0.0.0.0`/`--> ::` for an unset peer, inet6 peer implies /128, `eui64` attaches IPv6 | `sbin/ifconfig/af_inet.c`, `sbin/ifconfig/af_inet6.c`, `sbin/ifconfig/ifconfig.c` |
| ifconfig: a mask-less IPv4 address gets the classful default; a point-to-point address may omit the peer | `sbin/ifconfig/af_inet.c`, `sys/netlink/route/iface.c` |
| pflow and pfsync configured with ifconfig (pflowctl retired) | `sbin/ifconfig` |
| ping/ping6 `-w` and `-V`; `vmstat -m -v` pool listing; `route -T` | `sbin`, `usr.bin` |
| Larger interface unit numbers (`IF_MAXUNIT`) | `sys/net/if_clone.c` |
| A new interface group starts zeroed: pf reads its `ifg_pf_kif` before `group_attach_event` sets it (OpenBSD attaches the group's kif before the group is visible) | `sys/net/if.c` (`if_addgroup_internal()`) |
| A packet reused as a reply drops pf's state key, as OpenBSD's `m_resethdr()` does: ICMP reflection and TCP resets (`tcp_respond()`) | `sys/netinet/ip_icmp.c`, `sys/netinet6/icmp6.c`, `sys/netinet/tcp_subr.c` (`M_PF_UNLINK`) |
| tcpdump is OpenBSD's (OpenBSD pflog output) | `contrib/openbsd-pf/usr.sbin/tcpdump` |

## 5BSD extensions to the FreeBSD stack

| Feature | Where | Notes |
|---|---|---|
| Network interface descriptors, `ifnet_open(2)`, `ifnet_create(2)`, `ifnet_derive(2)` (`ifnet.2`) | `sys/net/if_desc.c`, `sys/net/if_desc.h`; `if_descs` in `struct ifnet`; `IFC_F_RETREF`, `ifc_set_peer()`, `if_clone_destroy_ifp()` and `if_clone_peer_ifp()` in `sys/net/if_clone.c`; `if_vmove_ifp()` in `sys/net/if.c`; the epair peer method | slice ID1 of the interface-descriptor design: an interface named by reference, `IFNR_*` rights checked against the minter's privilege at mint, the existing `SIOC*` requests with an empty name routed by a literal table into `ifhwioctl`, `in_control_ioctl` and `in6_control_ioctl` (stack-wide requests, `SIOCSIFFIB` and `SIOCSIFRDOMAIN` are never served; driver-private requests only with the opt-in `IFNR_DRIVER`); a descriptor works only while its interface is in its minter's VNET; derived descriptors follow the derived-descriptor rule (`fdprop_reopen_snapshot()`); hang-up on destroy from the `ifnet_departure_event` handler. Slice ID2: `ifnet_create(2)` clones by cloner name and holds the new interface by reference from before the cloner links it (`IFC_F_RETREF`); an owning descriptor's last close destroys the interface wherever it is; `IFNIOC_DESTROY`, and `IFNIOC_VMOVE`/`IFNIOC_VRECLAIM` into and out of a descendant vnet jail named by a jail descriptor with `CAP_JAIL_IFMOVE` whose minter holds `PRIV_NET_SETIFVNET`; `IFNET_DERIVE_PEER` through the cloner's peer method (epair). Slice ID3: the capability-mode refusal of name requests, next row |
| VNET descriptors and network-only prisons, `vnet_create(2)`, `vnet_open(2)` (`vnet_create.2`) | `sys/net/vnet_desc.c`, `sys/net/vnet_desc.h`; `kern_jail_create_netonly()`, `PR_NETONLY` and `pr_vnetdescs` in `sys/kern/kern_jail.c`; `CTLFLAG_VNETDESC` in `sys/kern/kern_sysctl.c` | A descriptor for a network stack. `vnet_create` makes a prison with its own stack that nothing can attach to; the last close of the owning descriptor removes it. Rights (`VNR_*`) only narrow. `VNIOC_SYSCTL` reaches only the per-stack nodes marked `CTLFLAG_VNETDESC`. Needs `VIMAGE`; without it the system calls answer `EOPNOTSUPP`. |
| Capability mode limits interface requests by name to reads: `ifioctl` answers `ECAPMODE`, before the stack, lookup and privilege checks, for every request not on its read allowlist (creates, destroys, moves, every change, driver-private requests including reads such as `SIOCG80211`, unknown requests); the allowlist is in capsicum(4). A deliberate difference from FreeBSD, where a capability-mode root can change any interface of its stack by name | `sys/net/if.c` (`ifioctl_capmode_allowed()`, top of `ifioctl()`) | slice ID3 (owner Q4, Q6). FreeBSD added an unconditional refusal in 274579831b6 and reverted it in 8e8f1cc9bb9 because rtsold and dhcpcd configure interfaces in capability mode; the allowlist keeps their reads, and dhclient's (pinned); rtsold makes its capability-mode changes (`SIOCSIFFLAGS` to bring a waiting interface up, `SIOCSIFINFO_IN6` with `-F`) through interface descriptors it mints before `caph_enter` (rtsold slice, owner Q9; `usr.sbin/rtsold/if.c`), and only by name, refused, for an interface renamed or destroyed and created again since (rtsold(8) CAVEATS). A netlink route socket passed into capability mode keeps its creator's privilege (owner Q8; capsicum(4), ifnet(2)). Requests outside the `'i'` group (`SIOCAADDRCTL_POLICY` is `'u'`) are not covered |
| epair(4) refuses (`EBUSY`) to destroy a b half whose pair is still being created: the b half is on the cloner's list, the a half not yet. FreeBSD tears the pair down and then panics when the a half cannot be unlinked (`if_clone_destroyif() for our 2nd iface failed`) | `sys/net/if_epair.c` (`epair_clone_destroy()` unlinks the peer first, as the cloner did the half being destroyed) | found for slice ID2, which creates pairs by descriptor |
| netlink(4) and capprotect `CP_SF_NOPRIVS` (`CRED_FLAG_NOPRIVS`): `nl_sosend()` captures a sender without privilege and its requests run under a flagged copy of the socket credential (`NLBF_NOPRIVS`, `nl_cred_noprivs`), carried per message in `struct nl_pstate` (`npt_get_cred()`, `npt_has_priv()`); a privileged group broadcast is judged on the listener's credential only (`TDP2_FOREIGNCHK`); netlink declines aio(4) (`EOPNOTSUPP`). A deliberate difference from FreeBSD, whose netlink decides every request on the socket creator's credential | `sys/netlink/netlink_domain.c`, `netlink_io.c`, `netlink_message_parser.h`, `netlink_var.h`; privilege call sites in `netlink_generic.c`, `netlink_route.c`, `netlink_sock_diag.c`, `route/iface.c`, `route/iface_drivers.c`, `sys/netinet/ip_carp.c`; test knobs `netlink_test_hooks.c` (`NETLINK_TEST_HOOKS`, GENERIC-TEST) | global-privileges slice GP2 (owner Q-A, Q-B). `nlp_get_cred()`/`nlp_has_priv()` keep the socket credential (dumps, notification filtering); a FreeBSD sync that adds a privilege decision under `sys/netlink` must use the pstate forms. Q8 delegation is unchanged: a sender without the flag keeps the creator's authority |

## Deliberate differences from OpenBSD

These are recorded decisions; do not "fix" them to pass a test without a
new decision. The matching OpenBSD regress cases are expected to fail.

| Difference | Reason | Affected regress |
|---|---|---|
| FreeBSD TCP stack: RFC 5961 ghost-ACK check | security hardening kept | pf_state `negack_fin` |
| FreeBSD TCP SYN option layout (4 bytes tighter than OpenBSD's padding) | stack kept | pflow `flow_10_4`, `flow_10_6` |
| IPv4 link-local is never forwarded (RFC 3927 §2.7) | standards compliance | pflog `run-ping-14`, `run-ping6-14` |
| FreeBSD routing table, not OpenBSD's ART | OpenBSD routing project dropped | `sbin/route`, `sys/net/rtable` not in the gate |
| Queueing (HFSC, FQ-CoDel): rulesets with `queue` are refused | deferred to a later series | none |
| One global PF lock for rule evaluation (FreeBSD pf evaluated in parallel) | OpenBSD design kept for now; SMP work deferred | none |
| `set limit` belongs to the host; VNET jails cannot change shared pools | pools are host-wide | 5BSD `limits` tests |
| SCTP verification tags travel in pfsync's `pfss_ts_mod`; OpenBSD peers reject SCTP states | OpenBSD pfsync has no SCTP | none |
| egress is also rebuilt when a default route is deleted (OpenBSD rebuilds only on add, change and link state) | membership follows the routing table | none |
| pf locks at securelevel 2 as on OpenBSD; dummynet (dnctl) at 3 | user decision | none |
| 18 pfctl cases (pfr1–6, pfr8–15, pfsetup1, pfchksum1–3) | they fail on the OpenBSD reference too (stale upstream .ok files) | pfctl; expected failures in `sbin/pfctl/tests` |

5BSD also fixes OpenBSD PF where its code contradicts its own manual; these
are vendor edits to re-check on every import:

| Fix | Upstream behaviour |
|---|---|
| `source-track global` limit nodes are shared by all rules using it, as pf.conf(5) and FreeBSD pf say | OpenBSD keys every source node by rule, so the limit is per rule |
| pfctl's optimizer keeps an `af-to` rule whose destination network is narrower than an earlier identical rule's (the network length tells where NAT64 embeds the IPv4 address) | OpenBSD's pfctl removes it as a duplicate, and its traffic is translated with the broader rule's layout |
| Neighbor discovery and MLD are never translated (`pf_icmp6_link_control()`), so `nat-to` on a router's IPv6 interface keeps its neighbor solicitations on the solicited-node group and MLD on its link-local source | OpenBSD writes the ND state key's addresses (the target) into the packet: a translated solicitation goes to its target and waits for itself to be resolved |
| af-to: a packet whose time to live ends at the translator gets a time-exceeded error in its own family, about the packet it sent (FreeBSD PR 291527); pf's errors about packets it has not translated (`block return`, the af-to time-to-live check; `pf_send_icmp_orig()`) stay generated through `icmp_error()` and `icmp6_error()` (`m_pf_icmp_error()`, `PF_XTAG_ICMP_ERROR`), so they pass pf's own block rules; its errors about translated packets (`pf_route()`) and the stack's errors meet pf as new packets and are translated back | OpenBSD checks the TTL after the translation and sends the error about the translated packet to its translated source, the translator itself |
| af-to: the first packet of a state is always translated, also when its ports stay the same (SCTP; a reused TCP or UDP port); ICMP errors quoting an SCTP packet are translated across families too | OpenBSD asks for the translation only when the rule's translation changed a port or an ICMP header, so such a packet was forwarded untranslated; OpenBSD has no SCTP |
| A forwarded reassembled IPv6 packet whose fragments will not fit the outgoing link gets its packet-too-big from pf before any translation (as FreeBSD pf), quoting the packet as its source sent it; with an outbound filter hooked, `ip6_forward()` quotes a real copy taken before filtering (`ip6_fastfwd_quote()`), since `m_copym()` shared the cluster pf's NAT rewrites in place | OpenBSD's `pf_refragment6()` runs after NAT, and the stack's error about a translated fragment goes to the translated source, which an NPTv6 router usually cannot route |
| A neighbor advertisement that matches no state goes to the ruleset without being counted as a short packet | OpenBSD's `pf_icmp_mapping()` returns 1 for advertisements (so they create no state), and `pf_test_state_icmp()` then parses them as ICMP errors: each one counts in `short` and logs "ICMP error message too short".  As on OpenBSD, an advertisement never matches a solicitation's state |
| `DIOCGETRULES` refused at the per-descriptor transaction limit (`EBUSY`) releases the anchor reference it took | OpenBSD keeps the reference, and that anchor is never freed: a process listing rules without `DIOCXEND` leaks every anchor it reaches the limit on |
| A rule refused after `pf_rule_copyin()` (bad address family, stale ticket, missing ruleset) releases the tag ids it took (`pf_rule_free()`) | OpenBSD's `pf_rule_free()` releases only the interfaces: every refused tagged rule leaked its tag ids until the 65535 ids ran out |
| af-to: the UDP checksum quoted in a translated ICMP error follows the quoted packet's new addresses and ports, so the error matches the datagram the host sent | OpenBSD rewrites the quoted addresses and ports but leaves their checksum, and the host's stack (and scapy) cannot match the error |

## Number allocation

5BSD additions take values that upstream will not reuse, so later merges
cannot collide:

- Socket options: 5BSD-only `SO_*` flags use the top bits (`SO_BINDANY`
  0x20000000, `SO_RXQ_OVFL` 0x40000000).
- pf rule flags: `PFRULE_ALLOW_RELATED` 0x40000000; SCTP timeouts are
  appended before `PFTM_MAX`.
- pf ioctls: `DIOCADDETHRULE` through `DIOCGETETHRULESET` are `'D'` 230–234;
  `DIOCBINDJAIL` is `'D'` 235.
- pfsync: `SIOCSETPFSYNC6`/`SIOCGETPFSYNC6` are `'i'` 242/243.
- Interface descriptors: system calls `ifnet_open` 1036, `ifnet_create`
  1037 and `ifnet_derive` 1039, audit events `AUE_IFNET_OPEN` 43988,
  `AUE_IFNET_CREATE` 43989 and `AUE_IFNET_DERIVE` 43991, `DTYPE_IFNET` 139,
  `KF_TYPE_IFNET` 135 (the design's 134 went to `KF_TYPE_RDOM`), procstat
  type `I`, descriptor requests in the `'O'` ioctl group (`IFNIOC_INFO` 1,
  `IFNIOC_LIMIT` 2, `IFNIOC_VMOVE` 3, `IFNIOC_VRECLAIM` 4, `IFNIOC_DESTROY`
  5; any other `'O'` request on a descriptor is `ENOTTY`), the Capsicum
  right `CAP_JAIL_IFMOVE` (`CAPRIGHT(1, 0x0000100000000000)`, the former
  `CAP_UNUSED1_45`) and the kernel-only `ifc_data` creation flag
  `IFC_F_RETREF` 0x40000000.
- VNET descriptors: system calls `vnet_create` 1041 and `vnet_open` 1042,
  audit events `AUE_VNET_CREATE` 43993 and `AUE_VNET_OPEN` 43994,
  `DTYPE_VNET` 140, `KF_TYPE_VNET` 136, procstat type `V`, descriptor
  requests in the `'O'` ioctl group (`VNIOC_INFO` 32, `VNIOC_LIMIT` 33,
  `VNIOC_SYSCTL` 34), the Capsicum right `CAP_JAIL_VNET` (`CAPRIGHT(1, 0x0000080000000000)`), the privilege
  `PRIV_NET_VNET` (426), the prison flag `PR_NETONLY` 0x10000000 and the
  sysctl flag `CTLFLAG_VNETDESC` 0x00000400.
- Address family 44 (formerly AF_DIVERT, now removed) is reserved and not reused.
- Address families from 64, `NET_RT_TABLE` 1024, and the other ranges
  recorded in the FreeBSD sync notes.

## Bringing changes forward

**OpenBSD PF.** Re-import `contrib/openbsd-pf` at the new revision and
update `README.5BSD` and `UPSTREAM.json`. Reapply the marked edits
(`grep -rn '5BSD' contrib/openbsd-pf` on the old tree is the list); an
upstream change next to a marker needs a look at the matching glue.
Regress files stay verbatim. Then run the full gate: the OpenBSD regress
runner (`tools/test/pf-parity/openbsd-regress/regress.py`), the ATF suites
in `tests/sys/netpfil`, pfsync interoperability with an OpenBSD peer, and
the DTrace profiles.

**FreeBSD.** The protocol stacks, routing, netlink, ifnet, pfil, VNET and
dummynet merge from `freebsd/main` as usual. FreeBSD pf, libpfctl and pf
netlink are retired: upstream changes there are not merged, but a FreeBSD
pf change to dummynet, ether-rule or SCTP behaviour is a candidate for the
matching 5BSD extension (they derive from FreeBSD pf as of `dev`'s sync
with `freebsd/main` c2b7fe4a9e9). Files where both sides carry changes and
merges need care: `sys/sys/socket.h` and `socketvar.h`,
`sys/net/if_clone.c`, `sys/net/if_loop.c`, `sys/netlink/route/iface.c`,
`sbin/ifconfig/af_inet.c` and `af_nd6.c`, `sys/netinet/ip_input.c`
(forwarding policy), `sys/netpfil/dummynet/ip_dn_io.c`, whose only
client is now pf, and `sys/kern/uipc_socket.c` and `uipc_syscalls.c`,
where 5BSD splits `socreate()` into `socreate_find()` and
`socreate_proto()` so `socket(2)` and `socketpair(2)` of a process
attached to a DescriptorQueue are consulted between the parts (an
upstream change to `socreate()` must be carried into the parts).
Only an attached process takes the split path; every other process runs
upstream's code unchanged (`kern_socket()`: MAC, `falloc()`, `socreate()`;
`kern_socketpair()`: MAC, `socreate()` twice, `falloc()` twice), so its
errors, audit, ktrace and SDT records are upstream's (D155, as amended).
An attached `socket(2)` tests for a free descriptor first (`fdroom()` in
`kern_descrip.c`, `fdalloc()`'s limit test without allocating), so
`EMFILE` still wins over a bad domain or protocol, `ECAPMODE` or a jail
family refusal; an attached `socketpair(2)` tests for two after the
protocol and jail tests, where upstream's `falloc()` calls sit.

After a merge on either side, check for things both sides added (the same
definition twice) and for 5BSD numbers that upstream has started to use.
