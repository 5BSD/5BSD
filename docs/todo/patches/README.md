# Unlanded kernel and userland series

Made with `git format-patch`.  Apply with `git am --3way`.  None of these series has
been proven in a guest yet; each needs a build of world and kernel, its own ATF cases
in a bhyve guest, and a review of the result before it lands.

| Order | Directory | Base | Commits | Content |
|---|---|---|---|---|
| 1 | `1-mac-do/` | 09d91cdfb5 | 2 | Bazel GENERIC kernel catalogs match `config -J` again, with a check script; mac_do(4) compiled into GENERIC |
| 2 | `2-coalition-removal/` | top of `1-mac-do/` | 5 | Coalition resource-control removal, slices A to D (`../coalition-removal/AUDIT.md`) |
| 3 | `3-descriptor-tooling/` | 09d91cdfb5 | 29 | Descriptor tooling (`../designs/descriptor-tooling-audit.md`) |
| 4 | `../rdom/patches/` | 09d91cdfb5 | 9 | rdom S0, S2a (E4a-1b) and S1a (`../rdom/`) |

Checked when this folder was written:
- 1 then 2 apply cleanly on 09d91cdfb5; so does 4.
- 3 applies cleanly on 09d91cdfb5 alone, but on top of 1 and 2 it conflicts (the
  libprocstat/UPDATING commit, and per the review `mac_capability.4` and
  `sys/dev/mac_capability/BUILD.bazel`).  Resolve, then rerun
  `kernel-inputs-catalog-check.py`.
- On `dev` as of this commit, none of the series applies cleanly: rebase each on
  `dev` first, in the order above.

Known conflicts and findings are in `../REVIEW-NOTES.md`.
