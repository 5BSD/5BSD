/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * libdq_overlay_test's helper:
 *	true			exit 0 (a static image capability mode can
 *				fexecve: rtld could not open libraries there)
 *	pathname		print kern.proc.pathname of this process
 *	mkelf PATH OSABI [INTERP]
 *				write a minimal ELF image with that EI_OSABI,
 *				no notes, and a PT_INTERP when INTERP is given
 *				(an image only a brand rule could run; the
 *				overlay refuses it before the kernel loads it)
 */

#include <sys/param.h>
#include <sys/elf64.h>
#include <sys/sysctl.h>

#include <err.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int
mkelf(const char *path, int osabi, const char *interp)
{
	Elf64_Ehdr eh;
	Elf64_Phdr ph[2];
	size_t ilen, off;
	int fd, n;

	ilen = interp != NULL && interp[0] != '\0' ? strlen(interp) + 1 : 0;
	n = ilen > 0 ? 2 : 1;
	memset(&eh, 0, sizeof(eh));
	memcpy(eh.e_ident, ELFMAG, SELFMAG);
	eh.e_ident[EI_CLASS] = ELFCLASS64;
	eh.e_ident[EI_DATA] = ELFDATA2LSB;
	eh.e_ident[EI_VERSION] = EV_CURRENT;
	eh.e_ident[EI_OSABI] = (unsigned char)osabi;
	eh.e_type = ET_EXEC;
	eh.e_machine = EM_X86_64;
#if defined(__aarch64__)
	eh.e_machine = EM_AARCH64;
#endif
	eh.e_version = EV_CURRENT;
	eh.e_entry = 0x400000 + sizeof(eh) + n * sizeof(ph[0]);
	eh.e_phoff = sizeof(eh);
	eh.e_ehsize = sizeof(eh);
	eh.e_phentsize = sizeof(ph[0]);
	eh.e_phnum = (Elf64_Half)n;
	memset(ph, 0, sizeof(ph));
	off = sizeof(eh) + n * sizeof(ph[0]);
	ph[0].p_type = PT_LOAD;
	ph[0].p_flags = PF_R | PF_X;
	ph[0].p_vaddr = ph[0].p_paddr = 0x400000;
	ph[0].p_filesz = ph[0].p_memsz = off + ilen;
	ph[0].p_align = PAGE_SIZE;
	if (ilen > 0) {
		ph[1].p_type = PT_INTERP;
		ph[1].p_flags = PF_R;
		ph[1].p_offset = off;
		ph[1].p_vaddr = ph[1].p_paddr = 0x400000 + off;
		ph[1].p_filesz = ph[1].p_memsz = ilen;
		ph[1].p_align = 1;
	}
	fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0755);
	if (fd < 0 || write(fd, &eh, sizeof(eh)) != sizeof(eh) ||
	    write(fd, ph, n * sizeof(ph[0])) != (ssize_t)(n * sizeof(ph[0])) ||
	    (ilen > 0 && write(fd, interp, ilen) != (ssize_t)ilen))
		err(1, "%s", path);
	close(fd);
	return (0);
}

int
main(int argc, char **argv)
{
	char path[PATH_MAX];
	size_t len;
	int mib[4];

	if (argc >= 2 && strcmp(argv[1], "true") == 0)
		return (0);
	if (argc >= 2 && strcmp(argv[1], "pathname") == 0) {
		mib[0] = CTL_KERN;
		mib[1] = KERN_PROC;
		mib[2] = KERN_PROC_PATHNAME;
		mib[3] = -1;
		len = sizeof(path);
		if (sysctl(mib, 4, path, &len, NULL, 0) != 0)
			err(1, "kern.proc.pathname");
		printf("%s\n", path);
		return (0);
	}
	if (argc >= 4 && strcmp(argv[1], "mkelf") == 0)
		return (mkelf(argv[2], atoi(argv[3]), argc >= 5 ? argv[4] :
		    NULL));
	errx(2, "usage: pathname | mkelf path osabi [interp]");
}
