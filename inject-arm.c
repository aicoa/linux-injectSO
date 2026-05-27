#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/user.h>
#include <wait.h>

#include "utils.h"
#include "ptrace.h"

/*
 * bootstrap() — ARM version.
 * Only calls dlopen(), no malloc/free.
 * Uses raise(SIGTRAP) for breakpoints.
 * r1=raise, r2=dlopen, r3=path, r4=flags(RTLD_LAZY)
 */

void bootstrap(long raiseaddr, long dlopenaddr, long pathaddr, long flags)
{
	// save raise() for two breakpoints, plus dlopen() on stack
	asm("push {r1}");   // raise (for 2nd break)
	asm("push {r1}");   // raise (for 1st break)
	asm("push {r2}");   // dlopen

	// call dlopen(path, RTLD_LAZY)
	asm(
		"mov r0, r3 \n"   // r0 = path (1st arg)
		"mov r1, r4 \n"   // r1 = flags (2nd arg)
		"pop {r2} \n"     // r2 = dlopen address
		"blx r2 \n"        // dlopen(path, flags)
		"mov r4, r0"       // save return value
	);

	// raise(SIGTRAP) to break back to injector
	asm(
		"pop {r1} \n"     // r1 = raise address
		"mov r0, #5 \n"   // SIGTRAP
		"blx r1"           // raise(SIGTRAP)
	);
}

void bootstrap_end() {}

int main(int argc, char** argv)
{
	if(argc < 4) { pr_usage(argv[0]); return 1; }

	char* command = argv[1];
	char* commandArg = argv[2];
	char* libname = argv[3];
	char* libPath = realpath(libname, NULL);
	char* processName = NULL;
	pid_t target = 0;

	if(!libPath) { fprintf(stderr, "can't find file \"%s\"\n", libname); return 1; }

	if(!strcmp(command, "-n")) {
		processName = commandArg;
		target = scanproc(processName);
		if(target == -1) {
			fprintf(stderr, "doesn't look like a process named \"%s\" is running right now\n", processName);
			return 1;
		}
		printf("targeting process \"%s\" with pid %d\n", processName, target);
	} else if(!strcmp(command, "-p")) {
		target = atoi(commandArg);
		printf("targeting process with pid %d\n", target);
	} else {
		pr_usage(argv[0]); return 1;
	}

	int libPathLength = strlen(libPath) + 1;
	int mypid = getpid();
	long mylibcaddr = get_modbase(mypid);
	long dlopenAddr = sym_dl_addr();
	long raiseAddr = sym_addr("raise");
	long dlopenOffset = dlopenAddr - mylibcaddr;
	long raiseOffset = raiseAddr - mylibcaddr;

	long targetLibcAddr = get_modbase(target);
	long targetDlopenAddr = targetLibcAddr + dlopenOffset;
	long targetRaiseAddr = targetLibcAddr + raiseOffset;

	struct user_regs oldregs, regs;
	memset(&oldregs, 0, sizeof(struct user_regs));
	memset(&regs, 0, sizeof(struct user_regs));

	proc_attach(target);
	proc_getregs(target, &oldregs);
	memcpy(&regs, &oldregs, sizeof(struct user_regs));

	long addr = scan_free_page(target) + sizeof(long);
	size_t bootstrap_size = (intptr_t)bootstrap_end - (intptr_t)bootstrap;

	char* backup = malloc(bootstrap_size * sizeof(char));
	proc_read(target, addr, backup, bootstrap_size);

	char* newcode = malloc(bootstrap_size * sizeof(char));
	memset(newcode, 0, bootstrap_size * sizeof(char));
	memcpy(newcode, bootstrap, bootstrap_size);

	proc_write(target, addr, newcode, bootstrap_size);
	proc_write(target, addr + ((bootstrap_size + 3) & ~3), libPath, libPathLength);

	regs.uregs[15] = addr - 4;  // ARM PC offset
	regs.uregs[1] = targetRaiseAddr;
	regs.uregs[2] = targetDlopenAddr;
	regs.uregs[3] = addr + ((bootstrap_size + 3) & ~3);  // path
	regs.uregs[4] = 1;  // RTLD_LAZY
	proc_setregs(target, &regs);

	proc_resume(target);

	struct user_regs dlopen_regs;
	memset(&dlopen_regs, 0, sizeof(struct user_regs));
	proc_getregs(target, &dlopen_regs);
	unsigned long long libAddr = dlopen_regs.uregs[4];

	if(libAddr == 0) {
		fprintf(stderr, "dlopen() failed to load %s\n", libname);
		revert_detach(target, addr, backup, bootstrap_size, oldregs);
		free(backup); free(newcode);
		return 1;
	}

	proc_resume(target);

	if(is_mod_loaded(target, libPath))
		printf("\"%s\" successfully injected\n", libname);
	else
		fprintf(stderr, "could not inject \"%s\"\n", libname);

	revert_detach(target, addr, backup, bootstrap_size, oldregs);
	free(backup); free(newcode);
	return 0;
}
