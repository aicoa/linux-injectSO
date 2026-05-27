#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/user.h>
#include <wait.h>

#include "utils.h"
#include "ptrace.h"

/*
 * bootstrap() — x86 32-bit version.
 * Only calls dlopen(), no malloc/free.
 * rdi = dlopen address, rsi = path address, rdx = flags
 * NOTE: x86 passes args on the stack, so we use the register values set via ptrace.
 */

void bootstrap(long dlopenaddr, long pathaddr, long flags)
{
	asm("dec %esi");  // compensate for +1 offset quirk

	// call dlopen(path, RTLD_LAZY)
	asm(
		"push %edx \n"   // 2nd arg: flags (RTLD_LAZY)
		"push %esi \n"   // 1st arg: path address
		"call *%edi \n"  // dlopen(path, flags)
		"int $3"         // break for injector
	);
	// epilogue: RET overwritten with INT3 by injector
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
	long dlopenOffset = dlopenAddr - mylibcaddr;

	long targetLibcAddr = get_modbase(target);
	long targetDlopenAddr = targetLibcAddr + dlopenOffset;

	struct user_regs_struct oldregs, regs;
	memset(&oldregs, 0, sizeof(struct user_regs_struct));
	memset(&regs, 0, sizeof(struct user_regs_struct));

	proc_attach(target);
	proc_getregs(target, &oldregs);
	memcpy(&regs, &oldregs, sizeof(struct user_regs_struct));

	long addr = scan_free_page(target) + sizeof(long);
	size_t bootstrap_size = (intptr_t)bootstrap_end - (intptr_t)bootstrap;
	intptr_t bootstrap_ret = (intptr_t)scan_ret(bootstrap_end) - (intptr_t)bootstrap;

	char* newcode = malloc(bootstrap_size * sizeof(char));
	memset(newcode, 0, bootstrap_size * sizeof(char));
	memcpy(newcode, bootstrap, bootstrap_size - 1);
	newcode[bootstrap_ret] = OP_BKPT;

	char* backup = malloc(bootstrap_size * sizeof(char));
	proc_read(target, addr, backup, bootstrap_size);
	proc_write(target, addr, newcode, bootstrap_size);
	proc_write(target, addr + ((bootstrap_size + 3) & ~3), libPath, libPathLength);

	regs.eip = addr;
	regs.edi = targetDlopenAddr;
	regs.esi = addr + ((bootstrap_size + 3) & ~3);  // path address
	regs.edx = 1;  // RTLD_LAZY
	proc_setregs(target, &regs);

	proc_resume(target);

	struct user_regs_struct dlopen_regs;
	memset(&dlopen_regs, 0, sizeof(struct user_regs_struct));
	proc_getregs(target, &dlopen_regs);
	unsigned long libAddr = dlopen_regs.eax;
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
