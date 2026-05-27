#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/user.h>
#include <wait.h>

#include "utils.h"
#include "ptrace.h"

/*
 * bootstrap()
 *
 * Shellcode injected into the target process.  Runs on a PRIVATE stack
 * (mmap'd by the injector) so the target's original stack is untouched.
 * Only calls dlopen() to load the shared library — no malloc/free.
 *
 * Registers on entry:
 *   rdi = address of dlopen() in target
 *   rsi = address of the .so path (pre-written by injector)
 *   rdx = RTLD_LAZY (1)
 */

void bootstrap(long dlopenaddr, long pathaddr, long flags)
{
	// Align stack for x86_64 ABI and call dlopen(path, flags)
	asm(
		"mov %rsp, %r12 \n"
		"and $0xf, %r12 \n"
		"sub %r12, %rsp \n"   // RSP now 16-byte aligned

		"push %r9 \n"          // save r9
		"push %r8 \n"          // dummy push (alignment: 2 pushes = 16 bytes)
		"mov %rdi, %r9 \n"     // r9 = dlopen address
		"mov %rsi, %rdi \n"    // 1st arg: path address
		"mov %rdx, %rsi \n"    // 2nd arg: flags (RTLD_LAZY)
		"callq *%r9 \n"        // dlopen(path, flags)
		"pop %r8 \n"           // undo dummy push
		"pop %r9 \n"           // restore r9
		"int $3 \n"            // break: injector reads rax for dlopen result

		// restore stack alignment for compiler epilogue
		"add %r12, %rsp"
	);
	// compiler generates: pop rbp; ret -> ret is overwritten with INT3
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

	fprintf(stderr, "[debug] mylibcaddr=0x%lx mypid=%d\n", mylibcaddr, mypid);
	fprintf(stderr, "[debug] targetLibcAddr=0x%lx target=%d\n", targetLibcAddr, target);
	fprintf(stderr, "[debug] dlopen    our=0x%lx off=0x%lx target=0x%lx\n",
		dlopenAddr, dlopenOffset, targetDlopenAddr);

	struct user_regs_struct oldregs, regs;
	memset(&oldregs, 0, sizeof(struct user_regs_struct));
	memset(&regs, 0, sizeof(struct user_regs_struct));

	proc_attach(target);
	proc_getregs(target, &oldregs);
	memcpy(&regs, &oldregs, sizeof(struct user_regs_struct));
	fprintf(stderr, "[debug] orig RIP=0x%llx RSP=0x%llx\n", oldregs.rip, oldregs.rsp);

	// compute shellcode size and find RET to overwrite with INT3
	size_t bootstrap_size = (intptr_t)bootstrap_end - (intptr_t)bootstrap;
	intptr_t bootstrap_ret = (intptr_t)scan_ret(bootstrap_end) - (intptr_t)bootstrap;

	fprintf(stderr, "[debug] shellcode func=%p end=%p size=%zu ret_off=%ld\n",
		bootstrap, bootstrap_end, bootstrap_size, bootstrap_ret);

	// build shellcode buffer with RET -> INT3
	char* newcode = malloc(bootstrap_size * sizeof(char));
	memset(newcode, 0, bootstrap_size * sizeof(char));
	memcpy(newcode, bootstrap, bootstrap_size - 1);
	newcode[bootstrap_ret] = OP_BKPT;

	// layout: [shellcode] [path string] [private stack page (4KB)]
	size_t path_offset = (bootstrap_size + 15) & ~15;  // 16-byte aligned
	size_t code_size = path_offset + libPathLength;
	size_t mmap_size = ((code_size + 0xfff) & ~0xfff) + 4096;  // +1 page for stack

	long injectAddr = 0;
	char* backup = NULL;

#ifdef __x86_64__
	long syscallAddr = scangadget(target, targetLibcAddr + 0x20000, 0x100000);
	if (syscallAddr) {
		fprintf(stderr, "[debug] found syscall at 0x%lx, allocating RWX via mmap\n", syscallAddr);

		// mmap(0, mmap_size, RWX, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0)
		regs.rax = 9;
		regs.rdi = 0;
		regs.rsi = mmap_size;
		regs.rdx = 7;            // PROT_READ | PROT_WRITE | PROT_EXEC
		regs.r10 = 0x22;         // MAP_PRIVATE | MAP_ANONYMOUS
		regs.r8  = (unsigned long)-1;
		regs.r9  = 0;
		regs.rip = syscallAddr;
		proc_setregs(target, &regs);

		proc_syscall(target);
		proc_syscall(target);

		struct user_regs_struct mmap_regs;
		proc_getregs(target, &mmap_regs);
		injectAddr = mmap_regs.rax;
		fprintf(stderr, "[debug] mmap returned 0x%lx\n", injectAddr);

		if ((long)injectAddr < 0 && (long)injectAddr >= -4095)
			injectAddr = 0;  // mmap failed
	}
#endif

	if (!injectAddr) {
		// fallback: old method for older kernels
		injectAddr = scan_free_page(target) + sizeof(long);
		fprintf(stderr, "[debug] mmap unavailable, using scan_free_page=0x%lx\n", injectAddr);
		backup = malloc(bootstrap_size * sizeof(char));
		proc_read(target, injectAddr, backup, bootstrap_size);
	}

	// write shellcode + path to the mmap'd region (or fallback addr)
	fprintf(stderr, "[debug] shellcode bytes:");
	for (int _i = 0; _i < 32; _i++)
		fprintf(stderr, " %02x", (unsigned char)newcode[_i]);
	fprintf(stderr, "\n");

	proc_write(target, injectAddr, newcode, bootstrap_size);
	proc_write(target, injectAddr + path_offset, libPath, libPathLength);

	// verify write
	{
		char rdbuf[32];
		proc_read(target, injectAddr, rdbuf, 32);
		fprintf(stderr, "[debug] readback bytes:");
		for (int _i = 0; _i < 32; _i++)
			fprintf(stderr, " %02x", (unsigned char)rdbuf[_i]);
		fprintf(stderr, "\n");
	}

	// calculate private stack top for shellcode (target stack untouched)
	// stack page is at: injectAddr + code_page_size (rounded up)
	unsigned long private_stack = injectAddr + ((code_size + 0xfff) & ~0xfff) + 4096;

	// reset regs from oldregs and set up shellcode entry
	memcpy(&regs, &oldregs, sizeof(struct user_regs_struct));
	regs.rip = injectAddr;
	regs.rdi = targetDlopenAddr;
	regs.rsi = injectAddr + path_offset;  // path address in mmap region
	regs.rdx = 1;                          // RTLD_LAZY
	regs.rsp = private_stack;              // PRIVATE stack — target stack untouched
	proc_setregs(target, &regs);

	fprintf(stderr, "[debug] starting shellcode RIP=0x%lx RSP=0x%lx (private)\n",
		injectAddr, private_stack);
	proc_resume(target);

	// check dlopen result
	struct user_regs_struct dlopen_regs;
	memset(&dlopen_regs, 0, sizeof(struct user_regs_struct));
	proc_getregs(target, &dlopen_regs);
	unsigned long long libAddr = dlopen_regs.rax;

	if(libAddr == 0) {
		fprintf(stderr, "dlopen() failed to load %s\n", libname);
		proc_setregs(target, &oldregs);
		proc_detach(target);
		free(backup); free(newcode);
		return 1;
	}

	fprintf(stderr, "[debug] dlopen returned 0x%llx\n", libAddr);

	// continue shellcode to its epilogue (pop rbp; int3)
	proc_resume(target);

	// verify injection
	if(is_mod_loaded(target, libPath))
		printf("\"%s\" successfully injected\n", libname);
	else
		fprintf(stderr, "could not inject \"%s\"\n", libname);

	if(backup)
		proc_write(target, injectAddr, backup, bootstrap_size);
	proc_setregs(target, &oldregs);
	proc_detach(target);

	free(backup); free(newcode);
	return 0;
}
