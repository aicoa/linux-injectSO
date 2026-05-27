#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <sys/ptrace.h>
#include <sys/user.h>
#include <wait.h>

#include "ptrace.h"

void proc_attach(pid_t target)
{
	int waitpidstatus;
	if(ptrace(PTRACE_ATTACH, target, NULL, NULL) == -1) {
		fprintf(stderr, "ptrace(PTRACE_ATTACH) failed\n");
		exit(1);
	}
	if(waitpid(target, &waitpidstatus, WUNTRACED) != target) {
		fprintf(stderr, "waitpid(%d) failed\n", target);
		exit(1);
	}
}

void proc_detach(pid_t target)
{
	if(ptrace(PTRACE_DETACH, target, NULL, NULL) == -1) {
		fprintf(stderr, "ptrace(PTRACE_DETACH) failed\n");
		exit(1);
	}
}

void proc_getregs(pid_t target, struct REG_TYPE* regs)
{
	if(ptrace(PTRACE_GETREGS, target, NULL, regs) == -1) {
		fprintf(stderr, "ptrace(PTRACE_GETREGS) failed\n");
		exit(1);
	}
}

static int is_fatalsig(int sig)
{
	return sig == SIGSEGV || sig == SIGBUS || sig == SIGILL ||
	       sig == SIGFPE  || sig == SIGABRT;
}

static void wait_trap(pid_t target, int syscallmode)
{
	int status;
	int ptrace_cmd = syscallmode ? PTRACE_SYSCALL : PTRACE_CONT;
	int retry_count = 0;

	for (;;) {
		if(waitpid(target, &status, 0) == -1) {
			fprintf(stderr, "waitpid(%d) failed\n", target);
			exit(1);
		}
		if (WIFSTOPPED(status) && WSTOPSIG(status) == SIGSTOP) {
			if(ptrace(ptrace_cmd, target, NULL, SIGCONT) == -1) {
				fprintf(stderr, "ptrace(SIGCONT) failed\n");
				exit(1);
			}
			continue;
		}
		if (!WIFSTOPPED(status)) {
			fprintf(stderr, "target %d exited unexpectedly\n", target);
			exit(1);
		}
		int sig = WSTOPSIG(status);
		if (sig == SIGTRAP) return;
		if (is_fatalsig(sig)) {
			siginfo_t info = proc_getsiginfo(target);
			fprintf(stderr, "instead of expected SIGTRAP, target stopped with signal %d: %s\n",
				sig, strsignal(sig));
			fprintf(stderr, "  si_code=%d si_addr=%p\n", info.si_code, info.si_addr);
			struct REG_TYPE crash_regs;
			proc_getregs(target, &crash_regs);
#ifdef ARM
			fprintf(stderr, "  PC=0x%lx SP=0x%lx\n", crash_regs.uregs[15], crash_regs.uregs[13]);
#else
			fprintf(stderr, "  RIP=0x%llx RSP=0x%llx\n", crash_regs.rip, crash_regs.rsp);
#endif
			fprintf(stderr, "sending process %d a SIGSTOP signal for debugging purposes\n", target);
			ptrace(PTRACE_CONT, target, NULL, SIGSTOP);
			exit(1);
		}
		if (++retry_count > 50) {
			fprintf(stderr, "too many forwarded signals (%d), last: %d (%s) — aborting\n",
				retry_count, sig, strsignal(sig));
			exit(1);
		}
		ptrace(ptrace_cmd, target, NULL, sig);
	}
}

void proc_resume(pid_t target)
{
	if(ptrace(PTRACE_CONT, target, NULL, NULL) == -1) {
		fprintf(stderr, "ptrace(PTRACE_CONT) failed\n");
		exit(1);
	}
	wait_trap(target, 0);
}

void proc_syscall(pid_t target)
{
	if(ptrace(PTRACE_SYSCALL, target, NULL, NULL) == -1) {
		fprintf(stderr, "ptrace(PTRACE_SYSCALL) failed\n");
		exit(1);
	}
	wait_trap(target, 1);
}

void proc_setregs(pid_t target, struct REG_TYPE* regs)
{
	if(ptrace(PTRACE_SETREGS, target, NULL, regs) == -1) {
		fprintf(stderr, "ptrace(PTRACE_SETREGS) failed\n");
		exit(1);
	}
}

siginfo_t proc_getsiginfo(pid_t target)
{
	siginfo_t targetsig;
	if(ptrace(PTRACE_GETSIGINFO, target, NULL, &targetsig) == -1) {
		fprintf(stderr, "ptrace(PTRACE_GETSIGINFO) failed\n");
		exit(1);
	}
	return targetsig;
}

void proc_read(int pid, unsigned long addr, void *vptr, int len)
{
	int bytesRead = 0, i = 0;
	long word = 0;
	long *ptr = (long *) vptr;
	while (bytesRead < len) {
		word = ptrace(PTRACE_PEEKTEXT, pid, addr + bytesRead, NULL);
		if(word == -1) {
			fprintf(stderr, "ptrace(PTRACE_PEEKTEXT) failed\n");
			exit(1);
		}
		bytesRead += sizeof(word);
		ptr[i++] = word;
	}
}

void proc_write(int pid, unsigned long addr, void *vptr, int len)
{
	int byteCount = 0;
	long word = 0;
	while (byteCount < len) {
		memcpy(&word, vptr + byteCount, sizeof(word));
		word = ptrace(PTRACE_POKETEXT, pid, addr + byteCount, word);
		if(word == -1) {
			fprintf(stderr, "ptrace(PTRACE_POKETEXT) failed\n");
			exit(1);
		}
		byteCount += sizeof(word);
	}
}

void revert_detach(pid_t target, unsigned long addr, void* backup, int datasize, struct REG_TYPE oldregs)
{
	proc_write(target, addr, backup, datasize);
	proc_setregs(target, &oldregs);
	proc_detach(target);
}
