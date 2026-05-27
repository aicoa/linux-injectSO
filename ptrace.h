#include <sys/types.h>
#include <signal.h>
#include <sys/user.h>

#ifdef ARM
	#define REG_TYPE user_regs
#else
	#define REG_TYPE user_regs_struct
#endif

void proc_attach(pid_t target);
void proc_detach(pid_t target);
void proc_getregs(pid_t target, struct REG_TYPE* regs);
void proc_resume(pid_t target);
void proc_syscall(pid_t target);
void proc_setregs(pid_t target, struct REG_TYPE* regs);
siginfo_t proc_getsiginfo(pid_t target);
void proc_read(int pid, unsigned long addr, void *vptr, int len);
void proc_write(int pid, unsigned long addr, void *vptr, int len);
void revert_detach(pid_t target, unsigned long addr, void* backup, int datasize, struct REG_TYPE oldregs);
