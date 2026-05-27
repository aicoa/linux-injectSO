#define OP_RET 0xc3
#define OP_BKPT 0xcc

pid_t scanproc(char* processName);
long scan_free_page(pid_t pid);
long get_modbase(pid_t pid);
int is_mod_loaded(pid_t pid, char* libname);
long sym_addr(char* funcName);
long sym_dl_addr(void);
unsigned char* scan_ret(void* endAddr);
long scangadget(pid_t target, long startAddr, long searchLen);
void pr_usage(char* name);
