# linux-inject

**Tool for injecting a shared object (.so) into a running Linux process via ptrace**

Based on the original [linux-inject](https://github.com/gaffe23/linux-inject) by Tyler Colgan, with significant improvements for modern Linux kernels (5.x+), glibc ≥ 2.34, and minimal impact on the target process.

---

## Injection Mechanism

### Overview

```
Injector                              Target Process
  │                                        │
  ├─ proc_attach() ───────────────────────►│ 冻结所有线程
  │                                        │
  ├─ mmap(RWX) via proc_syscall() ────────►│ 分配私有内存(code页+stack页)
  │                                        │
  ├─ proc_write() ────────────────────────►│ 写入 shellcode + .so路径
  │                                        │
  ├─ proc_setregs(RIP=shellcode) ─────────►│ 设置入口 + 私有栈
  │  regs.rsp = private_stack              │
  │                                        │
  ├─ proc_resume() ───────────────────────►│ shellcode 在私有栈上执行:
  │                                        │   dlopen(path, RTLD_LAZY)
  │◄───────────────────────────────────────│   int3 → SIGTRAP
  │                                        │
  ├─ proc_resume() ───────────────────────►│ epilogue → int3
  │◄───────────────────────────────────────│ SIGTRAP
  │                                        │
  ├─ proc_setregs(oldregs) ───────────────►│ 恢复原始寄存器
  ├─ proc_detach() ───────────────────────►│ 目标继续正常运行
  │                                        │
```

### Memory Layout (mmap allocation)

```
mmap 区域 (两个4KB页):
┌──────────────────┬──────────────────┬──────────────────┐
│   shellcode      │  .so 路径字符串    │   私有栈 (4KB)    │
│   ~64 bytes      │  N bytes          │   shellcode专用   │
│   (RWX)          │                   │   (RWX)           │
└──────────────────┴──────────────────┴──────────────────┘
  injectAddr         pathAddr            private_stack
                                         ↑ regs.rsp
```

### Shellcode

x86_64 版本仅 64 字节，只做一件事：

```c
void bootstrap(long dlopenaddr, long pathaddr, long flags) {
    // 1. 16-byte 栈对齐 (x86_64 ABI 要求)
    // 2. call dlopen(pathaddr, RTLD_LAZY)
    // 3. int3 — 控制权交还注入器
}
```

没有 malloc / free — .so 路径由注入器直接写入 mmap 内存中，shellcode 通过寄存器获取地址。

---

## 三层隔离设计

### 问题

原始 linux-inject 的 shellcode 在目标进程**主线程栈**上执行 `malloc → dlopen → free`，导致：

- **栈污染**：函数调用帧覆盖目标栈内容
- **堆污染**：malloc/free 修改堆结构
- **TLS 污染**：errno 等线程局部变量被改写

恢复寄存器后目标进程看似正常，但栈/堆状态不一致，实际已变成"空壳"。

### 解决方案

| 隔离层 | 机制 | 效果 |
|--------|------|------|
| **栈隔离** | mmap 分配 4KB 私有栈，`regs.rsp` 指向私有栈 | 目标栈零触碰 |
| **堆隔离** | .so 路径直接写在 mmap 内存中，shellcode 不调用 malloc/free | 目标堆零触碰 |
| **线程隔离** | .so 构造函数中用 `pthread_create` 启动 payload 线程，构造函数立即返回 | 目标主线程不阻塞 |

### .so 侧配合

```c
// your_payload.c
#include <pthread.h>

void* payload_main(void* arg) {
    // 你的恶意/测试代码在这里运行
    // 运行在独立线程中，不影响目标主线程
    return NULL;
}

__attribute__((constructor))
static void init(void) {
    pthread_t tid;
    pthread_create(&tid, NULL, payload_main, NULL);
    pthread_detach(tid);
}
```

---

## glibc 兼容性

| glibc 版本 | dlopen 符号 | 行为 |
|-----------|------------|------|
| < 2.34 | `__libc_dlopen_mode` (STV_DEFAULT) | dlsym 可查找到 |
| ≥ 2.34 | `__libc_dlopen_mode` (STV_HIDDEN) + `dlopen` (libc.so 公开) | 回退到 `dlopen` |

`sym_dl_addr()` 先尝试 `__libc_dlopen_mode`，失败则回退 `dlopen`，兼容新老 glibc。

---

## ptrace_scope 绕过

现代 Linux 默认禁止非 root 进程 ptrace 非子进程。使用 mmap + PTRACE_SYSCALL 方式：

1. `scangadget()` 在目标 libc 中搜索 `syscall` 指令（0F 05）
2. 设置目标寄存器为 `mmap(0, size, RWX, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0)`
3. `PTRACE_SYSCALL` ×2 执行 syscall，获取 RWX 内存地址
4. 直接写入 shellcode 到 RWX 内存，无需通过 POKETEXT 修改只读页

若 mmap 失败，自动回退到原版 `scan_free_page` + PEEK/POKETEXT 方式。

---

## 信号容错

`wait_trap()` 循环自动转发非致命信号（SIGURG、SIGCHLD 等）回目标进程，避免：
- Go 程序（SIGURG 用于抢占调度）
- 终端 I/O urgent 事件
- 多线程程序的异步信号

超过 50 次转发明智退出。

---

## 架构支持

| 架构 | 文件 | shellcode 风格 | 内存分配 |
|------|------|---------------|---------|
| x86_64 | `inject-x86_64.c` | inline asm (AT&T), INT3 | mmap (RWX) + 私有栈 |
| x86 (32-bit) | `inject-x86.c` | inline asm (AT&T), INT3 | scan_free_page (fallback) |
| ARM (32-bit) | `inject-arm.c` | inline asm, raise(SIGTRAP) | scan_free_page (fallback) |

---

## 编译

```bash
make          # 自动选择当前架构
make x86_64   # 64位
make x86      # 32位
make arm      # ARM
```

---

## 使用

```bash
# 按进程名注入
./inject -n sample-target ./sample-library.so

# 按 PID 注入
./inject -p 12345 /absolute/path/to/library.so
```

**注意**：.so 路径必须使用绝对路径（或相对于当前目录的有效路径），因为 `/proc/pid/maps` 只显示绝对路径。

---

## ptrace_scope 配置

```bash
# 临时允许 (重启失效)
echo 0 | sudo tee /proc/sys/kernel/yama/ptrace_scope

# 或使用 root 运行
sudo ./inject -p <pid> <library>
```

---

## 与原始 linux-inject 的主要差异

| | 原始版 | 本版 |
|---|--------|------|
| 内存分配 | POKETEXT 写入只读页 (COW 导致 NX) | mmap 分配 RWX 内存 |
| shellcode 大小 | ~96 bytes (malloc+dlopen+free) | ~64 bytes (仅 dlopen) |
| 目标栈 | 被覆盖 | **私有栈隔离** |
| 目标堆 | 被污染 | **零触碰** |
| 目标主线程 | 可能阻塞 | **不阻塞** (payload 在新线程) |
| glibc 兼容 | 仅 `__libc_dlopen_mode` | 双符号回退 |
| 信号处理 | nanosleep 轮询 | waitpid + 信号转发 |
| 非 x86_64 | 同机制 | 回退到原始方式 |

---

## Known Limitations

- **多线程程序**：ptrace 冻结所有线程，若某线程持有锁，shellcode 可能死锁（私有栈和去掉 malloc 大幅减少了此风险，但未完全消除）
- **静态链接程序**：无 libc.so 可计算偏移，无法注入
- **ptrace 权限**：需要 `CAP_SYS_PTRACE` 或 `ptrace_scope=0`
- **TracerPid 可见**：`/proc/pid/status` 中 TracerPid 非零，注入期间可被检测
- **Go 程序**：Goroutine 与 NPTL 线程模型不同，行为不可预测

---

## License

GPLv2+ — see [LICENSE.txt](LICENSE.txt)
