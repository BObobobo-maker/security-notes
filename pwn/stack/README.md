# 栈题笔记

## 检查清单

拿到栈题先确认：

1. **偏移**：`cyclic` 找覆盖返回地址的偏移（注意函数序言 `push rbp; mov rbp,rsp` 会多 8）
2. **保护**：NX / canary / PIE / RELRO 决定走 ret2text / ret2libc / ret2csu / 格式化字符串 / SROP
3. **栈对齐**：`system` 里用了 `movaps`，链首没 `ret` 对齐会崩（本地能跑远程不行，九成是这个）
4. **gadget**：`pop rdi; ret`、`ret`、`leave; ret`（栈迁移）、`pop rsp`
5. **libc**：先泄 GOT（`puts`/`write`/`read`），再算 base，最后 `system` + `/bin/sh`

## 常见题型

| 题型 | 特征 | 打法 |
|---|---|---|
| ret2text | 程序里自带 `system("/bin/sh")` | 直接跳 |
| ret2libc | 有 `puts`/`write` 能泄 GOT | 泄 → 算 base → 二次 overflow |
| ret2csu | 找不到 `pop rdx` 等 gadget | `__libc_csu_init` 两条 gadget |
| ret2syscall | 静态链接 / 无 libc | `pop rax; ...; syscall` + ORW |
| ret2dlresolve | 没有 libc，但能控制栈 | 伪造 `Elf64_Rela/Sym/Str` |
| SROP | 能设 `rax=15` + `syscall` | `SigreturnFrame` 一把梭 |
| 栈迁移 | 溢出长度不够 | `leave; ret` 把栈搬到 bss |
| 格式化字符串 | `printf(buf)` | 任意读（`%p`/`%s`）+ 任意写（`%hhn`） |

## 已做题目

| # | 题目 | 考点 | 一句话 |
|---|---|---|---|
| [01](01-ret2text-rop-align.md) | ret2text | 栈溢出 + 自带 `/bin/sh` | 偏移 40；链首要插 `ret` 做 16 字节对齐 |
| [02](02-ret2dlresolve-32.md) | ret2dlresolve（32 位） | 伪造动态链接表 | 不泄 libc，先发 ROP 再发 `dl.payload` |
| [03](03-srop.md) | SROP | `SigreturnFrame` | 两段式：read 写 bss，再 execve |
| [04](04-canary-leak-pwn19513.md) | pwn_19513 | canary + libc 泄露 | 多喷 1 字节顶掉 canary 的低 `\x00` 才能泄出来 |
| [05](05-ret2csu-aa.md) | aa（ret2csu） | 泄 GOT → ret2libc | `/bin/sh` 放 BSS；csu 两条 gadget 控制 rdx/rsi/edi |
| [06](06-canary-ret2libc-grade.md) | grade | canary + ret2libc | `puts` 多打一个换行，`recvuntil` 前缀要带 `\n` |

## 注意

- `read` 固定长度用 `sendafter`；`gets`/`fgets` 要换行用 `sendline`
- 远程偶发失败先怀疑 16 字节栈对齐，链首插一个 `ret`
- 菜单题每个操作前都 `recvuntil` 对齐，不要靠 `sleep`

