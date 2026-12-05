# Pwn 笔记

## 题解索引

### 栈 / ROP

| # | 题目 | 考点 |
|---|---|---|
| [01](stack/01-ret2text-rop-align.md) | ret2text | 栈溢出 + 程序自带 `/bin/sh`；16 字节栈对齐 |
| [02](stack/02-ret2dlresolve-32.md) | ret2dlresolve（32 位） | 不泄 libc，伪造动态链接表结构 |
| [03](stack/03-srop.md) | SROP | `rax=15` + syscall；两段式 execve |
| [04](stack/04-canary-leak-pwn19513.md) | pwn_19513 | canary 泄露 + puts 泄露 libc + ret2libc |
| [05](stack/05-ret2csu-aa.md) | aa（ret2csu） | 泄 GOT → ret2libc；`/bin/sh` 放 BSS |
| [06](stack/06-canary-ret2libc-grade.md) | grade | canary 泄露 + ret2libc；`recvuntil` 换行坑 |

### 格式化字符串

| # | 题目 | 考点 |
|---|---|---|
| [01](fmtstr/01-ez-fmt-64.md) | ez_fmt | 一次 fmt 造循环：`exit@got→main`，再 `printf@got→system` |
| [02](fmtstr/02-pwn7-32-got.md) | pwn7（32 位） | `%6$s` 泄 libc，`%hn` 分半写 `printf@got` |
| [03](fmtstr/03-pwn6-encode.md) | pwn6 | 计数器溢出造循环 + 非栈上指针链改 GOT |
| [04](fmtstr/04-notice-fmt-funcptr.md) | notice | 格式化字符串覆写全局函数指针 |

### 堆

| # | 题目 | 考点 |
|---|---|---|
| [01](heap/01-heapcreator-off-by-one.md) | heapcreator | off-by-one 改 size 造重叠 → 改 GOT |
| [02](heap/02-heap-win-overflow.md) | heap-win | 菜单堆溢出命中结构体函数指针 |
| [03](heap/03-qwe-uaf-overlap.md) | qwe | UAF + 结构体/内容块重叠 → 改函数指针 |
| [04](heap/04-locker-heap-overflow.md) | locker | 堆溢出改函数指针 |
| [05](heap/05-qaq-0ctf2016.md) | qaq（0CTF 2016） | 极小静态 ELF，syscall 包装函数拼 execve |
| [06](heap/06-secretgarden-fastbin-dup-fake-chunk.md) | secretgarden（No PIE 版） | fastbin dup + 假块改 GOT；Partial RELRO 懒绑定的雷 |
| [07](heap/07-bamboobox-unsafe-unlink.md) | bamboobox | off-by-one null + unsafe unlink |
| [08](heap/08-children-tcache-off-by-null-tcache-dup.md) | children_tcache（2.27） | off-by-null 合并 + tcache dup → `__malloc_hook` |
| [09](heap/09-npuctf-easyheap-off-by-one-overlap-got.md) | npuctf_2020_easyheap（2.27） | off-by-one 改 size → tcache 重叠 → `free@GOT` |
| [10](heap/10-magicheap-unsorted-bin-attack.md) | magicheap（2.23） | 溢出 → unsorted bin attack 写 magic |
| [11](heap/11-heapstorm2-chunk-shrink-house-of-storm.md) | 0ctf_2018_heapstorm2（2.23） | chunk shrink + largebin/unsorted = house of storm |

## 固定流程

1. `checksec` 看保护 → 决定能打什么（PIE / NX / RELRO / canary）
2. 跑一遍程序，把菜单和输入长度记下来
3. 静态看关键函数（IDA / 源码），标出**哪个输入能写到哪个缓冲区、长度边界在哪**
4. 画布局（栈帧 / 堆 chunk），标偏移
5. 先本地 `process()` 跑通，再打远程
6. 拿 shell 后先 `id`、`ls /`、`cat /proc/self/maps` 找 flag 路径，别猜

## 常用命令

```bash
checksec ./chall
readelf -r ./chall | head
ROPgadget --binary ./chall | grep -E "pop rdi|pop rsi|syscall"
one_gadget ./libc.so.6
cyclic 200 ; cyclic -l 0x6161616c
```

gdb（pwndbg）：`vmmap` / `heap` / `bins` / `vis_heap_chunks` / `telescope $rsp 30`
