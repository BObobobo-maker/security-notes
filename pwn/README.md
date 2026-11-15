# Pwn 笔记

## 已打过的题（按类型）

| 类型 | 题目 | 关键点 |
|---|---|---|
| 栈 · ret2text | ret2text / ROP 栈对齐 | 偏移 40；程序自带 `/bin/sh`；链首要插一个 `ret` 做 16 字节对齐 |
| 栈 · ret2csu | aa（CTF²） | 泄 GOT → ret2libc；`/bin/sh` 放 BSS；libc 2.23 |
| 栈 · ret2dlresolve | 04-ret2dlresolve（i386） | 伪造动态链接结构，先发 ROP 再发 `dl.payload` |
| 栈 · SROP | 05-srop | 两段式：read 写 bss，再 execve |
| 栈 · canary | pwn_19513 / grade | canary 泄露 + puts 泄露 libc；注意 `recvuntil` 前缀要带 `\n` |
| 格式化字符串 | ez_fmt / pwn7 / pwn6 / notice | GOT 劫持、`%hhn` 分字节写、非栈上指针链 |
| 堆 · 堆溢出 | 06-heap-win / locker | 越界写命中结构体函数指针 → 改成 win / system |
| 堆 · UAF | qwe / hacknote | 悬垂指针 + 结构体重叠，改内容即改函数指针 |
| 堆 · off-by-one | **heapcreator / chunk** | 改 size 造重叠 → 任意读写 → 改 GOT（见 `heap/`） |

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

## 目录

- `stack/` 栈题与格式化字符串
- `heap/` 堆题
