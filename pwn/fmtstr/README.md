# 格式化字符串笔记

## 已做题目

| # | 题目 | 考点 | 一句话 |
|---|---|---|---|
| [01](01-ez-fmt-64.md) | ez_fmt | 一次 fmt 造循环 + GOT 劫持 | `exit@got→main` 让程序循环，再 `printf@got→system`；必须 `%hhn` |
| [02](02-pwn7-32-got.md) | pwn7（32 位） | GOT 劫持 | `%6$s` 读 `printf@got` 泄 libc；`%hn` 分两半写 |
| [03](03-pwn6-encode.md) | pwn6 | 非栈上指针链 | 计数器溢出造循环；buf 在 `.bss`，用指针链改 `strcpy@got→system` |
| [04](04-notice-fmt-funcptr.md) | notice | 改全局函数指针 | 格式化字符串写全局 hook 变量 |

## 套路

1. **找偏移**：`%p` 一长串 → 数第几个是 `0x41414141...`，或者用 `%N$s` 试读已知地址
2. **任意读**：`%N$s`（把目标地址放栈上第 N 个参数位置）
3. **任意写**：
   - `%n`（4 字节）/ `%hn`（2 字节）/ `%hhn`（1 字节）——**大数值必须拆成字节写**，否则输出量会被缓冲区/超时掐断
   - pwntools：`fmtstr_payload(offset, {addr: value})`
4. **造循环**：把 `exit@got` 改成 `main`，可以反复利用一次漏洞
5. **找落点**：优先 `printf@got`/`strcpy@got`/全局函数指针 → 改成 `system`，再发 `/bin/sh`

## 坑

- 中文提示必须 `.encode()`；bytes 字面量只能 ASCII
- `%hhn` 写的是 1 字节，一次只改一个字节；大地址要拆低 2~3 字节分多次写
- 先本地跑通再远程；远程输出量大时可能被截断，优先 `%hhn`
