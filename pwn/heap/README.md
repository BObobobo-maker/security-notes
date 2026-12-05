# 堆题笔记

## 四步法（每题都按这个走）

1. **画布局**：每次 add 分配几块、结构体长什么样、哪块和哪块相邻
2. **找落点**：越界/多写的那 1~n 字节，按 `usable = chunk - 8` 算它落在哪个字段上
3. **造重叠**：改 size / UAF / double free → 让两个对象引用同一段内存
4. **拿能力**：改结构体指针 → 任意读写；改 GOT / hook / 函数指针 → 控制流

## 原语卡片（做过就补一张）

| 原语 | 一句话 | 题 |
|---|---|---|
| UAF + 结构体重叠 | free 后指针没清，指向新块里另一个对象的结构体 | qwe / hacknote |
| 堆溢出改结构体指针 | 越界写命中相邻结构体里的函数指针 | locker / 06-heap-win |
| off-by-one 改 size 造重叠 | 多写 1 字节改下一个 chunk 的 size 低位，free 后重叠 | **heapcreator / npuctf（09）** |
| fastbin dup + 假块 | free(A);free(B);free(A) 绕 fasttop，把 fd 改成 GOT 前的假块，下次 malloc 从那儿写 | **secretgarden** |
| tcache poisoning | 改 tcache fd，下一次 malloc 拿到任意地址 | **07/08** |
| unlink | 伪造 fd/bk 破坏链表，实现任意写 | **bamboobox（07）** |
| unsorted bin 泄漏 | 大块 free 进 unsorted，切块后 remainder 的 fd = `main_arena+0x60` | **08** |
| unsorted bin attack | 改 unsorted chunk 的 `bk`，unlink 重链接时 `bck->fd = main_arena+0x58` 写进目标（不用 leak） | **magicheap（10）** |
| chunk shrink + house of storm | off-by-null 缩大块 size → 合并造重叠 → largebin attack 给假块伪造 size + unsorted 分配出假块 | **heapstorm2（11）** |
| FSOP / house of apple | 新版 glibc hooks 被删后伪造 `_IO_FILE` | 待补 |

## 元数据速查

```
64 位：chunk = align16(申请 + 8)，usable = chunk - 8
32 位：chunk = align8(申请 + 4)， usable = chunk - 4
最小 chunk：64 位 0x20 / 32 位 0x10

size 低 3 位（2.23）：
  bit0 PREV_INUSE   前一个 chunk 是否在用（1 = 在用）
  bit1 IS_MMAPPED
  bit2 NON_MAIN_ARENA

在用 chunk：后一个 chunk 的 prev_size 字段被前一个 chunk 借用
空闲 chunk：prev_size 记录前一个 chunk 的大小（用于向前合并）
```

## bin

| bin | 范围 | 特点 |
|---|---|---|
| tcache（2.26+） | ≤ 0x410 分档 | 每档 7 个，LIFO，无合并，**safe-linking 2.32+** |
| fastbin | ≤ 0x80（默认） | 单链表 LIFO，free 不合并，不检查 size 一致性（2.23） |
| unsorted bin | > 0x80 | 双向链表，**FIFO（先进先出）**，fd/bk 指向 `main_arena` → 泄漏来源 + unsorted bin attack |
| small / large bin | — | 排序更复杂，largebin attack 用的多 |

## 已做题目

| # | 题 | 考点 | 一句话 |
|---|---|---|---|
| [01](01-heapcreator-off-by-one.md) | heapcreator / chunk | off-by-one 改 size → 重叠 → 改 GOT | `edit` 多写 1 字节，把 `0x21` 改成 `0x41`，free 后重新 malloc 让结构体和内容重叠 |
| [02](02-heap-win-overflow.md) | heap-win | 菜单堆溢出改结构体函数指针 | `edit` 长度 0x90 > 数据块 0x40，越界写命中相邻结构体的函数指针 |
| [03](03-qwe-uaf-overlap.md) | qwe | UAF + 结构体/内容重叠 | free 后指针不置空，新内容块落回旧结构体，改函数指针 |
| [04](04-locker-heap-overflow.md) | locker | 堆溢出改函数指针 | 结构体 `{code[64]; func}`，溢出覆盖 action 指针 |
| [05](05-qaq-0ctf2016.md) | qaq（0CTF 2016） | 极小静态 ELF | 借用程序自带 syscall 包装函数拼 `execve` |
| [06](06-secretgarden-fastbin-dup-fake-chunk.md) | secretgarden（No PIE 版） | fastbin dup + 假块 + 改 GOT | double free 造环，把 fd 指向 `.got.plt` 前的假块（size 来自 `_DYNAMIC` 指针），`free@GOT` 改成 system |
| [07](07-bamboobox-unsafe-unlink.md) | bamboobox（DASCTF 版名 `qwq`） | off-by-one null + unsafe unlink | `change` 长度无校验 → 溢出；`\0` 清 chunk1 size 的 PREV_INUSE 造"前块空闲"；假块放用户区起点（`prev_size = size-0x10`）→ unlink 劫持 `itemlist[0].name` → 泄露 puts → `__free_hook = system` |

| [08](08-children-tcache-off-by-null-tcache-dup.md) | children_tcache（HITCON 2018 Quals） | off-by-null → 向后合并 → 重叠 → tcache dup → `__malloc_hook` | `strcpy` 自动补 `\0` 造成 off-by-null；伪造 `prev_size = 0x120` 触发向后合并把 B 包进 0x220 大块；切 0x100 后 remainder 的 fd 落在 B 指针上泄漏 libc（`-0x3ebca0`）；双释放造 tcache 自环 → 投毒 `__malloc_hook` → one_gadget（本 libc **0x4f3c2**） |

| [09](09-npuctf-easyheap-off-by-one-overlap-got.md) | npuctf_2020_easyheap（libc 2.27） | off-by-one 改 size → tcache 重叠 → 改 `free@GOT` | `edit` 写 `size+1`，把相邻 struct 的 size `0x21→0x41` 吃下 content 块；free/malloc 顺序相反把两块错位还回（struct←content1、content←struct1），content 压住 struct 头改 `ptr=free@got` → 泄露 libc → `free@got=system`，`delete` 里 `free("/bin/sh")` 触发 shell；size 白名单 0x18/0x38 卡在 fastbin，故不用 unsorted |

| [10](10-magicheap-unsorted-bin-attack.md) | magicheap（HITCON Training lab14，libc 2.23） | 溢出 → unsorted bin attack 写 magic | `edit` size 不校验 → 溢出；`heaparray` 是 `char*` 数组（无 struct）；free 0x90 块进 unsorted，溢出改 `bk=magic-0x10`（保留 size 0x91），malloc 触发 unlink 把 `main_arena+0x58` 写进 magic；菜单输 4869 → magic>0x1305 → `l33t()`=system；fastbin 打 magic 走不通（0x602098 是 completed 标志=0） |

| [11](11-heapstorm2-chunk-shrink-house-of-storm.md) | 0ctf_2018_heapstorm2（libc 2.23，Full RELRO） | off-by-null → chunk shrink 两次重叠 → largebin attack + unsorted bin attack = house of storm | 0x510 缩 0x500 后切 0x20+0x4e0；free 头 + 后块合并 0x530 把 chunk7 包住；第二次只切 0x50 留 0x4e0 的 L，U(0x4f0) 留 unsorted；改 `U.bk`、`L.bk`、`L.bk_nextsize` 后在 `malloc(0x48)` 时错位写 size=0x56，返回假块（数组前 0x10）；改数组任意读 → `__free_hook=system`；**0x55/0x56 概率，必须重试** |

## 学习顺序（自己排的）

```
hitcontraining_uaf → hacknote → bamboobox（已做 07：off-by-one null + unsafe unlink）→ magicheap
→ secretgarden（已做 06：double free + fastbin dup；BUUCTF 另有同名的 off-by-one + unlink 变体，待做）
→ tcache poisoning / unsorted bin attack
→ chunk shrink / house of storm（已做 11：largebin + unsorted 组合，概率重试）
→ 2.31+ 新检查 / safe-linking / FSOP
```
