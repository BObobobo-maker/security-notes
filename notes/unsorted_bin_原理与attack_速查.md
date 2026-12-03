# unsorted bin 原理与 attack 速查

> 结论先行：**小块走 fastbin（栈/LIFO，不合并），大块走 unsorted（队/FIFO，malloc 时再分拣）。
> unsorted bin attack = 利用"重链接"那行 `bck->fd = unsorted` 的一次任意写。**

## 1. free() 的分叉（先定死：不是"都进 unsorted"）

```
free(p):
  chunk size <= 0x80 (get_max_fast)  →  fastbin（单链表，不合并）
  chunk size >  0x80                 →  unsorted bin（先尝试合并，再进 unsorted）
```

## 2. 三种 bin 顺序对比（别把 unsorted 当栈）

| bin | 结构 | 取块顺序 | 覆盖大小 | 合并相邻 |
|---|---|---|---|---|
| fastbin | 单链表 | **LIFO（栈）** | ≤ 0x80 | 否 |
| unsorted | 双链表 | **FIFO（队列）** | > 0x80 | 是 |
| tcache（2.26+） | 单链表 | LIFO（栈） | ≤ 0x410 | 否 |

- fastbin / tcache：后 free 的先被拿走（栈），图快，不合并；
- unsorted：先 free 的先被扫到（队），用途是"暂存 + malloc 时再分拣"。

## 3. unsorted bin 的结构（哨兵 + fd/bk）

`unsorted_chunks(av)` 是 main_arena 里的**哨兵（假块头）**，地址 = `&main_arena.bins[0] - 0x10`。

```
unsorted->fd = 链表头（最新 free 的那块）
unsorted->bk = 链表尾（最老 free 的那块）
```

- free 时：新块插到 **fd 侧（头）**；
- malloc 时：从 **bk 侧（尾）** 摘块 → 所以是 FIFO。

## 4. unsorted unlink（完整代码，别漏 return）

```c
victim = unsorted->bk;            // 取尾端 —— 这块就是最后要 return 给你的
bck    = victim->bk;
if (victim->size 非法) 报错;       // 只校验 size
unsorted->bk = bck;               // 摘除
bck->fd = unsorted;               // 重链接 ← ★ 这里产生任意写
if (size == nb)
    return chunk2mem(victim);     // 精确命中，直接返回 victim
```

关键三点：

1. **取块走 `bk`，不走 `fd`**——`fd` 只在"摘除后重链接"时被写一次；
2. unlink 只读 `bk` + 校验 `size`，**`victim->fd` 全程不被读/写**（所以溢出时 fd 填啥都行）；
3. `bck->fd = unsorted` 就是把 `main_arena + 0x58` 写进 `bck->fd` 的原语 = **unsorted bin attack**。

## 5. unsorted bin attack 模板

1. free 一个 >0x80 的块 → 进 unsorted（fd = bk = `main_arena+0x58`）；
2. 溢出改它的 `bk = target - 0x10`（**同时保留 size**，如 0x91）；
3. malloc 触发 unlink → `(target-0x10)->fd = target = main_arena+0x58`。

要点：不需要 leak libc 基址，因为写进去的是 `main_arena+0x58` 这个"巨大地址"，只要目标变量要的是一个"很大的值"（如过 `magic > 0x1305` 这种判断），就够用。

## 6. 实例：magicheap（HITCON Training lab14）

- 无 show、无 UAF，唯一漏洞是 edit 的 size 不校验 → 溢出；
- `magic = 0x6020a0`，`l33t() = system("/bin/sh")`，触发 = 菜单输 `4869(0x1305)` 且 `magic > 0x1305`；
- **fastbin 打 magic 走不通**：假块 size 在 `0x602098`（= `completed` 标志，值为 0）→ 校验必崩；
- 正解：`add(0x80)` 造 0x90 块进 unsorted → 溢出改 bk = `0x602090`（magic-0x10）→ `add(0x80)` 触发 unlink → magic = main_arena+0x58 → 输 4869 弹 shell。

完整 exp 见 `CTF_exp汇总_离线\25_magicheap_2.23\01_WP.md`。
