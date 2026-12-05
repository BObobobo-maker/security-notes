# house of storm 速查

> 一句话：**largebin attack 负责“造条件”（给假 chunk 伪造合法 size + 可写 bk），unsorted bin attack 负责“真分配”（让 malloc 返回假 chunk）**。
> 名字来自 0CTF 2018 Quals 的 heapstorm2；how2heap 的 `house_of_storm` 就是这套。

## 适用前提

1. glibc 2.23 / 2.27（2.26+ 有 tcache，流程会变；2.29+ 加了 `chunksize == prev_size` 等检查，chunk shrink 那半会先挂）；
2. 能同时控制**一个 unsorted 里的 chunk（U）**和**一个 largebin 里的 chunk（L）**的 `fd/bk/bk_nextsize`（靠堆重叠拿到）；
3. `U` 比 `L` 大，且两者在**同一个 largebin 索引**里、但**大小不同**（第 2 条 reasons 见下）；
4. 假 chunk 所在地址的 size 字段能被“错位写”成合法值，且它的 bk 能指向一块可写内存。

## 三步操作

| 步 | 改谁 | 改成什么 | 目的 |
|---|---|---|---|
| 1 | U（unsorted 那个块） | `U.bk = fake_chunk` | unsorted 链下一块变成假块 |
| 2 | L（largebin 那个块） | `L.bk = fake_chunk + 8` | 插入时 `bck->fd = victim` 写到 `fake_chunk + 0x18`（= 假块 bk） |
| 3 | L（largebin 那个块） | `L.bk_nextsize = fake_chunk - 0x18 - 5` | 插入时 `X->fd_nextsize = victim` 错位写到 `fake_chunk + 3`，让 size 变成 `0x56` |
| 4 | — | `malloc(0x48)` | 触发：U 进 largebin（攻击生效）→ unsorted 每轮取到假块 → size 0x50 正好命中 |

## 两条写的落点公式

```
要写到地址 A 的 fd 字段          → 让 X = A - 0x10
要写到地址 A 的 fd_nextsize 字段  → 让 X = A - 0x20
```

- 写假块 size：目标是 `fake_chunk + 8`，但**故意错位 3 字节**从 `fake_chunk + 3` 开始写 8 字节 → 堆地址的第 6 字节（0x55/0x56）落在 size 最低字节 → `size = 0x56`；
  所以 `bk_nextsize = (fake_chunk + 3) - 0x20 = fake_chunk - 0x18 - 5`；
- 写假块 bk：目标是 `fake_chunk + 0x18`，`bk = (fake_chunk + 0x18) - 0x10 = fake_chunk + 8`。

## 为什么 size 要 = 0x56

- `0x56 & ~7 = 0x50` → chunksize 0x50，正好给 `malloc(0x48)`；
- `0x2` = IS_MMAPPED、`0x4` = NON_MAIN_ARENA：malloc 返回前的
  `assert(!mem || chunk_is_mmapped(mem2chunk(mem)) || av == arena_for_chunk(mem2chunk(mem)))`
  靠 `IS_MMAPPED` 短路才能过；
- 堆地址非零最高字节在 ASLR 下是 **0x55 或 0x56**：0x55 → `IS_MMAPPED` 为 0 → 崩，**只有 0x56 能成 → 约一半概率，必须重试**。

## 为什么 U 和 L 要“同 bin 不同大小”

largebin 插入时：
- 若 `size == fwd->size`：走 `fwd = fwd->fd`，**跳过 fd_nextsize 维护，错位写不会发生**；
- 只有大小不相等，才走 `victim->bk_nextsize = fwd->bk_nextsize; ... fwd->bk_nextsize = victim; victim->bk_nextsize->fd_nextsize = victim;` 这一套。

0x4e0 和 0x4f0 同属 largebin `0x4c0~0x4ff` 那一档，差 0x10 → 满足“同 bin 不同大小”。

## 两个容易混的点

1. **fd/bk 是 bin 链表指针，不是“前后 chunk”**：bin 是循环双向链表，头在 `main_arena`；只有一块时 `fd = bk = bin 头`。所以“一块 largebin 也有前后”。
2. **largebin 单块时** `fd_nextsize/bk_nextsize` 没意义（glibc 插入第二块时才读 `fwd->bk_nextsize`）——这正好是我们劫持的入口。

## 和 unsorted bin attack 的区别

| | 常规 unsorted bin attack | house of storm |
|---|---|---|
| 写什么 | `bck->fd = main_arena+0x58`（写一个 libc 地址到目标） | 不满足于写值，而是**让 malloc 把 fake chunk 分配出来** |
| 需要 | 一个 unsorted 空闲块 + 改 bk | unsorted + largebin 两块配合 + 假块 size 合法 |

## 自检清单（打完没 shell 先查这几条）

- [ ] 堆地址第 6 字节是不是 0x56（`x/gx fake_chunk+8` 看 size 是不是 0x56）
- [ ] `U` 和 `L` 大小是否不同、是否同 largebin 索引
- [ ] `L.bk_nextsize` 是不是刚好 `fake_chunk-0x18-5`（错位 3 字节别算错）
- [ ] 假块 bk 是否被写成可写堆地址（不是 0）
- [ ] 请求大小是否正好等于假块 chunksize（0x48 → 0x50）
- [ ] libc 偏移是否按题目 libc 标定过
