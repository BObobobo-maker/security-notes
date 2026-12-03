# 堆 bin 尺寸与容量 速查

> 用途：做题时判断"我这个块会进哪个 bin""tcache 满没满""free 之后去哪"。
> 全部按 **x86_64** 写（32 位把 0x20 系列除以 2 大致对应）。

---

## 一、先记住这条换算：申请大小 → chunk 大小

```
chunk_size = (malloc_size + 8) 向上对齐到 16 的倍数
usable     = chunk_size - 8        （能用的用户字节数）
```

例：

| malloc 申请 | +8 | 对齐后 chunk_size | usable |
|---|---|---|---|
| 0x10 | 0x18 | **0x20** | 0x18 |
| 0x18 | 0x20 | **0x20** | 0x18 |
| 0x68 | 0x70 | **0x70** | 0x68 |
| 0x78 | 0x80 | **0x80** | 0x78 |
| 0xf8 | 0x100 | **0x100** | 0xf8 |
| 0x100 | 0x108 | **0x110** | 0x108 |

**小技巧**：申请大小 `% 16 == 8` 时（0x18 / 0x68 / 0xf8 …），`usable == 申请大小`，
写满数据后 `\0` 正好落在下一个 chunk 的 size 字段 —— off-by-null 用的就是这个。

最小 chunk：**0x20**（64 位，`MINSIZE = 0x20`）

---

## 二、四个 bin 的尺寸分区（按 chunk size）

```
0x20 ────────── 0x80 ────────────── 0x400 ─────────── 0x20000 ──────→
      fastbin          smallbin           largebin         mmap 阈值
  (0x20~0x80)      (0x20~0x3f0)          (≥0x400)
      └──────────── 都有 tcache（0x20~0x410）────────────────┘
```

| bin | chunk size 范围 | bin 数量 | 结构 |
|---|---|---|---|
| **tcache** | `0x20 ~ 0x410` | 64 | 单向链表，每 size 最多 **7** 个 |
| **fastbin** | `0x20 ~ 0x80` | 7 | 单向链表，LIFO，**无数量上限** |
| **smallbin** | `0x20 ~ 0x3F0`（< 0x400） | 63 | 双向链表，按 size 精确分类 |
| **unsorted bin** | 所有非 fastbin 大小 | 1 | 双向链表（**FIFO，先进先出**），"刚 free 还没归类"的中转站 |
| **largebin** | `≥ 0x400` | 63 | 双向链表 + `fd_nextsize/bk_nextsize`，内部有序 |

**容易混的三点**：
1. **tcache 覆盖范围最大**（到 0x410），比 fastbin+smallbin 都宽。
2. fastbin 的 0x80 和 smallbin 的 0x80 **重叠**——同尺寸先看 tcache，再看 fastbin。
3. ≥ 0x20000（128 KB）默认走 **mmap**，压根不进堆；这块 free 时直接 `munmap`。

**取块顺序（别把 unsorted 当栈）**：
- **fastbin / tcache = LIFO（栈）**：后 free 的先被 malloc 拿走；
- **unsorted = FIFO（队列）**：先 free 的先被扫到（free 插头、malloc 取尾）。

---

## 三、tcache 细节（2.27）

堆上第一个 chunk（size 0x250）就是 `tcache_perthread_struct`：

```
偏移 0x00  counts[64]   // 每个 size 一个字节，值 0~7
偏移 0x40  entries[64]  // 每个 size 一个 8 字节链表头
```

**索引算法**（一定要会手算）：

```c
idx = (chunk_size - 0x20) / 0x10
```

| chunk_size | idx | chunk_size | idx |
|---|---|---|---|
| 0x20 | 0 | 0x100 | 14 |
| 0x30 | 1 | 0x110 | 15 |
| 0x90 | 7 | 0x410 | 63 |
| 0xa0 | 8 | 0x420 | 超出范围，不进 tcache |

- **每个 size 最多 7 个**（`mp_.tcache_count`），第 8 个 free 就往下走。
- **2.27 没有 key 字段** → 同一个 chunk free 两次可直接 dup。
- **2.29+ 有 key** → double free 报 `double free detected in tcache 2`。
- **2.32+ 有 safe-linking** → fd 存的是 `next ^ (chunk_addr >> 12)`。

---

## 四、fastbin 细节

```c
index = (chunk_size >> 4) - 2
```

| chunk_size | fastbin index |
|---|---|
| 0x20 | 0 |
| 0x30 | 1 |
| 0x40 | 2 |
| 0x50 | 3 |
| 0x60 | 4 |
| 0x70 | 5 |
| 0x80 | 6 |

- **LIFO**，单链，每节点 fd 在 user data 开头
- **分配时校验** `victim->size` 是否属于该 fastbin（所以假块 size 要伪造对）
- 数量无上限
- free 进 fastbin 的条件：`chunk_size <= global_max_fast`（默认 0x80）且 **tcache 已满**

---

## 五、free 一个 chunk 的完整判定顺序（背下来）

```
free(p)
 │
 ├─ size 太大 / mmap 出来的？ ──────────→ munmap，结束
 │
 ├─ tcache[idx] 没满（< 7）？ ───────────→ 进 tcache，结束
 │
 ├─ chunk_size ≤ 0x80？ ────────────────→ 进 fastbin，结束
 │
 ├─ 和 next chunk 相邻且 next 空闲？ ────→ 向后合并
 ├─ PREV_INUSE == 0（前一空闲）？ ──────→ 向前合并（**只跳一步**）
 │
 └─ 都不是 ─────────────────────────────→ 进 unsorted bin
```

**关键：合并是"跳一步"，不是"爬楼梯"**
```c
prevsize = prev_size(p);
p = chunk_at_offset(p, -prevsize);   // 一步跳到"前一块的头"
unlink_chunk(av, p);                 // 只对这块 unlink 一次，不递归
```
所以伪造 `prev_size` 要填 **"到目标空闲块头的总距离"**，不是"中间那块的大小"。

**关键：free 进 smallbin 是"两步"**
```
free → unsorted bin  →（下一次 malloc 触发 unsorted 扫描时）→ 归入 smallbin
```
free 完立刻看 smallbin 可能是空的，别以为没进去。

---

## 六、malloc 取块的顺序

```
malloc(n)
 │
 ├─ tcache[idx] 有货？ ──→ 直接弹一个，结束（**不再往下走**）
 │
 ├─ smallbin 里有正好这个 size 的？ ──→ 取一块（并把同 bin 剩余的批量搬进 tcache）
 │
 ├─ 处理 unsorted bin：逐个检查
 │     ├─ 正好够大 → 切（remainder 回 unsorted bin）
 │     └─ 不够/太小 → 归入 smallbin 或 largebin
 │
 ├─ binmap 找更大的 smallbin / largebin → 切
 ├─ 从 top 切
 └─ 都不行 → 扩展 top（sbrk）/ mmap
```

**两个高频坑**：
1. **tcache 命中就返回，`_int_malloc` 一行都不跑** —— 想触发 unsorted/smallbin 分支必须先清空或填满 tcache。
2. **切大块时的 remainder 一定回 unsorted bin**（不是 tcache，也不是 smallbin），所以 remainder 的 `fd/bk` 会变成 `main_arena` 相关地址 → **这就是 libc 泄漏的来源**。

---

## 七、做题常用操作（填空 tcache）

| 想干什么 | 怎么做 |
|---|---|
| 让某 size 的 free 落到 unsorted bin | 先 malloc 该 size **7 个**并 free 掉，把 tcache 填满 |
| 让某 size 的 free 落到 fastbin | 同上（fill 7），且 size ≤ 0x80 |
| 把 tcache 腾出位置好拿下一次 free | malloc 该 size 若干次，把 entries 弹空 |
| 让块进 smallbin | fill tcache → free → 再 malloc 别的大小触发 unsorted 归类 |

---

## 八、运行时验证（pwndbg / gdb）

```gdb
tcachebins          # 看每个 size 的 tcache 链表和数量
bins                # 看 fastbin/smallbin/unsorted/largebin
heap                # 按块列出整个堆
vis_heap_chunks     # 可视化（pwndbg）
p/x chunksize(0x555555...)# 看某地址所属 chunk 的 size
```

判读示例：

```
tcachebins
0x20 [  1]: 0x5555555592a0 ◂— 0x0
0x100 [  7]: 0x5555555592a0 —▸ 0x... —▸ ... —▸ 0x...
                ↑ 数字就是"这个 size 里存了几个"
```

`[7]` 就是满了，再 free 同 size 就会往下 / 走 unsorted 或 fastbin。

---

## 九、一页速背版

```
chunk = align16(malloc+8)      usable = chunk-8
最小 chunk 0x20
tcache  0x20~0x410  每个 7 个  单链  idx=(size-0x20)/0x10
fastbin 0x20~0x80   无上限     单链  校验 size
smallbin 0x20~0x3f0 精确分类   双链
largebin ≥0x400     内部有序   双链+nextsize
unsorted 1 个：free 中转站（FIFO，先进先出），切块的 remainder 回这里
mmap 阈值 0x20000（128KB）

free 顺序： mmap → tcache满? → fastbin? → 合并 → unsorted
malloc 顺序：tcache → smallbin → unsorted → largbin → top
合并只跳一步，prev_size = 到目标块头的总距离
```
