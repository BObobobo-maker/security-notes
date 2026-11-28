# pwntools 收发陷阱（recv / recvuntil / recvn）

> 2026-11-28 bamboobox 实战踩坑：`recv(6)` 取 libc 地址，结果地址错了 8 位。

## 一、`recv(n)` 是"最多 n 字节"，不是"正好 n 字节"

```python
leak = p.recv(6)        # ⚠️ 可能只返回 3~5 字节（TCP 分段 / 数据还没到齐）
```

pwntools 底层是 `socket.recv(n)` 语义：**返回当前可用的数据，最多 n 字节**。

后果：

```python
leak = p.recv(6)                     # 实际只拿到 4 字节
puts_addr = u64(leak.ljust(8, b'\x00'))   # 被补了 4 个 \x00 → 地址完全错
# 而且剩下没读的字节还在缓冲区 → 后面所有 recvuntil 全部错位
```

## 二、三种写法的区别

| 写法 | 语义 | 稳不稳 |
|---|---|---|
| `p.recv(n)` | **最多** n 字节，有多少拿多少 | ❌ 会短读 |
| `p.recvn(n)` | **正好** n 字节，不够就阻塞等待 | ✅ 推荐 |
| `p.recvuntil(delim)` | 循环读到分隔符出现为止 | ✅ 推荐 |
| `recvuntil` + 切片 | 先拿到整段，再 `find` + 切片 | ✅ 最稳，推荐用于含二进制的内容 |

## 三、正确写法（泄露 libc 地址）

```python
# 写法 1：recvn
p.recvuntil(b'1 : ')
leak = p.recvn(6)                 # 一定拿到 6 字节

# 写法 2：整段 + find（最稳，不怕空格/前缀差异）
raw = p.recvuntil(b'2 :', timeout=3)
i = raw.find(b'1 : ')
leak = raw[i + 4:i + 10]

# 通用校验
print(leak.hex())                          # libc 地址末字节必须是 7f
base = u64(leak.ljust(8, b'\x00')) - 0x6f690
print(hex(base))                           # 必须以 000 结尾（页对齐）
```

## 四、其他常见陷阱

| 陷阱 | 说明 |
|---|---|
| `recvuntil(b'1 :')` 少写末尾空格 | 缓冲区下一位是 `' '`(0x20)，后续整体左移 1 字节 |
| `sendline` 发二进制内容 | 多送一个 `\n`，长度不对 → 布局错乱；用 `send`/`sendafter` |
| `recvline()` 取地址 | 地址里可能含 `\n` 以外的 0x00（截断），不可靠 |
| 拼 `p64()` 进 payload 后又 `sendline` | 同上，长度多 1 |
| `recv()` 不带参数 | 等于 `recv(4096)`，一次性吞掉后续菜单，导致解析崩 |

## 五、一句话

> **要"正好 n 字节"就用 `recvn(n)`；要"遇到标记为止"就用 `recvuntil`；要解析二进制内容就"整段收 + find + 切片"。**
> **`recv(n)` 永远不能假设它返回 n 字节。**
