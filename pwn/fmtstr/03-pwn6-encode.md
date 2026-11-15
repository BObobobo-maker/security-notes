# pwn6（Bugku encode system）—— 本地 + 远程都拿到 shell

> 本地：Kali 虚拟机（glibc 2.4x），**连跑 3 次全部成功**
> 远程：`HOST:PORT`，**成功拿到 flag：`flag{***}`**
>
> 两个环境栈布局不同，所以是两份脚本，**不能混用**。

---

## 一、怎么跑

### 本地（Kali 里跑）

```bash
cd 放 pwn6 的目录
python3 利用脚本_pwn6.py
```

只改文件开头两处：

```python
BIN  = './pwn6'
LIBC = '/usr/lib/x86_64-linux-gnu/libc.so.6'
```

### 远程（Windows/Kali 都行，脚本自带 libc 偏移）

```bash
python3 利用脚本_pwn6_远程.py
```

改文件开头三处：

```python
HOST = 'xxx'        # 题目地址
PORT = 0            # 题目端口
RUN_CMD = b'echo PWNED; cat /flag* 2>&1'   # 拿到 shell 后自动执行；None = 手动交互
```

跑完打印 `===== shell 输出 =====` 然后进 interactive。
（远程容器里 `/dev/null` 不可写，`2>/dev/null` 会报 Permission denied，用 `2>&1`。）

---

## 二、利用链（4 步）

| 步骤 | 功能 | 干了什么 |
|---|---|---|
| 1 | `1,encode1` | key 发 `\x00`（异或和为 0），消息 = `0x140` 填充 + 8 字节大数 → **溢出全局计数器 `0x201700`**，程序不再一轮退出（计数器初值 1） |
| 2 | `2,encode2` | `printf(buf1)` 是漏洞点，但 buf1 在 `.bss` **不在栈上** → 只用来**泄漏**地址 |
| 3 | `2,encode2` ×多轮 | **指针链写 GOT**：`%A$hhn` 改 B 槽的值，`%B$hhn` 改 C 槽的值，`%C$hhn` 写任意地址 |
| 4 | `3,encode3` | 输入 `rotl2("/bin/sh\0")` → 解码后栈上是 `/bin/sh` → 原来的 `strcpy(buf, ...)` 变成 `system(buf)` → shell |

固定的内存偏移（相对 PIE，两环境一样）：

```
全局缓冲区  = 0x2015c0
主循环计数器 = 0x201700（缓冲区 + 0x140）
strcpy@got  = 0x201580
printf@got  = 0x201548
main        = 0xde8
```

---

## 三、两个环境的关键差异（换环境必须重扫）

| 项 | 本地 Kali | 远程 HOST:PORT |
|---|---|---|
| 指针链下标 A/B/C | **46 / 50 / 54** | **14 / 50 / 54** |
| A 指向哪 | 写多了会踩到**保存的 rbp** → 安全 | 写多了会踩到 main 的 `scanf` 局部变量 → **必须从高字节往低字节写** |
| PIE 泄漏 | 直接读 `/proc/<pid>/maps` | `arg51 - 0xe5b`（main 里 `call sub_ccd` 的返回地址） |
| libc 泄漏 | 同上，读 maps | 不需要泄漏 libc！改成读 `printf@got`：`%54$s` 把 GOT 内容当字符串打出来 |
| 远程 libc | 本机自带 | **libc6_2.23-0ubuntu11.2_amd64** |
| libc 偏移 | — | printf `0x55810`、system `0x453a0` |
| 验证 | 3/3 | 2/2（第二次直接 cat 出 flag） |

> **远程为什么不走 libc 泄漏**：远程 libc 版本要先确定，而 `%54$s` 走 GOT 直接读 `printf` 的真实地址更省事：
> `libc_base = printf_real - 0x55810`，`system = libc_base + 0x453a0`。
> 确定 libc 版本的方法见 `09_离线小工具/查libc版本_脚本.py`（libc.rip 用 printf/read/puts/setbuf 四个符号唯一命中）。

---

## 四、远程脚本的三个特殊处理（最容易翻车的地方）

1. **第一步写 arg54 的字节要倒序（5→0）**
   远程 A=14 写的是 main 栈帧里的位置，main 后面还会执行 `scanf("%d", &rbp-4)`，
   它会把槽 54 的低 4 字节踩掉。所以先把高字节写好、最后写低字节，`scanf` 之后再写剩下的就来不及了
   —— 换个说法：**先写高字节，把低字节留到最后**，避免被覆盖。
2. **每轮 encode2 都要补 `\x00` 结尾**
   buf1 是全局缓冲区，上一轮长格式串会残留在后面；不补 NUL，printf 会接着解析旧字节（实测多打印一个 `%54$p`）。
3. **payload 一次 `send` 发完，不要 `sendline`**
   `read` 读到"当前可用"就返回，`\n` 也会被当成数据。

---

## 五、踩过的坑（通用）

1. **`remote` 对象没有 `pid`**：本地脚本里 `io.pid` 必须加 `if not IS_REMOTE:`，否则报
   `AttributeError: 'remote' object has no attribute 'pid'`。远程版单独写，不走 maps。
2. **发 encode2 前要 rotr2，发 encode3 前要 rotl2**（程序对 encode2 输入做 rotl2、对 encode3 做 rotr2）。
3. **`strcpy` 的 GOT 可写**：这题 `No RELRO`；Full RELRO 这条路直接不通。
4. **gdb 里用文件重定向喂输入会错位**：`read()` 从普通文件会读满请求长度，导致 key 多吃 31 字节；
   要用 **FIFO 分阶段喂**（见 `找指针链_gdb脚本.py` 思路）。
5. gdb 打断点时用 `gdb -nx`，否则 pwndbg 的 `commands + continue` 会报 DEADLOCK。
6. 远程容器里 `id` 可能不存在（`/bin/sh: 1: id: not found`），验证 shell 用 `echo PWNED` 更稳。

---

## 六、文件说明

| 文件 | 用途 |
|---|---|
| `利用脚本_pwn6.py` | **本地**完整 exp，已实测 3/3 拿 shell（用 /proc/maps 拿基址） |
| `利用脚本_pwn6_远程.py` | **远程**完整 exp，已实测拿 flag（自带 libc 2.23 偏移，纯泄漏，无 maps） |
| `扫描参数_脚本.py` | 不用 gdb，分批泄漏参数、验证指针链（**换环境先跑它**，确认 A/B/C 和泄漏下标） |

gdb 精确 dump 用的命令（可选）：

```bash
mkfifo /tmp/pipe
python3 喂输入.py &          # 分阶段写 "1\n"、key、0x148 消息、"2\n"、消息
gdb -q -nx -batch -x dump.py --args ./pwn6   # dump.py 里 break printf，第二次命中时打印参数区
```
