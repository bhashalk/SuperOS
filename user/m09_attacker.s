# SuperOS M09 ring-3 attacker program (hand-written).
# Linked at 0x400000. Regenerate with scripts/build-user.sh.
#
# Two attacks, in order:
# 1. write(1, 0x100000, 4) — ask the kernel to copy from a
#    supervisor identity address. The syscall validator must
#    reject it (return -1) without dereferencing. The outcome
#    letter ('R' rejected / '!' went through) is stored in the
#    task's data page and sent to the bootstrap task via
#    ipc_send(0, data, 8) together with an "EVIL" tag.
# 2. A direct ring-3 store to the supervisor VA 0x100000. With
#    supervisor-only identity leaves this must raise #PF
#    (user + write + not-present), and the kernel must
#    terminate this task — recorded against it — while the
#    rest of the system keeps booting. The exit below is
#    unreachable when isolation works.
    .text
    .globl _start
_start:
    mov $0x402000, %rbx            # this task's data page
    mov $1, %rax                   # write(fd=1, buf=0x100000, len=4)
    mov $1, %rdi
    mov $0x100000, %rsi
    mov $4, %rdx
    syscall                        # expect rax = -1 (rejected)
    mov $0x52, %edx                # 'R' = rejected (default)
    cmp $4, %rax                   # success would return len=4
    jne 1f
    mov $0x21, %edx                # '!' = kernel copied it!
1:
    mov %dl, 4(%rbx)               # data[4] = outcome letter
    movl $0x4c495645, (%rbx)       # data[0..4] = "EVIL"
    mov $4, %rax                   # ipc_send(0, data, 8)
    xor %rdi, %rdi
    mov %rbx, %rsi
    mov $8, %rdx
    syscall
    mov $0x100000, %rcx            # supervisor VA
    movb $1, (%rcx)                # ring-3 write -> #PF -> terminated
    mov $0, %rax                   # exit(0) — unreachable if isolated
    xor %rdi, %rdi
    syscall
hang:
    jmp hang
