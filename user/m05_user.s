# SuperOS M05 ring-3 test program (TINY, hand-written).
# Linked at physical 0x400000 (identity-mapped, executable).
# Regenerate user/m05_user.bin with scripts/build-user.sh.
#
# Syscall ABI (see syscall_dispatch in kernel/src/main.rs):
#   rax = number, rdi/rsi/rdx = args; syscall clobbers rcx/r11.
#   0 exit, 1 write(fd=1, buf, len), 4 ipc_send(task, buf, len),
#   5 ipc_recv(buf, cap) -> len in rax (u64::MAX on timeout)
    .text
    .globl _start
_start:
    # write(1, msg, msg_end - msg)
    mov $1, %rax
    mov $1, %rdi
    lea msg(%rip), %rsi
    mov $(msg_end - msg), %rdx
    syscall
    # ipc_send(0, ping, 4)   -- task 0 is the bootstrap task
    mov $4, %rax
    xor %rdi, %rdi
    lea ping(%rip), %rsi
    mov $4, %rdx
    syscall
    # len = ipc_recv(buf, 64)
    mov $5, %rax
    lea buf(%rip), %rdi
    mov $64, %rsi
    syscall
    # write(1, buf, len)     -- preserve returned length in rdx
    mov %rax, %rdx
    mov $1, %rax
    mov $1, %rdi
    lea buf(%rip), %rsi
    syscall
    # exit(0)
    mov $0, %rax
    xor %rdi, %rdi
    syscall
hang:
    jmp hang
msg:     .ascii "USER: hello from ring3\n"
msg_end:
ping:    .ascii "PING"
buf:     .skip 64
