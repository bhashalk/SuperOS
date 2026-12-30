# SuperOS M09 ring-3 isolation-checker program (hand-written).
# Linked at 0x400000 (the USER_CODE_VADDR every per-task address
# space maps at the same VA). Regenerate with scripts/build-user.sh.
#
# The kernel presets this task's private data page (VA 0x402000)
# with a per-task magic in the first dword before first run. The
# program copies the magic to the second dword, yields (letting
# the peer user task run its own copy), then re-reads both dwords:
# under per-task page tables each task still sees only its own
# magic. It reports via the write syscall and exits.
#
# Syscall ABI: rax = number, rdi/rsi/rdx = args; syscall clobbers
# rcx/r11 (rbx/r12d survive — the stub and dispatcher preserve the
# callee-saved set).
    .text
    .globl _start
_start:
    mov $0x402000, %rbx      # this task's data page
    mov (%rbx), %r12d        # preset magic
    mov %r12d, 4(%rbx)       # marker copy
    mov $2, %rax             # yield()
    syscall
    mov (%rbx), %eax
    cmp %r12d, %eax
    jne fail
    mov 4(%rbx), %eax
    cmp %r12d, %eax
    jne fail
    mov $1, %rax             # write(1, msg, len)
    mov $1, %rdi
    lea msg(%rip), %rsi
    mov $(msg_end - msg), %rdx
    syscall
    mov $0, %rax             # exit(0)
    xor %rdi, %rdi
    syscall
hang:
    jmp hang
fail:
    mov $1, %rax
    mov $1, %rdi
    lea failmsg(%rip), %rsi
    mov $(failmsg_end - failmsg), %rdx
    syscall
    mov $0, %rax
    xor %rdi, %rdi
    syscall
hang2:
    jmp hang2
msg:     .ascii "M09USER: isolation check ran\n"
msg_end:
failmsg: .ascii "M09USER: ISOLATION CHECK FAILED\n"
failmsg_end:
