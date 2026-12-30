# SuperOS M18 ring-3 service application (hand-written).
# Linked at 0x400000 (USER_CODE_VADDR), like the M09 pair.
# Regenerate with scripts/build-user.sh.
#
# The app is created at scheduler init and parks in a blocking
# ipc_recv (the dispatcher's timeout returns -1; we retry, so
# the park is indefinite until the kernel sends a request).
# Each round it: validates the request magic/op, computes the
# response value for the op (SUM: arg*33+pid, XOR: arg^(arg<<7)
# ^pid -- identical transforms in lib.rs m18_app_value), folds
# the rotate-xor checksum (rol5 chain, lib m18_app_checksum),
# ipc_sends the 24-byte response to task 0 (the bootstrap /
# integration task), and writes a progress line. Eight rounds
# run (the M21 soak: SUM/XOR alternating, kernel-chosen args),
# then the app reports done and exits.
#
# Syscall ABI: rax = number, rdi/rsi/rdx = args; syscall clobbers
# rcx/r11 (callee-saved registers survive, as in m09_generic).
# Mailbox frames (lib.rs): request  = magic, op, arg, reserved
#                           response = magic, op, pid, arg, value,
#                                      checksum
M18_MAGIC = 0x4D313850
REQ_BUF   = 0x402000
RESP_BUF  = 0x402100

    .text
    .globl _start
_start:
    mov $8, %ebp            # M21 soak: 8 rounds (rbp survives
                            # syscalls; round uses rbx,r12-r15)
    mov $1, %r13d           # expected op, toggles 1<->2
.Lnext_round:
    call round
    xor $3, %r13d
    dec %ebp
    jnz .Lnext_round
    mov $1, %rax            # write(1, donemsg)
    mov $1, %rdi
    lea donemsg(%rip), %rsi
    mov $(donemsg_end - donemsg), %rdx
    syscall
    mov $0, %rax            # exit(0)
    xor %rdi, %rdi
    syscall
hang:
    jmp hang

# round: one blocking request/response exchange. r13 = expected
# op on entry; clobbers caller-saved regs, preserves r12-r15 use.
round:
    push %rbx
    push %r12
    push %r13
    push %r14
    push %r15
.Lrecv_retry:
    mov $5, %rax            # ipc_recv(REQ_BUF, 64)
    mov $REQ_BUF, %rdi
    mov $64, %rsi
    syscall                 # rax = frame len, or -1 on timeout
    cmp $16, %rax
    je .Lgot_request
    cmp $-1, %rax           # dispatcher timeout: park again
    je .Lrecv_retry
    jmp .Lround_fail
.Lgot_request:
    mov REQ_BUF, %eax       # magic
    cmp $M18_MAGIC, %eax
    jne .Lround_fail
    mov REQ_BUF+4, %ebx     # op
    mov REQ_BUF+8, %r12d    # arg
    cmp %r13d, %ebx         # op matches this round?
    jne .Lround_fail
    mov $3, %rax            # getpid()
    syscall
    mov %eax, %r14d         # pid
    # value: op==1 ? arg*33+pid : arg ^ (arg<<7) ^ pid
    cmp $1, %ebx
    je .Lsum
    mov %r12d, %eax
    shl $7, %eax
    xor %r12d, %eax
    xor %r14d, %eax
    mov %eax, %r15d
    jmp .Lhave_value
.Lsum:
    mov %r12d, %eax
    imul $33, %eax
    add %r14d, %eax
    mov %eax, %r15d
.Lhave_value:
    # checksum: c = magic; c = rol5(c)^op; ^pid; ^arg; ^value
    mov $M18_MAGIC, %eax
    rol $5, %eax
    xor %ebx, %eax
    rol $5, %eax
    xor %r14d, %eax
    rol $5, %eax
    xor %r12d, %eax
    rol $5, %eax
    xor %r15d, %eax
    movl %eax, RESP_BUF+20  # checksum (store before syscalls)
    movl $M18_MAGIC, RESP_BUF
    mov %ebx, RESP_BUF+4    # op
    mov %r14d, RESP_BUF+8   # pid
    mov %r12d, RESP_BUF+12  # arg
    mov %r15d, RESP_BUF+16  # value
    mov $4, %rax            # ipc_send(0, RESP_BUF, 24)
    xor %rdi, %rdi
    mov $RESP_BUF, %rsi
    mov $24, %rdx
    syscall
    mov $1, %rax            # write(1, round line)
    mov $1, %rdi
    cmp $1, %ebx
    je .Lmsg1
    lea msg2(%rip), %rsi
    mov $(msg2_end - msg2), %rdx
    jmp .Lwrite_done
.Lmsg1:
    lea msg1(%rip), %rsi
    mov $(msg1_end - msg1), %rdx
.Lwrite_done:
    syscall
    pop %r15
    pop %r14
    pop %r13
    pop %r12
    pop %rbx
    ret
.Lround_fail:
    lea failmsg(%rip), %rsi
    mov $1, %rax
    mov $1, %rdi
    mov $(failmsg_end - failmsg), %rdx
    syscall
    mov $0, %rax            # exit(1) -- kernel sees the failure
    mov $1, %rdi
    syscall
hang2:
    jmp hang2

msg1:     .ascii "M18APP: round1 replied\n"
msg1_end:
msg2:     .ascii "M18APP: round2 replied\n"
msg2_end:
failmsg:  .ascii "M18APP: round failed\n"
failmsg_end:
donemsg:  .ascii "M18APP: done\n"
donemsg_end:
