# SuperOS M34 ring-3 TCP server application (hand-written).
# Linked at 0x400000 (USER_CODE_VADDR), like the M18/M26/M29/M30/M32 apps.
# Regenerate with scripts/build-user.sh.
#
# Parks in a blocking ipc_recv until the kernel sends the
# 16-byte request frame ({magic,0,0,0}), then listens on TCP
# port 10009 via the ring-3 TCP server-echo syscall (nr 10:
# tcp_server_echo(port, buf, 512) -> payload len or -1).
# The CI host client connects through QEMU SLIRP hostfwd,
# sends the probe, reads the echo back, and closes; the
# kernel writes the received payload over the data buffer.
# Each listen attempt has the kernel's bounded 600-tick
# wait; the app retries up to 5 times (covering slow boot
# phases), then verifies the payload byte-for-byte,
# computes the shared wrapping byte-sum (lib.rs
# m34_checksum), reports {magic, echoed, checksum, pid} to
# task 0 over IPC (a zero frame when giving up), prints a
# progress line, and exits.
#
# Syscall ABI: rax = number, rdi/rsi/rdx = args; syscall
# clobbers rcx/r11. Mailbox frames (16 bytes, lib.rs):
# magic=0x4D333450, echoed, checksum, pid.
M34_MAGIC = 0x4D333450
SYS_TCP_SERVER_ECHO = 10
DATA_BUF = 0x402100
RESP_BUF = 0x402800
LISTEN_PORT = 10009
PROBE_LEN = 24

    .text
    .globl _start
_start:
.Lrecv_retry:
    mov $5, %rax                    # ipc_recv(RESP_BUF, 64)
    mov $RESP_BUF, %rdi
    mov $64, %rsi
    syscall                         # rax = frame len, or -1
    cmp $16, %rax
    je .Lgot_request
    cmp $-1, %rax                   # dispatcher timeout: park
    je .Lrecv_retry
    jmp .Lfail
.Lgot_request:
    mov RESP_BUF, %eax              # request magic
    cmp $M34_MAGIC, %eax
    jne .Lfail
    mov $5, %r12d                   # listen attempts left
.Llisten:
    mov $SYS_TCP_SERVER_ECHO, %rax  # tcp_server_echo(port, buf, cap)
    mov $LISTEN_PORT, %rdi
    mov $DATA_BUF, %rsi
    mov $512, %rdx
    syscall                         # rax = payload len, -1 on timeout
    cmp $PROBE_LEN, %rax
    je .Lgot_data
    dec %r12d                       # nobody connected (yet)
    jnz .Llisten
    jmp .Lgive_up
.Lgot_data:
    # verify DATA_BUF still equals the probe (host-sent)
    lea probe(%rip), %rsi
    mov $DATA_BUF, %rdi
    mov $PROBE_LEN, %rcx
.Lverify:
    movzbq (%rsi), %rax
    cmp %al, (%rdi)
    jne .Lgive_up
    inc %rsi
    inc %rdi
    dec %rcx
    jnz .Lverify
    xor %r13d, %r13d                # wrapping byte-sum of payload
    mov $DATA_BUF, %rsi
    mov $PROBE_LEN, %rcx
.Lsum:
    movzbq (%rsi), %rax
    add %eax, %r13d
    inc %rsi
    dec %rcx
    jnz .Lsum
    mov $3, %rax                    # getpid()
    syscall
    mov %eax, %r14d                 # pid
    movl $M34_MAGIC, RESP_BUF
    movl $PROBE_LEN, RESP_BUF+4     # echoed
    mov %r13d, RESP_BUF+8           # checksum
    mov %r14d, RESP_BUF+12          # pid
    mov $4, %rax                    # ipc_send(0, RESP_BUF, 16)
    xor %rdi, %rdi
    mov $RESP_BUF, %rsi
    mov $16, %rdx
    syscall
    mov $1, %rax                    # write(1, okmsg)
    mov $1, %rdi
    lea okmsg(%rip), %rsi
    mov $(okmsg_end - okmsg), %rdx
    syscall
    mov $0, %rax                    # exit(0)
    xor %rdi, %rdi
    syscall
.Lgive_up:
    mov $3, %rax                    # getpid()
    syscall
    movl $M34_MAGIC, RESP_BUF
    movl $0, RESP_BUF+4             # echoed = 0: give-up frame
    movl $0, RESP_BUF+8
    mov %eax, RESP_BUF+12           # pid
    mov $4, %rax                    # ipc_send(0, RESP_BUF, 16)
    xor %rdi, %rdi
    mov $RESP_BUF, %rsi
    mov $16, %rdx
    syscall
.Lfail:
    mov $1, %rax
    mov $1, %rdi
    lea failmsg(%rip), %rsi
    mov $(failmsg_end - failmsg), %rdx
    syscall
    mov $0, %rax                    # exit(1)
    mov $1, %rdi
    syscall
.Lhang:
    jmp .Lhang

probe:       .ascii "SuperOS M34 TCP server!\n"
okmsg:       .ascii "M34APP: tcp server echo ok\n"
okmsg_end:
failmsg:     .ascii "M34APP: tcp server echo failed\n"
failmsg_end:
