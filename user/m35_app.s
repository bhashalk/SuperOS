# SuperOS M35 ring-3 ICMP ping application (hand-written).
# Linked at 0x400000 (USER_CODE_VADDR), like the other apps.
# Regenerate with scripts/build-user.sh.
#
# Parks in a blocking ipc_recv until the kernel sends the
# 16-byte request frame ({magic,0,0,0}), pings 10.0.2.2
# (the SLIRP host/gateway) via the ring-3 ping syscall
# (nr 11: icmp_ping(dst_ip_packed) -> rtt ticks or -1),
# reports {magic, echoes=1, rtt_ticks, pid} to task 0 over
# IPC, prints a progress line, and exits. In the degraded
# boot ARP never resolves, the syscall fails fast, and the
# app exits without reporting.
#
# Syscall ABI: rax = number, rdi/rsi/rdx = args; syscall
# clobbers rcx/r11. Mailbox frames (16 bytes, lib.rs):
# magic=0x4D333550, echoes, rtt_ticks, pid.
M35_MAGIC = 0x4D333550
SYS_ICMP_PING = 11
RESP_BUF = 0x402800
DST_PACKED = 0x0202000A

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
    cmp $M35_MAGIC, %eax
    jne .Lfail
    mov $SYS_ICMP_PING, %rax        # icmp_ping(10.0.2.2)
    mov $DST_PACKED, %rdi
    syscall                         # rax = rtt ticks, -1 on timeout
    cmp $-1, %rax
    je .Lfail
    mov %eax, %r13d                 # rtt ticks
    mov $3, %rax                    # getpid()
    syscall
    mov %eax, %r14d                 # pid
    movl $M35_MAGIC, RESP_BUF
    movl $1, RESP_BUF+4             # echoes received
    mov %r13d, RESP_BUF+8           # rtt ticks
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

okmsg:       .ascii "M35APP: ping ok\n"
okmsg_end:
failmsg:     .ascii "M35APP: ping failed\n"
failmsg_end:
