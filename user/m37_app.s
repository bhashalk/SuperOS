# SuperOS M37 ring-3 DNS application (hand-written).
# Linked at 0x400000 (USER_CODE_VADDR), like the other apps.
# Regenerate with scripts/build-user.sh.
#
# Parks in a blocking ipc_recv until the kernel sends the
# 16-byte request frame ({magic,0,0,0}), copies the name
# "example.com" into its data page, and resolves it via the
# ring-3 DNS syscall (nr 12: dns_resolve(name_buf, len) ->
# packed IPv4 (LE bytes) or -1; the kernel queries the
# SLIRP DNS server 10.0.2.3:53 through the retained stack).
# Sanity-checks the answer (nonzero, not the DNS server
# itself), reports {magic, packed_ip, rcode=0, pid} to
# task 0 over IPC, prints a progress line, and exits. In
# the degraded boot the query times out boundedly and the
# app exits without reporting.
#
# Syscall ABI: rax = number, rdi/rsi/rdx = args; syscall
# clobbers rcx/r11. Mailbox frames (16 bytes, lib.rs):
# magic=0x4D333650, packed_ip, rcode, pid.
M37_MAGIC = 0x4D333650
SYS_DNS_RESOLVE = 12
DATA_BUF = 0x402100
RESP_BUF = 0x402800
NAME_LEN = 11                         # "example.com"
DNS_SERVER_PACKED = 0x0302000A        # 10.0.2.3 as LE u32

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
    cmp $M37_MAGIC, %eax
    jne .Lfail
    lea name(%rip), %rsi            # copy "example.com" -> DATA_BUF
    mov $DATA_BUF, %rdi
    mov $NAME_LEN, %rcx
.Lcopy:
    movzbq (%rsi), %rax
    mov %al, (%rdi)
    inc %rsi
    inc %rdi
    dec %rcx
    jnz .Lcopy
    mov $SYS_DNS_RESOLVE, %rax      # dns_resolve(buf, len)
    mov $DATA_BUF, %rdi
    mov $NAME_LEN, %rsi
    syscall                         # rax = packed ip, -1 on failure
    cmp $-1, %rax
    je .Lfail
    test %eax, %eax                 # 0.0.0.0 is never an answer
    je .Lfail
    cmp $DNS_SERVER_PACKED, %eax    # nor is the DNS server itself
    je .Lfail
    mov %eax, %r13d                 # packed ip
    mov $3, %rax                    # getpid()
    syscall
    mov %eax, %r14d                 # pid
    movl $M37_MAGIC, RESP_BUF
    mov %r13d, RESP_BUF+4           # packed ip
    movl $0, RESP_BUF+8             # rcode 0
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

name:        .ascii "example.com"
okmsg:       .ascii "M37APP: dns resolved ok\n"
okmsg_end:
failmsg:     .ascii "M37APP: dns resolve failed\n"
failmsg_end:
