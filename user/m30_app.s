# SuperOS M30 ring-3 networking application (hand-written).
# Linked at 0x400000 (USER_CODE_VADDR), like the M18/M26/M29 apps.
# Regenerate with scripts/build-user.sh.
#
# Parks in a blocking ipc_recv until the kernel sends the
# 16-byte request frame ({magic,0,0,0}), copies the probe
# payload into its data page, and sends it to the host UDP
# echo service (10.0.2.2:10008 through SLIRP) via the
# ring-3 UDP round-trip syscall (nr 8: udp_roundtrip(
# packed_addr, buf, len) -> reply len or -1; packed_addr =
# dst_port<<32 | dst_ip LE bytes, the reply overwrites buf
# in place). Verifies the echoed bytes in its buffer,
# computes the shared wrapping byte-sum (lib.rs
# m30_checksum), reports {magic, sent, checksum, pid} to
# task 0 over IPC, prints a progress line, and exits.
#
# Syscall ABI: rax = number, rdi/rsi/rdx = args; syscall
# clobbers rcx/r11. Mailbox frames (16 bytes, lib.rs):
# magic=0x4D333050, sent, checksum, pid.
M30_MAGIC = 0x4D333050
SYS_UDP_ROUNDTRIP = 8
DATA_BUF = 0x402100
RESP_BUF = 0x402800
DST_PACKED = 0x27180202000A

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
    cmp $M30_MAGIC, %eax
    jne .Lfail
    # copy probe -> DATA_BUF (the reply overwrites it)
    lea probe(%rip), %rsi
    mov $DATA_BUF, %rdi
    mov $(probe_end - probe), %rcx
.Lcopy:
    movzbq (%rsi), %rax
    mov %al, (%rdi)
    inc %rsi
    inc %rdi
    dec %rcx
    jnz .Lcopy
    mov $SYS_UDP_ROUNDTRIP, %rax    # udp_roundtrip(packed, buf, len)
    mov $DST_PACKED, %rdi           # 10.0.2.2:10008 packed
    mov $DATA_BUF, %rsi
    mov $(probe_end - probe), %rdx
    syscall                         # rax = reply len, -1 error
    cmp $(probe_end - probe), %rax
    jne .Lfail
    # verify DATA_BUF still equals the probe (echo check)
    lea probe(%rip), %rsi
    mov $DATA_BUF, %rdi
    mov $(probe_end - probe), %rcx
.Lverify:
    movzbq (%rsi), %rax
    cmp %al, (%rdi)
    jne .Lfail
    inc %rsi
    inc %rdi
    dec %rcx
    jnz .Lverify
    xor %r13d, %r13d                # wrapping byte-sum of echo
    mov $DATA_BUF, %rsi
    mov $(probe_end - probe), %rcx  # loop counter (no syscalls
.Lsum:                              # inside this loop)
    movzbq (%rsi), %rax
    add %eax, %r13d
    inc %rsi
    dec %rcx
    jnz .Lsum
    mov $3, %rax                    # getpid()
    syscall
    mov %eax, %r14d                 # pid
    movl $M30_MAGIC, RESP_BUF
    movl $(probe_end - probe), RESP_BUF+4   # sent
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

probe:       .ascii "SuperOS M30 UDP echo!\n"
probe_end:
okmsg:       .ascii "M30APP: udp echo ok\n"
okmsg_end:
failmsg:     .ascii "M30APP: udp echo failed\n"
failmsg_end:
