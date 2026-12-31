# SuperOS M51 ring-3 mkdir/rmdir application (hand-written).
# Linked at 0x400000 (USER_CODE_VADDR), like the other apps.
# Regenerate with scripts/build-user.sh.
#
# Parks in a blocking ipc_recv until the kernel sends the
# 16-byte request frame ({magic,0,0,0}), then creates
# /M51DIR through the ring-3 mkdir syscall (nr 20), reads
# the kernel-seeded /M51DIR/PROBE.TXT back through
# SYS_READ_FILE (nr 6), verifies the content byte-for-byte,
# reports {magic, ops=3, checksum, pid} to task 0 over IPC,
# waits for a second request frame ({magic,ops=2,...}),
# removes the now-empty directory through SYS_RMDIR (nr
# 21), reports {magic, ops=4, checksum, pid}, prints a
# progress line, and exits.
#
# Syscall ABI: rax = number, rdi/rsi/rdx = args; syscall
# clobbers rcx/r11. Mailbox frames (16 bytes, lib.rs):
# magic=0x4D353150, ops, checksum, pid.
M51_MAGIC = 0x4D353150
SYS_MKDIR = 20
SYS_RMDIR = 21
SYS_READ_FILE = 6
DIR_BUF = 0x402000
PROBE_BUF = 0x402080
DATA_BUF = 0x402200
RESP_BUF = 0x402800
PROBE_LEN = 25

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
    cmp $M51_MAGIC, %eax
    jne .Lfail
    cmp $-1, RESP_BUF+4             # first frame tag (ops=-1)
    je .Lstart
    cmp $2, RESP_BUF+4              # second frame tag: rmdir
    je .Ldo_rmdir
    jmp .Lfail
.Lstart:
    # "/M51DIR\0" and "/M51DIR/PROBE.TXT\0" materialized in
    # the data page (bytes 2F 4D 35 31 44 49 52 00, then
    # 2F 4D 35 31 44 49 52 2F 50 52 4F 42 45 2E 54 58 54 00).
    movl $0x31534D2F, DIR_BUF
    movl $0x00524944, DIR_BUF+4
    movl $0x31534D2F, PROBE_BUF
    movl $0x2F524944, PROBE_BUF+4
    movl $0x424F5250, PROBE_BUF+8
    movl $0x54582E45, PROBE_BUF+12
    movl $0x00005458, PROBE_BUF+16
    mov $SYS_MKDIR, %rax            # mkdir(dir)
    mov $DIR_BUF, %rdi
    xor %rsi, %rsi
    xor %rdx, %rdx
    syscall                         # rax = 0 ok, -1 error
    cmp $0, %rax
    jne .Lfail
    mov $SYS_READ_FILE, %rax        # read_file(probe, buf, cap)
    mov $PROBE_BUF, %rdi
    mov $DATA_BUF, %rsi
    mov $512, %rdx
    syscall                         # rax = bytes read, -1 error
    cmp $PROBE_LEN, %rax
    jne .Lfail
    mov %rax, %r12                  # content length
    # verify DATA_BUF equals the seeded probe exactly
    lea probe(%rip), %rsi
    mov $DATA_BUF, %rdi
    mov %r12, %rcx
.Lverify:
    movzbq (%rsi), %rax
    cmp %al, (%rdi)
    jne .Lfail
    inc %rsi
    inc %rdi
    dec %rcx
    jnz .Lverify
    xor %r13d, %r13d                # wrapping byte-sum of content
    mov $DATA_BUF, %rsi
    mov %r12, %rcx
.Lsum:
    movzbq (%rsi), %rax
    add %eax, %r13d
    inc %rsi
    dec %rcx
    jnz .Lsum
    mov $3, %rax                    # getpid()
    syscall
    mov %eax, %r14d                 # pid
    movl $M51_MAGIC, RESP_BUF
    movl $3, RESP_BUF+4             # ops: mkdir + probe read
    mov %r13d, RESP_BUF+8           # checksum
    mov %r14d, RESP_BUF+12          # pid
    mov $4, %rax                    # ipc_send(0, RESP_BUF, 16)
    xor %rdi, %rdi
    mov $RESP_BUF, %rsi
    mov $16, %rdx
    syscall
    jmp .Lrecv_retry                # park for the rmdir frame
.Ldo_rmdir:
    mov $SYS_RMDIR, %rax            # rmdir(dir)
    mov $DIR_BUF, %rdi
    xor %rsi, %rsi
    xor %rdx, %rdx
    syscall                         # rax = 0 ok, -1 error
    cmp $0, %rax
    jne .Lfail
    movl $M51_MAGIC, RESP_BUF
    movl $4, RESP_BUF+4             # ops += rmdir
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

probe:       .ascii "SuperOS M51 delete probe\n"
okmsg:       .ascii "M51APP: mkdir rmdir ok\n"
okmsg_end:
failmsg:     .ascii "M51APP: mkdir failed\n"
failmsg_end:
