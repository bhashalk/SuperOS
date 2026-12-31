# SuperOS M29 ring-3 file-write application (hand-written).
# Linked at 0x400000 (USER_CODE_VADDR), like the M09/M18/M26 apps.
# Regenerate with scripts/build-user.sh.
#
# Parks in a blocking ipc_recv until the kernel sends the
# 16-byte request frame ({magic,0,0,0}), then creates
# /M29OUT.TXT on the ESP through the ring-3 file-write
# syscall (nr 7: write_file(path, data, len) -> bytes
# written or -1), computes the wrapping byte-sum checksum
# every kernel/lib consumer recomputes the same way (lib.rs
# m29_checksum), reports {magic, written, checksum, pid} to
# task 0 over IPC, prints a progress line, and exits.
#
# Syscall ABI: rax = number, rdi/rsi/rdx = args; syscall
# clobbers rcx/r11. Mailbox frames (16 bytes, lib.rs):
# magic=0x4D323950, written, checksum, pid.
M29_MAGIC = 0x4D323950
SYS_WRITE_FILE = 7
PATH_BUF = 0x402000
RESP_BUF = 0x402800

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
    cmp $M29_MAGIC, %eax
    jne .Lfail
    # "/M29OUT.TXT\0" materialized in the data page:
    # bytes 2F 4D 32 39 4F 55 54 2E 54 58 54 00.
    movl $0x39324D2F, PATH_BUF
    movl $0x2E54554F, PATH_BUF+4
    movl $0x00545854, PATH_BUF+8
    lea probe(%rip), %rsi           # probe payload (text page)
    mov $(probe_end - probe), %rdx  # len
    mov %rdx, %r13                  # keep len across the syscall
    mov $SYS_WRITE_FILE, %rax       # write_file(path, data, len)
    mov $PATH_BUF, %rdi
    syscall                         # rax = bytes written, -1 error
    cmp %r13, %rax
    jne .Lfail
    mov %rax, %r12                  # written count
    xor %r13d, %r13d                # wrapping byte-sum checksum
    lea probe(%rip), %rsi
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
    movl $M29_MAGIC, RESP_BUF
    mov %r12d, RESP_BUF+4           # written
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

probe:       .ascii "SuperOS M29 ring-3 file write probe\n"
probe_end:
okmsg:       .ascii "M29APP: file write ok\n"
okmsg_end:
failmsg:     .ascii "M29APP: file write failed\n"
failmsg_end:
