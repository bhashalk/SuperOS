# SuperOS M26 ring-3 file-syscall application (hand-written).
# Linked at 0x400000 (USER_CODE_VADDR), like the M09/M18 pair.
# Regenerate with scripts/build-user.sh.
#
# Parks in a blocking ipc_recv until the kernel sends the
# 16-byte request frame ({magic,0,0,0}), then builds
# "/SUPEROS.TXT" in its data page, reads the file through the
# ring-3 file syscall (nr 6: read_file(path, out, cap) ->
# bytes read or -1), computes the wrapping byte-sum checksum
# every kernel/lib consumer recomputes the same way (lib.rs
# m26_checksum), reports {magic, count, checksum, pid} to
# task 0 over IPC, prints a progress line, and exits.
#
# Syscall ABI: rax = number, rdi/rsi/rdx = args; syscall
# clobbers rcx/r11. Mailbox frames (16 bytes, lib.rs):
# magic=0x4D323650, count, checksum, pid.
M26_MAGIC = 0x4D323650
SYS_READ_FILE = 6
PATH_BUF = 0x402000
OUT_BUF  = 0x402100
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
    cmp $M26_MAGIC, %eax
    jne .Lfail
    # "/SUPEROS.TXT\0" materialized in the data page:
    # bytes 2F 53 55 50 45 52 4F 53 2E 54 58 54 00.
    movl $0x5055532F, PATH_BUF
    movl $0x534F5245, PATH_BUF+4
    movl $0x5458542E, PATH_BUF+8
    movb $0, PATH_BUF+12
    mov $SYS_READ_FILE, %rax        # read_file(path, out, 1536)
    mov $PATH_BUF, %rdi
    mov $OUT_BUF, %rsi
    mov $1536, %rdx
    syscall                         # rax = bytes read, -1 error
    cmp $0, %rax
    je .Lfail
    cmp $-1, %rax
    je .Lfail
    mov %rax, %r12                  # count (survives syscalls)
    xor %r13d, %r13d                # wrapping byte-sum checksum
    mov $OUT_BUF, %rsi
    mov %r12, %rcx                  # loop counter (no syscalls
.Lsum:                              # inside this loop)
    movzbq (%rsi), %rax
    add %eax, %r13d
    inc %rsi
    dec %rcx
    jnz .Lsum
    mov $3, %rax                    # getpid()
    syscall
    mov %eax, %r14d                 # pid
    movl $M26_MAGIC, RESP_BUF
    mov %r12d, RESP_BUF+4           # count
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

okmsg:     .ascii "M26APP: file read ok\n"
okmsg_end:
failmsg:   .ascii "M26APP: file read failed\n"
failmsg_end:
