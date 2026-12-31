# SuperOS M50 ring-3 file-rename application (hand-written).
# Linked at 0x400000 (USER_CODE_VADDR), like the other apps.
# Regenerate with scripts/build-user.sh.
#
# Parks in a blocking ipc_recv until the kernel sends the
# 16-byte request frame ({magic,0,0,0}), then renames
# /M50OLD.TXT (seeded by the kernel) to /M50NEW.TXT through
# the ring-3 rename syscall (nr 19: rename_file(src, dst)
# -> 0 or -1), reads the new path back through
# SYS_READ_FILE (nr 6), verifies the content byte-for-byte,
# computes the wrapping byte-sum (lib.rs m50_checksum),
# reports {magic, renamed=1, checksum, pid} to task 0 over
# IPC, prints a progress line, and exits.
#
# Syscall ABI: rax = number, rdi/rsi/rdx = args; syscall
# clobbers rcx/r11. Mailbox frames (16 bytes, lib.rs):
# magic=0x4D353050, renamed, checksum, pid.
M50_MAGIC = 0x4D353050
SYS_RENAME_FILE = 19
SYS_READ_FILE = 6
OLD_BUF = 0x402000
NEW_BUF = 0x402080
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
    cmp $M50_MAGIC, %eax
    jne .Lfail
    # "/M50OLD.TXT\0" and "/M50NEW.TXT\0" materialized in
    # the data page (bytes 2F 4D 35 30 .. 54 58 54 00).
    movl $0x30354D2F, OLD_BUF
    movl $0x2E444C4F, OLD_BUF+4
    movl $0x00545854, OLD_BUF+8
    movl $0x30354D2F, NEW_BUF
    movl $0x2E57454E, NEW_BUF+4
    movl $0x00545854, NEW_BUF+8
    mov $SYS_RENAME_FILE, %rax      # rename_file(old, new)
    mov $OLD_BUF, %rdi
    mov $NEW_BUF, %rsi
    xor %rdx, %rdx
    syscall                         # rax = 0 ok, -1 error
    cmp $0, %rax
    jne .Lfail
    mov $SYS_READ_FILE, %rax        # read_file(new, buf, cap)
    mov $NEW_BUF, %rdi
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
    movl $M50_MAGIC, RESP_BUF
    movl $1, RESP_BUF+4             # renamed count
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

probe:       .ascii "SuperOS M50 rename probe\n"
okmsg:       .ascii "M50APP: file rename ok\n"
okmsg_end:
failmsg:     .ascii "M50APP: file rename failed\n"
failmsg_end:
