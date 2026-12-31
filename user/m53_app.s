# SuperOS M53 ring-3 file-delete application (hand-written).
# Linked at 0x400000 (USER_CODE_VADDR), like the other apps.
# Regenerate with scripts/build-user.sh.
#
# Parks in a blocking ipc_recv until the kernel sends the
# 16-byte request frame ({magic,0,0,0}), then reads the
# kernel-seeded /M53OUT.TXT through SYS_READ_FILE (nr 6),
# verifies the content byte-for-byte, deletes the file
# through the ring-3 delete syscall (nr 22: delete_file(
# path) -> 0 or -1), computes the wrapping byte-sum
# (lib.rs m53_checksum), reports {magic, deleted=1,
# checksum, pid} to task 0 over IPC, prints a progress
# line, and exits.
#
# Syscall ABI: rax = number, rdi/rsi/rdx = args; syscall
# clobbers rcx/r11. Mailbox frames (16 bytes, lib.rs):
# magic=0x4D353350, deleted, checksum, pid.
M53_MAGIC = 0x4D353350
SYS_DELETE_FILE = 22
SYS_READ_FILE = 6
PATH_BUF = 0x402000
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
    cmp $M53_MAGIC, %eax
    jne .Lfail
    # "/M53OUT.TXT\0" materialized in the data page:
    # bytes 2F 4D 35 33 4F 55 54 2E 54 58 54 00.
    movl $0x33354D2F, PATH_BUF
    movl $0x2E54554F, PATH_BUF+4
    movl $0x00545854, PATH_BUF+8
    mov $SYS_READ_FILE, %rax        # read_file(path, buf, cap)
    mov $PATH_BUF, %rdi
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
    mov $SYS_DELETE_FILE, %rax      # delete_file(path)
    mov $PATH_BUF, %rdi
    xor %rsi, %rsi
    xor %rdx, %rdx
    syscall                         # rax = 0 ok, -1 error
    cmp $0, %rax
    jne .Lfail
    mov $3, %rax                    # getpid()
    syscall
    mov %eax, %r14d                 # pid
    movl $M53_MAGIC, RESP_BUF
    movl $1, RESP_BUF+4             # deleted count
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

probe:       .ascii "SuperOS M53 delete probe\n"
okmsg:       .ascii "M53APP: file delete ok\n"
okmsg_end:
failmsg:     .ascii "M53APP: file delete failed\n"
failmsg_end:
