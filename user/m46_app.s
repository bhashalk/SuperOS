# SuperOS M46 ring-3 directory-list application (hand-written).
# Linked at 0x400000 (USER_CODE_VADDR), like the other apps.
# Regenerate with scripts/build-user.sh.
#
# Parks in a blocking ipc_recv until the kernel sends the
# 16-byte request frame ({magic,0,0,0}), then lists the ESP
# root "/" through the ring-3 list-dir syscall (nr 17:
# list_dir(path, buf, cap) -> listing bytes or -1), verifies
# the listing contains "SUPEROS.TXT", computes the wrapping
# byte-sum over the listing (lib.rs m46_checksum), reports
# {magic, bytes, checksum, pid} to task 0 over IPC, prints a
# progress line, and exits.
#
# Syscall ABI: rax = number, rdi/rsi/rdx = args; syscall
# clobbers rcx/r11. Mailbox frames (16 bytes, lib.rs):
# magic=0x4D343650, listing bytes, checksum, pid.
M46_MAGIC = 0x4D343650
SYS_LIST_DIR = 17
PATH_BUF = 0x402000
DATA_BUF = 0x402100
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
    cmp $M46_MAGIC, %eax
    jne .Lfail
    movl $0x0000002F, PATH_BUF      # "/" NUL-terminated
    mov $SYS_LIST_DIR, %rax         # list_dir(path, buf, cap)
    mov $PATH_BUF, %rdi
    mov $DATA_BUF, %rsi
    mov $512, %rdx
    syscall                         # rax = listing bytes, -1 error
    cmp $11, %rax
    jb .Lfail                       # too short to contain needle
    mov %rax, %r12                  # listing length
    # substring scan for "SUPEROS.TXT" (11 bytes)
    mov $DATA_BUF, %r14             # cursor
    mov %r12, %r15                  # scan budget
.Lscan:
    cmp $11, %r15
    jb .Lfail
    lea needle(%rip), %rsi
    mov %r14, %rdi
    mov $11, %rcx
.Lcmp:
    movzbq (%rsi), %rax
    cmpb %al, (%rdi)
    jne .Lnext
    inc %rsi
    inc %rdi
    dec %rcx
    jnz .Lcmp
    jmp .Lfound
.Lnext:
    inc %r14
    dec %r15
    jmp .Lscan
.Lfound:
    xor %r13d, %r13d                # wrapping byte-sum of listing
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
    movl $M46_MAGIC, RESP_BUF
    mov %r12d, RESP_BUF+4           # listing bytes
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

needle:      .ascii "SUPEROS.TXT"
okmsg:       .ascii "M46APP: list dir ok\n"
okmsg_end:
failmsg:     .ascii "M46APP: list dir failed\n"
failmsg_end:
