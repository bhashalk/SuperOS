# SuperOS M45 ring-3 file-append application (hand-written).
# Linked at 0x400000 (USER_CODE_VADDR), like the other apps.
# Regenerate with scripts/build-user.sh.
#
# Parks in a blocking ipc_recv until the kernel sends the
# 16-byte request frame ({magic,0,0,0}), then appends its
# payload twice to /M45OUT.TXT (seeded by the kernel with
# "SuperOS M45 base\n") through the ring-3 file-append
# syscall (nr 16: append_file(path, data, len) -> bytes
# appended or -1), computes the wrapping byte-sum over the
# expected final content (lib.rs m45_checksum), reports
# {magic, appended, checksum, pid} to task 0 over IPC,
# prints a progress line, and exits.
#
# Syscall ABI: rax = number, rdi/rsi/rdx = args; syscall
# clobbers rcx/r11. Mailbox frames (16 bytes, lib.rs):
# magic=0x4D343550, appended, checksum, pid.
M45_MAGIC = 0x4D343550
SYS_APPEND_FILE = 16
PATH_BUF = 0x402000
RESP_BUF = 0x402800
PAYLOAD_LEN = 20
APPENDED = 40
EXPECTED_LEN = 57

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
    cmp $M45_MAGIC, %eax
    jne .Lfail
    # "/M45OUT.TXT\0" materialized in the data page:
    # bytes 2F 4D 34 35 4F 55 54 2E 54 58 54 00.
    movl $0x35344D2F, PATH_BUF
    movl $0x2E54554F, PATH_BUF+4
    movl $0x00545854, PATH_BUF+8
    mov $2, %r15d                   # appends left
.Lappend:
    mov $SYS_APPEND_FILE, %rax      # append_file(path, data, len)
    mov $PATH_BUF, %rdi
    lea payload(%rip), %rsi
    mov $PAYLOAD_LEN, %rdx
    syscall                         # rax = bytes appended, -1 error
    cmp $PAYLOAD_LEN, %rax
    jne .Lfail
    dec %r15d
    jnz .Lappend
    xor %r13d, %r13d                # wrapping byte-sum of expected
    lea expected(%rip), %rsi
    mov $EXPECTED_LEN, %rcx
.Lsum:
    movzbq (%rsi), %rax
    add %eax, %r13d
    inc %rsi
    dec %rcx
    jnz .Lsum
    mov $3, %rax                    # getpid()
    syscall
    mov %eax, %r14d                 # pid
    movl $M45_MAGIC, RESP_BUF
    movl $APPENDED, RESP_BUF+4      # appended total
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

payload:     .ascii "SuperOS M45 append!\n"
expected:    .ascii "SuperOS M45 base\nSuperOS M45 append!\nSuperOS M45 append!\n"
okmsg:       .ascii "M45APP: file append ok\n"
okmsg_end:
failmsg:     .ascii "M45APP: file append failed\n"
failmsg_end:
