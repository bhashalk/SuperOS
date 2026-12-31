# SuperOS M41 ring-3 HTTP client application (hand-written).
# Linked at 0x400000 (USER_CODE_VADDR), like the other apps.
# Regenerate with scripts/build-user.sh.
#
# Parks in a blocking ipc_recv until the kernel sends the
# 16-byte request frame ({magic,0,0,0}), then fetches
# "/index.html" from the host HTTP server at 10.0.2.2:10011
# via the ring-3 HTTP get syscall (nr 14, four args:
# (port << 32) | ip in rdi, path in rsi, path len in rdx,
# response buffer in r10). Verifies the response
# byte-for-byte (90 bytes), computes the shared wrapping
# byte-sum (lib.rs m41_checksum), reports {magic, len,
# checksum, pid} to task 0 over IPC (zero frame on
# give-up), prints a progress line, exits. Up to 5 fetch
# attempts (each bounded in the kernel handler).
#
# NOTE: GAS here emits \r literally, so CR/LF in the
# expected response below use octal escapes (\015\012) —
# verified byte-exact in the .bin.
#
# Syscall ABI: rax = number; args rdi, rsi, rdx, r10.
# Mailbox frames (16 bytes, lib.rs): magic=0x4D343150,
# resp_len, checksum, pid.
M41_MAGIC = 0x4D343150
SYS_HTTP_GET = 14
DATA_BUF = 0x402100
RESP_BUF = 0x402800
DST_PACKED = 0x271B0202000A
PATH_LEN = 11
RESP_LEN = 90
RESP_CSUM = 6826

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
    cmp $M41_MAGIC, %eax
    jne .Lfail
    mov $5, %r12d                   # fetch attempts left
.Lfetch:
    mov $SYS_HTTP_GET, %rax         # http_get(packed, path, len, out)
    mov $DST_PACKED, %rdi
    lea path(%rip), %rsi
    mov $PATH_LEN, %rdx
    mov $DATA_BUF, %r10
    syscall                         # rax = response len, -1 on failure
    cmp $RESP_LEN, %rax
    je .Lgot_data
    dec %r12d
    jnz .Lfetch
    jmp .Lgive_up
.Lgot_data:
    # verify DATA_BUF equals the expected response exactly
    lea expected(%rip), %rsi
    mov $DATA_BUF, %rdi
    mov $RESP_LEN, %rcx
.Lverify:
    movzbq (%rsi), %rax
    cmp %al, (%rdi)
    jne .Lgive_up
    inc %rsi
    inc %rdi
    dec %rcx
    jnz .Lverify
    xor %r13d, %r13d                # wrapping byte-sum of response
    mov $DATA_BUF, %rsi
    mov $RESP_LEN, %rcx
.Lsum:
    movzbq (%rsi), %rax
    add %eax, %r13d
    inc %rsi
    dec %rcx
    jnz .Lsum
    cmp $RESP_CSUM, %r13d
    jne .Lgive_up
    mov $3, %rax                    # getpid()
    syscall
    mov %eax, %r14d                 # pid
    movl $M41_MAGIC, RESP_BUF
    movl $RESP_LEN, RESP_BUF+4      # response length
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
.Lgive_up:
    mov $3, %rax                    # getpid()
    syscall
    movl $M41_MAGIC, RESP_BUF
    movl $0, RESP_BUF+4             # resp_len = 0: give-up frame
    movl $0, RESP_BUF+8
    mov %eax, RESP_BUF+12           # pid
    mov $4, %rax                    # ipc_send(0, RESP_BUF, 16)
    xor %rdi, %rdi
    mov $RESP_BUF, %rsi
    mov $16, %rdx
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

path:        .ascii "/index.html"
expected:    .ascii "HTTP/1.0 200 OK\015\012Content-Type: text/plain\015\012Content-Length: 25\015\012\015\012SuperOS M41 HTTP client!\012"
okmsg:       .ascii "M41APP: http fetch ok\n"
okmsg_end:
failmsg:     .ascii "M41APP: http fetch failed\n"
failmsg_end:
