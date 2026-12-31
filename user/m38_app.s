# SuperOS M38 ring-3 TCP HTTP server application (hand-written).
# Linked at 0x400000 (USER_CODE_VADDR), like the other apps.
# Regenerate with scripts/build-user.sh.
#
# Parks in a blocking ipc_recv until the kernel sends the
# 16-byte request frame ({magic,0,0,0}), then serves one
# HTTP/1.0 request on TCP port 10010 via the ring-3 HTTP
# serve syscall (nr 13, four args: port|resp_len<<32 in rdi,
# request buffer in rsi, request capacity in rdx, response
# page (NUL-free text) in r10). The CI host client connects
# through QEMU SLIRP hostfwd, sends "GET / HTTP/1.0", reads
# the app's page, and closes. Each serve attempt waits a
# bounded 600 ticks for a connection; the app retries up to
# 5 times, then verifies the request byte-for-byte, computes
# the shared wrapping byte-sum (lib.rs m38_checksum),
# reports {magic, req_len, checksum, pid} to task 0 over IPC
# (zero frame on give-up), prints a progress line, exits.
#
# NOTE: GAS here emits \r literally, so CR/LF below use
# octal escapes (\015\012) — verified byte-exact in the .bin.
#
# Syscall ABI: rax = number; args rdi, rsi, rdx, r10 (the
# fourth SysV arg lives in r10 because `syscall` clobbers
# rcx). Mailbox frames (16 bytes, lib.rs):
# magic=0x4D333850, req_len, checksum, pid.
M38_MAGIC = 0x4D333850
SYS_TCP_SERVE_HTTP = 13
DATA_BUF = 0x402100
RESP_BUF = 0x402800
LISTEN_PORT = 10010
REQ_LEN = 18
RESP_LEN = 70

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
    cmp $M38_MAGIC, %eax
    jne .Lfail
    mov $5, %r12d                   # serve attempts left
.Lserve:
    mov $SYS_TCP_SERVE_HTTP, %rax   # tcp_serve_http(packed, req, cap, resp)
    mov $LISTEN_PORT, %rdi
    mov $RESP_LEN, %r11d            # pack resp_len into a1 high bits
    shl $32, %r11
    or %r11, %rdi
    mov $DATA_BUF, %rsi
    mov $512, %rdx
    lea response(%rip), %r10
    syscall                         # rax = request len, -1 on timeout
    cmp $REQ_LEN, %rax
    je .Lgot_data
    dec %r12d                       # nobody connected (yet)
    jnz .Lserve
    jmp .Lgive_up
.Lgot_data:
    # verify DATA_BUF equals the HTTP request exactly
    lea request(%rip), %rsi
    mov $DATA_BUF, %rdi
    mov $REQ_LEN, %rcx
.Lverify:
    movzbq (%rsi), %rax
    cmp %al, (%rdi)
    jne .Lgive_up
    inc %rsi
    inc %rdi
    dec %rcx
    jnz .Lverify
    xor %r13d, %r13d                # wrapping byte-sum of request
    mov $DATA_BUF, %rsi
    mov $REQ_LEN, %rcx
.Lsum:
    movzbq (%rsi), %rax
    add %eax, %r13d
    inc %rsi
    dec %rcx
    jnz .Lsum
    mov $3, %rax                    # getpid()
    syscall
    mov %eax, %r14d                 # pid
    movl $M38_MAGIC, RESP_BUF
    movl $REQ_LEN, RESP_BUF+4       # request length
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
    movl $M38_MAGIC, RESP_BUF
    movl $0, RESP_BUF+4             # req_len = 0: give-up frame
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

request:     .ascii "GET / HTTP/1.0\015\012\015\012"
response:    .ascii "HTTP/1.0 200 OK\015\012Content-Type: text/plain\015\012\015\012SuperOS M38 HTTP server!\n"
okmsg:       .ascii "M38APP: http serve ok\n"
okmsg_end:
failmsg:     .ascii "M38APP: http serve failed\n"
failmsg_end:
