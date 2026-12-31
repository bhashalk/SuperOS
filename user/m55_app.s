# SuperOS M55 ring-3 cwd application (hand-written).
# Linked at 0x400000 (USER_CODE_VADDR), like the other
# apps. Regenerate with scripts/build-user.sh.
#
# Three-stage parked protocol (request frames carry a
# stage tag at +4: 0 = start, 2 = dir ready, 4 = emptied):
#   A. mkdir /M55DIR via SYS_MKDIR (nr 20), report
#      {magic, ops=1, 0, pid}.
#   B. chdir("/M55DIR") (nr 24); write_file("PROBE.TXT",
#      probe, 22) (nr 7) and read_file("PROBE.TXT") (nr 6)
#      through RELATIVE paths; getcwd (nr 25) must return
#      "/M55DIR"; report {magic, ops=2, checksum, pid}.
#   C. chdir("..") back to "/"; getcwd must return "/";
#      rmdir("M55DIR") (nr 21) through a relative path;
#      report {magic, ops=3, checksum, pid}, print, exit.
#
# Syscall ABI: rax = number, rdi/rsi/rdx = args; syscall
# clobbers rcx/r11. Mailbox frames (16 bytes, lib.rs):
# magic=0x4D353550, ops-or-tag, checksum, pid.
M55_MAGIC = 0x4D353550
SYS_MKDIR = 20
SYS_RMDIR = 21
SYS_CHDIR = 24
SYS_GETCWD = 25
SYS_WRITE_FILE = 7
SYS_READ_FILE = 6
DIR_BUF = 0x402000
REL_BUF = 0x402080
DOTDOT_BUF = 0x4020C0
NAM_BUF = 0x402140
CWD_BUF = 0x402180
DATA_BUF = 0x402200
RESP_BUF = 0x402800
PROBE_LEN = 22

    .text
    .globl _start
_start:
    xor %r15d, %r15d                # stage-A-done flag
    xor %r13d, %r13d                # checksum (stage B)
    xor %r14d, %r14d                # pid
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
    cmp $M55_MAGIC, %eax
    jne .Lfail
    cmp $2, RESP_BUF+4              # stage B tag
    je .Lstage_b
    cmp $4, RESP_BUF+4              # stage C tag
    je .Lstage_c
    cmp $0, RESP_BUF+4              # stage A tag
    jne .Lfail
    test %r15d, %r15d
    jnz .Lfail                      # stage A already done
    jmp .Lstage_a
.Lstage_a:
    mov $1, %r15d
    # Materialize paths in the data page:
    #   DIR_BUF    "/M55DIR\0"
    #   REL_BUF    "PROBE.TXT\0"
    #   DOTDOT_BUF "..\0"
    #   NAM_BUF    "M55DIR\0"
    movl $0x35354D2F, DIR_BUF
    movl $0x00524944, DIR_BUF+4
    movl $0x424F5250, REL_BUF
    movl $0x58542E45, REL_BUF+4
    movl $0x00000054, REL_BUF+8
    movl $0x00002E2E, DOTDOT_BUF
    movl $0x4435354D, NAM_BUF
    movl $0x00005249, NAM_BUF+4
    mov $SYS_MKDIR, %rax            # mkdir("/M55DIR")
    mov $DIR_BUF, %rdi
    xor %rsi, %rsi
    xor %rdx, %rdx
    syscall                         # rax = 0 ok, -1 error
    cmp $0, %rax
    jne .Lfail
    mov $3, %rax                    # getpid()
    syscall
    mov %eax, %r14d                 # pid
    movl $M55_MAGIC, RESP_BUF
    movl $1, RESP_BUF+4             # ops: mkdir done
    movl $0, RESP_BUF+8
    mov %r14d, RESP_BUF+12          # pid
    mov $4, %rax                    # ipc_send(0, RESP_BUF, 16)
    xor %rdi, %rdi
    mov $RESP_BUF, %rsi
    mov $16, %rdx
    syscall
    jmp .Lrecv_retry                # park for stage B frame
.Lstage_b:
    mov $SYS_CHDIR, %rax            # chdir("/M55DIR")
    mov $DIR_BUF, %rdi
    xor %rsi, %rsi
    xor %rdx, %rdx
    syscall
    cmp $0, %rax
    jne .Lfail_cwd
    mov $SYS_WRITE_FILE, %rax       # write_file(rel, probe, 22)
    mov $REL_BUF, %rdi
    lea probe(%rip), %rsi
    mov $PROBE_LEN, %rdx
    syscall                         # rax = bytes written
    cmp $PROBE_LEN, %rax
    jne .Lfail_cwd
    mov $SYS_READ_FILE, %rax        # read_file(rel, buf, cap)
    mov $REL_BUF, %rdi
    mov $DATA_BUF, %rsi
    mov $512, %rdx
    syscall                         # rax = bytes read, -1
    cmp $PROBE_LEN, %rax
    jne .Lfail_cwd
    mov %rax, %r12                  # content length
    # verify DATA_BUF equals the probe exactly
    lea probe(%rip), %rsi
    mov $DATA_BUF, %rdi
    mov %r12, %rcx
.Lverify:
    movzbq (%rsi), %rax
    cmp %al, (%rdi)
    jne .Lfail_cwd
    inc %rsi
    inc %rdi
    dec %rcx
    jnz .Lverify
    xor %r13d, %r13d                # wrapping byte-sum
    mov $DATA_BUF, %rsi
    mov %r12, %rcx
.Lsum:
    movzbq (%rsi), %rax
    add %eax, %r13d
    inc %rsi
    dec %rcx
    jnz .Lsum
    mov $SYS_GETCWD, %rax           # getcwd(CWD_BUF)
    mov $CWD_BUF, %rdi
    xor %rsi, %rsi
    xor %rdx, %rdx
    syscall
    cmp $0, %rax
    jne .Lfail_cwd
    lea cwddir(%rip), %rsi          # expect "/M55DIR\0"
    mov $CWD_BUF, %rdi
    mov $8, %rcx
.Lcmp_dir:
    movzbq (%rsi), %rax
    cmp %al, (%rdi)
    jne .Lfail_cwd
    inc %rsi
    inc %rdi
    dec %rcx
    jnz .Lcmp_dir
    movl $M55_MAGIC, RESP_BUF
    movl $2, RESP_BUF+4             # ops: + relative write/read
    mov %r13d, RESP_BUF+8           # checksum
    mov %r14d, RESP_BUF+12          # pid
    mov $4, %rax                    # ipc_send(0, RESP_BUF, 16)
    xor %rdi, %rdi
    mov $RESP_BUF, %rsi
    mov $16, %rdx
    syscall
    jmp .Lrecv_retry                # park for stage C frame
.Lstage_c:
    mov $SYS_CHDIR, %rax            # chdir("..")
    mov $DOTDOT_BUF, %rdi
    xor %rsi, %rsi
    xor %rdx, %rdx
    syscall
    cmp $0, %rax
    jne .Lfail_cwd
    mov $SYS_GETCWD, %rax           # getcwd(CWD_BUF)
    mov $CWD_BUF, %rdi
    xor %rsi, %rsi
    xor %rdx, %rdx
    syscall
    cmp $0, %rax
    jne .Lfail_cwd
    lea cwdroot(%rip), %rsi         # expect "/\0"
    mov $CWD_BUF, %rdi
    mov $2, %rcx
.Lcmp_root:
    movzbq (%rsi), %rax
    cmp %al, (%rdi)
    jne .Lfail_cwd
    inc %rsi
    inc %rdi
    dec %rcx
    jnz .Lcmp_root
    mov $SYS_RMDIR, %rax            # rmdir("M55DIR") relative
    mov $NAM_BUF, %rdi
    xor %rsi, %rsi
    xor %rdx, %rdx
    syscall                         # rax = 0 ok, -1 error
    cmp $0, %rax
    jne .Lfail_rmdir
    movl $M55_MAGIC, RESP_BUF
    movl $3, RESP_BUF+4             # ops: + chdir back + rmdir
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
.Lfail_cwd:
    mov $1, %rax
    mov $1, %rdi
    lea failcwd(%rip), %rsi
    mov $(failcwd_end - failcwd), %rdx
    syscall
    mov $0, %rax
    mov $1, %rdi
    syscall
.Lfail_rmdir:
    mov $1, %rax
    mov $1, %rdi
    lea failrmdir(%rip), %rsi
    mov $(failrmdir_end - failrmdir), %rdx
    syscall
    mov $0, %rax
    mov $1, %rdi
    syscall
.Lhang:
    jmp .Lhang

probe:       .ascii "SuperOS M55 cwd probe\n"
cwddir:      .ascii "/M55DIR\000"
cwdroot:     .ascii "/\000"
okmsg:       .ascii "M55APP: cwd rmdir ok\n"
okmsg_end:
failmsg:     .ascii "M55APP: mkdir failed\n"
failmsg_end:
failcwd:     .ascii "M55APP: cwd failed\n"
failcwd_end:
failrmdir:   .ascii "M55APP: rmdir failed\n"
failrmdir_end:
