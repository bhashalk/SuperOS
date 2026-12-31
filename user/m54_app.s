# SuperOS M54 ring-3 detailed-listing application
# (hand-written). Linked at 0x400000 (USER_CODE_VADDR),
# like the other apps. Regenerate with
# scripts/build-user.sh.
#
# Parks in a blocking ipc_recv until the kernel sends the
# 16-byte request frame ({magic,0,0,0}), then lists "/"
# through the ring-3 detailed-listing syscall (nr 23:
# list_dir_detailed(path, out, cap) -> records written,
# each 24 bytes: name[12] NUL-padded, size u32 @12,
# first_cluster u32 @16, attr u8 @20). It scans the
# records for the SUPEROS.TXT file entry (nonzero size,
# not a directory) and the EFI directory entry, accumulates
# the lib.rs m54_entry_checksum definition over all
# records (name bytes + size + attr; NUL padding adds
# zero), reports {magic, entries, checksum, pid} to task
# 0 over IPC, prints a progress line, and exits.
#
# Syscall ABI: rax = number, rdi/rsi/rdx = args; syscall
# clobbers rcx/r11. Mailbox frames (16 bytes, lib.rs):
# magic=0x4D353450, entries, checksum, pid.
M54_MAGIC = 0x4D353450
SYS_LIST_DIR_DETAILED = 23
PATH_BUF = 0x402000
OUT_BUF = 0x402200
RESP_BUF = 0x402800
OUT_CAP = 1024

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
    cmp $M54_MAGIC, %eax
    jne .Lfail
    movb $47, PATH_BUF              # "/"
    movb $0, PATH_BUF+1
    mov $SYS_LIST_DIR_DETAILED, %rax
    mov $PATH_BUF, %rdi
    mov $OUT_BUF, %rsi
    mov $OUT_CAP, %rdx
    syscall                         # rax = records, -1 error
    cmp $-1, %rax
    je .Lfail
    test %rax, %rax
    jz .Lfail
    mov %rax, %r12                  # entry count
    mov %r12, %r9                   # report entries
    mov $OUT_BUF, %rsi              # record cursor
    xor %r13d, %r13d                # checksum
    xor %r14d, %r14d                # EFI-dir found flag
    xor %r15d, %r15d                # SUPEROS.TXT found flag
.Lscan:
    mov 12(%rsi), %eax              # size field
    add %eax, %r13d
    movzbq 20(%rsi), %rax           # attr byte
    add %eax, %r13d
    xor %edx, %edx
.Lname_sum:
    movzbq (%rsi,%rdx,1), %rax
    add %eax, %r13d
    inc %rdx
    cmp $12, %rdx
    jne .Lname_sum
    # EFI directory? name "EFI\0..." with attr bit 0x10.
    cmpb $69, (%rsi)                # 'E'
    jne .Lnot_efi
    cmpb $70, 1(%rsi)               # 'F'
    jne .Lnot_efi
    cmpb $73, 2(%rsi)               # 'I'
    jne .Lnot_efi
    cmpb $0, 3(%rsi)
    jne .Lnot_efi
    movzbq 20(%rsi), %rax
    and $16, %rax
    cmp $16, %rax
    jne .Lfail
    mov $1, %r14d
.Lnot_efi:
    # SUPEROS.TXT file? 11 name bytes + NUL, attr bit
    # 0x10 clear, size nonzero.
    lea supname(%rip), %rdi
    xor %edx, %edx
.Lsup_cmp:
    movzbq (%rdi,%rdx,1), %rax
    cmp %al, (%rsi,%rdx,1)
    jne .Lnot_sup
    inc %rdx
    cmp $11, %rdx
    jne .Lsup_cmp
    cmpb $0, 11(%rsi)
    jne .Lnot_sup
    movzbq 20(%rsi), %rax
    and $16, %rax
    cmp $0, %rax
    jne .Lfail
    mov 12(%rsi), %eax
    test %eax, %eax
    jz .Lfail
    mov $1, %r15d
.Lnot_sup:
    add $24, %rsi                   # next record
    dec %r12
    jnz .Lscan
    test %r14d, %r14d
    jz .Lfail
    test %r15d, %r15d
    jz .Lfail
    mov $3, %rax                    # getpid()
    syscall
    movl $M54_MAGIC, RESP_BUF
    mov %r9d, RESP_BUF+4            # entries
    mov %r13d, RESP_BUF+8           # checksum
    mov %eax, RESP_BUF+12           # pid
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

supname:     .ascii "SUPEROS.TXT"
okmsg:       .ascii "M54APP: detailed list ok\n"
okmsg_end:
failmsg:     .ascii "M54APP: detailed list failed\n"
failmsg_end:
