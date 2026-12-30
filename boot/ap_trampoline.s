# SuperOS AP startup trampoline (M03).
#
# Loaded by the BSP at physical 0x8000 and entered via INIT/SIPI IPIs.
# Link with: ld -m elf_i386 -Ttext=0x8000 -> ap_trampoline.bin
# (see scripts/build-trampoline.sh). The .bin is committed next to this
# file and embedded into the kernel with include_bytes!; regenerate it
# from this source whenever the trampoline changes.
#
# Flow: 16-bit real mode -> protected mode (own flat GDT) -> 32-bit
# setup (segments, CR3 from patched slot, EFER.LME, paging on) ->
# far jump to the 64-bit Rust entry point (patched u32 offset).
# The BSP patches two immediates before sending SIPI:
#   cr3_slot    (movl $imm32, %eax)  -- physical address of page tables
#   entry_slot  (ljmp $0x18, $imm32) -- runtime address of ap_entry
# Only one AP executes this stub at a time (the BSP serializes SIPI
# waits), so the temporary stack at 0x7c08 is shared safely.

    .code16
    .section .text
    .globl ap_start16
ap_start16:
    cli
    xorw %ax, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    movw $0x7c00, %sp
    lgdtl gdtr16
    movl %cr0, %eax
    orl  $0x1, %eax              # CR0.PE
    movl %eax, %cr0
    ljmp $0x08, $pmode_entry
    .p2align 2
gdtr16:
    .word gdt_end - gdt - 1      # limit
    .long gdt                    # base (absolute, linked at 0x8000)
gdt:
    .quad 0x0000000000000000     # null
    .quad 0x00cf9a000000ffff     # 32-bit code: P, DPL0, exec/read, G+D/B
    .quad 0x00cf92000000ffff   # data:        P, DPL0, read/write, G+D/B
    .quad 0x00af9a000000ffff     # 64-bit code: P, DPL0, exec/read, G+L
gdt_end:

    .code32
    .globl pmode_entry
pmode_entry:
    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %fs
    movw %ax, %gs
    movw %ax, %ss
    movl $0x7c08, %esp           # temp stack; %16 == 8 for the sysv64 entry
    movl %cr4, %eax
    orl  $0x20, %eax             # CR4.PAE (required before PG with LME)
    movl %eax, %cr4
    .globl cr3_slot
cr3_slot:
    movl $0x11111111, %eax       # patched by BSP: page-table physical address
    movl %eax, %cr3
    movl $0xc0000080, %ecx       # IA32_EFER
    rdmsr
    orl  $0x100, %eax            # LME
    wrmsr
    movl %cr0, %eax
    orl  $0x80000001, %eax       # PG | PE
    movl %eax, %cr0
    .globl entry_slot
entry_slot:
    ljmp $0x18, $0x22222222      # patched by BSP: ap_entry offset (u32)
