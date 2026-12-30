//! SuperOS kernel support library.
//!
//! Pure, host-testable logic shared by the UEFI kernel binary:
//! GOP pixel packing, UEFI memory-map summarisation, GDT descriptor
//! encoding, IDT entry encoding, and paging-entry construction.
//! This crate is `#![no_std]` in normal builds; unit tests run on the
//! host (`cargo test --lib`).

#![cfg_attr(not(test), no_std)]

/// Serial marker printed once the kernel has taken over from firmware.
/// Boot tests grep the captured serial log for this exact line.
pub const BOOT_OK_MARKER: &str = "SUPEROS_BOOT_OK";

/// GOP pixel format: blue/green/red/reserved byte order (value 0).
pub const PIXEL_FORMAT_BGR: u32 = 0;
/// GOP pixel format: red/green/blue/reserved byte order (value 1).
pub const PIXEL_FORMAT_RGB: u32 = 1;

/// Pack a 32-bit GOP pixel for the given pixel format.
///
/// The framebuffer word is stored little-endian, so the first byte in
/// memory is the least-significant byte of the returned value:
/// BGRx formats keep blue in the low byte, RGBx formats keep red there.
pub fn pack_pixel(pixel_format: u32, red: u8, green: u8, blue: u8) -> u32 {
    let r = red as u32;
    let g = green as u32;
    let b = blue as u32;
    if pixel_format == PIXEL_FORMAT_RGB {
        r | (g << 8) | (b << 16)
    } else {
        // PIXEL_FORMAT_BGR (and any unknown format): blue in the low byte.
        b | (g << 8) | (r << 16)
    }
}

const PAGE_SIZE: u64 = 4096;
/// `EFIConventionalMemory`: free memory usable for allocation.
const MEMORY_TYPE_CONVENTIONAL: u32 = 7;
/// Size of an `EFI_MEMORY_DESCRIPTOR` version 1, in bytes.
const MIN_DESCRIPTOR_SIZE: usize = 40;
/// Field offsets inside `EFI_MEMORY_DESCRIPTOR` (version 1).
const DESC_TYPE_OFFSET: usize = 0;
const DESC_PAGES_OFFSET: usize = 24;

/// Aggregate view of a UEFI memory map.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct MemorySummary {
    pub entries: usize,
    pub usable_pages: u64,
    pub total_pages: u64,
}

impl MemorySummary {
    pub fn usable_bytes(&self) -> u64 {
        self.usable_pages.saturating_mul(PAGE_SIZE)
    }

    pub fn total_bytes(&self) -> u64 {
        self.total_pages.saturating_mul(PAGE_SIZE)
    }
}

fn read_u32_le(buf: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        buf[offset],
        buf[offset + 1],
        buf[offset + 2],
        buf[offset + 3],
    ])
}

fn read_u64_le(buf: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes([
        buf[offset],
        buf[offset + 1],
        buf[offset + 2],
        buf[offset + 3],
        buf[offset + 4],
        buf[offset + 5],
        buf[offset + 6],
        buf[offset + 7],
    ])
}

/// Summarise a UEFI memory-map buffer as returned by `GetMemoryMap`.
///
/// `descriptor_size` is the stride reported by firmware (40 on current
/// EDK2/OVMF, but the spec allows larger; 48 observed in CI). A trailing
/// partial descriptor is ignored. Returns a zeroed summary when
/// `descriptor_size` is smaller than a version-1 descriptor.
pub fn memory_map_summary(map: &[u8], descriptor_size: usize) -> MemorySummary {
    let mut summary = MemorySummary::default();
    if descriptor_size < MIN_DESCRIPTOR_SIZE {
        return summary;
    }
    let entries = map.len() / descriptor_size;
    for i in 0..entries {
        let base = i * descriptor_size;
        let ty = read_u32_le(map, base + DESC_TYPE_OFFSET);
        let pages = read_u64_le(map, base + DESC_PAGES_OFFSET);
        summary.entries += 1;
        summary.total_pages = summary.total_pages.saturating_add(pages);
        if ty == MEMORY_TYPE_CONVENTIONAL {
            summary.usable_pages = summary.usable_pages.saturating_add(pages);
        }
    }
    summary
}

// ---------------------------------------------------------------------
// GDT (M02) — pure descriptor encoding, verified against the spec
// ---------------------------------------------------------------------

/// Selector indices into [`KERNEL_GDT`] (RPL bits are added by callers
/// when a user selector is needed).
pub const KERNEL_CODE_SELECTOR: u16 = 0x08;
pub const KERNEL_DATA_SELECTOR: u16 = 0x10;
// User data precedes user code so SYSRET can derive both from
// star_msr's sysret base: SS = base + 8, CS = base + 16 (see
// `syscall_star_msr`).
pub const USER_DATA_SELECTOR: u16 = 0x1B; // index 3, RPL 3
pub const USER_CODE_SELECTOR: u16 = 0x23; // index 4, RPL 3
/// Selector of the TSS descriptor pair: index 5.
pub const KERNEL_TSS_SELECTOR: u16 = 5 * 8;

const fn segment_descriptor(base: u32, limit: u32, access: u8, flags: u8) -> u64 {
    let limit_low = (limit as u64) & 0xFFFF;
    let base_low = ((base as u64) & 0xFFFF) << 16;
    let base_mid = (((base as u64) >> 16) & 0xFF) << 32;
    let access_bits = (access as u64) << 40;
    let limit_high = (((limit as u64) >> 16) & 0xF) << 48;
    let flag_bits = (flags as u64) << 52;
    let base_high = (((base as u64) >> 24) & 0xFF) << 56;
    limit_low | base_low | base_mid | access_bits | limit_high | flag_bits | base_high
}

/// Flat code-segment descriptor: base 0, 4 GiB limit (granularity 4 KiB),
/// P=1, S=1, type=executable/readable, flags G=1 + L=1 (64-bit code).
pub const fn code_segment_descriptor(dpl: u8) -> u64 {
    let access = 0x80 | ((dpl & 3) << 5) | 0x10 | 0x0A;
    segment_descriptor(0, 0xFFFFF, access, 0xA)
}

/// Flat data-segment descriptor: base 0, 4 GiB limit,
/// P=1, S=1, type=read/write, flags G=1 + D/B=1.
pub const fn data_segment_descriptor(dpl: u8) -> u64 {
    let access = 0x80 | ((dpl & 3) << 5) | 0x10 | 0x02;
    segment_descriptor(0, 0xFFFFF, access, 0xC)
}

/// The kernel GDT: [null, kernel code, kernel data, user data,
/// user code, TSS (two entries)]. The TSS slots start as zero and
/// are filled in at runtime (the descriptor encodes the TSS base
/// address); see `tss_descriptor_pair`.
pub const KERNEL_GDT: [u64; 7] = [
    0,
    code_segment_descriptor(0),
    data_segment_descriptor(0),
    data_segment_descriptor(3), // index 3: user data (SYSRET base + 8)
    code_segment_descriptor(3), // index 4: user code (SYSRET base + 16)
    0,                          // TSS descriptor low (runtime-filled)
    0,                          // TSS descriptor high (runtime-filled)
];

/// Encode the two 8-byte descriptors forming a 64-bit TSS system
/// segment for a TSS at `base` with byte `limit` (103 for a full
/// 104-byte TSS). Access byte 0x89: present, ring 0, system,
/// available TSS.
pub const fn tss_descriptor_pair(base: u64, limit: u16) -> (u64, u64) {
    let lo = (limit as u64)
        | ((base & 0x00FF_FFFF) << 16)
        | (0x89u64 << 40)
        | ((((limit as u64) >> 16) & 0xF) << 48);
    let hi = (base >> 32) & 0xFFFF_FFFF;
    (lo, hi)
}

/// Build the STAR MSR value for SYSCALL/SYSRET.
/// SYSCALL loads CS from bits 47:32; SYSRET loads SS from
/// bits 63:48 + 8 and CS from bits 63:48 + 16 (RPL 3 forced).
/// With the kernel GDT layout, passing the kernel data selector
/// (0x10) as `sysret_base` therefore yields SS = user data
/// (index 3) and CS = user code (index 4).
pub const fn syscall_star_msr(kernel_code_selector: u16, sysret_base_selector: u16) -> u64 {
    ((kernel_code_selector as u64) << 32) | ((sysret_base_selector as u64) << 48)
}

/// The 10-byte operand of `lgdt`/`lidt` (limit + base), packed so the
/// fields are contiguous exactly as the CPU expects.
#[repr(C, packed)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TablePointer {
    pub limit: u16,
    pub base: u64,
}

impl TablePointer {
    pub const fn new(base: u64, limit: u16) -> Self {
        Self { limit, base }
    }

    /// Pointer for a GDT with `entry_count` 8-byte descriptors.
    pub const fn gdt(base: u64, entry_count: usize) -> Self {
        Self::new(base, (entry_count * 8 - 1) as u16)
    }

    /// Pointer for the full 256-entry (16-byte) IDT.
    pub const fn idt(base: u64) -> Self {
        Self::new(base, 256 * 16 - 1)
    }
}

// ---------------------------------------------------------------------
// IDT (M02) — pure gate-descriptor encoding
// ---------------------------------------------------------------------

/// Interrupt-gate type/attribute byte: present, ring 0, 64-bit interrupt gate.
pub const IDT_GATE_INTERRUPT: u8 = 0x8E;

/// Encode one 16-byte IDT gate descriptor for a 64-bit handler.
pub fn make_idt_entry(handler: u64, selector: u16, gate_type: u8) -> [u8; 16] {
    let mut entry = [0u8; 16];
    entry[0..2].copy_from_slice(&(handler as u16).to_le_bytes());
    entry[2..4].copy_from_slice(&selector.to_le_bytes());
    entry[5] = gate_type;
    entry[6..8].copy_from_slice(&((handler >> 16) as u16).to_le_bytes());
    entry[8..12].copy_from_slice(&((handler >> 32) as u32).to_le_bytes());
    entry
}

// ---------------------------------------------------------------------
// Paging (M02) — entry construction for 1 GiB huge pages
// ---------------------------------------------------------------------

pub const PAGE_PRESENT: u64 = 1 << 0;
pub const PAGE_WRITABLE: u64 = 1 << 1;
/// U/S bit: when set at every level, ring 3 may access the page.
pub const PAGE_USER: u64 = 1 << 2;
/// PS bit: with this set a PDPT entry maps a 1 GiB page.
pub const PAGE_HUGE_1G: u64 = 1 << 7;

pub fn is_1gib_aligned(addr: u64) -> bool {
    addr & ((1u64 << 30) - 1) == 0
}

/// PDPT entry mapping the 1 GiB page at `phys_base` (must be aligned),
/// present and writable, supervisor ring 0.
pub fn huge_1gib_entry(phys_base: u64) -> u64 {
    phys_base | PAGE_PRESENT | PAGE_WRITABLE | PAGE_HUGE_1G
}

// ---------------------------------------------------------------------
// CPU feature detection (M03) — pure decoders for CPUID results
// ---------------------------------------------------------------------

/// Maximum number of CPUs (BSP + APs) the kernel tracks.
pub const MAX_CPUS: usize = 16;
/// Physical address the AP startup trampoline is loaded at.
pub const AP_TRAMPOLINE_ADDR: u64 = 0x8000;
/// SIPI vector selecting the trampoline page (0x8000 >> 12).
pub const AP_TRAMPOLINE_VECTOR: u32 = (AP_TRAMPOLINE_ADDR >> 12) as u32;

/// Feature bits decoded from CPUID leaf 1 (EDX/ECX/EBX).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CpuFeatures {
    pub has_apic: bool,
    pub has_tsc: bool,
    pub has_msr: bool,
    pub has_x2apic: bool,
    pub hyperthreading: bool,
    /// EBX[23:16]: maximum number of logical processors (APIC IDs).
    pub max_logical_apic_ids: u8,
}

pub fn parse_leaf1(edx: u32, ecx: u32, ebx: u32) -> CpuFeatures {
    CpuFeatures {
        has_tsc: edx & (1 << 4) != 0,
        has_msr: edx & (1 << 5) != 0,
        has_apic: edx & (1 << 9) != 0,
        hyperthreading: edx & (1 << 28) != 0,
        has_x2apic: ecx & (1 << 21) != 0,
        max_logical_apic_ids: ((ebx >> 16) & 0xFF) as u8,
    }
}

/// Feature bits from CPUID leaf 0x80000001 (EDX).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ExtendedFeatures {
    pub has_long_mode: bool,
    pub has_nx: bool,
    pub has_syscall: bool,
}

pub fn parse_extended_leaf(edx: u32) -> ExtendedFeatures {
    ExtendedFeatures {
        has_long_mode: edx & (1 << 29) != 0,
        has_nx: edx & (1 << 20) != 0,
        has_syscall: edx & (1 << 11) != 0,
    }
}

/// Physical/virtual address widths from CPUID leaf 0x80000008 EAX.
pub fn parse_address_sizes(eax_8000_0008: u32) -> (u32, u32) {
    (eax_8000_0008 & 0xFF, (eax_8000_0008 >> 8) & 0xFF)
}

/// Logical-processor count from leaf 0xB EBX[15:0] (0 = leaf absent).
pub fn parse_logical_processors(ebx_leaf_b: u32) -> u32 {
    ebx_leaf_b & 0xFFFF
}

/// Assemble the 48-byte processor brand string from leaves
/// 0x80000002..=0x80000004 (EAX, EBX, ECX, EDX per leaf, little-endian).
pub fn brand_string(leaves: [[u32; 4]; 3]) -> [u8; 48] {
    let mut brand = [0u8; 48];
    for (i, leaf) in leaves.iter().enumerate() {
        for (j, reg) in leaf.iter().enumerate() {
            let at = i * 16 + j * 4;
            brand[at..at + 4].copy_from_slice(&reg.to_le_bytes());
        }
    }
    brand
}

#[cfg(test)]
mod tests {
    use super::*;

    fn descriptor(ty: u32, pages: u64) -> [u8; 40] {
        let mut d = [0u8; 40];
        d[0..4].copy_from_slice(&ty.to_le_bytes());
        d[24..32].copy_from_slice(&pages.to_le_bytes());
        d
    }

    #[test]
    fn pack_pixel_bgr_puts_blue_in_low_byte() {
        assert_eq!(pack_pixel(PIXEL_FORMAT_BGR, 0x11, 0x22, 0x33), 0x0011_2233);
    }

    #[test]
    fn pack_pixel_rgb_puts_red_in_low_byte() {
        assert_eq!(pack_pixel(PIXEL_FORMAT_RGB, 0x11, 0x22, 0x33), 0x0033_2211);
    }

    #[test]
    fn pack_pixel_unknown_format_defaults_to_bgr() {
        assert_eq!(pack_pixel(99, 0x11, 0x22, 0x33), 0x0011_2233);
    }

    #[test]
    fn summary_of_empty_map_is_zero() {
        let s = memory_map_summary(&[], 40);
        assert_eq!(s.entries, 0);
        assert_eq!(s.usable_pages, 0);
        assert_eq!(s.total_pages, 0);
        assert_eq!(s.usable_bytes(), 0);
    }

    #[test]
    fn summary_counts_single_usable_entry() {
        let map = descriptor(7, 256); // EFIConventionalMemory, 256 pages = 1 MiB
        let s = memory_map_summary(&map, 40);
        assert_eq!(s.entries, 1);
        assert_eq!(s.usable_pages, 256);
        assert_eq!(s.total_pages, 256);
        assert_eq!(s.usable_bytes(), 1024 * 1024);
    }

    #[test]
    fn summary_mixed_types_with_48_byte_stride() {
        // Two entries at a 48-byte stride: conventional (10 pages),
        // then loader data type 3 (5 pages, not usable).
        let mut map = [0u8; 96];
        map[0..40].copy_from_slice(&descriptor(7, 10));
        map[48..88].copy_from_slice(&descriptor(3, 5));
        let s = memory_map_summary(&map, 48);
        assert_eq!(s.entries, 2);
        assert_eq!(s.usable_pages, 10);
        assert_eq!(s.total_pages, 15);
    }

    #[test]
    fn summary_ignores_truncated_tail() {
        let mut map = [0u8; 60]; // one full descriptor + 20 stray bytes
        map[0..40].copy_from_slice(&descriptor(7, 42));
        let s = memory_map_summary(&map, 40);
        assert_eq!(s.entries, 1);
        assert_eq!(s.usable_pages, 42);
    }

    #[test]
    fn summary_rejects_too_small_descriptor_size() {
        let map = descriptor(7, 256);
        let s = memory_map_summary(&map, 32);
        assert_eq!(s, MemorySummary::default());
    }

    #[test]
    fn byte_counts_saturate_instead_of_overflowing() {
        let s = MemorySummary {
            entries: 1,
            usable_pages: u64::MAX,
            total_pages: u64::MAX,
        };
        assert_eq!(s.usable_bytes(), u64::MAX);
        assert_eq!(s.total_bytes(), u64::MAX);
    }

    #[test]
    fn kernel_code_descriptor_matches_spec() {
        // FF FF 00 00 00 9A AF 00 (little-endian bytes)
        assert_eq!(code_segment_descriptor(0), 0x00AF_9A00_0000_FFFF);
    }

    #[test]
    fn kernel_data_descriptor_matches_spec() {
        assert_eq!(data_segment_descriptor(0), 0x00CF_9200_0000_FFFF);
    }

    #[test]
    fn user_descriptors_carry_ring3_dpl() {
        assert_eq!(code_segment_descriptor(3), 0x00AF_FA00_0000_FFFF);
        assert_eq!(data_segment_descriptor(3), 0x00CF_F200_0000_FFFF);
    }

    #[test]
    fn gdt_table_layout_and_selectors() {
        assert_eq!(KERNEL_GDT[0], 0);
        assert_eq!(KERNEL_GDT[1], code_segment_descriptor(0));
        assert_eq!(KERNEL_GDT[2], data_segment_descriptor(0));
        assert_eq!(KERNEL_GDT[3], data_segment_descriptor(3));
        assert_eq!(KERNEL_GDT[4], code_segment_descriptor(3));
        // Index 1..4 with RPL applied for user selectors. User data
        // (3) precedes user code (4) for the SYSRET +8/+16 rule.
        assert_eq!(KERNEL_CODE_SELECTOR, 8);
        assert_eq!(KERNEL_DATA_SELECTOR, 2 * 8);
        assert_eq!(USER_DATA_SELECTOR, 3 * 8 | 3);
        assert_eq!(USER_CODE_SELECTOR, 4 * 8 | 3);
    }

    #[test]
    fn table_pointer_limits_and_size() {
        // Copy fields out first: references into a packed struct are UB.
        let gdt = TablePointer::gdt(0x1000, 5);
        let gdt_limit = gdt.limit;
        let idt = TablePointer::idt(0x2000);
        let idt_limit = idt.limit;
        assert_eq!(gdt_limit, 39);
        assert_eq!(idt_limit, 4095);
        assert_eq!(core::mem::size_of::<TablePointer>(), 10);
    }

    #[test]
    fn idt_entry_encoding() {
        let e = make_idt_entry(0x1122_3344_5566_7788, 0x08, IDT_GATE_INTERRUPT);
        assert_eq!(
            e,
            [
                0x88, 0x77, // handler bits 15:0
                0x08, 0x00, // code selector
                0x00, // IST / reserved
                0x8E, // present, ring 0, interrupt gate
                0x66, 0x55, // handler bits 31:16
                0x44, 0x33, 0x22, 0x11, // handler bits 63:32
                0x00, 0x00, 0x00, 0x00, // reserved
            ]
        );
    }

    #[test]
    fn huge_page_entry_and_alignment() {
        assert!(is_1gib_aligned(0));
        assert!(is_1gib_aligned(0x4000_0000));
        assert!(!is_1gib_aligned(0x4000_1000));
        assert_eq!(huge_1gib_entry(0), 0x83);
        assert_eq!(huge_1gib_entry(0x8000_0000), 0x8000_0083);
        assert_eq!(PAGE_USER, 1 << 2);
    }
    #[test]
    fn leaf1_feature_bits_decode() {
        // TSC + MSR + APIC + HTT in EDX; x2APIC in ECX; max IDs in EBX.
        let edx = (1 << 4) | (1 << 5) | (1 << 9) | (1 << 28);
        let f = parse_leaf1(edx, 1 << 21, 4 << 16);
        assert!(f.has_tsc && f.has_msr && f.has_apic && f.hyperthreading);
        assert!(f.has_x2apic);
        assert_eq!(f.max_logical_apic_ids, 4);
    }

    #[test]
    fn leaf1_zero_is_absent() {
        assert_eq!(parse_leaf1(0, 0, 0), CpuFeatures::default());
    }

    #[test]
    fn extended_leaf_long_mode_nx_syscall() {
        let f = parse_extended_leaf((1 << 29) | (1 << 20) | (1 << 11));
        assert!(f.has_long_mode && f.has_nx && f.has_syscall);
        assert_eq!(parse_extended_leaf(0), ExtendedFeatures::default());
    }

    #[test]
    fn address_sizes_decode() {
        assert_eq!(parse_address_sizes((48 << 8) | 40), (40, 48));
        assert_eq!(parse_address_sizes(0), (0, 0));
    }

    #[test]
    fn logical_processors_mask_high_bits() {
        assert_eq!(parse_logical_processors(0x0002_0004), 4);
        assert_eq!(parse_logical_processors(0xFFFF_0000), 0);
    }

    #[test]
    fn brand_string_assembles_registers_little_endian() {
        let leaves = [[0x4443_4241, 0x4847_4645, 0, 0], [0; 4], [0; 4]];
        let brand = brand_string(leaves);
        assert_eq!(&brand[0..8], b"ABCDEFGH");
        assert_eq!(brand[8], 0);
    }

    #[test]
    fn smp_constants_are_consistent() {
        assert_eq!(MAX_CPUS, 16);
        assert_eq!(AP_TRAMPOLINE_ADDR, 0x8000);
        assert_eq!(AP_TRAMPOLINE_VECTOR, 8);
    }
    #[test]
    fn tss_selector_is_entry_5() {
        assert_eq!(KERNEL_TSS_SELECTOR, 40);
    }

    #[test]
    fn tss_descriptors_encode_base_and_limit() {
        let (lo, hi) = tss_descriptor_pair(0x401000, 103);
        assert_eq!(lo & 0xFFFF, 103);
        assert_eq!((lo >> 16) & 0xFF_FFFF, 0x401000);
        assert_eq!((lo >> 40) & 0xFF, 0x89);
        assert_eq!(hi, 0);
        let (lo2, hi2) = tss_descriptor_pair(0x1_0000_2000, 103);
        assert_eq!((lo2 >> 16) & 0xFF_FFFF, 0x2000);
        assert_eq!(hi2, 1);
    }

    #[test]
    fn star_sysret_selectors_match_gdt_layout() {
        let star = syscall_star_msr(KERNEL_CODE_SELECTOR, KERNEL_DATA_SELECTOR);
        assert_eq!((star >> 32) & 0xFFFF, u64::from(KERNEL_CODE_SELECTOR));
        assert_eq!((star >> 48) & 0xFFFF, u64::from(KERNEL_DATA_SELECTOR));
        // SYSRET derives SS = base + 8 and CS = base + 16.
        assert_eq!(KERNEL_DATA_SELECTOR + 8, USER_DATA_SELECTOR & !3);
        assert_eq!(KERNEL_DATA_SELECTOR + 16, USER_CODE_SELECTOR & !3);
    }

    #[test]
    fn kernel_gdt_has_tss_placeholder_slots() {
        assert_eq!(KERNEL_GDT.len(), 7);
        assert_eq!(KERNEL_GDT[5], 0);
        assert_eq!(KERNEL_GDT[6], 0);
    }
}
