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
pub const USER_CODE_SELECTOR: u16 = 0x1B; // index 3, RPL 3
pub const USER_DATA_SELECTOR: u16 = 0x23; // index 4, RPL 3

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

/// The kernel GDT: [null, kernel code, kernel data, user code, user data].
/// A TSS descriptor pair will be appended when threads exist (M04).
pub const KERNEL_GDT: [u64; 5] = [
    0,
    code_segment_descriptor(0),
    data_segment_descriptor(0),
    code_segment_descriptor(3),
    data_segment_descriptor(3),
];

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
        assert_eq!(KERNEL_GDT[3], code_segment_descriptor(3));
        assert_eq!(KERNEL_GDT[4], data_segment_descriptor(3));
        // Index 1..4 with RPL applied for user selectors.
        assert_eq!(KERNEL_CODE_SELECTOR, 1 * 8);
        assert_eq!(KERNEL_DATA_SELECTOR, 2 * 8);
        assert_eq!(USER_CODE_SELECTOR, 3 * 8 | 3);
        assert_eq!(USER_DATA_SELECTOR, 4 * 8 | 3);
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
    }
}
