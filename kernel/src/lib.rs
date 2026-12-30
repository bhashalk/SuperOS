//! SuperOS kernel support library.
//!
//! Pure, host-testable logic shared by the UEFI kernel binary: GOP pixel
//! packing and UEFI memory-map summarisation. This crate is `#![no_std]`
//! in normal builds; unit tests run on the host (`cargo test --lib`).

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
/// EDK2/OVMF, but the spec allows larger). A trailing partial descriptor
/// is ignored. Returns a zeroed summary when `descriptor_size` is smaller
/// than a version-1 descriptor.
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
}
