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

/// SuperOS version (1.9.0 Stable): the canonical version
/// identity. The boot banner, terminal `ver` command, About
/// page, and release packaging derive from these constants.
/// Keep in sync with `kernel/Cargo.toml` (`version`), which
/// the release script parses for artifact naming.
pub const SUPEROS_VERSION_MAJOR: u32 = 1;
pub const SUPEROS_VERSION_MINOR: u32 = 6;
pub const SUPEROS_VERSION_PATCH: u32 = 0;
/// `major.minor.patch` version string.
pub const SUPEROS_VERSION_STR: &str = "1.9.0";
/// Release codename (Dev for development builds, Stable for releases).
pub const SUPEROS_CODENAME: &str = "Stable";
/// Full version line shown by the boot banner and `ver`.
pub const SUPEROS_VERSION_LINE: &str = "SuperOS 1.9.0 (M56 Stable)";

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
const DESC_PHYS_OFFSET: usize = 8;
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

/// Round `value` up to a multiple of `align` (a power of two),
/// saturating to `u64::MAX` on overflow so callers' range checks
/// fail closed instead of wrapping.
fn align_up_u64(value: u64, align: u64) -> u64 {
    debug_assert!(align.is_power_of_two());
    value.checked_add(align - 1).unwrap_or(u64::MAX) & !(align - 1)
}

/// Find the first `size`-byte window inside a single
/// `EFIConventionalMemory` descriptor that starts at or after
/// `min_base` (page-aligned up) and ends at or before both the
/// descriptor end and `max_end`. Returns `(base, size)`.
/// Conventional memory is the only firmware-reported RAM the
/// kernel may carve a heap arena from before it owns a physical
/// frame allocator; the caller additionally bounds the window
/// away from firmware/kernel structures it knows about.
pub fn find_usable_region(
    map: &[u8],
    descriptor_size: usize,
    min_base: u64,
    size: u64,
    max_end: u64,
) -> Option<(u64, u64)> {
    if descriptor_size < MIN_DESCRIPTOR_SIZE || size == 0 {
        return None;
    }
    let entries = map.len() / descriptor_size;
    for i in 0..entries {
        let base = i * descriptor_size;
        if read_u32_le(map, base + DESC_TYPE_OFFSET) != MEMORY_TYPE_CONVENTIONAL {
            continue;
        }
        let region_start = read_u64_le(map, base + DESC_PHYS_OFFSET);
        let pages = read_u64_le(map, base + DESC_PAGES_OFFSET);
        let Some(region_end) = pages
            .checked_mul(PAGE_SIZE)
            .and_then(|bytes| region_start.checked_add(bytes))
        else {
            continue;
        };
        let candidate = align_up_u64(region_start.max(min_base), PAGE_SIZE);
        let Some(candidate_end) = candidate.checked_add(size) else {
            continue;
        };
        if candidate_end <= region_end && candidate_end <= max_end {
            return Some((candidate, size));
        }
    }
    None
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
    // Base bits 24..32 live in byte 7 (bits 56..64) of the low
    // qword. Omitting them silently truncates any base at or
    // above 16 MiB (the CPU reads RSP0 from the wrong TSS);
    // caught by the M09 attacker test, the first boot path to
    // deliver an exception from ring 3 (CI run 52713559265
    // showed TR base 0xeed038 where 0xdeed038 was programmed).
    let lo = (limit as u64)
        | ((base & 0x00FF_FFFF) << 16)
        | (0x89u64 << 40)
        | ((((limit as u64) >> 16) & 0xF) << 48)
        | (((base >> 24) & 0xFF) << 56);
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
// Kernel heap arena (M06) — external block-table allocator
// ---------------------------------------------------------------------

/// Every block reserves this many bytes before its payload inside
/// the arena. Metadata lives in the `HeapArena` table, never in
/// the arena, so a buffer overflow can corrupt neighbouring
/// payloads but not allocator bookkeeping (a deliberate hardening
/// choice over classic in-band free-list headers).
pub const HEAP_HEADER_SIZE: u64 = 16;
/// Smallest block the allocator will split off, header included.
pub const HEAP_MIN_BLOCK: u64 = 32;
/// Hard bound on simultaneous blocks; splitting past it makes
/// the allocator consume the whole chosen block instead of
/// failing, and allocation fails only when no block fits.
pub const HEAP_MAX_BLOCKS: usize = 1024;
/// Largest alignment the allocator honours (one 4 KiB page).
pub const HEAP_MAX_ALIGN: u64 = 4096;

/// Point-in-time heap counters, all in bytes unless noted.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct HeapStats {
    /// Usable arena capacity after alignment rounding.
    pub capacity: u64,
    /// Bytes in used blocks (headers and internal slack included).
    pub used_bytes: u64,
    /// Bytes in free blocks (headers included).
    pub free_bytes: u64,
    /// Size of the largest single free block, headers included.
    pub largest_free_block: u64,
    /// Number of live allocations.
    pub live_allocations: usize,
    /// Number of blocks in the table (used + free).
    pub blocks: usize,
    /// High-water mark of summed requested sizes.
    pub peak_live_bytes: u64,
    /// Rejected double/wild frees since init.
    pub invalid_frees: u64,
}

#[derive(Debug, Clone, Copy)]
struct HeapBlock {
    start: u64,
    size: u64,
    payload: u64,
    requested: u64,
    free: bool,
}

impl HeapBlock {
    const EMPTY: Self = Self {
        start: 0,
        size: 0,
        payload: 0,
        requested: 0,
        free: true,
    };
}

/// Best-fit allocator over one contiguous arena.
///
/// Invariants the methods maintain: `blocks[..count]` is sorted
/// by `start`, partitions `[0, capacity)` with no gaps, and every
/// block size is a multiple of 16. The allocator deals only in
/// addresses — it never dereferences the arena — so it is fully
/// host-testable with dummy base addresses; the kernel-side
/// wrapper owns the actual memory and zeroes it. `init` with a
/// page-aligned base (what `find_usable_region` returns) makes
/// the arena start exactly at `base`.
#[derive(Debug, Clone, Copy)]
pub struct HeapArena {
    start: u64,
    capacity: u64,
    blocks: [HeapBlock; HEAP_MAX_BLOCKS],
    count: usize,
    live_bytes: u64,
    peak_live_bytes: u64,
    invalid_frees: u64,
    ready: bool,
}

impl Default for HeapArena {
    fn default() -> Self {
        Self::new()
    }
}

impl HeapArena {
    /// An uninitialised arena; `init` must succeed before use.
    pub const fn new() -> Self {
        Self {
            start: 0,
            capacity: 0,
            blocks: [const { HeapBlock::EMPTY }; HEAP_MAX_BLOCKS],
            count: 0,
            live_bytes: 0,
            peak_live_bytes: 0,
            invalid_frees: 0,
            ready: false,
        }
    }

    /// Claim `[base, base + capacity)` (16-byte aligned inward)
    /// as one free block. Returns false without touching the
    /// arena when the usable span is not worth managing.
    pub fn init(&mut self, base: u64, capacity: u64) -> bool {
        let Some(raw_end) = base.checked_add(capacity) else {
            self.ready = false;
            return false;
        };
        let start = align_up_u64(base, 16);
        let end = raw_end & !0xF;
        if end <= start || end - start < HEAP_MIN_BLOCK + HEAP_HEADER_SIZE {
            self.ready = false;
            return false;
        }
        self.start = start;
        self.capacity = end - start;
        self.blocks = [const { HeapBlock::EMPTY }; HEAP_MAX_BLOCKS];
        self.blocks[0] = HeapBlock {
            start: 0,
            size: self.capacity,
            payload: HEAP_HEADER_SIZE,
            requested: 0,
            free: true,
        };
        self.count = 1;
        self.live_bytes = 0;
        self.peak_live_bytes = 0;
        self.invalid_frees = 0;
        self.ready = true;
        true
    }

    /// Whether `init` has succeeded.
    pub fn is_ready(&self) -> bool {
        self.ready
    }

    /// Aligned arena start actually in use.
    pub fn start(&self) -> u64 {
        self.start
    }

    /// Usable arena capacity in bytes.
    pub fn capacity(&self) -> u64 {
        self.capacity
    }

    /// Allocate `size` bytes with the given alignment, returning
    /// the absolute payload address. Best-fit: the free block
    /// leaving the smallest remainder wins (ties go to the
    /// lowest address), which keeps large holes intact. Returns
    /// `None` for zero/oversized requests, non-power-of-two or
    /// over-limit alignments, and when nothing fits. A failed
    /// allocation never mutates the arena.
    pub fn alloc(&mut self, size: u64, align: u64) -> Option<u64> {
        if !self.ready
            || size == 0
            || size > self.capacity
            || !align.is_power_of_two()
            || align > HEAP_MAX_ALIGN
        {
            return None;
        }
        let mut best: Option<(usize, u64, u64, u64)> = None; // (idx, payload, total, remainder)
        for i in 0..self.count {
            let block = self.blocks[i];
            if !block.free {
                continue;
            }
            let payload = align_up_u64(block.start + HEAP_HEADER_SIZE, align);
            let Some(need_end) = payload.checked_add(size) else {
                continue;
            };
            if need_end > block.start + block.size {
                continue;
            }
            let total = align_up_u64(need_end - block.start, 16);
            let remainder = block.size - total;
            if best.is_none_or(|(_, _, _, best_remainder)| remainder < best_remainder) {
                best = Some((i, payload, total, remainder));
            }
        }
        let (idx, payload, total, remainder) = best?;
        let block_start = self.blocks[idx].start;
        if remainder >= HEAP_MIN_BLOCK && self.count < HEAP_MAX_BLOCKS {
            self.blocks.copy_within(idx + 1..self.count, idx + 2);
            self.blocks[idx + 1] = HeapBlock {
                start: block_start + total,
                size: remainder,
                payload: block_start + total + HEAP_HEADER_SIZE,
                requested: 0,
                free: true,
            };
            self.count += 1;
            self.blocks[idx].size = total;
        }
        self.blocks[idx].payload = payload;
        self.blocks[idx].requested = size;
        self.blocks[idx].free = false;
        self.live_bytes += size;
        self.peak_live_bytes = self.peak_live_bytes.max(self.live_bytes);
        Some(self.start + payload)
    }

    /// Free the allocation whose payload is exactly `addr`,
    /// coalescing with free neighbours on both sides. Returns
    /// false (and counts an invalid free) for wild pointers,
    /// interior pointers and double frees — a second free is a
    /// no-op, never a metadata corruption.
    pub fn free(&mut self, addr: u64) -> bool {
        if !self.ready || addr < self.start {
            return false;
        }
        let offset = addr - self.start;
        let Some(idx) =
            (0..self.count).find(|&i| !self.blocks[i].free && self.blocks[i].payload == offset)
        else {
            self.invalid_frees += 1;
            return false;
        };
        self.blocks[idx].free = true;
        self.live_bytes = self.live_bytes.saturating_sub(self.blocks[idx].requested);
        self.blocks[idx].requested = 0;
        // Coalesce with following free blocks first...
        let i = idx;
        while i + 1 < self.count && self.blocks[i + 1].free {
            self.blocks[i].size += self.blocks[i + 1].size;
            self.remove_block(i + 1);
        }
        // ...then merge into a free predecessor, if any.
        if i > 0 && self.blocks[i - 1].free {
            self.blocks[i - 1].size += self.blocks[i].size;
            self.remove_block(i);
        }
        true
    }

    fn remove_block(&mut self, idx: usize) {
        debug_assert!(idx < self.count);
        self.blocks.copy_within(idx + 1..self.count, idx);
        self.count -= 1;
        self.blocks[self.count] = HeapBlock::EMPTY;
    }

    /// Snapshot of the counters. An uninitialised arena reports
    /// all zeroes.
    pub fn stats(&self) -> HeapStats {
        let mut stats = HeapStats {
            capacity: if self.ready { self.capacity } else { 0 },
            peak_live_bytes: self.peak_live_bytes,
            invalid_frees: self.invalid_frees,
            blocks: if self.ready { self.count } else { 0 },
            ..HeapStats::default()
        };
        if !self.ready {
            return HeapStats {
                peak_live_bytes: self.peak_live_bytes,
                invalid_frees: self.invalid_frees,
                ..HeapStats::default()
            };
        }
        for block in &self.blocks[..self.count] {
            if block.free {
                stats.free_bytes += block.size;
                stats.largest_free_block = stats.largest_free_block.max(block.size);
            } else {
                stats.used_bytes += block.size;
                stats.live_allocations += 1;
            }
        }
        stats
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
// Driver framework primitives (M07) — IOAPIC entries, device
// registry, and the PS/2 Set-1 scancode decoder (pure logic)
// ---------------------------------------------------------------------

/// IOAPIC delivery mode: fixed (deliver to the dest APIC field).
pub const IOAPIC_DELIVERY_FIXED: u8 = 0;
/// ISA interrupt polarity: active high.
pub const IOAPIC_POLARITY_ACTIVE_HIGH: u8 = 0;
/// ISA interrupt polarity: active low.
pub const IOAPIC_POLARITY_ACTIVE_LOW: u8 = 1;
/// Edge-triggered delivery (ISA convention).
pub const IOAPIC_TRIGGER_EDGE: u8 = 0;
/// Level-triggered delivery (PCI convention).
pub const IOAPIC_TRIGGER_LEVEL: u8 = 1;

/// Encode one IOAPIC redirection entry as the `(low, high)` u32
/// pair written to registers `0x10 + 2*pin` / `0x11 + 2*pin`.
/// Destination mode is physical (bit 11 = 0): the high word's
/// dest-APIC field selects exactly one LAPIC. Bits 12 (delivery
/// status) and 14 (remote IRR) are read-only and left zero.
pub fn ioapic_entry(
    vector: u8,
    dest_apic: u8,
    delivery_mode: u8,
    polarity_active_low: u8,
    trigger_level: u8,
    masked: bool,
) -> (u32, u32) {
    let lo = u32::from(vector)
        | ((u32::from(delivery_mode) & 0b111) << 8)
        | ((u32::from(polarity_active_low) & 1) << 13)
        | ((u32::from(trigger_level) & 1) << 15)
        | (u32::from(masked) << 16);
    let hi = u32::from(dest_apic) << 24;
    (lo, hi)
}

/// Lifecycle state of a registered device.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum DeviceState {
    /// Seen/probed but not yet usable.
    #[default]
    Discovered,
    /// Driver initialised and ready to serve.
    Initialized,
    /// Probe or init failed; the device is skipped.
    Failed,
}

impl DeviceState {
    /// Stable lowercase name for boot-log and registry dumps.
    pub fn as_str(self) -> &'static str {
        match self {
            DeviceState::Discovered => "discovered",
            DeviceState::Initialized => "initialized",
            DeviceState::Failed => "failed",
        }
    }
}

/// One registered device: what it is (`name`, `bus`), how it
/// interrupts (ISA `irq` and the IDT `vector` it lands on), and
/// which driver owns it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceInfo {
    pub name: &'static str,
    pub bus: &'static str,
    pub irq: Option<u8>,
    pub vector: Option<u8>,
    pub driver: &'static str,
    pub state: DeviceState,
}

/// Maximum devices the boot registry holds. Registration order
/// is preserved; duplicates by name are rejected.
pub const MAX_DEVICES: usize = 16;

/// Fixed-capacity device registry. The kernel is single-team at
/// boot, so registration needs no heap and no locking beyond
/// the caller's discipline (see the BSP-only wrapper in main).
#[derive(Debug, Clone, Copy)]
pub struct DeviceRegistry {
    entries: [Option<DeviceInfo>; MAX_DEVICES],
    count: usize,
}

impl Default for DeviceRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl DeviceRegistry {
    /// An empty registry.
    pub const fn new() -> Self {
        Self {
            entries: [None; MAX_DEVICES],
            count: 0,
        }
    }

    /// Append a device. Returns false — without mutating — when
    /// the table is full or the name is already registered.
    pub fn register(&mut self, info: DeviceInfo) -> bool {
        if self.count >= MAX_DEVICES
            || self.entries[..self.count]
                .iter()
                .any(|entry| entry.is_some_and(|device| device.name == info.name))
        {
            return false;
        }
        self.entries[self.count] = Some(info);
        self.count += 1;
        true
    }

    /// Look up a device by name (copied out).
    pub fn find(&self, name: &str) -> Option<DeviceInfo> {
        self.entries[..self.count]
            .iter()
            .copied()
            .flatten()
            .find(|device| device.name == name)
    }

    /// The `index`-th registered device, in registration order.
    pub fn get(&self, index: usize) -> Option<DeviceInfo> {
        if index < self.count {
            self.entries[index]
        } else {
            None
        }
    }

    /// Number of registered devices.
    pub fn count(&self) -> usize {
        self.count
    }

    /// Number of devices in the `Initialized` state.
    pub fn initialized_count(&self) -> usize {
        self.entries[..self.count]
            .iter()
            .filter(|entry| entry.is_some_and(|d| d.state == DeviceState::Initialized))
            .count()
    }

    /// Transition a device's state by name.
    pub fn set_state(&mut self, name: &str, state: DeviceState) -> bool {
        for device in self.entries[..self.count].iter_mut().flatten() {
            if device.name == name {
                device.state = state;
                return true;
            }
        }
        false
    }
}

/// One decoded key event: an ASCII byte (0 never occurs —
// unmapped keys produce no event) and whether it was a press
/// (`true`) or a release (`false`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyEvent {
    pub ascii: u8,
    pub pressed: bool,
}

/// Stateful PS/2 Set-1 scancode decoder: tracks shift/caps and
/// `0xE0` extended prefixes, suppresses `0xE1` pause sequences,
/// and emits ASCII press/release events. Pure logic — the
/// interrupt handler feeds it bytes read from port 0x60.
#[derive(Debug, Default, Clone, Copy)]
pub struct Ps2Decoder {
    left_shift: bool,
    right_shift: bool,
    caps: bool,
    extended: bool,
    pause_skip: u8,
}

impl Ps2Decoder {
    /// A fresh decoder with no modifiers held.
    pub const fn new() -> Self {
        Self {
            left_shift: false,
            right_shift: false,
            caps: false,
            extended: false,
            pause_skip: 0,
        }
    }

    /// Whether either shift key is currently held.
    pub fn shift_active(&self) -> bool {
        self.left_shift || self.right_shift
    }

    /// Feed one scancode byte; returns an event for mapped keys.
    pub fn feed(&mut self, scancode: u8) -> Option<KeyEvent> {
        if self.pause_skip > 0 {
            self.pause_skip -= 1;
            return None;
        }
        match scancode {
            0xE0 => {
                self.extended = true;
                return None;
            }
            0xE1 => {
                self.pause_skip = 2;
                return None;
            }
            _ => {}
        }
        let pressed = scancode < 0x80;
        let code = scancode & 0x7F;
        match code {
            0x2A => self.left_shift = pressed,
            0x36 => self.right_shift = pressed,
            _ => {}
        }
        if matches!(code, 0x2A | 0x36) {
            return None;
        }
        if code == 0x3A {
            if pressed {
                self.caps = !self.caps;
            }
            return None;
        }
        if self.extended {
            self.extended = false;
            return None; // arrows/keypad navigation: no ASCII in M07
        }
        let mut ascii = ps2_base_ascii(code);
        if ascii == 0 {
            return None;
        }
        if ascii.is_ascii_lowercase() {
            if self.shift_active() ^ self.caps {
                ascii = ascii.to_ascii_uppercase();
            }
        } else if self.shift_active() {
            ascii = ps2_shifted_ascii(ascii);
        }
        Some(KeyEvent { ascii, pressed })
    }
}

fn ps2_base_ascii(code: u8) -> u8 {
    match code {
        0x01 => 27,
        0x0E => 8,
        0x0F => b'\t',
        0x1C => b'\n',
        0x39 => b' ',
        0x02..=0x0A => b'1' + (code - 0x02),
        0x0B => b'0',
        // Letter rows follow QWERTY order, not the alphabet, so
        // they cannot be arithmetic ranges from the first key.
        0x10 => b'q',
        0x11 => b'w',
        0x12 => b'e',
        0x13 => b'r',
        0x14 => b't',
        0x15 => b'y',
        0x16 => b'u',
        0x17 => b'i',
        0x18 => b'o',
        0x19 => b'p',
        0x1E => b'a',
        0x1F => b's',
        0x20 => b'd',
        0x21 => b'f',
        0x22 => b'g',
        0x23 => b'h',
        0x24 => b'j',
        0x25 => b'k',
        0x26 => b'l',
        0x2C => b'z',
        0x2D => b'x',
        0x2E => b'c',
        0x2F => b'v',
        0x30 => b'b',
        0x31 => b'n',
        0x32 => b'm',
        0x0C => b'-',
        0x0D => b'=',
        0x1A => b'[',
        0x1B => b']',
        0x27 => b';',
        0x28 => b'\'',
        0x29 => b'`',
        0x2B => b'\\',
        0x33 => b',',
        0x34 => b'.',
        0x35 => b'/',
        0x37 => b'*',
        _ => 0,
    }
}

fn ps2_shifted_ascii(ascii: u8) -> u8 {
    match ascii {
        b'1' => b'!',
        b'2' => b'@',
        b'3' => b'#',
        b'4' => b'$',
        b'5' => b'%',
        b'6' => b'^',
        b'7' => b'&',
        b'8' => b'*',
        b'9' => b'(',
        b'0' => b')',
        b'-' => b'_',
        b'=' => b'+',
        b'[' => b'{',
        b']' => b'}',
        b';' => b':',
        b'\'' => b'"',
        b'`' => b'~',
        b'\\' => b'|',
        b',' => b'<',
        b'.' => b'>',
        b'/' => b'?',
        other => other,
    }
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

// ---------------------------------------------------------------------
// Storage and VFS (M08) — block-device abstraction, GPT partition
// discovery, ATA IDENTIFY parsing, and a read-oriented FAT32/VFS
// implementation. All type/CRC/chain logic lives here so it can be
// tested on the host against in-memory disk images; the kernel
// binary supplies the only hardware driver (ATA PIO in main.rs).
// ---------------------------------------------------------------------

/// Sector size in bytes. The M08 FAT32 driver supports the
/// ubiquitous 512-byte sector (the ATA PIO driver's unit and the
/// image builder's choice); other BPB sector sizes are rejected
/// at mount time rather than handled half-way.
pub const SECTOR_SIZE: usize = 512;

/// Failure modes shared by the block layer, GPT/FAT32 parsing and
/// the VFS operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageError {
    /// The underlying block device reported an I/O error or the
    /// device timed out / was absent.
    Io,
    /// A request was malformed (empty buffer, non-sector-multiple
    /// length, invalid partition range, bad path component).
    InvalidArgument,
    /// A requested LBA range lies outside the device/partition.
    OutOfRange,
    /// GPT header signature is not "EFI PART".
    BadGptSignature,
    /// GPT header fields are inconsistent (sizes, LBA bounds).
    BadGptHeader,
    /// GPT header or entries CRC32 mismatch.
    BadGptCrc,
    /// No partition carries the ESP type GUID.
    NoEspPartition,
    /// FAT boot sector is structurally invalid.
    BadBootSector,
    /// The volume is not FAT32 (cluster count, root-entry count
    /// or FAT-size encoding says otherwise).
    NotFat32,
    /// BPB sector size is not the supported 512 bytes.
    UnsupportedSectorSize,
    /// A cluster number fell outside the volume's data region.
    ClusterOutOfRange,
    /// A FAT chain is broken, cyclic beyond the cluster count,
    /// or ends before the directory/file size is satisfied.
    BadClusterChain,
    /// A path component or file does not exist.
    NotFound,
    /// A component expected to be a directory is a file.
    NotDirectory,
    /// A file content read was attempted on a directory.
    IsDirectory,
    /// Creation target already exists (M23 mkdir).
    AlreadyExists,
    /// Directory removal attempted on a non-empty directory (M23).
    NotEmpty,
}

impl StorageError {
    /// Stable lowercase name for boot logs.
    pub fn as_str(self) -> &'static str {
        match self {
            StorageError::Io => "io",
            StorageError::InvalidArgument => "invalid-argument",
            StorageError::OutOfRange => "out-of-range",
            StorageError::BadGptSignature => "bad-gpt-signature",
            StorageError::BadGptHeader => "bad-gpt-header",
            StorageError::BadGptCrc => "bad-gpt-crc",
            StorageError::NoEspPartition => "no-esp-partition",
            StorageError::BadBootSector => "bad-boot-sector",
            StorageError::NotFat32 => "not-fat32",
            StorageError::UnsupportedSectorSize => "unsupported-sector-size",
            StorageError::ClusterOutOfRange => "cluster-out-of-range",
            StorageError::BadClusterChain => "bad-cluster-chain",
            StorageError::NotFound => "not-found",
            StorageError::NotDirectory => "not-directory",
            StorageError::IsDirectory => "is-directory",
            StorageError::AlreadyExists => "already-exists",
            StorageError::NotEmpty => "not-empty",
        }
    }
}

/// A 512-byte-sector random-access block device.
/// Implementations must reject destinations whose length is not
/// a whole number of sectors.
pub trait BlockDevice {
    /// Total addressable sectors.
    fn sector_count(&self) -> u64;
    /// Read `dest.len() / 512` sectors starting at `lba` into
    /// `dest` (little-endian sector bytes).
    fn read_sectors(&self, lba: u64, dest: &mut [u8]) -> Result<(), StorageError>;
    /// Read exactly one sector into `dest`.
    fn read_sector(&self, lba: u64, dest: &mut [u8; SECTOR_SIZE]) -> Result<(), StorageError> {
        self.read_sectors(lba, dest)
    }
}

/// Block device over a contiguous in-memory image. Used by the
/// host tests and handy for a future RAM-disk fallback.
pub struct SliceBlockDevice<'a> {
    data: &'a [u8],
}

impl<'a> SliceBlockDevice<'a> {
    /// Wrap `data`; a trailing partial sector is unreachable.
    pub fn new(data: &'a [u8]) -> Self {
        Self { data }
    }
}

impl BlockDevice for SliceBlockDevice<'_> {
    fn sector_count(&self) -> u64 {
        (self.data.len() / SECTOR_SIZE) as u64
    }

    fn read_sectors(&self, lba: u64, dest: &mut [u8]) -> Result<(), StorageError> {
        if dest.is_empty() || dest.len() % SECTOR_SIZE != 0 {
            return Err(StorageError::InvalidArgument);
        }
        let start = lba
            .checked_mul(SECTOR_SIZE as u64)
            .ok_or(StorageError::OutOfRange)? as usize;
        let end = start
            .checked_add(dest.len())
            .ok_or(StorageError::OutOfRange)?;
        if end > self.data.len() {
            return Err(StorageError::OutOfRange);
        }
        dest.copy_from_slice(&self.data[start..end]);
        Ok(())
    }
}

fn read_u16_le(buf: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([buf[offset], buf[offset + 1]])
}

/// IEEE CRC-32 (`0xEDB88320`, reflected) with incremental
/// updates, as used by both GPT header/entries CRCs and the
/// boot-time file-content checksums.
#[derive(Debug, Clone, Copy)]
pub struct Crc32 {
    state: u32,
}

impl Crc32 {
    /// Start a fresh checksum.
    pub const fn new() -> Self {
        Self { state: 0xFFFF_FFFF }
    }

    /// Fold `data` into the running checksum.
    pub fn update(&mut self, data: &[u8]) {
        let mut state = self.state;
        for &byte in data {
            state ^= u32::from(byte);
            for _ in 0..8 {
                let mask = (state & 1).wrapping_neg();
                state = (state >> 1) ^ (0xEDB8_8320 & mask);
            }
        }
        self.state = state;
    }

    /// Final checksum value (post-conditioned).
    pub fn finish(self) -> u32 {
        self.state ^ 0xFFFF_FFFF
    }
}

impl Default for Crc32 {
    fn default() -> Self {
        Self::new()
    }
}

/// One-shot CRC-32 of `data`.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = Crc32::new();
    crc.update(data);
    crc.finish()
}

/// A contiguous GPT partition range (inclusive LBAs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GptPartition {
    pub first_lba: u64,
    pub last_lba: u64,
}

impl GptPartition {
    /// Number of sectors in the partition.
    pub fn sector_count(self) -> u64 {
        self.last_lba - self.first_lba + 1
    }
}

/// EFI System Partition type GUID
/// `C12A7328-F81F-11D2-BA4B-00A0C93EC93B` in on-disk
/// (little-endian field) byte order.
pub const ESP_TYPE_GUID: [u8; 16] = [
    0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B,
];

const GPT_HEADER_LBA: u64 = 1;
const GPT_MIN_HEADER_SIZE: usize = 92;

/// Locate the first EFI System Partition on a GPT disk.
///
/// Reads and CRC-verifies the primary header (LBA 1) and the
/// partition-entry array, then returns the first entry whose
/// type GUID is the ESP GUID. Entry sizes above 512 bytes are
/// rejected (the spec allows up to 4 KiB; our images use 128).
pub fn find_esp_partition<D: BlockDevice>(dev: &D) -> Result<GptPartition, StorageError> {
    if dev.sector_count() <= GPT_HEADER_LBA {
        return Err(StorageError::OutOfRange);
    }
    let mut buf = [0u8; SECTOR_SIZE];
    dev.read_sector(GPT_HEADER_LBA, &mut buf)?;
    if &buf[0..8] != b"EFI PART" {
        return Err(StorageError::BadGptSignature);
    }
    let header_size = read_u32_le(&buf, 12) as usize;
    if !(GPT_MIN_HEADER_SIZE..=SECTOR_SIZE).contains(&header_size) {
        return Err(StorageError::BadGptHeader);
    }
    let stored_header_crc = read_u32_le(&buf, 16);
    buf[16..20].copy_from_slice(&0u32.to_le_bytes());
    if crc32(&buf[..header_size]) != stored_header_crc {
        return Err(StorageError::BadGptCrc);
    }
    if read_u64_le(&buf, 24) != GPT_HEADER_LBA {
        return Err(StorageError::BadGptHeader);
    }
    let entries_lba = read_u64_le(&buf, 72);
    let num_entries = u64::from(read_u32_le(&buf, 80));
    let entry_size = read_u32_le(&buf, 84) as usize;
    let stored_entries_crc = read_u32_le(&buf, 88);
    if num_entries == 0
        || num_entries > 4096
        || !(128..=SECTOR_SIZE).contains(&entry_size)
        || !entry_size.is_power_of_two()
        || entries_lba == 0
        || entries_lba >= dev.sector_count()
    {
        return Err(StorageError::BadGptHeader);
    }
    let total_bytes = num_entries * entry_size as u64;
    let entries_sectors = total_bytes.div_ceil(SECTOR_SIZE as u64);
    if entries_lba + entries_sectors > dev.sector_count() {
        return Err(StorageError::BadGptHeader);
    }
    // Entries CRC, streamed sector by sector (no big buffer).
    let mut entries_crc = Crc32::new();
    let mut remaining = total_bytes;
    let mut lba = entries_lba;
    while remaining > 0 {
        dev.read_sector(lba, &mut buf)?;
        let take = core::cmp::min(remaining, SECTOR_SIZE as u64) as usize;
        entries_crc.update(&buf[..take]);
        remaining -= take as u64;
        lba += 1;
    }
    if entries_crc.finish() != stored_entries_crc {
        return Err(StorageError::BadGptCrc);
    }
    // Scan entries. Entries never straddle a sector here because
    // the entry size is a power of two dividing 512.
    for index in 0..num_entries {
        let offset = index * entry_size as u64;
        dev.read_sector(entries_lba + offset / SECTOR_SIZE as u64, &mut buf)?;
        let within = (offset % SECTOR_SIZE as u64) as usize;
        let entry = &buf[within..within + entry_size];
        if entry[0..16] == ESP_TYPE_GUID {
            let first_lba = read_u64_le(entry, 32);
            let last_lba = read_u64_le(entry, 40);
            if first_lba > last_lba || last_lba >= dev.sector_count() {
                return Err(StorageError::BadGptHeader);
            }
            return Ok(GptPartition {
                first_lba,
                last_lba,
            });
        }
    }
    Err(StorageError::NoEspPartition)
}

/// Decoded ATA `IDENTIFY DRIVE` fields the storage stack uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AtaIdentify {
    /// Model string, byte-swapped out of the identify words and
    /// right-trimmed; `model_len` is its meaningful length.
    pub model: [u8; 40],
    pub model_len: usize,
    /// Total user-addressable sectors, LBA28 view (words 60-61).
    pub sectors_28: u32,
    /// Total user-addressable sectors, LBA48 view (words 100-103).
    pub sectors_48: u64,
    /// Word 83 bit 10: 48-bit address feature supported.
    pub lba48_supported: bool,
}

impl AtaIdentify {
    /// Model string as text (empty if not valid UTF-8/ASCII).
    pub fn model_str(&self) -> &str {
        core::str::from_utf8(&self.model[..self.model_len]).unwrap_or("")
    }

    /// Best available total-sectors figure: LBA28 when nonzero,
    /// else the LBA48 count when that feature is present.
    pub fn total_sectors(&self) -> u64 {
        if self.sectors_28 > 0 {
            u64::from(self.sectors_28)
        } else if self.lba48_supported {
            self.sectors_48
        } else {
            0
        }
    }
}

/// Decode a raw 256-word ATA IDENTIFY block.
pub fn parse_ata_identify(words: &[u16; 256]) -> AtaIdentify {
    let mut model = [0u8; 40];
    for (i, slot) in model.iter_mut().enumerate() {
        let word = words[27 + i / 2];
        *slot = if i % 2 == 0 {
            (word >> 8) as u8
        } else {
            word as u8
        };
    }
    let mut model_len = model.len();
    while model_len > 0 && (model[model_len - 1] == b' ' || model[model_len - 1] == 0) {
        model_len -= 1;
    }
    AtaIdentify {
        model,
        model_len,
        sectors_28: u32::from(words[60]) | (u32::from(words[61]) << 16),
        sectors_48: u64::from(words[100])
            | (u64::from(words[101]) << 16)
            | (u64::from(words[102]) << 32)
            | (u64::from(words[103]) << 48),
        lba48_supported: words[83] & 0x0400 != 0,
    }
}

/// Directory attribute: volume-label entry.
pub const FAT_ATTR_VOLUME_ID: u8 = 0x08;
/// Directory attribute: subdirectory.
pub const FAT_ATTR_DIRECTORY: u8 = 0x10;
/// Directory attribute: long-file-name entry (skipped by M08,
/// which speaks 8.3 names only).
pub const FAT_ATTR_LFN: u8 = 0x0F;

const FAT32_EOC_MIN: u32 = 0x0FFF_FFF8;
const FAT32_BAD_CLUSTER: u32 = 0x0FFF_FFF7;
const FAT_ENTRY_MASK: u32 = 0x0FFF_FFFF;
const DIR_ENTRY_SIZE: usize = 32;
const DIR_FIRST_END: u8 = 0x00;
const DIR_FIRST_DELETED: u8 = 0xE5;

/// One parsed FAT directory entry (8.3 names only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirEntryInfo {
    /// Display name (`BOOTX64.EFI`), NUL/space padded past
    /// `name_len`.
    pub name: [u8; 12],
    pub name_len: usize,
    pub attr: u8,
    pub first_cluster: u32,
    pub size: u32,
}

impl DirEntryInfo {
    /// True for subdirectories (including `.`/`..`).
    pub fn is_directory(&self) -> bool {
        self.attr & FAT_ATTR_DIRECTORY != 0
    }

    /// Display name as text.
    pub fn name_str(&self) -> &str {
        core::str::from_utf8(&self.name[..self.name_len]).unwrap_or("")
    }
}

/// Format a raw 11-byte 8.3 name into display form
/// (`name_buf` holds up to 12 bytes: 8 + dot + 3).
fn format_name83(raw: &[u8; 11]) -> ([u8; 12], usize) {
    let mut out = [0u8; 12];
    let mut base_end = 8;
    while base_end > 0 && raw[base_end - 1] == b' ' {
        base_end -= 1;
    }
    let mut ext_end = 11;
    while ext_end > 8 && raw[ext_end - 1] == b' ' {
        ext_end -= 1;
    }
    out[..base_end].copy_from_slice(&raw[..base_end]);
    let mut len = base_end;
    if ext_end > 8 {
        out[len] = b'.';
        len += 1;
        let ext_len = ext_end - 8;
        out[len..len + ext_len].copy_from_slice(&raw[8..ext_end]);
        len += ext_len;
    }
    (out, len)
}

/// Convert one path component to its raw 11-byte 8.3 encoding.
/// Names are matched case-insensitively by upper-casing; the
/// base must be 1..=8 chars and the extension 0..=3 chars from
/// `[A-Za-z0-9_-]`. `.` and `..` map to the dot entries the
/// formatter writes into every subdirectory.
pub fn name83_from_component(component: &str) -> Result<[u8; 11], StorageError> {
    let mut out = [b' '; 11];
    if component == "." {
        out[0] = b'.';
        return Ok(out);
    }
    if component == ".." {
        out[0] = b'.';
        out[1] = b'.';
        return Ok(out);
    }
    if component.is_empty() {
        return Err(StorageError::InvalidArgument);
    }
    let (base, ext) = match component.split_once('.') {
        Some((base, ext)) => {
            if ext.contains('.') {
                return Err(StorageError::InvalidArgument);
            }
            (base, ext)
        }
        None => (component, ""),
    };
    if base.is_empty() || base.len() > 8 || ext.len() > 3 {
        return Err(StorageError::InvalidArgument);
    }
    for (slot, &byte) in out.iter_mut().take(8).zip(base.as_bytes()) {
        *slot = upper_name_byte(byte)?;
    }
    for (slot, &byte) in out[8..].iter_mut().zip(ext.as_bytes()) {
        *slot = upper_name_byte(byte)?;
    }
    Ok(out)
}

fn upper_name_byte(byte: u8) -> Result<u8, StorageError> {
    match byte {
        b'a'..=b'z' => Ok(byte - b'a' + b'A'),
        b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'-' => Ok(byte),
        _ => Err(StorageError::InvalidArgument),
    }
}

/// Parse one 32-byte directory entry slice into `DirEntryInfo`.
fn parse_dir_entry(raw: &[u8]) -> DirEntryInfo {
    let mut raw_name = [b' '; 11];
    raw_name.copy_from_slice(&raw[0..11]);
    let (name, name_len) = format_name83(&raw_name);
    DirEntryInfo {
        name,
        name_len,
        attr: raw[11],
        first_cluster: (u32::from(read_u16_le(raw, 20)) << 16) | u32::from(read_u16_le(raw, 26)),
        size: read_u32_le(raw, 28),
    }
}

/// An opened file or directory plus sequential-read cursor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenFile {
    pub first_cluster: u32,
    pub size: u32,
    pub is_directory: bool,
    /// Cluster the sequential cursor currently sits in.
    pub current_cluster: u32,
    /// Sequential cursor position in bytes from file start.
    pub offset: u64,
}

impl OpenFile {
    fn from_entry(entry: &DirEntryInfo) -> Self {
        Self {
            first_cluster: entry.first_cluster,
            size: entry.size,
            is_directory: entry.is_directory(),
            current_cluster: entry.first_cluster,
            offset: 0,
        }
    }

    /// Reset the sequential cursor to the start of the file.
    pub fn seek_start(&mut self) {
        self.current_cluster = self.first_cluster;
        self.offset = 0;
    }

    /// Current sequential cursor position.
    pub fn position(&self) -> u64 {
        self.offset
    }
}

/// A mounted FAT32 volume on top of a `BlockDevice`.
///
/// The volume owns one scratch sector used for FAT and
/// directory reads; data reads stream sector-by-sector through
/// it into the caller's buffer. All operations take `&mut
/// self`, which serialises access without locking — the M08
/// boot-time callers are single-threaded with interrupts off,
/// and later milestones must add a lock before sharing a mount
/// between tasks.
pub struct Fat32Volume<D: BlockDevice> {
    dev: D,
    partition: GptPartition,
    reserved_sectors: u16,
    sectors_per_cluster: u8,
    num_fats: u8,
    fat_size_sectors: u32,
    total_sectors: u32,
    root_cluster: u32,
    cluster_count: u32,
    label: [u8; 11],
    scratch: [u8; SECTOR_SIZE],
}

impl<D: BlockDevice> Fat32Volume<D> {
    /// Parse and validate the BPB at `partition.first_lba` and
    /// mount the volume.
    pub fn mount(dev: D, partition: GptPartition) -> Result<Self, StorageError> {
        if partition.first_lba > partition.last_lba {
            return Err(StorageError::InvalidArgument);
        }
        let mut boot = [0u8; SECTOR_SIZE];
        dev.read_sector(partition.first_lba, &mut boot)?;
        if boot[510] != 0x55 || boot[511] != 0xAA {
            return Err(StorageError::BadBootSector);
        }
        if read_u16_le(&boot, 11) as usize != SECTOR_SIZE {
            return Err(StorageError::UnsupportedSectorSize);
        }
        let spc = boot[13];
        if spc == 0 || !spc.is_power_of_two() {
            return Err(StorageError::BadBootSector);
        }
        let reserved = u64::from(read_u16_le(&boot, 14));
        let num_fats = boot[16];
        let fat_size = read_u64_le(&boot, 36);
        if reserved == 0 || num_fats == 0 {
            return Err(StorageError::BadBootSector);
        }
        // FAT32-only encodings: no FAT16-size field, no fixed
        // root-directory area.
        if fat_size == 0 || read_u16_le(&boot, 17) != 0 {
            return Err(StorageError::NotFat32);
        }
        let total32 = read_u32_le(&boot, 32);
        let total = if total32 > 0 {
            u64::from(total32)
        } else {
            u64::from(read_u16_le(&boot, 19))
        };
        if total == 0 || total > partition.sector_count() {
            return Err(StorageError::OutOfRange);
        }
        let overhead = reserved + u64::from(num_fats) * fat_size;
        if overhead >= total {
            return Err(StorageError::BadBootSector);
        }
        let clusters = (total - overhead) / u64::from(spc);
        // Microsoft's FAT-type determination: fewer than 65525
        // clusters is not FAT32, whatever the BPB claims.
        if clusters < 65525 {
            return Err(StorageError::NotFat32);
        }
        let root_cluster = read_u32_le(&boot, 44);
        if root_cluster < 2 || u64::from(root_cluster) >= clusters + 2 {
            return Err(StorageError::BadBootSector);
        }
        let mut volume = Self {
            dev,
            partition,
            reserved_sectors: reserved as u16,
            sectors_per_cluster: spc,
            num_fats,
            fat_size_sectors: fat_size as u32,
            total_sectors: total as u32,
            root_cluster,
            cluster_count: clusters as u32,
            label: [b' '; 11],
            scratch: [0u8; SECTOR_SIZE],
        };
        // Best-effort volume label from the root directory's
        // volume entry; a volume without one still mounts.
        let _ = volume.scan_label();
        Ok(volume)
    }

    /// The GPT partition this volume was mounted from.
    pub fn partition(&self) -> GptPartition {
        self.partition
    }

    /// Volume label from the root directory (space-trimmed).
    pub fn label(&self) -> &str {
        let mut end = self.label.len();
        while end > 0 && self.label[end - 1] == b' ' {
            end -= 1;
        }
        core::str::from_utf8(&self.label[..end]).unwrap_or("")
    }

    /// First cluster of the root directory.
    pub fn root_cluster(&self) -> u32 {
        self.root_cluster
    }

    /// Number of data clusters (the FAT32 type criterion).
    pub fn cluster_count(&self) -> u32 {
        self.cluster_count
    }

    /// Sectors per cluster from the BPB.
    pub fn sectors_per_cluster(&self) -> u8 {
        self.sectors_per_cluster
    }

    /// Total sectors in the volume, per the BPB.
    pub fn total_sectors(&self) -> u32 {
        self.total_sectors
    }

    /// Bytes in one cluster.
    pub fn cluster_size_bytes(&self) -> u32 {
        u32::from(self.sectors_per_cluster) * SECTOR_SIZE as u32
    }

    fn fat_start_lba(&self) -> u64 {
        self.partition.first_lba + u64::from(self.reserved_sectors)
    }

    fn data_start_lba(&self) -> u64 {
        self.fat_start_lba() + u64::from(self.num_fats) * u64::from(self.fat_size_sectors)
    }

    fn cluster_lba(&self, cluster: u32) -> Result<u64, StorageError> {
        if cluster < 2 || cluster as u64 >= u64::from(self.cluster_count) + 2 {
            return Err(StorageError::ClusterOutOfRange);
        }
        Ok(self.data_start_lba() + u64::from(cluster - 2) * u64::from(self.sectors_per_cluster))
    }

    fn read_fat_entry(&mut self, cluster: u32) -> Result<u32, StorageError> {
        if cluster < 2 || cluster as u64 >= u64::from(self.cluster_count) + 2 {
            return Err(StorageError::ClusterOutOfRange);
        }
        let offset = u64::from(cluster) * 4;
        let fat_start = self.fat_start_lba();
        self.dev
            .read_sector(fat_start + offset / SECTOR_SIZE as u64, &mut self.scratch)?;
        let within = (offset % SECTOR_SIZE as u64) as usize;
        Ok(read_u32_le(&self.scratch, within) & FAT_ENTRY_MASK)
    }

    /// Next cluster in a chain, or `None` at end-of-chain.
    fn next_cluster(&mut self, cluster: u32) -> Result<Option<u32>, StorageError> {
        let value = self.read_fat_entry(cluster)?;
        if value >= FAT32_EOC_MIN {
            Ok(None)
        } else if value == FAT32_BAD_CLUSTER || value < 2 {
            Err(StorageError::BadClusterChain)
        } else {
            Ok(Some(value))
        }
    }

    fn scan_label(&mut self) -> Result<(), StorageError> {
        let lba = self.cluster_lba(self.root_cluster)?;
        self.dev.read_sector(lba, &mut self.scratch)?;
        let mut label = [b' '; 11];
        for off in (0..SECTOR_SIZE).step_by(DIR_ENTRY_SIZE) {
            let first = self.scratch[off];
            if first == DIR_FIRST_END {
                break;
            }
            if self.scratch[off + 11] == FAT_ATTR_VOLUME_ID {
                label.copy_from_slice(&self.scratch[off..off + 11]);
                break;
            }
        }
        self.label = label;
        Ok(())
    }

    /// Find a raw 11-byte name in one directory cluster chain.
    fn find_in_dir(
        &mut self,
        dir_cluster: u32,
        want: &[u8; 11],
    ) -> Result<DirEntryInfo, StorageError> {
        let mut cluster = dir_cluster;
        let mut steps = 0u32;
        loop {
            if steps > self.cluster_count + 1 {
                return Err(StorageError::BadClusterChain);
            }
            steps += 1;
            let base = self.cluster_lba(cluster)?;
            for s in 0..u32::from(self.sectors_per_cluster) {
                self.dev
                    .read_sector(base + u64::from(s), &mut self.scratch)?;
                for off in (0..SECTOR_SIZE).step_by(DIR_ENTRY_SIZE) {
                    let first = self.scratch[off];
                    if first == DIR_FIRST_END {
                        return Err(StorageError::NotFound);
                    }
                    if first == DIR_FIRST_DELETED {
                        continue;
                    }
                    let attr = self.scratch[off + 11];
                    if attr == FAT_ATTR_LFN || attr & FAT_ATTR_VOLUME_ID != 0 {
                        continue;
                    }
                    let mut raw_name = [b' '; 11];
                    raw_name.copy_from_slice(&self.scratch[off..off + 11]);
                    if raw_name == *want {
                        return Ok(parse_dir_entry(&self.scratch[off..off + DIR_ENTRY_SIZE]));
                    }
                }
            }
            match self.next_cluster(cluster)? {
                Some(next) => cluster = next,
                None => return Err(StorageError::NotFound),
            }
        }
    }

    /// Resolve an absolute or relative `/`-separated path
    /// (`/EFI/BOOT/BOOTX64.EFI`, case-insensitive). `/` alone
    /// resolves to a synthetic root-directory entry. `..` in a
    /// first-level directory maps cluster 0 back to the root,
    /// per the FAT convention for parent-of-root.
    pub fn lookup(&mut self, path: &str) -> Result<DirEntryInfo, StorageError> {
        let mut components = path.split('/').filter(|c| !c.is_empty()).peekable();
        if components.peek().is_none() {
            return Ok(DirEntryInfo {
                name: [b'/'; 12],
                name_len: 1,
                attr: FAT_ATTR_DIRECTORY,
                first_cluster: self.root_cluster,
                size: 0,
            });
        }
        let mut dir_cluster = self.root_cluster;
        loop {
            let Some(component) = components.next() else {
                return Err(StorageError::InvalidArgument);
            };
            let is_last = components.peek().is_none();
            let want = name83_from_component(component)?;
            let entry = self.find_in_dir(dir_cluster, &want)?;
            if is_last {
                return Ok(entry);
            }
            if !entry.is_directory() {
                return Err(StorageError::NotDirectory);
            }
            if component == ".." && entry.first_cluster == 0 {
                dir_cluster = self.root_cluster;
            } else if entry.first_cluster >= 2 {
                dir_cluster = entry.first_cluster;
            } else {
                return Err(StorageError::BadClusterChain);
            }
        }
    }

    /// Open `path` for sequential or random reads.
    pub fn open(&mut self, path: &str) -> Result<OpenFile, StorageError> {
        let entry = self.lookup(path)?;
        Ok(OpenFile::from_entry(&entry))
    }

    /// List one directory chain, invoking `callback` for each
    /// live entry (volume-label, LFN and deleted entries are
    /// skipped). The callback returns `false` to stop early.
    /// Returns the number of reported entries.
    pub fn list_directory(
        &mut self,
        first_cluster: u32,
        callback: &mut dyn FnMut(&DirEntryInfo) -> bool,
    ) -> Result<usize, StorageError> {
        let mut cluster = first_cluster;
        let mut count = 0usize;
        let mut steps = 0u32;
        'chain: loop {
            if steps > self.cluster_count + 1 {
                return Err(StorageError::BadClusterChain);
            }
            steps += 1;
            let base = self.cluster_lba(cluster)?;
            for s in 0..u32::from(self.sectors_per_cluster) {
                self.dev
                    .read_sector(base + u64::from(s), &mut self.scratch)?;
                for off in (0..SECTOR_SIZE).step_by(DIR_ENTRY_SIZE) {
                    let first = self.scratch[off];
                    if first == DIR_FIRST_END {
                        break 'chain;
                    }
                    if first == DIR_FIRST_DELETED {
                        continue;
                    }
                    let attr = self.scratch[off + 11];
                    if attr == FAT_ATTR_LFN || attr & FAT_ATTR_VOLUME_ID != 0 {
                        continue;
                    }
                    let info = parse_dir_entry(&self.scratch[off..off + DIR_ENTRY_SIZE]);
                    count += 1;
                    if !callback(&info) {
                        return Ok(count);
                    }
                }
            }
            match self.next_cluster(cluster)? {
                Some(next) => cluster = next,
                None => break,
            }
        }
        Ok(count)
    }

    /// List the directory at `path` (the root for `/`).
    pub fn list_path(
        &mut self,
        path: &str,
        callback: &mut dyn FnMut(&DirEntryInfo) -> bool,
    ) -> Result<usize, StorageError> {
        let entry = self.lookup(path)?;
        if !entry.is_directory() {
            return Err(StorageError::NotDirectory);
        }
        let cluster = if entry.name_str() == ".." && entry.first_cluster == 0 {
            self.root_cluster
        } else {
            entry.first_cluster
        };
        self.list_directory(cluster, callback)
    }

    /// Encode a directory listing as newline-joined display
    /// names into `out` (M46): each live entry contributes
    /// `name\n`; stops when the buffer fills. Returns the
    /// byte count written (listing truncated at `out.len()`).
    pub fn list_names(&mut self, path: &str, out: &mut [u8]) -> Result<usize, StorageError> {
        let mut written = 0usize;
        self.list_path(path, &mut |entry| {
            let name = &entry.name[..entry.name_len];
            if written + name.len() + 1 > out.len() {
                return false;
            }
            out[written..written + name.len()].copy_from_slice(name);
            written += name.len();
            out[written] = b'\n';
            written += 1;
            true
        })?;
        Ok(written)
    }

    /// Copy bytes from one sector of the file's cluster chain
    /// into `buf[done..done+take]`, where `file_offset` gives
    /// the absolute file position of the sector copy start.
    fn copy_from_file_sector(
        &mut self,
        cluster: u32,
        file_offset: u64,
        buf: &mut [u8],
        done: usize,
        take: usize,
    ) -> Result<(), StorageError> {
        let cluster_bytes = u64::from(self.cluster_size_bytes());
        let in_cluster = file_offset % cluster_bytes;
        let lba = self.cluster_lba(cluster)? + in_cluster / SECTOR_SIZE as u64;
        let in_sector = (in_cluster % SECTOR_SIZE as u64) as usize;
        self.dev.read_sector(lba, &mut self.scratch)?;
        buf[done..done + take].copy_from_slice(&self.scratch[in_sector..in_sector + take]);
        Ok(())
    }

    fn sector_take(&self, file_offset: u64, remaining: usize) -> usize {
        let in_sector = (file_offset % SECTOR_SIZE as u64) as usize;
        core::cmp::min(SECTOR_SIZE - in_sector, remaining)
    }

    /// Random-access read: bytes at `offset` (0 at EOF; short
    /// at EOF). The chain is walked from the first cluster —
    /// cheap for the small header reads this exists for; bulk
    /// streaming should use [`Fat32Volume::read`].
    pub fn read_at(
        &mut self,
        file: &OpenFile,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageError> {
        if file.is_directory {
            return Err(StorageError::IsDirectory);
        }
        if buf.is_empty() || offset >= u64::from(file.size) {
            return Ok(0);
        }
        let want = core::cmp::min(buf.len() as u64, u64::from(file.size) - offset) as usize;
        let cluster_bytes = u64::from(self.cluster_size_bytes());
        let mut cluster = file.first_cluster;
        for _ in 0..(offset / cluster_bytes) {
            cluster = match self.next_cluster(cluster)? {
                Some(next) => next,
                None => return Err(StorageError::BadClusterChain),
            };
        }
        let mut done = 0usize;
        let mut pos = offset;
        while done < want {
            let take = self.sector_take(pos, want - done);
            self.copy_from_file_sector(cluster, pos, buf, done, take)?;
            done += take;
            pos += take as u64;
            if done < want && pos % cluster_bytes == 0 {
                cluster = match self.next_cluster(cluster)? {
                    Some(next) => next,
                    None => return Err(StorageError::BadClusterChain),
                };
            }
        }
        Ok(done)
    }

    /// Sequential read from the file's cursor, advancing it.
    /// Returns 0 at EOF. The cursor must have been produced by
    /// `open`/`seek_start`/previous `read` calls.
    pub fn read(&mut self, file: &mut OpenFile, buf: &mut [u8]) -> Result<usize, StorageError> {
        if file.is_directory {
            return Err(StorageError::IsDirectory);
        }
        if buf.is_empty() || file.offset >= u64::from(file.size) {
            return Ok(0);
        }
        let want = core::cmp::min(buf.len() as u64, u64::from(file.size) - file.offset) as usize;
        let cluster_bytes = u64::from(self.cluster_size_bytes());
        let mut done = 0usize;
        while done < want {
            if file.current_cluster < 2 {
                return Err(StorageError::BadClusterChain);
            }
            let take = self.sector_take(file.offset, want - done);
            self.copy_from_file_sector(file.current_cluster, file.offset, buf, done, take)?;
            done += take;
            file.offset += take as u64;
            // Advance whenever the cursor sits exactly on a
            // cluster boundary with file data still ahead --
            // including when the boundary coincides with the
            // end of this read call (done == want). Gating on
            // done < want alone would leave current_cluster
            // stale, and the next read would re-read the
            // previous cluster's first sector forever.
            if file.offset % cluster_bytes == 0 && file.offset < u64::from(file.size) {
                file.current_cluster = match self.next_cluster(file.current_cluster)? {
                    Some(next) => next,
                    None => return Err(StorageError::BadClusterChain),
                };
            }
        }
        Ok(done)
    }
}

/// The boot-facing VFS: one mounted FAT32 volume discovered via
/// the disk's GPT. Path strings are the only namespace in M08;
/// the syscall layer arrives in later milestones.
pub struct VfsMount<D: BlockDevice> {
    volume: Fat32Volume<D>,
}

impl<D: BlockDevice> VfsMount<D> {
    /// Find the ESP on `dev` and mount its FAT32 volume.
    pub fn mount(dev: D) -> Result<Self, StorageError> {
        let partition = find_esp_partition(&dev)?;
        Ok(Self {
            volume: Fat32Volume::mount(dev, partition)?,
        })
    }

    /// Underlying volume (for the boot self-test's raw edges).
    pub fn volume(&mut self) -> &mut Fat32Volume<D> {
        &mut self.volume
    }

    /// GPT partition hosting this mount.
    pub fn partition(&self) -> GptPartition {
        self.volume.partition()
    }

    /// Root-directory volume label.
    pub fn label(&self) -> &str {
        self.volume.label()
    }

    /// Data-cluster count of the volume.
    pub fn cluster_count(&self) -> u32 {
        self.volume.cluster_count()
    }

    /// First cluster of the root directory.
    pub fn root_cluster(&self) -> u32 {
        self.volume.root_cluster()
    }

    /// Sectors per cluster of the mounted volume.
    pub fn sectors_per_cluster(&self) -> u8 {
        self.volume.sectors_per_cluster()
    }

    /// Resolve `path` to its directory entry.
    pub fn lookup(&mut self, path: &str) -> Result<DirEntryInfo, StorageError> {
        self.volume.lookup(path)
    }

    /// Open `path` (file or directory) for reading.
    pub fn open(&mut self, path: &str) -> Result<OpenFile, StorageError> {
        self.volume.open(path)
    }

    /// Random-access read from an open file.
    pub fn read_at(
        &mut self,
        file: &OpenFile,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageError> {
        self.volume.read_at(file, offset, buf)
    }

    /// Sequential read from an open file's cursor.
    pub fn read(&mut self, file: &mut OpenFile, buf: &mut [u8]) -> Result<usize, StorageError> {
        self.volume.read(file, buf)
    }

    /// List the directory at `path` (`/` for the root).
    pub fn list_path(
        &mut self,
        path: &str,
        callback: &mut dyn FnMut(&DirEntryInfo) -> bool,
    ) -> Result<usize, StorageError> {
        self.volume.list_path(path, callback)
    }

    /// Newline-joined directory listing of a path (M46).
    pub fn list_names(&mut self, path: &str, out: &mut [u8]) -> Result<usize, StorageError> {
        self.volume.list_names(path, out)
    }

    /// Convenience: open `path` and random-access-read at once.
    pub fn read_at_path(
        &mut self,
        path: &str,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageError> {
        let file = self.volume.open(path)?;
        self.volume.read_at(&file, offset, buf)
    }
}

// ---------------------------------------------------------------------
// M17 installer/recovery primitives: writable block trait, GPT
// writing + primary-header repair, and a FAT32 formatter/file
// writer. Geometry mirrors tools/build_image.py (512-byte
// sectors, 1-sector clusters, 32 reserved sectors, two FATs,
// GPT entries at LBA 2, ESP from LBA 2048) so images written
// here mount with the M08 reader and boot under OVMF.
// ---------------------------------------------------------------------

/// Writable companion to [`BlockDevice`] (the M08 trait is
/// read-only). The installer and GPT repair write through
/// this trait; the kernel implements it for ATA PIO.
pub trait BlockDeviceWrite {
    /// Write `src.len() / 512` sectors starting at `lba`.
    fn write_sectors(&mut self, lba: u64, src: &[u8]) -> Result<(), StorageError>;
    /// Flush any volatile device write cache (default no-op).
    fn flush(&mut self) -> Result<(), StorageError> {
        Ok(())
    }
}

fn wr_u16(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

fn wr_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn wr_u64(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

/// GPT partition-entry count written by the installer.
pub const GPT_ENTRY_COUNT: u32 = 128;
/// GPT partition-entry size in bytes.
pub const GPT_ENTRY_SIZE: u32 = 128;
/// Sectors occupied by the entry array (128 x 128 bytes).
pub const GPT_ENTRY_SECTORS: u64 = 32;
/// First usable LBA (1 MiB alignment, as the builder uses).
pub const GPT_FIRST_USABLE_LBA: u64 = 2048;

/// Sector layout of a GPT disk the installer will write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GptLayout {
    /// Total addressable sectors on the disk.
    pub total_sectors: u64,
    /// LBA of the backup GPT header (last sector).
    pub backup_header_lba: u64,
    /// LBA where the backup entry array starts.
    pub backup_entries_lba: u64,
    /// First LBA usable by partitions.
    pub first_usable_lba: u64,
    /// Last LBA usable by partitions.
    pub last_usable_lba: u64,
}

/// Compute the GPT layout for a disk, or None when the disk
/// is too small to hold header + entries + alignment gap.
pub fn gpt_layout(total_sectors: u64) -> Option<GptLayout> {
    if total_sectors < GPT_FIRST_USABLE_LBA + GPT_ENTRY_SECTORS + 2 {
        return None;
    }
    let backup_header_lba = total_sectors - 1;
    let backup_entries_lba = backup_header_lba - GPT_ENTRY_SECTORS;
    Some(GptLayout {
        total_sectors,
        backup_header_lba,
        backup_entries_lba,
        first_usable_lba: GPT_FIRST_USABLE_LBA,
        last_usable_lba: backup_entries_lba - 1,
    })
}

/// Protective MBR: one type-0xEE partition covering the disk.
pub fn build_protective_mbr(total_sectors: u64) -> [u8; SECTOR_SIZE] {
    let mut mbr = [0u8; SECTOR_SIZE];
    mbr[447] = 0x00;
    mbr[448] = 0x02;
    mbr[449] = 0x00;
    mbr[450] = 0xEE;
    mbr[451] = 0xFF;
    mbr[452] = 0xFF;
    mbr[453] = 0xFF;
    wr_u64(&mut mbr, 454, 1);
    wr_u32(
        &mut mbr,
        458,
        total_sectors.saturating_sub(1).min(0xFFFF_FFFF) as u32,
    );
    mbr[510] = 0x55;
    mbr[511] = 0xAA;
    mbr
}

/// One GPT partition entry for the ESP (attributes 0, UTF-16LE
/// name); unused entries are all-zero by construction.
pub fn build_gpt_entry(
    first_lba: u64,
    last_lba: u64,
    unique_guid: [u8; 16],
    name: &str,
) -> [u8; GPT_ENTRY_SIZE as usize] {
    let mut e = [0u8; GPT_ENTRY_SIZE as usize];
    e[0..16].copy_from_slice(&ESP_TYPE_GUID);
    e[16..32].copy_from_slice(&unique_guid);
    wr_u64(&mut e, 32, first_lba);
    wr_u64(&mut e, 40, last_lba);
    let mut off = 56usize;
    for u in name.encode_utf16().take(36) {
        wr_u16(&mut e, off, u);
        off += 2;
    }
    e
}

/// Build a GPT header (92 bytes used) for `current_lba`
/// (1 = primary, `layout.backup_header_lba` = backup) with
/// the CRC computed over the header with the CRC field zero.
pub fn build_gpt_header(
    layout: &GptLayout,
    current_lba: u64,
    backup_lba: u64,
    entries_crc: u32,
    disk_guid: [u8; 16],
) -> [u8; SECTOR_SIZE] {
    let mut h = [0u8; SECTOR_SIZE];
    h[0..8].copy_from_slice(b"EFI PART");
    wr_u32(&mut h, 8, 0x0001_0000);
    wr_u32(&mut h, 12, 92);
    wr_u64(&mut h, 24, current_lba);
    wr_u64(&mut h, 32, backup_lba);
    wr_u64(&mut h, 40, layout.first_usable_lba);
    wr_u64(&mut h, 48, layout.last_usable_lba);
    h[56..72].copy_from_slice(&disk_guid);
    wr_u64(
        &mut h,
        72,
        if current_lba == 1 {
            2
        } else {
            layout.backup_entries_lba
        },
    );
    wr_u32(&mut h, 80, GPT_ENTRY_COUNT);
    wr_u32(&mut h, 84, GPT_ENTRY_SIZE);
    wr_u32(&mut h, 88, entries_crc);
    let crc = crc32(&h[..92]);
    wr_u32(&mut h, 16, crc);
    h
}

/// Parsed GPT header fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GptHeaderInfo {
    pub current_lba: u64,
    pub backup_lba: u64,
    pub first_usable_lba: u64,
    pub last_usable_lba: u64,
    pub entries_lba: u64,
    pub entry_count: u32,
    pub entry_size: u32,
    pub entries_crc: u32,
}

/// Parse a GPT header sector (signature + field bounds).
pub fn parse_gpt_header(header: &[u8]) -> Option<GptHeaderInfo> {
    if !header.starts_with(b"EFI PART") || header.len() < 92 {
        return None;
    }
    let rd32 = |o: usize| -> Option<u32> {
        Some(u32::from_le_bytes(header.get(o..o + 4)?.try_into().ok()?))
    };
    let rd64 = |o: usize| -> Option<u64> {
        Some(u64::from_le_bytes(header.get(o..o + 8)?.try_into().ok()?))
    };
    let header_size = rd32(12)? as usize;
    if !(92..=header.len()).contains(&header_size) {
        return None;
    }
    Some(GptHeaderInfo {
        current_lba: rd64(24)?,
        backup_lba: rd64(32)?,
        first_usable_lba: rd64(40)?,
        last_usable_lba: rd64(48)?,
        entries_lba: rd64(72)?,
        entry_count: rd32(80)?,
        entry_size: rd32(84)?,
        entries_crc: rd32(88)?,
    })
}

/// True when the stored header CRC matches the header bytes
/// (CRC field zeroed, over `header_size` bytes).
pub fn gpt_header_crc_ok(header: &[u8]) -> bool {
    let Some(hs_bytes) = header.get(12..16) else {
        return false;
    };
    let Ok(hs_arr) = <[u8; 4]>::try_from(hs_bytes) else {
        return false;
    };
    let hs = u32::from_le_bytes(hs_arr) as usize;
    if !(92..=SECTOR_SIZE).contains(&hs) || header.len() < hs {
        return false;
    }
    let Some(stored_bytes) = header.get(16..20) else {
        return false;
    };
    let Ok(stored_arr) = <[u8; 4]>::try_from(stored_bytes) else {
        return false;
    };
    let stored = u32::from_le_bytes(stored_arr);
    let mut tmp = [0u8; SECTOR_SIZE];
    tmp[..hs].copy_from_slice(&header[..hs]);
    tmp[16..20].fill(0);
    crc32(&tmp[..hs]) == stored
}

/// Write a complete single-partition GPT (protective MBR,
/// primary header+entries, backup entries+header) with one
/// ESP entry spanning `esp_first_lba..=esp_last_lba`.
#[allow(clippy::too_many_arguments)]
pub fn write_protective_gpt<D: BlockDevice + BlockDeviceWrite>(
    dev: &mut D,
    layout: &GptLayout,
    disk_guid: [u8; 16],
    esp_first_lba: u64,
    esp_last_lba: u64,
    esp_unique_guid: [u8; 16],
    esp_name: &str,
) -> Result<(), StorageError> {
    let entry = build_gpt_entry(esp_first_lba, esp_last_lba, esp_unique_guid, esp_name);
    dev.write_sectors(0, &build_protective_mbr(layout.total_sectors))?;
    // Entry array: entry 0 in the first sector, zeros after;
    // the entries CRC is accumulated streaming (no big buffer).
    let mut crc = Crc32::new();
    let zero = [0u8; SECTOR_SIZE];
    let mut sec = [0u8; SECTOR_SIZE];
    sec[..GPT_ENTRY_SIZE as usize].copy_from_slice(&entry);
    crc.update(&sec);
    dev.write_sectors(2, &sec)?;
    for lba in 3..2 + GPT_ENTRY_SECTORS {
        crc.update(&zero);
        dev.write_sectors(lba, &zero)?;
    }
    let entries_crc = crc.finish();
    let primary = build_gpt_header(layout, 1, layout.backup_header_lba, entries_crc, disk_guid);
    dev.write_sectors(1, &primary)?;
    // Backup entries + header.
    dev.write_sectors(layout.backup_entries_lba, &sec)?;
    for i in 1..GPT_ENTRY_SECTORS {
        dev.write_sectors(layout.backup_entries_lba + i, &zero)?;
    }
    let backup = build_gpt_header(layout, layout.backup_header_lba, 1, entries_crc, disk_guid);
    dev.write_sectors(layout.backup_header_lba, &backup)?;
    dev.flush()
}

/// Recovery: rebuild the primary GPT header (and entry array)
/// from the validated backup. Fails when the backup header
/// CRC or the copied entries CRC does not check out.
pub fn repair_primary_gpt<D: BlockDevice + BlockDeviceWrite>(
    dev: &mut D,
) -> Result<GptLayout, StorageError> {
    let layout = gpt_layout(dev.sector_count()).ok_or(StorageError::BadGptHeader)?;
    let mut bh = [0u8; SECTOR_SIZE];
    dev.read_sector(layout.backup_header_lba, &mut bh)?;
    if !gpt_header_crc_ok(&bh) {
        return Err(StorageError::BadGptCrc);
    }
    let info = parse_gpt_header(&bh).ok_or(StorageError::BadGptHeader)?;
    let mut crc = Crc32::new();
    let mut sec = [0u8; SECTOR_SIZE];
    for i in 0..GPT_ENTRY_SECTORS {
        dev.read_sector(layout.backup_entries_lba + i, &mut sec)?;
        crc.update(&sec);
        dev.write_sectors(2 + i, &sec)?;
    }
    if crc.finish() != info.entries_crc {
        return Err(StorageError::BadGptCrc);
    }
    let mut disk_guid = [0u8; 16];
    disk_guid.copy_from_slice(&bh[56..72]);
    let primary = build_gpt_header(
        &layout,
        1,
        layout.backup_header_lba,
        info.entries_crc,
        disk_guid,
    );
    dev.write_sectors(1, &primary)?;
    dev.flush()?;
    Ok(layout)
}

/// FAT32 geometry computed by [`fat32_layout`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fat32Layout {
    pub total_sectors: u32,
    pub sectors_per_cluster: u16,
    pub reserved_sectors: u16,
    pub num_fats: u8,
    pub fat_size_sectors: u32,
    pub root_cluster: u32,
    pub fsinfo_sector: u16,
    pub backup_boot_sector: u16,
    pub cluster_count: u32,
}

/// Minimum data clusters for an unambiguous FAT32 volume.
pub const FAT32_MIN_CLUSTERS: u32 = 65_525;

/// FAT32 layout for a partition (1-sector clusters, 32
/// reserved sectors, 2 FATs — builder geometry). None when
/// the resulting cluster count is below the FAT32 minimum.
pub fn fat32_layout(total_sectors: u32) -> Option<Fat32Layout> {
    let reserved = 32u32;
    let nfats = 2u32;
    let mut fat_size = 1u32;
    loop {
        let data_sectors = total_sectors.checked_sub(reserved + nfats * fat_size)?;
        let needed = (((u64::from(data_sectors) + 2) * 4 + 511) / 512) as u32;
        // "<=" not "==": the iteration can oscillate by one
        // sector (992 <-> 993 for a 128991-sector partition);
        // accepting the first overshoot keeps the FAT valid.
        if needed <= fat_size {
            break;
        }
        fat_size = needed;
    }
    let data_sectors = total_sectors.checked_sub(reserved + nfats * fat_size)?;
    if data_sectors < FAT32_MIN_CLUSTERS {
        return None;
    }
    Some(Fat32Layout {
        total_sectors,
        sectors_per_cluster: 1,
        reserved_sectors: 32,
        num_fats: 2,
        fat_size_sectors: fat_size,
        root_cluster: 2,
        fsinfo_sector: 1,
        backup_boot_sector: 6,
        cluster_count: data_sectors,
    })
}

/// FAT32 boot sector (BPB) mirroring the image builder's
/// field-for-field layout.
pub fn build_fat_boot_sector(
    layout: &Fat32Layout,
    hidden_sectors: u32,
    volume_id: u32,
    volume_label: &str,
) -> [u8; SECTOR_SIZE] {
    let mut bs = [0u8; SECTOR_SIZE];
    bs[0..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
    bs[3..11].copy_from_slice(b"SUPEROS ");
    wr_u16(&mut bs, 11, SECTOR_SIZE as u16);
    bs[13] = layout.sectors_per_cluster as u8;
    wr_u16(&mut bs, 14, layout.reserved_sectors);
    bs[16] = layout.num_fats;
    bs[21] = 0xF8; // media descriptor
    wr_u16(&mut bs, 24, 63);
    wr_u16(&mut bs, 26, 255);
    wr_u32(&mut bs, 28, hidden_sectors);
    wr_u32(&mut bs, 32, layout.total_sectors);
    wr_u32(&mut bs, 36, layout.fat_size_sectors);
    wr_u32(&mut bs, 44, layout.root_cluster);
    wr_u16(&mut bs, 48, layout.fsinfo_sector);
    wr_u16(&mut bs, 50, layout.backup_boot_sector);
    bs[64] = 0x80;
    bs[66] = 0x29;
    wr_u32(&mut bs, 67, volume_id);
    let label = volume_label.as_bytes();
    let n = label.len().min(11);
    bs[71..71 + n].copy_from_slice(&label[..n]);
    for b in &mut bs[71 + n..82] {
        *b = b' ';
    }
    bs[82..90].copy_from_slice(b"FAT32   ");
    bs[510] = 0x55;
    bs[511] = 0xAA;
    bs
}

/// FSInfo sector with the given free-cluster bookkeeping.
pub fn build_fsinfo_sector(free_clusters: u32, next_free: u32) -> [u8; SECTOR_SIZE] {
    let mut s = [0u8; SECTOR_SIZE];
    wr_u32(&mut s, 0, 0x4161_5252);
    wr_u32(&mut s, 484, 0x6141_7272);
    wr_u32(&mut s, 488, free_clusters);
    wr_u32(&mut s, 492, next_free);
    wr_u32(&mut s, 508, 0xAA55_0000);
    s
}

const FAT_EOC: u32 = 0x0FFF_FFFF;
const FAT_MEDIA_MARKER: u32 = 0x0FFF_FFF8;

/// Convert one 8.3 path component to its 11-byte on-disk name
/// (space padded, uppercased). "." and ".." are accepted.
fn fat_name11(comp: &str) -> Result<[u8; 11], StorageError> {
    let mut out = [b' '; 11];
    if comp == "." {
        out[0] = b'.';
        return Ok(out);
    }
    if comp == ".." {
        out[0] = b'.';
        out[1] = b'.';
        return Ok(out);
    }
    let (name, ext) = match comp.split_once('.') {
        Some((n, e)) => (n, e),
        None => (comp, ""),
    };
    if name.is_empty() || name.len() > 8 || ext.len() > 3 {
        return Err(StorageError::InvalidArgument);
    }
    for (i, &ch) in name.as_bytes().iter().enumerate() {
        out[i] = fat_char(ch)?;
    }
    for (i, &ch) in ext.as_bytes().iter().enumerate() {
        out[8 + i] = fat_char(ch)?;
    }
    Ok(out)
}

fn fat_char(b: u8) -> Result<u8, StorageError> {
    match b {
        b'A'..=b'Z' | b'0'..=b'9' => Ok(b),
        b'a'..=b'z' => Ok(b - 32),
        b'_' | b'-' | b'$' | b'~' | b'!' | b'@' | b'#' | b'%' => Ok(b),
        _ => Err(StorageError::InvalidArgument),
    }
}

/// Location + identity of one directory entry slot.
#[allow(dead_code)] // slot fields kept for future dir-entry patching
struct DirEntryPos {
    first_cluster: u32,
    attr: u8,
    slot_lba: u64,
    slot_off: usize,
}

/// FAT32 formatter + file/directory writer over a writable
/// block device. [`Fat32Writer::format`] writes a fresh
/// volume; `mkdir`/`write_file` then build its contents and
/// `finalize` records the true free-cluster count.
pub struct Fat32Writer<'a, D: BlockDevice + BlockDeviceWrite> {
    dev: &'a mut D,
    part_start: u64,
    layout: Fat32Layout,
    free_clusters: u32,
    next_free: u32,
}

impl<'a, D: BlockDevice + BlockDeviceWrite> Fat32Writer<'a, D> {
    /// Format the partition at `part_start` as FAT32 and
    /// return the writer ready to populate it.
    pub fn format(
        dev: &'a mut D,
        part_start: u64,
        part_sectors: u32,
        volume_id: u32,
        volume_label: &str,
    ) -> Result<Self, StorageError> {
        let layout = fat32_layout(part_sectors).ok_or(StorageError::InvalidArgument)?;
        let hidden = u32::try_from(part_start).map_err(|_| StorageError::OutOfRange)?;
        let bs = build_fat_boot_sector(&layout, hidden, volume_id, volume_label);
        dev.write_sectors(part_start, &bs)?;
        dev.write_sectors(part_start + u64::from(layout.backup_boot_sector), &bs)?;
        let mut w = Self {
            dev,
            part_start,
            layout,
            free_clusters: layout.cluster_count - 1,
            next_free: 3,
        };
        w.write_fsinfo()?;
        w.init_fats()?;
        w.zero_cluster(layout.root_cluster)?;
        // Volume-label entry in the root directory (as the
        // image builder writes), so label-aware readers agree.
        let root_lba = w.data_lba(layout.root_cluster);
        w.write_dir_entry_at(root_lba, 0, &fat_name11(volume_label)?, 0x08, 0, 0)?;
        Ok(w)
    }

    /// Record free-space bookkeeping (primary + backup FSInfo).
    pub fn finalize(&mut self) -> Result<(), StorageError> {
        self.write_fsinfo()?;
        self.dev.flush()
    }

    /// Create a directory path (8.3 components), descending
    /// into existing directories and creating missing ones.
    pub fn mkdir(&mut self, path: &str) -> Result<(), StorageError> {
        let mut current = self.layout.root_cluster;
        let mut any = false;
        for comp in path.split('/').filter(|c| !c.is_empty()) {
            any = true;
            let name = fat_name11(comp)?;
            match self.find_entry(current, &name)? {
                Some(e) => {
                    if e.attr & 0x10 == 0 {
                        return Err(StorageError::InvalidArgument);
                    }
                    current = e.first_cluster;
                }
                None => {
                    let parent = current;
                    let cl = self.alloc_cluster()?;
                    self.zero_cluster(cl)?;
                    let (lba, off) = self.alloc_dir_slot(parent)?;
                    self.write_dir_entry_at(lba, off, &name, 0x10, cl, 0)?;
                    // "." (self) and ".." (parent; 0 over root).
                    let dot_lba = self.data_lba(cl);
                    self.write_dir_entry_at(dot_lba, 0, &fat_name11(".")?, 0x10, cl, 0)?;
                    let up = if parent == self.layout.root_cluster {
                        0
                    } else {
                        parent
                    };
                    self.write_dir_entry_at(dot_lba, 32, &fat_name11("..")?, 0x10, up, 0)?;
                    current = cl;
                }
            }
        }
        if any {
            Ok(())
        } else {
            Err(StorageError::InvalidArgument)
        }
    }

    /// Create `path` as a new file in an existing directory,
    /// streaming exactly `size` bytes from `reader` (each call
    /// fills as much of the buffer as it can; a short read
    /// before `size` bytes is an I/O error).
    pub fn write_file<R: FnMut(&mut [u8]) -> Result<usize, StorageError>>(
        &mut self,
        path: &str,
        size: u64,
        reader: &mut R,
    ) -> Result<(), StorageError> {
        let mut it = path.split('/').filter(|c| !c.is_empty()).peekable();
        let mut dir_cluster = self.layout.root_cluster;
        while let Some(comp) = it.next() {
            if it.peek().is_some() {
                let name = fat_name11(comp)?;
                match self.find_entry(dir_cluster, &name)? {
                    Some(e) if e.attr & 0x10 != 0 => dir_cluster = e.first_cluster,
                    _ => return Err(StorageError::InvalidArgument),
                }
            } else {
                return self.write_file_into(dir_cluster, comp, size, reader);
            }
        }
        Err(StorageError::InvalidArgument)
    }

    fn write_file_into<R: FnMut(&mut [u8]) -> Result<usize, StorageError>>(
        &mut self,
        dir_cluster: u32,
        comp: &str,
        size: u64,
        reader: &mut R,
    ) -> Result<(), StorageError> {
        let name = fat_name11(comp)?;
        if self.find_entry(dir_cluster, &name)?.is_some() {
            return Err(StorageError::InvalidArgument);
        }
        let size32 = u32::try_from(size).map_err(|_| StorageError::OutOfRange)?;
        let (slot_lba, slot_off) = self.alloc_dir_slot(dir_cluster)?;
        self.write_dir_entry_at(slot_lba, slot_off, &name, 0x20, 0, 0)?;
        let mut first = 0u32;
        let mut prev = 0u32;
        let mut remaining = size;
        while remaining > 0 {
            let cl = self.alloc_cluster()?;
            if first == 0 {
                first = cl;
            }
            if prev != 0 {
                self.set_fat(prev, cl)?;
            }
            prev = cl;
            let mut s = 0u16;
            while s < self.layout.sectors_per_cluster && remaining > 0 {
                let mut buf = [0u8; SECTOR_SIZE];
                let want = core::cmp::min(remaining, SECTOR_SIZE as u64) as usize;
                let n = reader(&mut buf[..want])?;
                if n == 0 || n > want {
                    return Err(StorageError::Io);
                }
                remaining -= n as u64;
                self.dev
                    .write_sectors(self.data_lba(cl) + u64::from(s), &buf)?;
                s += 1;
            }
        }
        self.write_dir_entry_at(slot_lba, slot_off, &name, 0x20, first, size32)
    }

    fn write_fsinfo(&mut self) -> Result<(), StorageError> {
        let sec = build_fsinfo_sector(self.free_clusters, self.next_free);
        self.dev
            .write_sectors(self.part_start + u64::from(self.layout.fsinfo_sector), &sec)?;
        self.dev.write_sectors(self.part_start + 7, &sec)?;
        Ok(())
    }

    fn init_fats(&mut self) -> Result<(), StorageError> {
        let zero = [0u8; SECTOR_SIZE];
        for f in 0..u32::from(self.layout.num_fats) {
            for s in 0..self.layout.fat_size_sectors {
                self.dev.write_sectors(self.fat_lba(f, s), &zero)?;
            }
            self.set_fat_in(f, 0, FAT_MEDIA_MARKER)?;
            self.set_fat_in(f, 1, FAT_EOC)?;
            self.set_fat_in(f, 2, FAT_EOC)?; // root directory
        }
        Ok(())
    }

    fn fat_lba(&self, fat_index: u32, sector_in_fat: u32) -> u64 {
        self.part_start
            + u64::from(self.layout.reserved_sectors)
            + u64::from(fat_index) * u64::from(self.layout.fat_size_sectors)
            + u64::from(sector_in_fat)
    }

    fn data_lba(&self, cluster: u32) -> u64 {
        self.part_start
            + u64::from(self.layout.reserved_sectors)
            + u64::from(self.layout.num_fats) * u64::from(self.layout.fat_size_sectors)
            + u64::from(cluster - 2) * u64::from(self.layout.sectors_per_cluster)
    }

    fn fat_entry(&mut self, cluster: u32) -> Result<u32, StorageError> {
        let off = (cluster * 4) as usize;
        let mut sec = [0u8; SECTOR_SIZE];
        self.dev
            .read_sector(self.fat_lba(0, (off / SECTOR_SIZE) as u32), &mut sec)?;
        let within = off % SECTOR_SIZE;
        Ok(u32::from_le_bytes(
            sec[within..within + 4]
                .try_into()
                .map_err(|_| StorageError::Io)?,
        ))
    }

    fn set_fat_in(&mut self, fat: u32, cluster: u32, value: u32) -> Result<(), StorageError> {
        let off = (cluster * 4) as usize;
        let lba = self.fat_lba(fat, (off / SECTOR_SIZE) as u32);
        let within = off % SECTOR_SIZE;
        let mut sec = [0u8; SECTOR_SIZE];
        self.dev.read_sector(lba, &mut sec)?;
        sec[within..within + 4].copy_from_slice(&value.to_le_bytes());
        self.dev.write_sectors(lba, &sec)
    }

    fn set_fat(&mut self, cluster: u32, value: u32) -> Result<(), StorageError> {
        for f in 0..u32::from(self.layout.num_fats) {
            self.set_fat_in(f, cluster, value)?;
        }
        Ok(())
    }

    fn alloc_cluster(&mut self) -> Result<u32, StorageError> {
        if self.free_clusters == 0 {
            return Err(StorageError::OutOfRange);
        }
        let max_cluster = self.layout.cluster_count + 1;
        let mut cluster = self.next_free.max(2);
        loop {
            if cluster > max_cluster {
                return Err(StorageError::OutOfRange);
            }
            if self.fat_entry(cluster)? == 0 {
                self.set_fat(cluster, FAT_EOC)?;
                self.free_clusters -= 1;
                self.next_free = cluster + 1;
                return Ok(cluster);
            }
            cluster += 1;
        }
    }

    fn zero_cluster(&mut self, cluster: u32) -> Result<(), StorageError> {
        let zero = [0u8; SECTOR_SIZE];
        for s in 0..u32::from(self.layout.sectors_per_cluster) {
            self.dev
                .write_sectors(self.data_lba(cluster) + u64::from(s), &zero)?;
        }
        Ok(())
    }

    fn find_entry(
        &mut self,
        dir_cluster: u32,
        name11: &[u8; 11],
    ) -> Result<Option<DirEntryPos>, StorageError> {
        let mut cluster = dir_cluster;
        let mut guard = 0u32;
        loop {
            if !(2..FAT_MEDIA_MARKER).contains(&cluster) || guard > self.layout.cluster_count {
                return Ok(None);
            }
            guard += 1;
            for s in 0..self.layout.sectors_per_cluster {
                let lba = self.data_lba(cluster) + u64::from(s);
                let mut sec = [0u8; SECTOR_SIZE];
                self.dev.read_sector(lba, &mut sec)?;
                for off in (0..SECTOR_SIZE).step_by(32) {
                    if sec[off] == 0x00 {
                        return Ok(None);
                    }
                    if sec[off] == 0xE5 {
                        continue;
                    }
                    if &sec[off..off + 11] == name11 {
                        let hi = u16::from_le_bytes(
                            sec[off + 20..off + 22]
                                .try_into()
                                .map_err(|_| StorageError::Io)?,
                        );
                        let lo = u16::from_le_bytes(
                            sec[off + 26..off + 28]
                                .try_into()
                                .map_err(|_| StorageError::Io)?,
                        );
                        return Ok(Some(DirEntryPos {
                            first_cluster: (u32::from(hi) << 16) | u32::from(lo),
                            attr: sec[off + 11],
                            slot_lba: lba,
                            slot_off: off,
                        }));
                    }
                }
            }
            let next = self.fat_entry(cluster)?;
            if next >= FAT_MEDIA_MARKER {
                return Ok(None);
            }
            cluster = next;
        }
    }

    /// First free slot (0x00 end-marker or 0xE5 deleted) in a
    /// directory chain, extending the chain when full.
    fn alloc_dir_slot(&mut self, dir_cluster: u32) -> Result<(u64, usize), StorageError> {
        let mut cluster = dir_cluster;
        let mut guard = 0u32;
        loop {
            if !(2..FAT_MEDIA_MARKER).contains(&cluster) || guard > self.layout.cluster_count {
                return Err(StorageError::Io);
            }
            guard += 1;
            for s in 0..self.layout.sectors_per_cluster {
                let lba = self.data_lba(cluster) + u64::from(s);
                let mut sec = [0u8; SECTOR_SIZE];
                self.dev.read_sector(lba, &mut sec)?;
                for off in (0..SECTOR_SIZE).step_by(32) {
                    if sec[off] == 0x00 || sec[off] == 0xE5 {
                        return Ok((lba, off));
                    }
                }
            }
            let next = self.fat_entry(cluster)?;
            if next >= FAT_MEDIA_MARKER {
                let new_cluster = self.alloc_cluster()?;
                self.set_fat(cluster, new_cluster)?;
                self.zero_cluster(new_cluster)?;
                return Ok((self.data_lba(new_cluster), 0));
            }
            cluster = next;
        }
    }

    fn write_dir_entry_at(
        &mut self,
        lba: u64,
        off: usize,
        name11: &[u8; 11],
        attr: u8,
        cluster: u32,
        size: u32,
    ) -> Result<(), StorageError> {
        let mut sec = [0u8; SECTOR_SIZE];
        self.dev.read_sector(lba, &mut sec)?;
        let e = &mut sec[off..off + 32];
        e.fill(0);
        e[0..11].copy_from_slice(name11);
        e[11] = attr;
        e[20..22].copy_from_slice(&((cluster >> 16) as u16).to_le_bytes());
        e[26..28].copy_from_slice(&(cluster as u16).to_le_bytes());
        e[28..32].copy_from_slice(&size.to_le_bytes());
        self.dev.write_sectors(lba, &sec)
    }
}

// ---------------------------------------------------------------------
// Full-system integration primitives (M18): the aggregated
// subsystem report the boot tail prints, and the request /
// response protocol spoken with the ring-3 service application
// over the kernel mailbox IPC.
// ---------------------------------------------------------------------

/// Aggregated boot-subsystem status for the M18 integration
/// report. Every flag is set from the corresponding phase's own
/// verification result; `all_ok` is the release gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SystemReport {
    /// ESP mounted and self-tested (M08 storage/VFS).
    pub storage: bool,
    /// Per-process isolation proven (M09).
    pub isolation: bool,
    /// Networking stack verified (M10).
    pub networking: bool,
    /// GOP graphics engine verified (M11).
    pub graphics: bool,
    /// Window manager/compositor verified (M12).
    pub windows: bool,
    /// Desktop shell verified (M13).
    pub desktop: bool,
    /// System applications verified (M14).
    pub applications: bool,
    /// Audio subsystem verified (M15).
    pub audio: bool,
    /// ACPI power management verified (M16).
    pub power: bool,
    /// Installer phase verified its target ESP (M17; also true
    /// when no target disk is attached and the phase skipped).
    pub installer: bool,
    /// Backup-GPT recovery proven this boot, or not applicable
    /// (no target disk attached) (M17).
    pub recovery: bool,
    /// Terminal `install` command drove the installer phase
    /// from the desktop shell (M19).
    pub desktop_installer: bool,
    /// Install app window button drove the installer (M20).
    pub install_app: bool,
    /// VFS write lifecycle proven (note write/read-back/del) (M20).
    pub vfs_write: bool,
    /// /SUPEROS.CFG loaded and parsed (M20).
    pub config: bool,
    /// VFS directory lifecycle proven (mkdir/mv/rmdir) (M23).
    pub vfs_dirs: bool,
    /// Settings accent applied + /SUPEROS.CFG written back (M24).
    pub settings: bool,
    /// User profile switching proven (switch + write-back) (M25).
    pub profiles: bool,
    /// Ring-3 file syscall read proven (M26).
    pub file_syscall: bool,
    /// Live-session input round-trip through the real rings and
    /// shell event paths (M18, desktop tail).
    pub live_session: bool,
    /// Ring-3 service application answered both IPC rounds
    /// with valid checksums (M18).
    pub user_app: bool,
    /// Ring-3 file-write syscall proven (write + read-back +
    /// cleanup delete) (M29).
    pub file_write: bool,
    /// Ring-3 UDP round-trip syscall proven (M30).
    pub net_syscall: bool,
    /// Ring-3 TCP round-trip syscall proven (M32).
    pub net_tcp: bool,
    /// Ring-3 TCP server echo proven (M34).
    pub tcp_server: bool,
    /// Ring-3 ICMP ping syscall proven (M35).
    pub net_ping: bool,
    /// Ring-3 DNS resolution proven (M37).
    pub dns_resolve: bool,
    /// Ring-3 TCP HTTP serve proven (M38).
    pub http_serve: bool,
    /// Desktop network indicator sampled + painted (M39).
    pub net_indicator: bool,
    /// Ring-3 HTTP client fetch proven (M41).
    pub net_http_client: bool,
    /// Desktop system monitor sampled + painted (M42).
    pub sysmon: bool,
    /// Ring-3 UDP server echo proven (M43).
    pub udp_server: bool,
    /// Ring-3 file append proven (M45).
    pub file_append: bool,
    /// Ring-3 directory listing proven (M46).
    pub dir_list: bool,
    /// Desktop task monitor sampled + painted (M47).
    pub task_monitor: bool,
    /// Ring-3 file stat proven (M49).
    pub file_stat: bool,
    /// Ring-3 file rename proven (M50).
    pub file_rename: bool,
    /// Ring-3 mkdir/rmdir proven (M51).
    pub vfs_mkdir: bool,
    /// Ring-3 file delete proven (M53).
    pub file_delete: bool,
    /// Ring-3 detailed directory listing proven (M54).
    pub dir_list_detailed: bool,
    /// Ring-3 per-task working directory proven (M55).
    pub user_cwd: bool,
}

impl SystemReport {
    /// Number of reporting subsystems.
    pub const fn total(&self) -> u32 {
        41
    }

    /// Number of subsystems currently reporting OK.
    pub fn ok_count(&self) -> u32 {
        [
            self.storage,
            self.isolation,
            self.networking,
            self.graphics,
            self.windows,
            self.desktop,
            self.applications,
            self.audio,
            self.power,
            self.installer,
            self.recovery,
            self.desktop_installer,
            self.install_app,
            self.vfs_write,
            self.config,
            self.vfs_dirs,
            self.settings,
            self.profiles,
            self.file_syscall,
            self.live_session,
            self.user_app,
            self.file_write,
            self.net_syscall,
            self.net_tcp,
            self.tcp_server,
            self.net_ping,
            self.dns_resolve,
            self.http_serve,
            self.net_indicator,
            self.net_http_client,
            self.sysmon,
            self.udp_server,
            self.file_append,
            self.dir_list,
            self.task_monitor,
            self.file_stat,
            self.file_rename,
            self.vfs_mkdir,
            self.file_delete,
            self.dir_list_detailed,
            self.user_cwd,
        ]
        .iter()
        .filter(|&&ok| ok)
        .count() as u32
    }

    /// True when every subsystem reports OK.
    pub fn all_ok(&self) -> bool {
        self.ok_count() == self.total()
    }

    /// Name of the first failing subsystem (report order), for
    /// actionable boot-log diagnostics.
    pub fn first_failed(&self) -> Option<&'static str> {
        const NAMES: [&str; 41] = [
            "storage",
            "isolation",
            "networking",
            "graphics",
            "windows",
            "desktop",
            "applications",
            "audio",
            "power",
            "installer",
            "recovery",
            "desktop_installer",
            "install_app",
            "vfs_write",
            "config",
            "vfs_dirs",
            "settings",
            "profiles",
            "file_syscall",
            "live_session",
            "user_app",
            "file_write",
            "net_syscall",
            "net_tcp",
            "tcp_server",
            "net_ping",
            "dns_resolve",
            "http_serve",
            "net_indicator",
            "net_http_client",
            "sysmon",
            "udp_server",
            "file_append",
            "dir_list",
            "task_monitor",
            "file_stat",
            "file_rename",
            "vfs_mkdir",
            "file_delete",
            "dir_list_detailed",
            "user_cwd",
        ];
        let flags = [
            self.storage,
            self.isolation,
            self.networking,
            self.graphics,
            self.windows,
            self.desktop,
            self.applications,
            self.audio,
            self.power,
            self.installer,
            self.recovery,
            self.desktop_installer,
            self.install_app,
            self.vfs_write,
            self.config,
            self.vfs_dirs,
            self.settings,
            self.profiles,
            self.file_syscall,
            self.live_session,
            self.user_app,
            self.file_write,
            self.net_syscall,
            self.net_tcp,
            self.tcp_server,
            self.net_ping,
            self.dns_resolve,
            self.http_serve,
            self.net_indicator,
            self.net_http_client,
            self.sysmon,
            self.udp_server,
            self.file_append,
            self.dir_list,
            self.task_monitor,
            self.file_stat,
            self.file_rename,
            self.vfs_mkdir,
            self.file_delete,
            self.dir_list_detailed,
            self.user_cwd,
        ];
        NAMES
            .iter()
            .zip(flags.iter())
            .find(|(_, ok)| !**ok)
            .map(|(name, _)| *name)
    }
}

/// Magic marking M18 service-app IPC frames ("M18P").
pub const M18_APP_MAGIC: u32 = 0x4D31_3850;
/// Request op 1: value = arg*33 + pid.
pub const M18_APP_OP_SUM: u32 = 1;
/// Request op 2: value = arg ^ (arg<<7) ^ pid.
pub const M18_APP_OP_XOR: u32 = 2;
/// Request frame size in bytes (magic, op, arg, reserved).
pub const M18_REQUEST_LEN: usize = 16;
/// Response frame size in bytes (magic, op, pid, arg, value,
/// checksum).
pub const M18_RESPONSE_LEN: usize = 24;

/// Deterministic response value for an op (the ring-3 app
/// implements the identical transform in assembly).
pub fn m18_app_value(op: u32, arg: u32, pid: u32) -> Option<u32> {
    match op {
        M18_APP_OP_SUM => Some(arg.wrapping_mul(33).wrapping_add(pid)),
        M18_APP_OP_XOR => Some(arg ^ arg.wrapping_shl(7) ^ pid),
        _ => None,
    }
}

/// Frame checksum: rotate-xor fold over (magic, op, pid, arg,
/// value). The app's assembly implements the same fold.
pub fn m18_app_checksum(op: u32, pid: u32, arg: u32, value: u32) -> u32 {
    let mut c = M18_APP_MAGIC;
    c = c.rotate_left(5) ^ op;
    c = c.rotate_left(5) ^ pid;
    c = c.rotate_left(5) ^ arg;
    c = c.rotate_left(5) ^ value;
    c
}

/// Build a 16-byte request frame (little-endian dwords:
/// magic, op, arg, reserved=0).
pub fn pack_m18_request(op: u32, arg: u32) -> [u8; M18_REQUEST_LEN] {
    let mut out = [0u8; M18_REQUEST_LEN];
    out[0..4].copy_from_slice(&M18_APP_MAGIC.to_le_bytes());
    out[4..8].copy_from_slice(&op.to_le_bytes());
    out[8..12].copy_from_slice(&arg.to_le_bytes());
    out
}

/// Decoded M18 service-app response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct M18AppResponse {
    pub op: u32,
    pub pid: u32,
    pub arg: u32,
    pub value: u32,
    pub checksum: u32,
}

/// Parse a response frame; `None` on short input or bad magic.
pub fn unpack_m18_response(bytes: &[u8]) -> Option<M18AppResponse> {
    if bytes.len() < M18_RESPONSE_LEN {
        return None;
    }
    let word = |off: usize| -> u32 { u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap()) };
    if word(0) != M18_APP_MAGIC {
        return None;
    }
    Some(M18AppResponse {
        op: word(4),
        pid: word(8),
        arg: word(12),
        value: word(16),
        checksum: word(20),
    })
}

/// Full response validation for one round: op/arg must echo the
/// request, the value must match the op transform for the
/// reporting pid, and the checksum must fold correctly.
pub fn m18_response_valid(resp: &M18AppResponse, want_op: u32, want_arg: u32) -> bool {
    if resp.op != want_op || resp.arg != want_arg {
        return false;
    }
    match m18_app_value(resp.op, resp.arg, resp.pid) {
        Some(want_value) => {
            want_value == resp.value
                && m18_app_checksum(resp.op, resp.pid, resp.arg, resp.value) == resp.checksum
        }
        None => false,
    }
}

/// Frame magic of the M26 ring-3 file-report frame.
pub const M26_FRAME_MAGIC: u32 = 0x4D32_3650;

/// Byte length of the M26 report frame (magic, count,
/// checksum, pid).
pub const M26_FRAME_LEN: usize = 16;

/// Wrapping byte-sum checksum shared by the M26 app and the
/// kernel-side verification (M26).
pub fn m26_checksum(bytes: &[u8]) -> u32 {
    bytes
        .iter()
        .fold(0u32, |acc, &b| acc.wrapping_add(u32::from(b)))
}

/// Validate an M26 report frame against the expected pid,
/// byte count, and checksum (M26).
pub fn m26_response_valid(frame: &[u8], pid: u32, count: u32, checksum: u32) -> bool {
    if frame.len() < M26_FRAME_LEN {
        return false;
    }
    let rd = |off: usize| u32::from_le_bytes(frame[off..off + 4].try_into().unwrap());
    rd(0) == M26_FRAME_MAGIC && rd(4) == count && rd(8) == checksum && rd(12) == pid
}

/// Frame magic for the M29 ring-3 file-write report frame
/// ("M29P"), following the M26 frame layout.
pub const M29_FRAME_MAGIC: u32 = 0x4D32_3950;

/// Byte length of the M29 report frame (magic, written,
/// checksum, pid).
pub const M29_FRAME_LEN: usize = 16;

/// ESP path the M29 app creates through SYS_WRITE_FILE.
pub const M29_PATH: &str = "/M29OUT.TXT";

/// Exact payload the M29 app writes to `/M29OUT.TXT`.
pub const M29_PROBE_TEXT: &[u8] = b"SuperOS M29 ring-3 file write probe\n";

/// Wrapping byte-sum checksum shared by the M29 app and the
/// kernel-side verification (M29).
pub fn m29_checksum(bytes: &[u8]) -> u32 {
    bytes
        .iter()
        .fold(0u32, |acc, &b| acc.wrapping_add(u32::from(b)))
}

/// Validate an M29 report frame against the expected pid,
/// written count, and checksum (M29).
pub fn m29_response_valid(frame: &[u8], pid: u32, count: u32, checksum: u32) -> bool {
    if frame.len() < M29_FRAME_LEN {
        return false;
    }
    let rd = |off: usize| u32::from_le_bytes(frame[off..off + 4].try_into().unwrap());
    rd(0) == M29_FRAME_MAGIC && rd(4) == count && rd(8) == checksum && rd(12) == pid
}

/// Frame magic for the M30 ring-3 networking report frame
/// ("M30P"), following the M26/M29 frame layout.
pub const M30_FRAME_MAGIC: u32 = 0x4D33_3050;

/// Byte length of the M30 report frame (magic, sent,
/// checksum, pid).
pub const M30_FRAME_LEN: usize = 16;

/// Exact payload the M30 app round-trips through the host
/// UDP echo service.
pub const M30_PROBE_TEXT: &[u8] = b"SuperOS M30 UDP echo!\n";

/// Wrapping byte-sum checksum shared by the M30 app and the
/// kernel-side verification (M30).
pub fn m30_checksum(bytes: &[u8]) -> u32 {
    bytes
        .iter()
        .fold(0u32, |acc, &b| acc.wrapping_add(u32::from(b)))
}

/// Validate an M30 report frame against the expected pid,
/// sent count, and checksum (M30).
pub fn m30_response_valid(frame: &[u8], pid: u32, count: u32, checksum: u32) -> bool {
    if frame.len() < M30_FRAME_LEN {
        return false;
    }
    let rd = |off: usize| u32::from_le_bytes(frame[off..off + 4].try_into().unwrap());
    rd(0) == M30_FRAME_MAGIC && rd(4) == count && rd(8) == checksum && rd(12) == pid
}

/// Frame magic for the M32 ring-3 TCP report frame ("M32P"),
/// following the M26/M29/M30 frame layout.
pub const M32_FRAME_MAGIC: u32 = 0x4D33_3250;

/// Byte length of the M32 report frame (magic, sent,
/// checksum, pid).
pub const M32_FRAME_LEN: usize = 16;

/// Exact payload the M32 app round-trips through the host
/// TCP echo service.
pub const M32_PROBE_TEXT: &[u8] = b"SuperOS M32 TCP echo!\n";

/// Wrapping byte-sum checksum shared by the M32 app and the
/// kernel-side verification (M32).
pub fn m32_checksum(bytes: &[u8]) -> u32 {
    bytes
        .iter()
        .fold(0u32, |acc, &b| acc.wrapping_add(u32::from(b)))
}

/// Validate an M32 report frame against the expected pid,
/// sent count, and checksum (M32).
pub fn m32_response_valid(frame: &[u8], pid: u32, count: u32, checksum: u32) -> bool {
    if frame.len() < M32_FRAME_LEN {
        return false;
    }
    let rd = |off: usize| u32::from_le_bytes(frame[off..off + 4].try_into().unwrap());
    rd(0) == M32_FRAME_MAGIC && rd(4) == count && rd(8) == checksum && rd(12) == pid
}

/// Frame magic for the M34 ring-3 TCP server report frame
/// ("M34P"), same layout as the M26/M29/M30/M32 frames.
pub const M34_FRAME_MAGIC: u32 = 0x4D33_3450;

/// Byte length of the M34 report frame (magic, echoed,
/// checksum, pid).
pub const M34_FRAME_LEN: usize = 16;

/// Exact payload the M34 host client sends to the guest
/// TCP server; the guest echoes it back byte-for-byte.
pub const M34_PROBE_TEXT: &[u8] = b"SuperOS M34 TCP server!\n";

/// Wrapping byte-sum checksum shared by the M34 app and the
/// kernel-side verification (M34).
pub fn m34_checksum(bytes: &[u8]) -> u32 {
    bytes
        .iter()
        .fold(0u32, |acc, &b| acc.wrapping_add(u32::from(b)))
}

/// Validate an M34 report frame against the expected pid,
/// echoed count, and checksum (M34).
pub fn m34_response_valid(frame: &[u8], pid: u32, count: u32, checksum: u32) -> bool {
    if frame.len() < M34_FRAME_LEN {
        return false;
    }
    let rd = |off: usize| u32::from_le_bytes(frame[off..off + 4].try_into().unwrap());
    rd(0) == M34_FRAME_MAGIC && rd(4) == count && rd(8) == checksum && rd(12) == pid
}

/// Frame magic for the M35 ring-3 ping report frame
/// ("M35P"): layout {magic, echoes, rtt_ticks, pid}.
pub const M35_FRAME_MAGIC: u32 = 0x4D33_3550;

/// Byte length of the M35 report frame.
pub const M35_FRAME_LEN: usize = 16;

/// Largest round-trip time (LAPIC ticks) accepted as a
/// genuine M35 ping reply.
pub const M35_MAX_RTT_TICKS: u32 = 300;

/// Validate an M35 report frame: right magic, exactly one
/// echo, a plausible RTT, and the expected pid (M35).
pub fn m35_response_valid(frame: &[u8], pid: u32) -> bool {
    if frame.len() < M35_FRAME_LEN {
        return false;
    }
    let rd = |off: usize| u32::from_le_bytes(frame[off..off + 4].try_into().unwrap());
    rd(0) == M35_FRAME_MAGIC && rd(4) == 1 && rd(8) <= M35_MAX_RTT_TICKS && rd(12) == pid
}

/// Frame magic for the M37 ring-3 DNS report frame ("M37P"):
/// layout {magic, packed_ip, rcode, pid}.
pub const M37_FRAME_MAGIC: u32 = 0x4D33_3650;

/// Byte length of the M37 report frame.
pub const M37_FRAME_LEN: usize = 16;

/// Validate an M37 report frame: right magic, a plausible
/// A-record address (not unspecified, not the SLIRP DNS
/// server itself, not loopback), zero RCODE, expected pid.
pub fn m37_response_valid(frame: &[u8], pid: u32) -> bool {
    if frame.len() < M37_FRAME_LEN {
        return false;
    }
    let rd = |off: usize| u32::from_le_bytes(frame[off..off + 4].try_into().unwrap());
    let ip = rd(4).to_le_bytes();
    rd(0) == M37_FRAME_MAGIC
        && ip != [0, 0, 0, 0]
        && ip != [10, 0, 2, 3]
        && ip[0] >= 1
        && ip[0] != 127
        && rd(8) == 0
        && rd(12) == pid
}

/// M41 frame magic ("M41P"): ring-3 HTTP client report.
pub const M41_FRAME_MAGIC: u32 = 0x4D34_3150;

/// Byte length of the M41 report frame (magic, response
/// length, checksum, pid).
pub const M41_FRAME_LEN: usize = 16;

/// The exact response the M41 proof host server serves
/// and the parked client app expects byte-for-byte.
pub const M41_EXPECTED_RESPONSE: &[u8] =
    b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 25\r\n\r\nSuperOS M41 HTTP client!\n";

/// Wrapping byte-sum checksum shared by the M41 app and
/// the kernel-side verification (M41).
pub fn m41_checksum(bytes: &[u8]) -> u32 {
    bytes
        .iter()
        .fold(0u32, |acc, &b| acc.wrapping_add(u32::from(b)))
}

/// Validate an M41 report frame (magic, expected length,
/// expected checksum, pid).
pub fn m41_response_valid(frame: &[u8], pid: u32, len: u32, checksum: u32) -> bool {
    frame.len() == M41_FRAME_LEN
        && u32::from_le_bytes(frame[0..4].try_into().unwrap()) == M41_FRAME_MAGIC
        && u32::from_le_bytes(frame[4..8].try_into().unwrap()) == len
        && u32::from_le_bytes(frame[8..12].try_into().unwrap()) == checksum
        && u32::from_le_bytes(frame[12..16].try_into().unwrap()) == pid
}

/// Frame magic for the M43 ring-3 UDP server report frame
/// ("M43P"): layout {magic, echoed, checksum, pid}.
pub const M43_FRAME_MAGIC: u32 = 0x4D34_3350;

/// Byte length of the M43 report frame.
pub const M43_FRAME_LEN: usize = 16;

/// The exact probe the M43 host client sends the guest UDP
/// server and expects echoed back byte-for-byte.
pub const M43_PROBE_TEXT: &[u8] = b"SuperOS M43 UDP server!\n";

/// Wrapping byte-sum checksum shared by the M43 app and
/// the kernel-side verification (M43).
pub fn m43_checksum(bytes: &[u8]) -> u32 {
    bytes
        .iter()
        .fold(0u32, |acc, &b| acc.wrapping_add(u32::from(b)))
}

/// Validate an M43 report frame (magic, echoed count,
/// checksum, pid).
pub fn m43_response_valid(frame: &[u8], pid: u32, count: u32, checksum: u32) -> bool {
    frame.len() == M43_FRAME_LEN
        && u32::from_le_bytes(frame[0..4].try_into().unwrap()) == M43_FRAME_MAGIC
        && u32::from_le_bytes(frame[4..8].try_into().unwrap()) == count
        && u32::from_le_bytes(frame[8..12].try_into().unwrap()) == checksum
        && u32::from_le_bytes(frame[12..16].try_into().unwrap()) == pid
}

/// Frame magic for the M45 ring-3 file-append report frame
/// ("M45P"), following the M29 frame layout.
pub const M45_FRAME_MAGIC: u32 = 0x4D34_3550;

/// Byte length of the M45 report frame (magic, appended
/// count, checksum, pid).
pub const M45_FRAME_LEN: usize = 16;

/// ESP path the M45 proof uses (pre-created by the kernel,
/// appended to by the ring-3 app, read back and deleted).
pub const M45_PATH: &str = "/M45OUT.TXT";

/// Exact seed content the kernel writes before asking the
/// M45 app to append.
pub const M45_BASE_TEXT: &[u8] = b"SuperOS M45 base\n";

/// Exact payload the M45 app appends (twice) through
/// SYS_APPEND_FILE.
pub const M45_PAYLOAD_TEXT: &[u8] = b"SuperOS M45 append!\n";

/// Exact final file content after both appends; the kernel
/// read-back-verifies this byte-for-byte.
pub const M45_EXPECTED_TEXT: &[u8] =
    b"SuperOS M45 base\nSuperOS M45 append!\nSuperOS M45 append!\n";

/// Wrapping byte-sum checksum shared by the M45 app and
/// the kernel-side verification (M45).
pub fn m45_checksum(bytes: &[u8]) -> u32 {
    bytes
        .iter()
        .fold(0u32, |acc, &b| acc.wrapping_add(u32::from(b)))
}

/// Validate an M45 report frame against the expected pid,
/// appended count, and checksum (M45).
pub fn m45_response_valid(frame: &[u8], pid: u32, count: u32, checksum: u32) -> bool {
    if frame.len() < M45_FRAME_LEN {
        return false;
    }
    let rd = |off: usize| u32::from_le_bytes(frame[off..off + 4].try_into().unwrap());
    rd(0) == M45_FRAME_MAGIC && rd(4) == count && rd(8) == checksum && rd(12) == pid
}

/// Frame magic for the M46 ring-3 directory-list report
/// frame ("M46P"): layout {magic, listing_bytes, checksum,
/// pid}.
pub const M46_FRAME_MAGIC: u32 = 0x4D34_3650;

/// Byte length of the M46 report frame.
pub const M46_FRAME_LEN: usize = 16;

/// Wrapping byte-sum checksum over a directory listing,
/// shared by the M46 app and the kernel (M46).
pub fn m46_checksum(bytes: &[u8]) -> u32 {
    bytes
        .iter()
        .fold(0u32, |acc, &b| acc.wrapping_add(u32::from(b)))
}

/// Validate an M46 report frame against the expected pid,
/// listing byte count, and checksum (M46).
pub fn m46_response_valid(frame: &[u8], pid: u32, count: u32, checksum: u32) -> bool {
    if frame.len() < M46_FRAME_LEN {
        return false;
    }
    let rd = |off: usize| u32::from_le_bytes(frame[off..off + 4].try_into().unwrap());
    rd(0) == M46_FRAME_MAGIC && rd(4) == count && rd(8) == checksum && rd(12) == pid
}

/// Frame magic for the M49 ring-3 file-stat report frame
/// ("M49P"), following the M29 frame layout.
pub const M49_FRAME_MAGIC: u32 = 0x4D34_3950;

/// Byte length of the M49 report frame (magic, file size,
/// checksum, pid).
pub const M49_FRAME_LEN: usize = 16;

/// ESP path the M49 proof seeds, stats from ring 3, and
/// deletes after read-back.
pub const M49_PATH: &str = "/M49OUT.TXT";

/// Exact seeded content whose size/checksum the M49 app
/// reports through SYS_FILE_STAT.
pub const M49_PROBE_TEXT: &[u8] = b"SuperOS M49 stat probe\n";

/// Wrapping byte-sum checksum shared by the M49 app and
/// the kernel-side verification (M49).
pub fn m49_checksum(bytes: &[u8]) -> u32 {
    bytes
        .iter()
        .fold(0u32, |acc, &b| acc.wrapping_add(u32::from(b)))
}

/// Validate an M49 report frame against the expected pid,
/// file size, and checksum (M49).
pub fn m49_response_valid(frame: &[u8], pid: u32, count: u32, checksum: u32) -> bool {
    if frame.len() < M49_FRAME_LEN {
        return false;
    }
    let rd = |off: usize| u32::from_le_bytes(frame[off..off + 4].try_into().unwrap());
    rd(0) == M49_FRAME_MAGIC && rd(4) == count && rd(8) == checksum && rd(12) == pid
}

/// Frame magic for the M50 ring-3 file-rename report frame
/// ("M50P"): layout {magic, renamed, checksum, pid}.
pub const M50_FRAME_MAGIC: u32 = 0x4D35_3050;

/// Byte length of the M50 report frame.
pub const M50_FRAME_LEN: usize = 16;

/// Seeded source path for the M50 rename proof.
pub const M50_OLD_PATH: &str = "/M50OLD.TXT";

/// Destination path the M50 app renames the seed to.
pub const M50_NEW_PATH: &str = "/M50NEW.TXT";

/// Exact seeded content preserved across the rename.
pub const M50_PROBE_TEXT: &[u8] = b"SuperOS M50 rename probe\n";

/// Wrapping byte-sum checksum shared by the M50 app and
/// the kernel-side verification (M50).
pub fn m50_checksum(bytes: &[u8]) -> u32 {
    bytes
        .iter()
        .fold(0u32, |acc, &b| acc.wrapping_add(u32::from(b)))
}

/// Validate an M50 report frame against the expected pid,
/// renamed count, and checksum (M50).
pub fn m50_response_valid(frame: &[u8], pid: u32, count: u32, checksum: u32) -> bool {
    if frame.len() < M50_FRAME_LEN {
        return false;
    }
    let rd = |off: usize| u32::from_le_bytes(frame[off..off + 4].try_into().unwrap());
    rd(0) == M50_FRAME_MAGIC && rd(4) == count && rd(8) == checksum && rd(12) == pid
}

/// Frame magic for the M51 ring-3 mkdir/rmdir report frame
/// ("M51P"): layout {magic, ops, checksum, pid}.
pub const M51_FRAME_MAGIC: u32 = 0x4D35_3150;

/// Byte length of the M51 report frame.
pub const M51_FRAME_LEN: usize = 16;

/// Directory path the M51 proof creates from ring 3.
pub const M51_DIR_PATH: &str = "/M51DIR";

/// File seeded inside the M51 directory by the kernel.
pub const M51_PROBE_PATH: &str = "/M51DIR/PROBE.TXT";

/// Exact seeded content read back from the ring-3-created
/// directory during the M51 proof.
pub const M51_PROBE_TEXT: &[u8] = b"SuperOS M51 delete probe\n";

/// Wrapping byte-sum checksum shared by the M51 app and
/// the kernel-side verification (M51).
pub fn m51_checksum(bytes: &[u8]) -> u32 {
    bytes
        .iter()
        .fold(0u32, |acc, &b| acc.wrapping_add(u32::from(b)))
}

/// Validate an M51 report frame against the expected pid,
/// operation count, and checksum (M51).
pub fn m51_response_valid(frame: &[u8], pid: u32, count: u32, checksum: u32) -> bool {
    if frame.len() < M51_FRAME_LEN {
        return false;
    }
    let rd = |off: usize| u32::from_le_bytes(frame[off..off + 4].try_into().unwrap());
    rd(0) == M51_FRAME_MAGIC && rd(4) == count && rd(8) == checksum && rd(12) == pid
}

/// Frame magic for the M53 ring-3 file-delete report frame
/// ("M53P"): layout {magic, deleted, checksum, pid}.
pub const M53_FRAME_MAGIC: u32 = 0x4D35_3350;

/// Byte length of the M53 report frame.
pub const M53_FRAME_LEN: usize = 16;

/// ESP path the M53 proof seeds, reads, and deletes from
/// ring 3.
pub const M53_PATH: &str = "/M53OUT.TXT";

/// Exact seeded content read back before the ring-3 delete.
pub const M53_PROBE_TEXT: &[u8] = b"SuperOS M53 delete probe\n";

/// Wrapping byte-sum checksum shared by the M53 app and
/// the kernel-side verification (M53).
pub fn m53_checksum(bytes: &[u8]) -> u32 {
    bytes
        .iter()
        .fold(0u32, |acc, &b| acc.wrapping_add(u32::from(b)))
}

/// Validate an M53 report frame against the expected pid,
/// deleted count, and checksum (M53).
pub fn m53_response_valid(frame: &[u8], pid: u32, count: u32, checksum: u32) -> bool {
    if frame.len() < M53_FRAME_LEN {
        return false;
    }
    let rd = |off: usize| u32::from_le_bytes(frame[off..off + 4].try_into().unwrap());
    rd(0) == M53_FRAME_MAGIC && rd(4) == count && rd(8) == checksum && rd(12) == pid
}

/// Frame magic for the M54 ring-3 detailed-listing report
/// frame ("M54P"): layout {magic, entries, checksum, pid}.
pub const M54_FRAME_MAGIC: u32 = 0x4D35_3450;

/// Byte length of the M54 report frame.
pub const M54_FRAME_LEN: usize = 16;

/// Byte length of one SYS_LIST_DIR_DETAILED record:
/// name[12] (NUL padded), size u32 @12, first_cluster
/// u32 @16, attr u8 @20, reserved[3].
pub const M54_RECORD_LEN: usize = 24;

/// Per-entry contribution to the M54 detailed-listing
/// checksum: display-name bytes + size + attr (M54). The
/// ring-3 app accumulates the same value from the raw
/// records (NUL padding contributes zero).
pub fn m54_entry_checksum(info: &DirEntryInfo) -> u32 {
    let mut sum = info.size;
    for &b in info.name_str().as_bytes() {
        sum = sum.wrapping_add(u32::from(b));
    }
    sum.wrapping_add(u32::from(info.attr))
}

/// Validate an M54 report frame against the expected pid,
/// entry count, and checksum (M54).
pub fn m54_response_valid(frame: &[u8], pid: u32, count: u32, checksum: u32) -> bool {
    if frame.len() < M54_FRAME_LEN {
        return false;
    }
    let rd = |off: usize| u32::from_le_bytes(frame[off..off + 4].try_into().unwrap());
    rd(0) == M54_FRAME_MAGIC && rd(4) == count && rd(8) == checksum && rd(12) == pid
}

/// Frame magic for the M55 ring-3 cwd report frame
/// ("M55P"): layout {magic, ops, checksum, pid}.
pub const M55_FRAME_MAGIC: u32 = 0x4D35_3550;

/// Byte length of the M55 report frame.
pub const M55_FRAME_LEN: usize = 16;

/// Directory path the M55 proof creates and chdirs into.
pub const M55_DIR_PATH: &str = "/M55DIR";

/// File written through a relative path inside the M55
/// directory during the proof.
pub const M55_PROBE_PATH: &str = "/M55DIR/PROBE.TXT";

/// Exact content written/read through relative paths
/// during the M55 proof.
pub const M55_PROBE_TEXT: &[u8] = b"SuperOS M55 cwd probe\n";

/// Wrapping byte-sum checksum shared by the M55 app and
/// the kernel-side verification (M55).
pub fn m55_checksum(bytes: &[u8]) -> u32 {
    bytes
        .iter()
        .fold(0u32, |acc, &b| acc.wrapping_add(u32::from(b)))
}

/// Validate an M55 report frame against the expected pid,
/// operation count, and checksum (M55).
pub fn m55_response_valid(frame: &[u8], pid: u32, count: u32, checksum: u32) -> bool {
    if frame.len() < M55_FRAME_LEN {
        return false;
    }
    let rd = |off: usize| u32::from_le_bytes(frame[off..off + 4].try_into().unwrap());
    rd(0) == M55_FRAME_MAGIC && rd(4) == count && rd(8) == checksum && rd(12) == pid
}

/// Push one lexical component during cwd resolution
/// (M55): "." and empty components are skipped, ".."
/// pops (clamped at the root), anything else is appended
/// as "/comp". `stack` holds (slash_pos, comp_len) per
/// depth; `len` is the current byte length in `out`.
fn cwd_push(
    out: &mut [u8],
    len: &mut usize,
    stack: &mut [(u16, u16); 16],
    depth: &mut usize,
    comp: &str,
) -> Option<()> {
    if comp.is_empty() || comp == "." {
        return Some(());
    }
    if comp == ".." {
        if *depth > 0 {
            *depth -= 1;
            *len = stack[*depth].0 as usize;
        }
        return Some(());
    }
    if *depth >= stack.len() || comp.len() > u16::MAX as usize {
        return None;
    }
    let slash = *len;
    if slash + 1 + comp.len() > out.len() {
        return None;
    }
    out[slash] = b'/';
    out[slash + 1..slash + 1 + comp.len()].copy_from_slice(comp.as_bytes());
    stack[*depth] = (slash as u16, comp.len() as u16);
    *depth += 1;
    *len = slash + 1 + comp.len();
    Some(())
}

/// Resolve `path` against `cwd` lexically into `out`
/// (absolute, normalized form, no NUL): absolute paths
/// stand alone, relative paths join `cwd`; "." is
/// skipped and ".." pops one component (clamped at "/").
/// Returns the byte length, or None on overflow or
/// excessive depth (M55).
pub fn resolve_cwd_path(cwd: &str, path: &str, out: &mut [u8]) -> Option<usize> {
    let mut len = 0usize;
    let mut stack = [(0u16, 0u16); 16];
    let mut depth = 0usize;
    if !path.starts_with('/') {
        for comp in cwd.split('/') {
            cwd_push(out, &mut len, &mut stack, &mut depth, comp)?;
        }
    }
    for comp in path.split('/') {
        cwd_push(out, &mut len, &mut stack, &mut depth, comp)?;
    }
    if len == 0 {
        if out.is_empty() {
            return None;
        }
        out[0] = b'/';
        return Some(1);
    }
    Some(len)
}
/// ("M38P"), same layout as the earlier app frames.
/// Frame magic for the M38 ring-3 HTTP report frame
pub const M38_FRAME_MAGIC: u32 = 0x4D33_3850;

/// Byte length of the M38 report frame (magic, request
/// length, checksum, pid).
pub const M38_FRAME_LEN: usize = 16;

/// Exact HTTP request the M38 host client sends the guest
/// server (verified byte-for-byte by the app).
pub const M38_REQUEST_TEXT: &[u8] = b"GET / HTTP/1.0\r\n\r\n";

/// Wrapping byte-sum checksum shared by the M38 app and
/// the kernel-side verification (M38).
pub fn m38_checksum(bytes: &[u8]) -> u32 {
    bytes
        .iter()
        .fold(0u32, |acc, &b| acc.wrapping_add(u32::from(b)))
}

/// Validate an M38 report frame against the expected pid,
/// request length, and checksum (M38).
pub fn m38_response_valid(frame: &[u8], pid: u32, count: u32, checksum: u32) -> bool {
    if frame.len() < M38_FRAME_LEN {
        return false;
    }
    let rd = |off: usize| u32::from_le_bytes(frame[off..off + 4].try_into().unwrap());
    rd(0) == M38_FRAME_MAGIC && rd(4) == count && rd(8) == checksum && rd(12) == pid
}

// ---------------------------------------------------------------------
// Beta provisioning primitives (M20): /SUPEROS.CFG parsing and
// in-place FAT32 file create/delete on a mounted volume.
// ---------------------------------------------------------------------

/// Parsed `/SUPEROS.CFG` provisioning file (written by the
/// image builder and copied by the installer): `key=value`
/// lines; unknown keys are ignored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SuperOsConfig {
    pub user: [u8; 16],
    pub user_len: usize,
    /// User profiles (`users=` list, M25); at most 4 names.
    pub users: [[u8; 16]; 4],
    /// Valid profile count in `users`.
    pub user_count: usize,
    pub accent: u32,
}

impl SuperOsConfig {
    /// Defaults when the file or a key is absent.
    pub const DEFAULT: Self = Self {
        user: [b'u', b's', b'e', b'r', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        user_len: 4,
        users: [
            [b'u', b's', b'e', b'r', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            [0; 16],
            [0; 16],
            [0; 16],
        ],
        user_count: 1,
        accent: 0,
    };

    /// Parse `key=value` lines (`user=…`, `accent=<decimal>`).
    /// Values are truncated to fit; malformed lines are skipped.
    pub fn parse(bytes: &[u8]) -> Self {
        let mut cfg = Self::DEFAULT;
        for raw in bytes.split(|b| *b == b'\n') {
            let line = match raw.last() {
                Some(b'\r') => &raw[..raw.len() - 1],
                _ => raw,
            };
            if let Some(v) = line.strip_prefix(b"user=".as_slice()) {
                cfg.user = [0; 16];
                let n = core::cmp::min(v.len(), 15);
                cfg.user[..n].copy_from_slice(&v[..n]);
                cfg.user_len = n;
            } else if let Some(v) = line.strip_prefix(b"users=".as_slice()) {
                cfg.users = [[0; 16]; 4];
                cfg.user_count = 0;
                for token in v.split(|b| *b == b',') {
                    if token.is_empty() || cfg.user_count >= cfg.users.len() {
                        continue;
                    }
                    let n = core::cmp::min(token.len(), 15);
                    cfg.users[cfg.user_count][..n].copy_from_slice(&token[..n]);
                    cfg.user_count += 1;
                }
            } else if let Some(v) = line.strip_prefix(b"accent=".as_slice()) {
                let mut acc: u32 = 0;
                let mut any = false;
                for &c in v {
                    if !c.is_ascii_digit() {
                        break;
                    }
                    any = true;
                    acc = acc.wrapping_mul(10).wrapping_add(u32::from(c - b'0'));
                }
                if any {
                    cfg.accent = acc;
                }
            }
        }
        cfg
    }

    /// Configured user name as UTF-8 ("" when unset).
    pub fn user_str(&self) -> &str {
        let end = self.user_len.min(self.user.len());
        core::str::from_utf8(&self.user[..end]).unwrap_or("")
    }

    /// True when `name` is one of the configured profiles.
    pub fn is_user(&self, name: &[u8]) -> bool {
        self.users[..self.user_count.min(self.users.len())]
            .iter()
            .any(|u| {
                let len = u.iter().position(|&b| b == 0).unwrap_or(u.len());
                &u[..len] == name
            })
    }

    /// Serialize to the on-disk provisioning form
    /// (`user=<name>\naccent=<n>\n`, M24 write-back).
    /// Returns the number of bytes written (truncated to
    /// the buffer length when too small).
    pub fn write_to(&self, buf: &mut [u8]) -> usize {
        let mut tmp = [0u8; 128];
        let mut n = 0usize;
        tmp[n..n + 5].copy_from_slice(b"user=");
        n += 5;
        let ulen = self.user_len.min(self.user.len());
        tmp[n..n + ulen].copy_from_slice(&self.user[..ulen]);
        n += ulen;
        let count = self.user_count.min(self.users.len());
        tmp[n..n + 7].copy_from_slice(b"\nusers=");
        n += 7;
        for (i, u) in self.users[..count].iter().enumerate() {
            if i > 0 {
                tmp[n] = b',';
                n += 1;
            }
            let len = u.iter().position(|&b| b == 0).unwrap_or(u.len());
            tmp[n..n + len].copy_from_slice(&u[..len]);
            n += len;
        }
        tmp[n..n + 8].copy_from_slice(b"\naccent=");
        n += 8;
        let mut digits = [0u8; 10];
        let mut dlen = 0usize;
        let mut acc = self.accent;
        if acc == 0 {
            digits[dlen] = b'0';
            dlen += 1;
        }
        while acc > 0 {
            digits[dlen] = b'0' + (acc % 10) as u8;
            dlen += 1;
            acc /= 10;
        }
        for i in (0..dlen).rev() {
            tmp[n] = digits[i];
            n += 1;
        }
        tmp[n] = b'\n';
        n += 1;
        let take = core::cmp::min(n, buf.len());
        buf[..take].copy_from_slice(&tmp[..take]);
        take
    }
}

/// Outcome of the most recent installer run launched from the
/// desktop Install app (M20).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallStatus {
    NotRun,
    Done,
    Failed,
}

/// Outcome of the most recent Settings `/SUPEROS.CFG`
/// write-back (M24).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigSaveStatus {
    Idle,
    Saved,
    Failed,
}

/// One located directory slot on a FAT32 volume (M20 writes).
struct DirSlot {
    lba: u64,
    off: usize,
    first: u32,
    size: u32,
    attr: u8,
}

impl<D: BlockDevice + BlockDeviceWrite> Fat32Volume<D> {
    fn fat_lba(&self, fat_index: u32, sector_in_fat: u32) -> u64 {
        self.fat_start_lba()
            + u64::from(fat_index) * u64::from(self.fat_size_sectors)
            + u64::from(sector_in_fat)
    }

    /// Read-modify-write one FAT entry in every FAT copy.
    fn set_fat_entry(&mut self, cluster: u32, value: u32) -> Result<(), StorageError> {
        for fat in 0..u32::from(self.num_fats) {
            let off = (cluster * 4) as usize;
            let lba = self.fat_lba(fat, (off / SECTOR_SIZE) as u32);
            let within = off % SECTOR_SIZE;
            let mut sec = [0u8; SECTOR_SIZE];
            self.dev.read_sector(lba, &mut sec)?;
            sec[within..within + 4].copy_from_slice(&value.to_le_bytes());
            self.dev.write_sectors(lba, &sec)?;
        }
        Ok(())
    }

    /// Allocate one free cluster (entry 0), marked end-of-chain
    /// in every FAT. Sector-wise scan.
    fn alloc_cluster(&mut self) -> Result<u32, StorageError> {
        let max_cluster = self.cluster_count + 1;
        let mut sector = 0u32;
        while (sector as usize * SECTOR_SIZE) / 4 <= max_cluster as usize {
            let mut sec = [0u8; SECTOR_SIZE];
            self.dev.read_sector(self.fat_lba(0, sector), &mut sec)?;
            for i in 0..SECTOR_SIZE / 4 {
                let cluster = (sector as usize * SECTOR_SIZE) / 4 + i;
                if cluster < 2 || cluster > max_cluster as usize {
                    continue;
                }
                let v = u32::from_le_bytes(sec[i * 4..i * 4 + 4].try_into().unwrap());
                if v & FAT_ENTRY_MASK == 0 {
                    let cluster = cluster as u32;
                    self.set_fat_entry(cluster, FAT_EOC)?;
                    return Ok(cluster);
                }
            }
            sector += 1;
        }
        Err(StorageError::OutOfRange)
    }

    /// Zero a whole FAT chain in every FAT; returns the number
    /// of clusters freed.
    fn free_chain(&mut self, first: u32) -> Result<u32, StorageError> {
        let mut freed = 0u32;
        let mut cluster = first;
        let mut guard = 0u32;
        while (2..FAT32_EOC_MIN).contains(&cluster) {
            if guard > self.cluster_count {
                return Err(StorageError::BadClusterChain);
            }
            guard += 1;
            let next = self.read_fat_entry(cluster)?;
            self.set_fat_entry(cluster, 0)?;
            freed += 1;
            if next >= FAT32_EOC_MIN {
                break;
            }
            cluster = next;
        }
        Ok(freed)
    }

    /// Locate a directory slot by 8.3 name. Returns
    /// (slot_lba, slot_off, first_cluster, size, attr).
    fn find_slot(
        &mut self,
        dir_cluster: u32,
        name11: &[u8; 11],
    ) -> Result<Option<DirSlot>, StorageError> {
        let mut cluster = dir_cluster;
        let mut guard = 0u32;
        loop {
            if !(2..FAT32_EOC_MIN).contains(&cluster) || guard > self.cluster_count {
                return Ok(None);
            }
            guard += 1;
            for s in 0..u32::from(self.sectors_per_cluster) {
                let lba = self.cluster_lba(cluster)? + u64::from(s);
                let mut sec = [0u8; SECTOR_SIZE];
                self.dev.read_sector(lba, &mut sec)?;
                for off in (0..SECTOR_SIZE).step_by(DIR_ENTRY_SIZE) {
                    if sec[off] == 0x00 {
                        return Ok(None);
                    }
                    if sec[off] == 0xE5 {
                        continue;
                    }
                    if &sec[off..off + 11] == name11 {
                        let hi = u16::from_le_bytes(
                            sec[off + 20..off + 22]
                                .try_into()
                                .map_err(|_| StorageError::Io)?,
                        );
                        let lo = u16::from_le_bytes(
                            sec[off + 26..off + 28]
                                .try_into()
                                .map_err(|_| StorageError::Io)?,
                        );
                        let size = u32::from_le_bytes(
                            sec[off + 28..off + 32]
                                .try_into()
                                .map_err(|_| StorageError::Io)?,
                        );
                        return Ok(Some(DirSlot {
                            lba,
                            off,
                            first: (u32::from(hi) << 16) | u32::from(lo),
                            size,
                            attr: sec[off + 11],
                        }));
                    }
                }
            }
            match self.next_cluster(cluster)? {
                Some(next) => cluster = next,
                None => return Ok(None),
            }
        }
    }

    /// First free (0x00/0xE5) slot in a directory chain,
    /// extending the chain by one zeroed cluster when full.
    fn alloc_slot(&mut self, dir_cluster: u32) -> Result<(u64, usize), StorageError> {
        let mut cluster = dir_cluster;
        let mut guard = 0u32;
        loop {
            if !(2..FAT32_EOC_MIN).contains(&cluster) || guard > self.cluster_count {
                return Err(StorageError::BadClusterChain);
            }
            guard += 1;
            for s in 0..u32::from(self.sectors_per_cluster) {
                let lba = self.cluster_lba(cluster)? + u64::from(s);
                let mut sec = [0u8; SECTOR_SIZE];
                self.dev.read_sector(lba, &mut sec)?;
                for off in (0..SECTOR_SIZE).step_by(DIR_ENTRY_SIZE) {
                    if sec[off] == 0x00 || sec[off] == 0xE5 {
                        return Ok((lba, off));
                    }
                }
            }
            match self.next_cluster(cluster)? {
                Some(next) => cluster = next,
                None => {
                    // Extend: append a fresh zeroed cluster.
                    let new_cluster = self.alloc_cluster()?;
                    self.set_fat_entry(cluster, new_cluster)?;
                    let zero = [0u8; SECTOR_SIZE];
                    for s in 0..u32::from(self.sectors_per_cluster) {
                        self.dev
                            .write_sectors(self.cluster_lba(new_cluster)? + u64::from(s), &zero)?;
                    }
                    return Ok((self.cluster_lba(new_cluster)?, 0));
                }
            }
        }
    }

    fn write_entry(
        &mut self,
        slot_lba: u64,
        slot_off: usize,
        name11: &[u8; 11],
        first: u32,
        size: u32,
        attr: u8,
    ) -> Result<(), StorageError> {
        let mut sec = [0u8; SECTOR_SIZE];
        self.dev.read_sector(slot_lba, &mut sec)?;
        let entry = &mut sec[slot_off..slot_off + DIR_ENTRY_SIZE];
        entry.fill(0);
        entry[0..11].copy_from_slice(name11);
        entry[11] = attr;
        entry[20..22].copy_from_slice(&((first >> 16) as u16).to_le_bytes());
        entry[26..28].copy_from_slice(&(first as u16).to_le_bytes());
        entry[28..32].copy_from_slice(&size.to_le_bytes());
        self.dev.write_sectors(slot_lba, &sec)
    }

    fn mark_deleted(&mut self, slot_lba: u64, slot_off: usize) -> Result<(), StorageError> {
        let mut sec = [0u8; SECTOR_SIZE];
        self.dev.read_sector(slot_lba, &mut sec)?;
        sec[slot_off] = 0xE5;
        self.dev.write_sectors(slot_lba, &sec)
    }

    /// Adjust the FSInfo free-cluster count (primary + backup
    /// copies) by `delta`. Best-effort: locations without a
    /// valid FSInfo signature are skipped.
    fn adjust_fsinfo(&mut self, delta: i64) -> Result<(), StorageError> {
        if delta == 0 {
            return Ok(());
        }
        for rel in [1u64, 7u64] {
            let lba = self.partition.first_lba + rel;
            let mut sec = [0u8; SECTOR_SIZE];
            self.dev.read_sector(lba, &mut sec)?;
            if u32::from_le_bytes(sec[0..4].try_into().unwrap()) != 0x4161_5252 {
                continue;
            }
            let free = u32::from_le_bytes(sec[488..492].try_into().unwrap());
            let updated = (i64::from(free) + delta).clamp(0, i64::from(u32::MAX)) as u32;
            sec[488..492].copy_from_slice(&updated.to_le_bytes());
            self.dev.write_sectors(lba, &sec)?;
        }
        Ok(())
    }

    /// Resolve `path` to (parent directory cluster, 8.3 name).
    fn resolve_parent(&mut self, path: &str) -> Result<(u32, [u8; 11]), StorageError> {
        let trimmed = path.trim_matches('/');
        if trimmed.is_empty() {
            return Err(StorageError::InvalidArgument);
        }
        let (parent, name) = match trimmed.rfind('/') {
            Some(pos) => (&trimmed[..pos], &trimmed[pos + 1..]),
            None => ("", trimmed),
        };
        if name.is_empty() {
            return Err(StorageError::InvalidArgument);
        }
        let name11 = fat_name11(name)?;
        if parent.is_empty() {
            return Ok((self.root_cluster, name11));
        }
        let info = self.lookup(parent)?;
        if info.attr & FAT_ATTR_DIRECTORY == 0 {
            return Err(StorageError::NotDirectory);
        }
        let dir_cluster = if info.first_cluster == 0 {
            self.root_cluster
        } else {
            info.first_cluster
        };
        Ok((dir_cluster, name11))
    }

    /// Create or overwrite a regular file with `data`:
    /// truncates any existing file (freeing its chain), writes
    /// the new chain, and publishes one directory entry.
    /// Best-effort failure handling: a failed write frees the
    /// partial chain and drops the slot rather than leaving a
    /// corrupt entry.
    pub fn write_file_create(&mut self, path: &str, data: &[u8]) -> Result<(), StorageError> {
        let (dir_cluster, name11) = self.resolve_parent(path)?;
        let mut delta: i64 = 0;
        let (slot_lba, slot_off) = match self.find_slot(dir_cluster, &name11)? {
            Some(slot) => {
                if slot.attr & FAT_ATTR_DIRECTORY != 0 {
                    return Err(StorageError::IsDirectory);
                }
                delta += i64::from(self.free_chain(slot.first)?);
                (slot.lba, slot.off)
            }
            None => self.alloc_slot(dir_cluster)?,
        };
        let cluster_bytes = u64::from(self.sectors_per_cluster) * SECTOR_SIZE as u64;
        let mut first = 0u32;
        let mut prev = 0u32;
        let mut allocated: u32 = 0;
        let mut written = 0usize;
        let mut result: Result<(), StorageError> = Ok(());
        while written < data.len() {
            let cl = match self.alloc_cluster() {
                Ok(cl) => cl,
                Err(e) => {
                    result = Err(e);
                    break;
                }
            };
            allocated += 1;
            delta -= 1;
            if first == 0 {
                first = cl;
            }
            if prev != 0 {
                if let Err(e) = self.set_fat_entry(prev, cl) {
                    result = Err(e);
                    break;
                }
            }
            prev = cl;
            let take_total = core::cmp::min(data.len() - written, cluster_bytes as usize);
            let mut done = 0usize;
            let mut s = 0u32;
            let mut cluster_err: Option<StorageError> = None;
            while done < take_total {
                let mut sec = [0u8; SECTOR_SIZE];
                let take = core::cmp::min(SECTOR_SIZE, take_total - done);
                sec[..take].copy_from_slice(&data[written + done..written + done + take]);
                match self
                    .dev
                    .write_sectors(self.cluster_lba(cl)? + u64::from(s), &sec)
                {
                    Ok(()) => {}
                    Err(e) => {
                        cluster_err = Some(e);
                        break;
                    }
                }
                done += take;
                s += 1;
            }
            if let Some(e) = cluster_err {
                result = Err(e);
                break;
            }
            written += take_total;
        }
        if result.is_ok() {
            let size = u32::try_from(data.len()).map_err(|_| StorageError::OutOfRange)?;
            result = self.write_entry(slot_lba, slot_off, &name11, first, size, 0x20);
        }
        if result.is_err() {
            if first != 0 {
                if let Ok(freed) = self.free_chain(first) {
                    delta += i64::from(freed);
                }
            }
            let _ = self.mark_deleted(slot_lba, slot_off);
            let _ = allocated;
        }
        let _ = self.adjust_fsinfo(delta);
        result
    }

    /// Append `data` to a regular file, creating it when it
    /// does not exist (M45): fills the tail of the last
    /// cluster read-modify-write, then extends the chain
    /// with fresh clusters. The directory entry is published
    /// only on success; on error the new clusters are
    /// unlinked and freed, leaving the original file intact
    /// (its size field is unchanged, so any tail bytes past
    /// the old size stay invisible).
    pub fn append_file(&mut self, path: &str, data: &[u8]) -> Result<(), StorageError> {
        let (dir_cluster, name11) = self.resolve_parent(path)?;
        let Some(slot) = self.find_slot(dir_cluster, &name11)? else {
            return self.write_file_create(path, data);
        };
        if slot.attr & FAT_ATTR_DIRECTORY != 0 {
            return Err(StorageError::IsDirectory);
        }
        if data.is_empty() {
            return Ok(());
        }
        if slot.size == 0 {
            // Empty files carry no chain to extend; creating
            // afresh also frees any stale first cluster.
            return self.write_file_create(path, data);
        }
        let cluster_bytes = u64::from(self.sectors_per_cluster) * SECTOR_SIZE as u64;
        if cluster_bytes == 0 {
            return Err(StorageError::OutOfRange);
        }
        let old_size = u64::from(slot.size);
        let new_size =
            u32::try_from(old_size + data.len() as u64).map_err(|_| StorageError::OutOfRange)?;
        // Walk to the last cluster of the existing chain.
        let mut last = slot.first;
        let mut guard = 0u32;
        while (2..FAT32_EOC_MIN).contains(&last) {
            guard += 1;
            if guard > self.cluster_count {
                return Err(StorageError::BadClusterChain);
            }
            let next = self.read_fat_entry(last)?;
            if next >= FAT32_EOC_MIN {
                break;
            }
            last = next;
        }
        if !(2..FAT32_EOC_MIN).contains(&last) {
            return Err(StorageError::BadClusterChain);
        }
        let mut delta: i64 = 0;
        let mut written = 0usize;
        // Phase 1: fill the tail cluster read-modify-write.
        let rem = (old_size % cluster_bytes) as usize;
        if rem > 0 {
            let mut pos = rem;
            while pos < cluster_bytes as usize && written < data.len() {
                let sec_idx = (pos / SECTOR_SIZE) as u32;
                let within = pos % SECTOR_SIZE;
                let lb = self.cluster_lba(last)? + u64::from(sec_idx);
                let mut sec = [0u8; SECTOR_SIZE];
                self.dev.read_sector(lb, &mut sec)?;
                let take = core::cmp::min(SECTOR_SIZE - within, data.len() - written);
                sec[within..within + take].copy_from_slice(&data[written..written + take]);
                self.dev.write_sectors(lb, &sec)?;
                written += take;
                pos += take;
            }
        }
        // Phase 2: extend with fresh clusters.
        let mut result: Result<(), StorageError> = Ok(());
        let mut first_new = 0u32;
        let mut link_from = 0u32;
        let mut prev = last;
        while result.is_ok() && written < data.len() {
            let cl = match self.alloc_cluster() {
                Ok(c) => c,
                Err(e) => {
                    result = Err(e);
                    break;
                }
            };
            delta -= 1;
            if first_new == 0 {
                first_new = cl;
                link_from = prev;
            }
            if let Err(e) = self.set_fat_entry(prev, cl) {
                result = Err(e);
                break;
            }
            prev = cl;
            let take_total = core::cmp::min(data.len() - written, cluster_bytes as usize);
            let mut done = 0usize;
            let mut sec_idx = 0u32;
            while done < take_total {
                let mut sec = [0u8; SECTOR_SIZE];
                let take = core::cmp::min(SECTOR_SIZE, take_total - done);
                sec[..take].copy_from_slice(&data[written + done..written + done + take]);
                match self
                    .dev
                    .write_sectors(self.cluster_lba(cl)? + u64::from(sec_idx), &sec)
                {
                    Ok(()) => {}
                    Err(e) => {
                        result = Err(e);
                        break;
                    }
                }
                done += take;
                sec_idx += 1;
            }
            written += take_total;
        }
        if result.is_ok() {
            result = self.write_entry(slot.lba, slot.off, &name11, slot.first, new_size, 0x20);
        }
        if result.is_err() && first_new != 0 {
            if link_from != 0 {
                let _ = self.set_fat_entry(link_from, FAT_EOC);
            }
            if let Ok(freed) = self.free_chain(first_new) {
                delta += i64::from(freed);
            }
        }
        let _ = self.adjust_fsinfo(delta);
        result
    }

    /// Delete a regular file: frees its chain and marks the
    /// directory slot deleted (0xE5).
    pub fn delete_file(&mut self, path: &str) -> Result<(), StorageError> {
        let (dir_cluster, name11) = self.resolve_parent(path)?;
        let slot = self
            .find_slot(dir_cluster, &name11)?
            .ok_or(StorageError::NotFound)?;
        if slot.attr & FAT_ATTR_DIRECTORY != 0 {
            return Err(StorageError::IsDirectory);
        }
        let freed = self.free_chain(slot.first)?;
        self.mark_deleted(slot.lba, slot.off)?;
        self.adjust_fsinfo(i64::from(freed))?;
        Ok(())
    }
}

impl<D: BlockDevice + BlockDeviceWrite> VfsMount<D> {
    /// Create or overwrite a file on the mounted ESP (M20).
    pub fn write_file_create(&mut self, path: &str, data: &[u8]) -> Result<(), StorageError> {
        self.volume.write_file_create(path, data)
    }

    /// Append to a file on the mounted ESP (M45).
    pub fn append_file(&mut self, path: &str, data: &[u8]) -> Result<(), StorageError> {
        self.volume.append_file(path, data)
    }

    /// Delete a regular file from the mounted ESP (M20).
    pub fn delete_file(&mut self, path: &str) -> Result<(), StorageError> {
        self.volume.delete_file(path)
    }
}

impl Desktop {
    /// Button rectangle of the Install app window (single
    /// source for both rendering and hit-testing).
    pub fn install_button_rect(win: &Rect) -> Rect {
        Rect::new(win.x + 20, win.y + TITLE_BAR_H + 64, 220, 36)
    }

    /// Swatch rectangle for accent `index` in a Settings
    /// window (single source for rendering and hit-testing).
    pub fn settings_swatch_rect(win: &Rect, index: usize) -> Rect {
        Rect::new(
            win.x + 20 + index as i32 * 40,
            win.y + TITLE_BAR_H + 56,
            32,
            32,
        )
    }

    /// Record the outcome of an installer run launched from
    /// the Install app.
    pub fn set_install_status(&mut self, ok: bool) {
        self.install_status = if ok {
            InstallStatus::Done
        } else {
            InstallStatus::Failed
        };
    }

    /// Current Install-app outcome.
    pub fn install_status(&self) -> InstallStatus {
        self.install_status
    }

    /// Bytes of the pending `note` request text (valid after a
    /// `NoteRequest` action until the next `note` command).
    pub fn pending_note(&self) -> &[u8] {
        &self.pending_note[..self.pending_note_len]
    }

    /// First pending path (mkdir/rmdir target, mv source; M23).
    pub fn pending_path(&self) -> &[u8] {
        &self.pending_path[..self.pending_path_len]
    }

    /// Second pending path (mv destination; M23).
    pub fn pending_path2(&self) -> &[u8] {
        &self.pending_path2[..self.pending_path2_len]
    }

    /// Set the configured user name shown by About (M20).
    pub fn set_user_name(&mut self, user: &[u8]) {
        self.sys.set_user(user);
    }

    /// Accent palette index currently applied by the shell (M24).
    pub fn accent(&self) -> u32 {
        self.accent
    }

    /// Set the accent palette index (boot config / Settings).
    pub fn set_accent(&mut self, accent: u32) {
        self.accent = accent;
        self.config_save = ConfigSaveStatus::Idle;
    }

    /// Effective shell theme (M24): the boot theme with the
    /// focused title bar tinted by the current accent.
    pub fn theme(&self) -> Theme {
        DEFAULT_THEME.with_accent(self.accent)
    }

    /// Config snapshot (user + accent) for /SUPEROS.CFG
    /// write-back (M24).
    /// Seed the shell's user profiles from the boot config
    /// (M25) so switch write-backs preserve the `users=` list.
    pub fn set_user_profiles(&mut self, cfg: &SuperOsConfig) {
        self.profiles = cfg.users;
        self.profile_count = cfg.user_count.min(cfg.users.len());
    }

    pub fn superos_config(&self) -> SuperOsConfig {
        SuperOsConfig {
            user: self.sys.user,
            user_len: self.sys.user_len as usize,
            users: self.profiles,
            user_count: self.profile_count,
            accent: self.accent,
        }
    }

    /// Record the outcome of a /SUPEROS.CFG write-back (M24).
    pub fn set_config_save_status(&mut self, ok: bool) {
        self.config_save = if ok {
            ConfigSaveStatus::Saved
        } else {
            ConfigSaveStatus::Failed
        };
    }

    /// Outcome of the most recent /SUPEROS.CFG write-back.
    pub fn config_save_status(&self) -> ConfigSaveStatus {
        self.config_save
    }

    fn draw_install(&self, fb: &mut Framebuffer, win: &Window, font: &BitmapFont, clip: Rect) {
        let body = AppKind::Install.body_color();
        let text_x = win.rect.x + 10;
        let mut y = win.rect.y + TITLE_BAR_H + 10;
        fb.draw_text_clipped(
            text_x,
            y,
            "Install SuperOS onto a target disk.",
            font,
            body,
            clip,
        );
        y += CONTENT_PITCH;
        fb.draw_text_clipped(
            text_x,
            y,
            "Needs a second disk on the primary slave channel.",
            font,
            body,
            clip,
        );
        let btn = Self::install_button_rect(&win.rect);
        fb.fill_rect(btn.x, btn.y, btn.w, btn.h, rgb(14, 116, 144));
        fb.draw_rect(btn.x, btn.y, btn.w, btn.h, rgb(240, 244, 248));
        fb.draw_text_clipped(
            btn.x + 18,
            btn.y + 12,
            "Install SuperOS",
            font,
            rgb(240, 244, 248),
            clip,
        );
        let status = match self.install_status {
            InstallStatus::NotRun => "Not installed yet.",
            InstallStatus::Done => "Installed (see serial log).",
            InstallStatus::Failed => "Install failed (see serial log).",
        };
        fb.draw_text_clipped(text_x, btn.y + btn.h + 14, status, font, body, clip);
    }

    fn draw_settings(&self, fb: &mut Framebuffer, win: &Window, font: &BitmapFont, clip: Rect) {
        let body = AppKind::Settings.body_color();
        let text_x = win.rect.x + 10;
        let y0 = win.rect.y + TITLE_BAR_H + 10;
        fb.draw_text_clipped(text_x, y0, "User:", font, body, clip);
        fb.draw_text_clipped(
            text_x + 6 * font.width as i32,
            y0,
            self.sys.user_str(),
            font,
            body,
            clip,
        );
        fb.draw_text_clipped(
            text_x,
            y0 + CONTENT_PITCH,
            "Accent color:",
            font,
            body,
            clip,
        );
        for (i, &color) in ACCENT_COLORS.iter().enumerate() {
            let r = Self::settings_swatch_rect(&win.rect, i);
            if self.accent as usize == i {
                fb.fill_rect(r.x - 3, r.y - 3, r.w + 6, r.h + 6, rgb(240, 244, 248));
            }
            fb.fill_rect(r.x, r.y, r.w, r.h, color);
            fb.draw_rect(r.x, r.y, r.w, r.h, rgb(15, 23, 42));
        }
        let status = match self.config_save {
            ConfigSaveStatus::Idle => "Pick a color to save /SUPEROS.CFG.",
            ConfigSaveStatus::Saved => "Saved to /SUPEROS.CFG.",
            ConfigSaveStatus::Failed => "Save failed (see serial log).",
        };
        let sy = Self::settings_swatch_rect(&win.rect, 0).y + 32 + 12;
        fb.draw_text_clipped(text_x, sy, status, font, body, clip);
    }
}

// ---------------------------------------------------------------------
// Directory operations on the mounted ESP (M23): in-place
// mkdir / rename / rmdir building on the M20 write layer.
// ---------------------------------------------------------------------

impl<D: BlockDevice + BlockDeviceWrite> Fat32Volume<D> {
    /// Write one raw 32-byte directory entry into a zeroed
    /// sector buffer at `off` (used for "." / ".." entries).
    fn raw_entry(sec: &mut [u8; SECTOR_SIZE], off: usize, name11: &[u8; 11], first: u32) {
        let entry = &mut sec[off..off + DIR_ENTRY_SIZE];
        entry.fill(0);
        entry[0..11].copy_from_slice(name11);
        entry[11] = FAT_ATTR_DIRECTORY;
        entry[20..22].copy_from_slice(&((first >> 16) as u16).to_le_bytes());
        entry[26..28].copy_from_slice(&(first as u16).to_le_bytes());
    }

    /// Create a subdirectory: allocates a cluster holding
    /// "." and "..", then publishes the parent slot.
    /// `AlreadyExists` when the name is taken.
    pub fn mkdir(&mut self, path: &str) -> Result<(), StorageError> {
        let (dir_cluster, name11) = self.resolve_parent(path)?;
        if self.find_slot(dir_cluster, &name11)?.is_some() {
            return Err(StorageError::AlreadyExists);
        }
        let cluster = self.alloc_cluster()?;
        let result = self.mkdir_publish(dir_cluster, &name11, cluster);
        match result {
            Ok(()) => {
                let _ = self.adjust_fsinfo(-1);
                Ok(())
            }
            Err(e) => {
                let _ = self.free_chain(cluster);
                let _ = self.adjust_fsinfo(0);
                Err(e)
            }
        }
    }

    fn mkdir_publish(
        &mut self,
        dir_cluster: u32,
        name11: &[u8; 11],
        cluster: u32,
    ) -> Result<(), StorageError> {
        // Zero the whole cluster so stale sectors cannot be
        // mistaken for live entries.
        let zero = [0u8; SECTOR_SIZE];
        for s in 0..u32::from(self.sectors_per_cluster) {
            self.dev
                .write_sectors(self.cluster_lba(cluster)? + u64::from(s), &zero)?;
        }
        // "." -> self, ".." -> parent (0 when parent is root,
        // matching the image builder's convention).
        let dotdot = if dir_cluster == self.root_cluster {
            0
        } else {
            dir_cluster
        };
        let mut sec = [0u8; SECTOR_SIZE];
        Self::raw_entry(&mut sec, 0, b".          ", cluster);
        Self::raw_entry(&mut sec, DIR_ENTRY_SIZE, b"..         ", dotdot);
        self.dev.write_sectors(self.cluster_lba(cluster)?, &sec)?;
        let (lba, off) = self.alloc_slot(dir_cluster)?;
        self.write_entry(lba, off, name11, cluster, 0, FAT_ATTR_DIRECTORY)
    }

    /// Rename/move a file or directory. An existing destination
    /// file is replaced (its chain freed); an existing
    /// destination directory is an error.
    pub fn rename(&mut self, src: &str, dst: &str) -> Result<(), StorageError> {
        let (src_dir, src_name) = self.resolve_parent(src)?;
        let (dst_dir, dst_name) = self.resolve_parent(dst)?;
        let src_slot = self
            .find_slot(src_dir, &src_name)?
            .ok_or(StorageError::NotFound)?;
        if src_dir == dst_dir {
            if src_name == dst_name {
                return Ok(());
            }
        } else if src_slot.attr & FAT_ATTR_DIRECTORY != 0 && dst_dir == src_slot.first {
            // Moving a directory into itself would cycle.
            return Err(StorageError::InvalidArgument);
        }
        let mut delta: i64 = 0;
        let (dst_lba, dst_off) = match self.find_slot(dst_dir, &dst_name)? {
            Some(existing) => {
                if existing.attr & FAT_ATTR_DIRECTORY != 0 {
                    return Err(StorageError::IsDirectory);
                }
                delta += i64::from(self.free_chain(existing.first)?);
                (existing.lba, existing.off)
            }
            None => self.alloc_slot(dst_dir)?,
        };
        self.write_entry(
            dst_lba,
            dst_off,
            &dst_name,
            src_slot.first,
            src_slot.size,
            src_slot.attr,
        )?;
        if dst_lba != src_slot.lba || dst_off != src_slot.off {
            self.mark_deleted(src_slot.lba, src_slot.off)?;
        }
        let _ = self.adjust_fsinfo(delta);
        Ok(())
    }

    /// Remove an empty directory (only "." / ".." inside).
    pub fn remove_dir(&mut self, path: &str) -> Result<(), StorageError> {
        if path.trim_matches('/').is_empty() {
            return Err(StorageError::InvalidArgument);
        }
        let (dir_cluster, name11) = self.resolve_parent(path)?;
        let slot = self
            .find_slot(dir_cluster, &name11)?
            .ok_or(StorageError::NotFound)?;
        if slot.attr & FAT_ATTR_DIRECTORY == 0 {
            return Err(StorageError::NotDirectory);
        }
        let mut cluster = slot.first;
        let mut guard = 0u32;
        loop {
            if !(2..FAT32_EOC_MIN).contains(&cluster) || guard > self.cluster_count {
                return Err(StorageError::BadClusterChain);
            }
            guard += 1;
            for s in 0..u32::from(self.sectors_per_cluster) {
                let lba = self.cluster_lba(cluster)? + u64::from(s);
                let mut sec = [0u8; SECTOR_SIZE];
                self.dev.read_sector(lba, &mut sec)?;
                for off in (0..SECTOR_SIZE).step_by(DIR_ENTRY_SIZE) {
                    match sec[off] {
                        0x00 | 0xE5 => {}
                        _ => {
                            let name = &sec[off..off + 11];
                            if name != b".          " && name != b"..         " {
                                return Err(StorageError::NotEmpty);
                            }
                        }
                    }
                }
            }
            match self.next_cluster(cluster)? {
                Some(next) => cluster = next,
                None => break,
            }
        }
        let freed = self.free_chain(slot.first)?;
        self.mark_deleted(slot.lba, slot.off)?;
        let _ = self.adjust_fsinfo(i64::from(freed));
        Ok(())
    }
}

impl<D: BlockDevice + BlockDeviceWrite> VfsMount<D> {
    /// Create a directory on the mounted ESP (M23).
    pub fn mkdir(&mut self, path: &str) -> Result<(), StorageError> {
        self.volume.mkdir(path)
    }

    /// Rename/move a file or directory on the ESP (M23).
    pub fn rename(&mut self, src: &str, dst: &str) -> Result<(), StorageError> {
        self.volume.rename(src, dst)
    }

    /// Remove an empty directory from the ESP (M23).
    pub fn remove_dir(&mut self, path: &str) -> Result<(), StorageError> {
        self.volume.remove_dir(path)
    }
}

// ---------------------------------------------------------------------
// Process isolation primitives (M09) — per-task page-table entry
// encoders, the ring-3 address window, syscall user-range
// validation, and page-fault classification. The kernel builds
// per-user-task address spaces (private PDPT/PD/PT under a cloned
// kernel PML4) from these encoders; everything dereferenced on
// behalf of ring 3 is range-checked here first.
// ---------------------------------------------------------------------

/// NX bit: set on data/stack leaves (W^X with the code leaf).
pub const PAGE_NX: u64 = 1 << 63;

/// Encode a 4 KiB leaf entry, or `None` if `phys` is not
/// page-aligned (a misaligned base would silently alias).
pub fn page_entry(phys: u64, user: bool, writable: bool, executable: bool) -> Option<u64> {
    if phys & 0xFFF != 0 {
        return None;
    }
    let mut entry = phys | PAGE_PRESENT;
    if writable {
        entry |= PAGE_WRITABLE;
    }
    if user {
        entry |= PAGE_USER;
    }
    if !executable {
        entry |= PAGE_NX;
    }
    Some(entry)
}

/// Encode a pointer to a subordinate table in a user subtree:
/// present + writable + user at every level, so ring 3 can
/// traverse to its leaves while supervisor leaves under the
/// same tables still refuse ring-3 access.
pub fn page_table_pointer(phys: u64) -> Option<u64> {
    if phys & 0xFFF != 0 {
        return None;
    }
    Some(phys | PAGE_PRESENT | PAGE_WRITABLE | PAGE_USER)
}

/// PD entry mapping the 2 MiB page at `phys_base` (must be
/// 2 MiB-aligned), present and writable, supervisor ring 0.
/// Used to replicate the first GiB of identity mapping inside
/// each per-task PD at 2 MiB granularity.
pub fn huge_2mib_entry(phys_base: u64) -> u64 {
    phys_base | PAGE_PRESENT | PAGE_WRITABLE | PAGE_HUGE_1G
}

/// First ring-3 virtual address: the user code page.
pub const USER_CODE_VADDR: u64 = 0x40_0000;
/// Ring-3 stack page (grows down from its top).
pub const USER_STACK_VADDR: u64 = 0x40_1000;
/// Ring-3 data page (per-task scratch / IPC buffers).
pub const USER_DATA_VADDR: u64 = 0x40_2000;
/// Exclusive end of the ring-3 window (one past the data page).
pub const USER_VADDR_LIMIT: u64 = 0x40_3000;
/// Base of the ring-3 window (== the code page).
pub const USER_VADDR_BASE: u64 = USER_CODE_VADDR;

/// CPUID leaf 7 subleaf-0 EBX feature bits relevant to ring
/// transitions. SMEP/SMAP must only be programmed into CR4
/// when the CPU reports them — setting an unsupported CR4
/// feature bit raises #GP (observed on the QEMU 2.5 CPU model
/// in CI run 52713174772, which triple-faulted at the SMEP
/// write despite paging being live).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Leaf7Features {
    /// EBX bit 7: supervisor-mode execution prevention.
    pub smep: bool,
    /// EBX bit 21: supervisor-mode access prevention.
    pub smap: bool,
}

/// Decode CPUID.(EAX=7,ECX=0):EBX SMEP/SMAP bits.
pub fn parse_leaf7_ebx(ebx: u32) -> Leaf7Features {
    Leaf7Features {
        smep: ebx & (1 << 7) != 0,
        smap: ebx & (1 << 21) != 0,
    }
}

/// Syscall boundary check: `[ptr, ptr+len)` must lie wholly
/// inside the caller's ring-3 window. Overflow-safe; a
/// zero-length range at the window end is accepted (it
/// dereferences nothing), anything touching supervisor
/// addresses below or above the window is rejected before
/// the kernel dereferences a user pointer on its behalf.
pub fn user_range_ok(ptr: u64, len: u64) -> bool {
    let Some(end) = ptr.checked_add(len) else {
        return false;
    };
    ptr >= USER_VADDR_BASE && end <= USER_VADDR_LIMIT
}

/// Index of the page containing `va` inside the task's user
/// page table (`None` outside the ring-3 window).
pub fn user_pt_index(va: u64) -> Option<usize> {
    if !(USER_VADDR_BASE..USER_VADDR_LIMIT).contains(&va) {
        return None;
    }
    Some(((va - USER_VADDR_BASE) / 4096) as usize)
}

/// What the panic/fault path should do with a #PF.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultAction {
    /// The fault came from a ring-3 task: record it against
    /// that task, terminate it, and schedule someone else.
    /// The faulting instruction stream is never resumed.
    KillUserTask,
    /// The fault came from ring 0: fail-stop, as before M09.
    Fatal,
}

/// Classify a page fault. Any #PF attributed to a user task
/// kills that task (whether the bad access was a wild user
/// pointer or a kernel copy on its behalf); ring-0 faults
/// remain fatal.
pub fn page_fault_action(_error_code: u64, from_user_task: bool) -> FaultAction {
    if from_user_task {
        FaultAction::KillUserTask
    } else {
        FaultAction::Fatal
    }
}

/// Error-code bit 2 (U/S): the access came from ring 3.
pub fn fault_was_user_access(error_code: u64) -> bool {
    error_code & (1 << 2) != 0
}

/// Error-code bit 1 (W/R): the access was a write.
pub fn fault_was_write(error_code: u64) -> bool {
    error_code & (1 << 1) != 0
}

// ---------------------------------------------------------------------
// Networking stack (M10) — Ethernet / ARP / IPv4 / ICMP / UDP /
// DHCP packet formats, the IPv4 checksum, a minimal TCP client
// state machine, and pure PCI enumeration helpers. All of it is
// host-testable against crafted frames; kernel/src/main.rs owns
// the e1000 NIC driver and the boot-time wire exchanges.
// ---------------------------------------------------------------------

/// 48-bit Ethernet address.
pub type MacAddr = [u8; 6];
/// IPv4 address in network order.
pub type Ipv4Addr = [u8; 4];

/// EtherType: IPv4.
pub const ETHERTYPE_IPV4: u16 = 0x0800;
/// EtherType: ARP.
pub const ETHERTYPE_ARP: u16 = 0x0806;

/// IP protocol numbers used by the stack.
pub const IP_PROTO_ICMP: u8 = 1;
pub const IP_PROTO_TCP: u8 = 6;
pub const IP_PROTO_UDP: u8 = 17;

/// Failure modes for packet builders/parsers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetError {
    /// Buffer too short for the structure being decoded.
    Truncated,
    /// Version/type fields do not match the expected protocol.
    BadVersion,
    /// Header or payload checksum mismatch.
    BadChecksum,
    /// A length field disagrees with the buffer/caller limits.
    BadLength,
    /// Well-formed but unsupported here (e.g. fragmentation).
    Unsupported,
    /// Caller supplied an impossible argument (oversize output).
    InvalidArgument,
}

impl NetError {
    /// Stable lowercase name for boot logs.
    pub fn as_str(self) -> &'static str {
        match self {
            NetError::Truncated => "truncated",
            NetError::BadChecksum => "bad-checksum",
            NetError::BadLength => "bad-length",
            NetError::BadVersion => "bad-version",
            NetError::Unsupported => "unsupported",
            NetError::InvalidArgument => "invalid-argument",
        }
    }
}

fn get_u16be(buf: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([buf[off], buf[off + 1]])
}

fn get_u32be(buf: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn put_u16be(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_be_bytes());
}

fn put_u32be(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_be_bytes());
}

/// accumulate a one's-complement sum over 16-bit big-endian words.
fn checksum_sum(mut sum: u32, data: &[u8]) -> u32 {
    let mut chunks = data.chunks_exact(2);
    for pair in &mut chunks {
        sum += u32::from(u16::from_be_bytes([pair[0], pair[1]]));
    }
    if let [last] = chunks.remainder() {
        sum += u32::from(*last) << 8;
    }
    sum
}

fn checksum_finish(mut sum: u32) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// RFC 1071 internet checksum of `data` (odd tail byte padded).
pub fn internet_checksum(data: &[u8]) -> u16 {
    checksum_finish(checksum_sum(0, data))
}

/// Checksum including a pseudo-header prefix (UDP/TCP): the
/// `pseudo` bytes are conceptually prepended without copying.
fn transport_checksum(pseudo: &[u8], data: &[u8]) -> u16 {
    checksum_finish(checksum_sum(checksum_sum(0, pseudo), data))
}

fn ip_pseudo_header(src: Ipv4Addr, dst: Ipv4Addr, protocol: u8, len: u16) -> [u8; 12] {
    let mut p = [0u8; 12];
    p[0..4].copy_from_slice(&src);
    p[4..8].copy_from_slice(&dst);
    p[8] = 0;
    p[9] = protocol;
    put_u16be(&mut p, 10, len);
    p
}

/// Parsed Ethernet header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EthernetHeader {
    pub dst: MacAddr,
    pub src: MacAddr,
    pub ethertype: u16,
}

/// Decode an Ethernet header; payload is everything after it
/// (wire padding included — upper layers use their own length
/// fields to trim).
pub fn parse_ethernet(frame: &[u8]) -> Result<(EthernetHeader, &[u8]), NetError> {
    if frame.len() < 14 {
        return Err(NetError::Truncated);
    }
    let mut dst = [0u8; 6];
    dst.copy_from_slice(&frame[0..6]);
    let mut src = [0u8; 6];
    src.copy_from_slice(&frame[6..12]);
    Ok((
        EthernetHeader {
            dst,
            src,
            ethertype: get_u16be(frame, 12),
        },
        &frame[14..],
    ))
}

/// Encode header + payload into `out`, zero-padding the payload
/// to the 46-byte Ethernet minimum. Returns the frame length
/// (without FCS — the NIC appends it).
pub fn encode_ethernet(
    dst: MacAddr,
    src: MacAddr,
    ethertype: u16,
    payload: &[u8],
    out: &mut [u8],
) -> Result<usize, NetError> {
    let wire_payload = core::cmp::max(payload.len(), 46);
    let total = 14 + wire_payload;
    if out.len() < total {
        return Err(NetError::InvalidArgument);
    }
    out[0..6].copy_from_slice(&dst);
    out[6..12].copy_from_slice(&src);
    put_u16be(out, 12, ethertype);
    out[14..14 + payload.len()].copy_from_slice(payload);
    for byte in &mut out[14 + payload.len()..total] {
        *byte = 0;
    }
    Ok(total)
}

/// Parsed ARP packet (Ethernet/IPv4 form only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArpPacket {
    pub is_reply: bool,
    pub sender_mac: MacAddr,
    pub sender_ip: Ipv4Addr,
    pub target_mac: MacAddr,
    pub target_ip: Ipv4Addr,
}

/// Encode a 28-byte ARP request/reply.
pub fn encode_arp(
    is_reply: bool,
    sender_mac: MacAddr,
    sender_ip: Ipv4Addr,
    target_mac: MacAddr,
    target_ip: Ipv4Addr,
    out: &mut [u8],
) -> Result<usize, NetError> {
    if out.len() < 28 {
        return Err(NetError::InvalidArgument);
    }
    put_u16be(out, 0, 1); // hardware type: Ethernet
    put_u16be(out, 2, ETHERTYPE_IPV4);
    out[4] = 6;
    out[5] = 4;
    put_u16be(out, 6, if is_reply { 2 } else { 1 });
    out[8..14].copy_from_slice(&sender_mac);
    out[14..18].copy_from_slice(&sender_ip);
    out[18..24].copy_from_slice(&target_mac);
    out[24..28].copy_from_slice(&target_ip);
    Ok(28)
}

/// Decode and validate an Ethernet/IPv4 ARP packet.
pub fn parse_arp(bytes: &[u8]) -> Result<ArpPacket, NetError> {
    if bytes.len() < 28 {
        return Err(NetError::Truncated);
    }
    if get_u16be(bytes, 0) != 1
        || get_u16be(bytes, 2) != ETHERTYPE_IPV4
        || bytes[4] != 6
        || bytes[5] != 4
    {
        return Err(NetError::BadVersion);
    }
    let oper = get_u16be(bytes, 6);
    if oper != 1 && oper != 2 {
        return Err(NetError::Unsupported);
    }
    let mut packet = ArpPacket {
        is_reply: oper == 2,
        sender_mac: [0; 6],
        sender_ip: [0; 4],
        target_mac: [0; 6],
        target_ip: [0; 4],
    };
    packet.sender_mac.copy_from_slice(&bytes[8..14]);
    packet.sender_ip.copy_from_slice(&bytes[14..18]);
    packet.target_mac.copy_from_slice(&bytes[18..24]);
    packet.target_ip.copy_from_slice(&bytes[24..28]);
    Ok(packet)
}

/// Parsed IPv4 header fields the stack acts on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Header {
    pub header_len: u16,
    pub total_len: u16,
    pub identification: u16,
    /// Flags + fragment offset (DF is bit 14, offset bits 0..13).
    pub flags_fragment: u16,
    pub ttl: u8,
    pub protocol: u8,
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
}

impl Ipv4Header {
    /// True when this is a fragment (MF set or nonzero offset).
    /// M10 drops fragments rather than reassembling them.
    pub fn is_fragment(&self) -> bool {
        self.flags_fragment & 0x2000 != 0 || self.flags_fragment & 0x1FFF != 0
    }
}

/// Encode a 20-byte-header IPv4 packet (DF set) around `payload`.
pub fn encode_ipv4(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    protocol: u8,
    identification: u16,
    ttl: u8,
    payload: &[u8],
    out: &mut [u8],
) -> Result<usize, NetError> {
    let total = 20 + payload.len();
    if total > u16::MAX as usize || out.len() < total {
        return Err(NetError::InvalidArgument);
    }
    out[0] = 0x45; // version 4, IHL 5
    out[1] = 0; // DSCP/ECN
    put_u16be(out, 2, total as u16);
    put_u16be(out, 4, identification);
    put_u16be(out, 6, 0x4000); // DF, no fragmentation intended
    out[8] = ttl;
    out[9] = protocol;
    out[10..12].copy_from_slice(&[0, 0]);
    out[12..16].copy_from_slice(&src);
    out[16..20].copy_from_slice(&dst);
    let checksum = internet_checksum(&out[0..20]);
    put_u16be(out, 10, checksum);
    out[20..total].copy_from_slice(payload);
    Ok(total)
}

/// Decode and checksum-validate an IPv4 packet, returning the
/// header and the payload trimmed to the total-length field.
pub fn parse_ipv4(bytes: &[u8]) -> Result<(Ipv4Header, &[u8]), NetError> {
    if bytes.len() < 20 {
        return Err(NetError::Truncated);
    }
    if bytes[0] >> 4 != 4 {
        return Err(NetError::BadVersion);
    }
    let ihl = u16::from(bytes[0] & 0x0F) * 4;
    if ihl < 20 || (ihl as usize) > bytes.len() {
        return Err(NetError::BadLength);
    }
    let total_len = get_u16be(bytes, 2);
    if (total_len as usize) < ihl as usize || (total_len as usize) > bytes.len() {
        return Err(NetError::BadLength);
    }
    if internet_checksum(&bytes[0..ihl as usize]) != 0 {
        return Err(NetError::BadChecksum);
    }
    let mut src = [0u8; 4];
    src.copy_from_slice(&bytes[12..16]);
    let mut dst = [0u8; 4];
    dst.copy_from_slice(&bytes[16..20]);
    Ok((
        Ipv4Header {
            header_len: ihl,
            total_len,
            identification: get_u16be(bytes, 4),
            flags_fragment: get_u16be(bytes, 6),
            ttl: bytes[8],
            protocol: bytes[9],
            src,
            dst,
        },
        &bytes[ihl as usize..total_len as usize],
    ))
}

/// Encode an ICMP echo request (type 8) or reply (type 0).
pub fn encode_icmp_echo(
    is_reply: bool,
    identifier: u16,
    sequence: u16,
    payload: &[u8],
    out: &mut [u8],
) -> Result<usize, NetError> {
    let total = 8 + payload.len();
    if out.len() < total {
        return Err(NetError::InvalidArgument);
    }
    out[0] = if is_reply { 0 } else { 8 };
    out[1] = 0;
    out[2..4].copy_from_slice(&[0, 0]);
    put_u16be(out, 4, identifier);
    put_u16be(out, 6, sequence);
    out[8..total].copy_from_slice(payload);
    let checksum = internet_checksum(&out[0..total]);
    put_u16be(out, 2, checksum);
    Ok(total)
}

/// Decode an ICMP echo message; checksum validated.
pub fn parse_icmp_echo(bytes: &[u8]) -> Result<(bool, u16, u16, &[u8]), NetError> {
    if bytes.len() < 8 {
        return Err(NetError::Truncated);
    }
    let is_reply = match bytes[0] {
        0 => true,
        8 => false,
        _ => return Err(NetError::Unsupported),
    };
    if bytes[1] != 0 || internet_checksum(bytes) != 0 {
        return Err(NetError::BadChecksum);
    }
    Ok((
        is_reply,
        get_u16be(bytes, 4),
        get_u16be(bytes, 6),
        &bytes[8..],
    ))
}

/// Encode a UDP datagram with checksum (zero computed maps to
/// 0xFFFF per RFC 768).
pub fn encode_udp(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
    out: &mut [u8],
) -> Result<usize, NetError> {
    let total = 8 + payload.len();
    if total > u16::MAX as usize || out.len() < total {
        return Err(NetError::InvalidArgument);
    }
    put_u16be(out, 0, src_port);
    put_u16be(out, 2, dst_port);
    put_u16be(out, 4, total as u16);
    out[6..8].copy_from_slice(&[0, 0]);
    out[8..total].copy_from_slice(payload);
    let pseudo = ip_pseudo_header(src_ip, dst_ip, IP_PROTO_UDP, total as u16);
    let mut checksum = transport_checksum(&pseudo, &out[0..total]);
    if checksum == 0 {
        checksum = 0xFFFF;
    }
    put_u16be(out, 6, checksum);
    Ok(total)
}

/// Decode a UDP datagram. A zero checksum field is accepted
/// (checksum optional in IPv4); a nonzero one must validate.
pub fn parse_udp(
    bytes: &[u8],
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
) -> Result<(u16, u16, &[u8]), NetError> {
    if bytes.len() < 8 {
        return Err(NetError::Truncated);
    }
    let len = get_u16be(bytes, 4) as usize;
    if len < 8 || len > bytes.len() {
        return Err(NetError::BadLength);
    }
    let datagram = &bytes[0..len];
    let wire_checksum = get_u16be(datagram, 6);
    if wire_checksum != 0 {
        let pseudo = ip_pseudo_header(src_ip, dst_ip, IP_PROTO_UDP, len as u16);
        if transport_checksum(&pseudo, datagram) != 0 {
            return Err(NetError::BadChecksum);
        }
    }
    Ok((
        get_u16be(datagram, 0),
        get_u16be(datagram, 2),
        &datagram[8..],
    ))
}

/// Parsed DHCP offer/ack essentials.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DhcpOffer {
    pub yiaddr: Ipv4Addr,
    pub server_ip: Ipv4Addr,
    pub subnet_mask: Ipv4Addr,
    pub router: Ipv4Addr,
    pub lease_secs: u32,
    /// DHCP message type: 2 = OFFER, 5 = ACK.
    pub message_type: u8,
}

const DHCP_MAGIC: [u8; 4] = [0x63, 0x82, 0x53, 0x63];

/// Encode a DHCP REQUEST (after an implicit DISCOVER exchange
/// the kernel merges: discover is this same builder shape with
/// message type 1 — see `encode_dhcp`).
pub fn encode_dhcp_request(out: &mut [u8], xid: u32, mac: MacAddr) -> Result<usize, NetError> {
    encode_dhcp(out, xid, mac, 3)
}

/// Encode a DHCP DISCOVER (message type 1) or REQUEST (3).
pub fn encode_dhcp(
    out: &mut [u8],
    xid: u32,
    mac: MacAddr,
    message_type: u8,
) -> Result<usize, NetError> {
    encode_dhcp_inner(out, xid, mac, message_type, None, None)
}

/// Encode a DHCP REQUEST naming the offered address (option
/// 50) and server (option 54), as polite clients do.
pub fn encode_dhcp_request_full(
    out: &mut [u8],
    xid: u32,
    mac: MacAddr,
    requested_ip: Ipv4Addr,
    server_ip: Ipv4Addr,
) -> Result<usize, NetError> {
    encode_dhcp_inner(out, xid, mac, 3, Some(requested_ip), Some(server_ip))
}

fn encode_dhcp_inner(
    out: &mut [u8],
    xid: u32,
    mac: MacAddr,
    message_type: u8,
    requested_ip: Option<Ipv4Addr>,
    server_ip: Option<Ipv4Addr>,
) -> Result<usize, NetError> {
    // BOOTP header (236) + magic cookie (4) + options.
    const OPTIONS: usize = 64;
    let total = 236 + 4 + OPTIONS;
    if out.len() < total {
        return Err(NetError::InvalidArgument);
    }
    for byte in &mut out[0..total] {
        *byte = 0;
    }
    out[0] = 1; // op: BOOTREQUEST
    out[1] = 1; // htype: Ethernet
    out[2] = 6; // hlen
    put_u32be(out, 4, xid);
    put_u16be(out, 10, 0x8000); // broadcast flag
    out[28..34].copy_from_slice(&mac);
    out[236..240].copy_from_slice(&DHCP_MAGIC);
    let mut o = 240;
    let mut opt = |code: u8, value: &[u8]| {
        out[o] = code;
        out[o + 1] = value.len() as u8;
        out[o + 2..o + 2 + value.len()].copy_from_slice(value);
        o += 2 + value.len();
    };
    opt(53, &[message_type]);
    if let Some(ip) = requested_ip {
        opt(50, &ip);
    }
    if let Some(server) = server_ip {
        opt(54, &server);
    }
    opt(55, &[1, 3, 6, 51]); // subnet, router, DNS, lease time
    opt(51, &3600u32.to_be_bytes());
    out[o] = 255; // end
    o += 1;
    Ok(o)
}

/// Decode a DHCP OFFER/ACK, harvesting yiaddr + key options.
pub fn parse_dhcp(bytes: &[u8]) -> Result<DhcpOffer, NetError> {
    if bytes.len() < 240 {
        return Err(NetError::Truncated);
    }
    if bytes[0] != 2 || bytes[236..240] != DHCP_MAGIC {
        return Err(NetError::BadVersion);
    }
    let mut offer = DhcpOffer {
        yiaddr: [0; 4],
        server_ip: [0; 4],
        subnet_mask: [255, 255, 255, 0],
        router: [0; 4],
        lease_secs: 0,
        message_type: 0,
    };
    offer.yiaddr.copy_from_slice(&bytes[16..20]);
    offer.server_ip.copy_from_slice(&bytes[20..24]);
    let mut o = 240usize;
    while o + 2 <= bytes.len() {
        let code = bytes[o];
        if code == 255 {
            break;
        }
        if code == 0 {
            o += 1;
            continue;
        }
        let len = bytes[o + 1] as usize;
        let Some(start) = o.checked_add(2) else {
            return Err(NetError::Truncated);
        };
        let Some(end) = start.checked_add(len) else {
            return Err(NetError::Truncated);
        };
        if end > bytes.len() {
            return Err(NetError::Truncated);
        }
        let value = &bytes[start..end];
        match code {
            53 if len == 1 => offer.message_type = value[0],
            54 if len == 4 => offer.server_ip.copy_from_slice(value),
            1 if len == 4 => offer.subnet_mask.copy_from_slice(value),
            3 if len == 4 => offer.router.copy_from_slice(value),
            51 if len == 4 => offer.lease_secs = get_u32be(value, 0),
            _ => {}
        }
        o = end;
    }
    if offer.message_type != 2 && offer.message_type != 5 {
        return Err(NetError::Unsupported);
    }
    Ok(offer)
}

/// PCI configuration-space access abstracted for enumeration
/// (implemented with CF8/CFC port I/O in the kernel).
pub trait PciConfigSpace {
    fn config_read_u32(&self, loc: PciLoc, offset: u8) -> u32;
    fn config_write_u32(&self, loc: PciLoc, offset: u8, value: u32);
}

/// A PCI device location (bus/device/function).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PciLoc {
    pub bus: u8,
    pub device: u8,
    pub function: u8,
}

/// Decoded header fields enumeration needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PciDeviceInfo {
    pub loc: PciLoc,
    pub vendor_id: u16,
    pub device_id: u16,
    pub command: u16,
    pub class_code: u8,
    pub subclass: u8,
    pub header_type: u8,
    pub bar0: u32,
    pub bar1: u32,
}

/// Read the identity/BAR0/BAR1 fields of one function.
pub fn read_pci_device<C: PciConfigSpace>(cfg: &C, loc: PciLoc) -> PciDeviceInfo {
    let id = cfg.config_read_u32(loc, 0x00);
    let cmd_status = cfg.config_read_u32(loc, 0x04);
    let class_rev = cfg.config_read_u32(loc, 0x08);
    let header = cfg.config_read_u32(loc, 0x0C);
    PciDeviceInfo {
        loc,
        vendor_id: id as u16,
        device_id: (id >> 16) as u16,
        command: cmd_status as u16,
        class_code: (class_rev >> 24) as u8,
        subclass: (class_rev >> 16) as u8,
        header_type: (header >> 16) as u8,
        bar0: cfg.config_read_u32(loc, 0x10),
        bar1: cfg.config_read_u32(loc, 0x14),
    }
}

/// Scan buses/devices (function 0 first, then the rest of a
/// multi-function device) for a vendor/device pair.
pub fn find_pci_device<C: PciConfigSpace>(
    cfg: &C,
    vendor_id: u16,
    device_id: u16,
) -> Option<PciDeviceInfo> {
    for bus in 0..=255u8 {
        for device in 0..32u8 {
            let loc0 = PciLoc {
                bus,
                device,
                function: 0,
            };
            let info0 = read_pci_device(cfg, loc0);
            if info0.vendor_id == 0xFFFF {
                continue;
            }
            if info0.vendor_id == vendor_id && info0.device_id == device_id {
                return Some(info0);
            }
            if info0.header_type & 0x80 != 0 {
                for function in 1..8u8 {
                    let loc = PciLoc {
                        bus,
                        device,
                        function,
                    };
                    let info = read_pci_device(cfg, loc);
                    if info.vendor_id == vendor_id && info.device_id == device_id {
                        return Some(info);
                    }
                }
            }
        }
    }
    None
}

/// Decode BAR0/BAR1 into a 64-bit MMIO base, or `None` for an
/// I/O BAR (bit 0 set) — the e1000's BAR0 is MMIO.
pub fn pci_bar_mmio_base(bar0: u32, bar1: u32) -> Option<u64> {
    if bar0 & 1 != 0 {
        return None;
    }
    let kind = (bar0 >> 1) & 0x3;
    let base = u64::from(bar0 & 0xFFFF_FFF0);
    if kind == 0x2 {
        // 64-bit BAR: BAR1 holds the high dword.
        Some(base | (u64::from(bar1) << 32))
    } else {
        Some(base)
    }
}

/// Command register with memory-space and bus-mastering
/// enables set (what a DMA-capable NIC needs).
pub fn pci_enable_mmio_busmaster(command: u16) -> u16 {
    command | (1 << 1) | (1 << 2)
}

// TCP flags (byte 13 of the header).
pub const TCP_FIN: u8 = 0x01;
pub const TCP_SYN: u8 = 0x02;
pub const TCP_RST: u8 = 0x04;
pub const TCP_PSH: u8 = 0x08;
pub const TCP_ACK: u8 = 0x10;

/// Parsed TCP segment header (options, if any, are skipped —
/// data offset locates the payload).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpInfo {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub window: u16,
}

/// Decode a TCP segment and verify its checksum against the
/// pseudo-header for `src_ip`/`dst_ip`.
pub fn parse_tcp(
    bytes: &[u8],
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
) -> Result<(TcpInfo, &[u8]), NetError> {
    if bytes.len() < 20 {
        return Err(NetError::Truncated);
    }
    let offset = (bytes[12] as usize >> 4) * 4;
    if offset < 20 || offset > bytes.len() {
        return Err(NetError::BadLength);
    }
    let pseudo = ip_pseudo_header(src_ip, dst_ip, IP_PROTO_TCP, bytes.len() as u16);
    if transport_checksum(&pseudo, bytes) != 0 {
        return Err(NetError::BadChecksum);
    }
    Ok((
        TcpInfo {
            src_port: get_u16be(bytes, 0),
            dst_port: get_u16be(bytes, 2),
            seq: get_u32be(bytes, 4),
            ack: get_u32be(bytes, 8),
            flags: bytes[13],
            window: get_u16be(bytes, 14),
        },
        &bytes[offset..],
    ))
}

/// Encode a DNS A-record query (RD set, one question).
/// `name` is dotted ASCII ("example.com"); labels are
/// length-prefixed on the wire. Rejects empty labels,
/// over-long names/labels, and bad characters.
pub fn encode_dns_query(out: &mut [u8], id: u16, name: &[u8]) -> Result<usize, NetError> {
    if name.is_empty() || name.len() > 253 {
        return Err(NetError::InvalidArgument);
    }
    if out.len() < 12 + name.len() + 8 {
        return Err(NetError::InvalidArgument);
    }
    put_u16be(out, 0, id);
    put_u16be(out, 2, 0x0100); // RD
    put_u16be(out, 4, 1); // QDCOUNT
    put_u16be(out, 6, 0);
    put_u16be(out, 8, 0);
    put_u16be(out, 10, 0);
    let mut pos = 12;
    let mut label_start = 0usize;
    let mut i = 0usize;
    loop {
        if i == name.len() || name[i] == b'.' {
            let label = &name[label_start..i];
            if label.is_empty() || label.len() > 63 {
                return Err(NetError::InvalidArgument);
            }
            for &c in label {
                if !(c.is_ascii_alphanumeric() || c == b'-' || c == b'_') {
                    return Err(NetError::InvalidArgument);
                }
            }
            out[pos] = label.len() as u8;
            out[pos + 1..pos + 1 + label.len()].copy_from_slice(label);
            pos += 1 + label.len();
            if i == name.len() {
                break;
            }
            label_start = i + 1;
        }
        i += 1;
    }
    out[pos] = 0;
    pos += 1;
    put_u16be(out, pos, 1); // QTYPE A
    put_u16be(out, pos + 2, 1); // QCLASS IN
    Ok(pos + 4)
}

/// Skip a possibly-compressed DNS name at `pos`; returns
/// the offset just past it (past the 2-byte pointer when
/// compressed). Bounds-checked throughout.
fn dns_skip_name(bytes: &[u8], mut pos: usize) -> Result<usize, NetError> {
    loop {
        if pos >= bytes.len() {
            return Err(NetError::InvalidArgument);
        }
        let len = bytes[pos];
        if len == 0 {
            return Ok(pos + 1);
        }
        if len & 0xC0 == 0xC0 {
            if pos + 2 > bytes.len() {
                return Err(NetError::InvalidArgument);
            }
            return Ok(pos + 2);
        }
        if len & 0xC0 != 0 {
            return Err(NetError::Unsupported);
        }
        pos += 1 + len as usize;
    }
}

/// Parse a DNS response for query `id`; returns the first
/// A-record address. Rejects truncated packets, wrong ids,
/// non-responses, and nonzero RCODEs.
pub fn parse_dns_response(bytes: &[u8], id: u16) -> Result<Ipv4Addr, NetError> {
    if bytes.len() < 12 {
        return Err(NetError::InvalidArgument);
    }
    if get_u16be(bytes, 0) != id {
        return Err(NetError::Unsupported);
    }
    let flags = get_u16be(bytes, 2);
    if flags & 0x8000 == 0 || flags & 0x000F != 0 {
        return Err(NetError::Unsupported);
    }
    let qd = get_u16be(bytes, 4) as usize;
    let an = get_u16be(bytes, 6) as usize;
    let mut pos = 12;
    for _ in 0..qd {
        pos = dns_skip_name(bytes, pos)?;
        pos = pos.checked_add(4).ok_or(NetError::InvalidArgument)?;
        if pos > bytes.len() {
            return Err(NetError::InvalidArgument);
        }
    }
    for _ in 0..an {
        pos = dns_skip_name(bytes, pos)?;
        if pos + 10 > bytes.len() {
            return Err(NetError::InvalidArgument);
        }
        let rtype = get_u16be(bytes, pos);
        let rdlen = get_u16be(bytes, pos + 8) as usize;
        pos += 10;
        if pos + rdlen > bytes.len() {
            return Err(NetError::InvalidArgument);
        }
        if rtype == 1 && rdlen == 4 {
            return Ok(bytes[pos..pos + 4].try_into().unwrap());
        }
        pos += rdlen;
    }
    Err(NetError::Unsupported)
}

/// Encode a TCP segment (20-byte header, no options).
#[allow(clippy::too_many_arguments)]
pub fn encode_tcp(
    out: &mut [u8],
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    payload: &[u8],
) -> Result<usize, NetError> {
    let total = 20 + payload.len();
    if out.len() < total {
        return Err(NetError::InvalidArgument);
    }
    put_u16be(out, 0, src_port);
    put_u16be(out, 2, dst_port);
    put_u32be(out, 4, seq);
    put_u32be(out, 8, ack);
    out[12] = 5 << 4; // data offset 20 bytes, NS zero
    out[13] = flags;
    put_u16be(out, 14, window);
    out[16..18].copy_from_slice(&[0, 0]);
    out[18..20].copy_from_slice(&[0, 0]);
    out[20..total].copy_from_slice(payload);
    let pseudo = ip_pseudo_header(src_ip, dst_ip, IP_PROTO_TCP, total as u16);
    let checksum = transport_checksum(&pseudo, &out[0..total]);
    put_u16be(out, 16, checksum);
    Ok(total)
}

/// TCP connection states for the boot-time client and the
/// M34 passive-open listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpState {
    Closed,
    Listen,
    SynReceived,
    SynSent,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    LastAck,
    TimeWait,
}

/// Buffer capacities for the single-connection client (the
/// boot test moves one short greeting each way).
pub const TCP_TX_CAPACITY: usize = 1024;
pub const TCP_RX_CAPACITY: usize = 1024;

/// Minimal TCP endpoint: active-open client plus a
/// passive-open listener (`TcpClient::listen`, M34). SYN
/// handshake, one data
/// flight with retransmission of the unacked range, in-order
/// payload acceptance with ACKs, and FIN close from either
/// side. No out-of-order reassembly, no options negotiation
/// — one connection at a time for short request/response
/// exchanges (M10 client, M34 server). Segments are emitted
/// through caller callbacks (fully encoded, checksum in);
/// the caller owns timing/retransmit pacing.
pub struct TcpClient {
    local_ip: Ipv4Addr,
    local_port: u16,
    remote_ip: Ipv4Addr,
    remote_port: u16,
    state: TcpState,
    iss: u32,
    snd_una: u32,
    snd_nxt: u32,
    rcv_nxt: u32,
    tx_data: [u8; TCP_TX_CAPACITY],
    tx_len: usize,
    rx_data: [u8; TCP_RX_CAPACITY],
    rx_len: usize,
    reset_seen: bool,
    scratch: [u8; 20 + TCP_TX_CAPACITY],
}

impl TcpClient {
    /// Advertised receive window.
    pub const WINDOW: u16 = TCP_RX_CAPACITY as u16;

    /// A fresh client; `iss` is our initial send sequence.
    pub fn new(
        local_ip: Ipv4Addr,
        local_port: u16,
        remote_ip: Ipv4Addr,
        remote_port: u16,
        iss: u32,
    ) -> Self {
        Self {
            local_ip,
            local_port,
            remote_ip,
            remote_port,
            state: TcpState::Closed,
            iss,
            snd_una: iss,
            snd_nxt: iss,
            rcv_nxt: 0,
            tx_data: [0; TCP_TX_CAPACITY],
            tx_len: 0,
            rx_data: [0; TCP_RX_CAPACITY],
            rx_len: 0,
            reset_seen: false,
            scratch: [0; 20 + TCP_TX_CAPACITY],
        }
    }

    /// A fresh passive listener (M34): no peer yet, waits in
    /// `TcpState::Listen` for a SYN addressed to `local_port`.
    /// `iss` is our initial send sequence once a peer binds.
    pub fn listen(local_ip: Ipv4Addr, local_port: u16, iss: u32) -> Self {
        let mut client = Self::new(local_ip, local_port, [0, 0, 0, 0], 0, iss);
        client.state = TcpState::Listen;
        client
    }

    /// Peer IPv4 (0.0.0.0 while still listening).
    pub fn remote_ip(&self) -> Ipv4Addr {
        self.remote_ip
    }

    /// Peer port (0 while still listening).
    pub fn remote_port(&self) -> u16 {
        self.remote_port
    }

    /// Current connection state.
    pub fn state(&self) -> TcpState {
        self.state
    }

    /// True if a RST killed the connection.
    pub fn reset_seen(&self) -> bool {
        self.reset_seen
    }

    /// Application bytes received so far (in-order, capped).
    pub fn received(&self) -> &[u8] {
        &self.rx_data[..self.rx_len]
    }

    /// Sequence space sent but not yet ACKed (data + FIN).
    pub fn send_unacked(&self) -> u32 {
        self.snd_nxt.wrapping_sub(self.snd_una)
    }

    /// Queue application data for transmission (before or after
    /// connect; flushed on establishment / `send_pending`).
    pub fn queue_data(&mut self, data: &[u8]) -> Result<(), NetError> {
        if self.tx_len + data.len() > TCP_TX_CAPACITY {
            return Err(NetError::InvalidArgument);
        }
        self.tx_data[self.tx_len..self.tx_len + data.len()].copy_from_slice(data);
        self.tx_len += data.len();
        Ok(())
    }

    /// Emit one segment: header + `tx_data[start..end]`.
    fn emit(
        &mut self,
        out: &mut dyn FnMut(&[u8]),
        seq: u32,
        ack: u32,
        flags: u8,
        tx_start: usize,
        tx_end: usize,
    ) {
        let payload_len = tx_end - tx_start;
        let local_ip = self.local_ip;
        let remote_ip = self.remote_ip;
        let local_port = self.local_port;
        let remote_port = self.remote_port;
        // tx_data and scratch are disjoint fields, so the
        // payload slice can borrow one while the other is the
        // encode target.
        let encoded = encode_tcp(
            &mut self.scratch,
            local_ip,
            remote_ip,
            local_port,
            remote_port,
            seq,
            ack,
            flags,
            Self::WINDOW,
            &self.tx_data[tx_start..tx_end],
        );
        debug_assert!(encoded.is_ok());
        out(&self.scratch[0..20 + payload_len]);
    }

    /// Active open: emit SYN, move to SynSent.
    pub fn connect(&mut self, out: &mut dyn FnMut(&[u8])) {
        self.snd_una = self.iss;
        self.snd_nxt = self.iss.wrapping_add(1);
        self.rcv_nxt = 0;
        self.state = TcpState::SynSent;
        self.emit(out, self.iss, 0, TCP_SYN, 0, 0);
    }

    /// Send any queued-but-unsent application data (one segment;
    /// the boot flight is far below MTU).
    pub fn send_pending(&mut self, out: &mut dyn FnMut(&[u8])) {
        if !matches!(self.state, TcpState::Established | TcpState::CloseWait) {
            return;
        }
        let data_end_seq = self.iss.wrapping_add(1).wrapping_add(self.tx_len as u32);
        if self.snd_nxt.wrapping_sub(data_end_seq) != 0
            && data_end_seq.wrapping_sub(self.snd_nxt) < 0x8000_0000
        {
            let start = self.snd_nxt.wrapping_sub(self.iss.wrapping_add(1)) as usize;
            let seq = self.snd_nxt;
            let ack = self.rcv_nxt;
            self.snd_nxt = data_end_seq;
            self.emit(out, seq, ack, TCP_ACK | TCP_PSH, start, self.tx_len);
        }
    }

    /// Retransmit the oldest unacked flight (data, FIN, or SYN).
    pub fn retransmit(&mut self, out: &mut dyn FnMut(&[u8])) {
        match self.state {
            TcpState::SynSent => {
                let iss = self.iss;
                self.emit(out, iss, 0, TCP_SYN, 0, 0);
            }
            TcpState::SynReceived => {
                let iss = self.iss;
                let ack = self.rcv_nxt;
                self.emit(out, iss, ack, TCP_SYN | TCP_ACK, 0, 0);
            }
            TcpState::Listen | TcpState::Closed | TcpState::TimeWait => {}
            _ => {
                let data_end_seq = self.iss.wrapping_add(1).wrapping_add(self.tx_len as u32);
                let unacked_data = self.snd_una.wrapping_sub(data_end_seq) != 0
                    && data_end_seq.wrapping_sub(self.snd_una) < 0x8000_0000;
                if unacked_data {
                    let start = self.snd_una.wrapping_sub(self.iss.wrapping_add(1)) as usize;
                    let end_in_window =
                        core::cmp::min(self.tx_len, start.saturating_add(TCP_TX_CAPACITY));
                    let seq = self.snd_una;
                    let ack = self.rcv_nxt;
                    self.emit(out, seq, ack, TCP_ACK | TCP_PSH, start, end_in_window);
                } else if matches!(self.state, TcpState::FinWait1 | TcpState::LastAck) {
                    // Our FIN occupies snd_nxt-1; still unacked.
                    let fin_seq = self.snd_nxt.wrapping_sub(1);
                    if self.snd_una == fin_seq {
                        let ack = self.rcv_nxt;
                        self.emit(out, fin_seq, ack, TCP_FIN | TCP_ACK, 0, 0);
                    }
                }
            }
        }
    }

    /// Initiate close: emit FIN+ACK and move toward closed.
    pub fn close(&mut self, out: &mut dyn FnMut(&[u8])) {
        if matches!(self.state, TcpState::Established | TcpState::CloseWait) {
            let seq = self.snd_nxt;
            let ack = self.rcv_nxt;
            self.snd_nxt = self.snd_nxt.wrapping_add(1);
            self.state = if self.state == TcpState::CloseWait {
                TcpState::LastAck
            } else {
                TcpState::FinWait1
            };
            self.emit(out, seq, ack, TCP_FIN | TCP_ACK, 0, 0);
        }
    }

    /// Feed one received IP payload (TCP segment) into the
    /// state machine, emitting any response segments.
    pub fn on_segment(
        &mut self,
        bytes: &[u8],
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        out: &mut dyn FnMut(&[u8]),
    ) -> Result<(), NetError> {
        let (info, payload) = parse_tcp(bytes, src_ip, dst_ip)?;
        if self.state == TcpState::Listen {
            if info.dst_port != self.local_port {
                return Err(NetError::Unsupported);
            }
            if info.flags & TCP_SYN != 0 && info.flags & TCP_ACK == 0 {
                self.remote_ip = src_ip;
                self.remote_port = info.src_port;
                self.rcv_nxt = info.seq.wrapping_add(1);
                self.snd_una = self.iss;
                self.snd_nxt = self.iss.wrapping_add(1);
                self.state = TcpState::SynReceived;
                let iss = self.iss;
                let ack = self.rcv_nxt;
                self.emit(out, iss, ack, TCP_SYN | TCP_ACK, 0, 0);
            }
            return Ok(());
        }
        if info.src_port != self.remote_port
            || info.dst_port != self.local_port
            || src_ip != self.remote_ip
        {
            return Err(NetError::Unsupported);
        }
        if info.flags & TCP_RST != 0 {
            self.state = TcpState::Closed;
            self.reset_seen = true;
            return Ok(());
        }
        if self.state == TcpState::SynReceived {
            // Duplicate SYN: our SYN+ACK was lost; resend it.
            if info.flags & TCP_SYN != 0
                && info.flags & TCP_ACK == 0
                && info.seq == self.rcv_nxt.wrapping_sub(1)
            {
                let iss = self.iss;
                let ack = self.rcv_nxt;
                self.emit(out, iss, ack, TCP_SYN | TCP_ACK, 0, 0);
                return Ok(());
            }
            if info.flags & TCP_ACK == 0 || info.ack != self.iss.wrapping_add(1) {
                return Ok(());
            }
            self.snd_una = info.ack;
            self.state = TcpState::Established;
            let seq = self.snd_nxt;
            let ack = self.rcv_nxt;
            self.emit(out, seq, ack, TCP_ACK, 0, 0);
            self.send_pending(out);
            // Fall through: the segment may also carry data/FIN.
        }
        match self.state {
            TcpState::Closed => Ok(()),
            TcpState::SynSent => {
                if info.flags & (TCP_SYN | TCP_ACK) == (TCP_SYN | TCP_ACK)
                    && info.ack == self.iss.wrapping_add(1)
                {
                    self.rcv_nxt = info.seq.wrapping_add(1);
                    self.snd_una = info.ack;
                    self.state = TcpState::Established;
                    let seq = self.snd_nxt;
                    let ack = self.rcv_nxt;
                    self.emit(out, seq, ack, TCP_ACK, 0, 0);
                    self.send_pending(out);
                }
                Ok(())
            }
            _ => {
                let mut fin_acked = false;
                if info.flags & TCP_ACK != 0 {
                    // Accept only ACKs inside [snd_una, snd_nxt].
                    let in_window = info.ack.wrapping_sub(self.snd_una)
                        <= self.snd_nxt.wrapping_sub(self.snd_una);
                    if in_window {
                        self.snd_una = info.ack;
                        fin_acked = matches!(self.state, TcpState::FinWait1 | TcpState::LastAck)
                            && info.ack == self.snd_nxt;
                    }
                }
                let mut got_fin = false;
                if !payload.is_empty()
                    && self.state == TcpState::Established
                    && info.seq == self.rcv_nxt
                {
                    let take =
                        core::cmp::min(payload.len(), TCP_RX_CAPACITY.saturating_sub(self.rx_len));
                    self.rx_data[self.rx_len..self.rx_len + take].copy_from_slice(&payload[..take]);
                    self.rx_len += take;
                    self.rcv_nxt = self.rcv_nxt.wrapping_add(payload.len() as u32);
                    let seq = self.snd_nxt;
                    let ack = self.rcv_nxt;
                    self.emit(out, seq, ack, TCP_ACK, 0, 0);
                }
                if info.flags & TCP_FIN != 0
                    && info.seq.wrapping_add(payload.len() as u32) == self.rcv_nxt
                    && self.state != TcpState::TimeWait
                {
                    self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
                    got_fin = true;
                    let seq = self.snd_nxt;
                    let ack = self.rcv_nxt;
                    self.emit(out, seq, ack, TCP_ACK, 0, 0);
                }
                match self.state {
                    TcpState::Established if got_fin => self.state = TcpState::CloseWait,
                    TcpState::FinWait1 if fin_acked && got_fin => self.state = TcpState::TimeWait,
                    TcpState::FinWait1 if fin_acked => self.state = TcpState::FinWait2,
                    TcpState::FinWait1 if got_fin => self.state = TcpState::TimeWait,
                    TcpState::FinWait2 if got_fin => self.state = TcpState::TimeWait,
                    TcpState::LastAck if fin_acked => self.state = TcpState::Closed,
                    _ => {}
                }
                Ok(())
            }
        }
    }
}

// ---------------------------------------------------------------------
// Graphics engine (M11) — canonical 0x00RRGGBB framebuffer with
// clipped 2D primitives, alpha blending, blitting, bitmap-font
// text rendering (built-in font + PSF2 files from the ESP), and
// a pixel checksum the boot self-test can verify. The kernel
// renders into a back buffer here; main.rs flushes it to the
// GOP linear framebuffer with format conversion.
// ---------------------------------------------------------------------

/// Canonical pixel: `0x00RRGGBB`.
pub type GfxColor = u32;

/// Pack RGB channels into a canonical [`GfxColor`].
pub const fn rgb(r: u8, g: u8, b: u8) -> GfxColor {
    ((r as u32) << 16) | ((g as u32) << 8) | (b as u32)
}

/// Graphics failure modes (font parsing, bad geometry).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GfxError {
    Truncated,
    BadMagic,
    Unsupported,
    InvalidDimensions,
    InvalidArgument,
}

impl GfxError {
    /// Stable lowercase name for boot logs.
    pub fn as_str(self) -> &'static str {
        match self {
            GfxError::Truncated => "truncated",
            GfxError::BadMagic => "bad-magic",
            GfxError::Unsupported => "unsupported",
            GfxError::InvalidDimensions => "invalid-dimensions",
            GfxError::InvalidArgument => "invalid-argument",
        }
    }
}

/// A clipped, stride-aware 2D surface over canonical pixels.
pub struct Framebuffer<'a> {
    width: u32,
    height: u32,
    stride: u32,
    pixels: &'a mut [u32],
}

impl<'a> Framebuffer<'a> {
    /// Wrap `pixels`; `stride` is pixels per scanline (>= width).
    pub fn new(width: u32, height: u32, stride: u32, pixels: &'a mut [u32]) -> Option<Self> {
        if width == 0 || height == 0 || stride < width {
            return None;
        }
        let needed = stride.checked_mul(height - 1)?.checked_add(width)?;
        if (pixels.len() as u32) < needed {
            return None;
        }
        Some(Self {
            width,
            height,
            stride,
            pixels,
        })
    }

    /// Visible width in pixels.
    pub fn width(&self) -> u32 {
        self.width
    }

    /// Visible height in pixels.
    pub fn height(&self) -> u32 {
        self.height
    }

    /// Pixels per scanline (including padding).
    pub fn stride(&self) -> u32 {
        self.stride
    }

    /// One visible row of pixels.
    pub fn row(&self, y: u32) -> &[u32] {
        let start = y as usize * self.stride as usize;
        &self.pixels[start..start + self.width as usize]
    }

    fn index(&self, x: i32, y: i32) -> Option<usize> {
        if x < 0 || y < 0 || x as u32 >= self.width || y as u32 >= self.height {
            return None;
        }
        Some(y as usize * self.stride as usize + x as usize)
    }

    /// Pixel at `(x, y)`, `None` off-surface.
    pub fn get_pixel(&self, x: i32, y: i32) -> Option<GfxColor> {
        self.index(x, y).map(|i| self.pixels[i])
    }

    /// Set a pixel; off-surface coordinates are ignored.
    pub fn set_pixel(&mut self, x: i32, y: i32, color: GfxColor) {
        if let Some(i) = self.index(x, y) {
            self.pixels[i] = color;
        }
    }

    /// Fill the visible area with `color`.
    pub fn clear(&mut self, color: GfxColor) {
        for y in 0..self.height as usize {
            let start = y * self.stride as usize;
            for px in &mut self.pixels[start..start + self.width as usize] {
                *px = color;
            }
        }
    }

    /// Blend `src` over the pixel at `(x, y)` with `alpha`
    /// (0 = keep destination, 255 = replace).
    pub fn blend_pixel(&mut self, x: i32, y: i32, src: GfxColor, alpha: u8) {
        if let Some(i) = self.index(x, y) {
            let dst = self.pixels[i];
            let a = u32::from(alpha);
            let mix = |s: u32, d: u32| (s * a + d * (255 - a)) / 255;
            let r = mix((src >> 16) & 0xFF, (dst >> 16) & 0xFF);
            let g = mix((src >> 8) & 0xFF, (dst >> 8) & 0xFF);
            let b = mix(src & 0xFF, dst & 0xFF);
            self.pixels[i] = (r << 16) | (g << 8) | b;
        }
    }

    /// Filled rectangle, clipped to the surface.
    pub fn fill_rect(&mut self, x: i32, y: i32, w: i32, h: i32, color: GfxColor) {
        if w <= 0 || h <= 0 {
            return;
        }
        let x0 = x.max(0);
        let y0 = y.max(0);
        let x1 = (x + w).min(self.width as i32);
        let y1 = (y + h).min(self.height as i32);
        if x0 >= x1 || y0 >= y1 {
            return; // fully off-surface
        }
        for yy in y0..y1 {
            let start = yy as usize * self.stride as usize;
            for px in &mut self.pixels[start + x0 as usize..start + x1 as usize] {
                *px = color;
            }
        }
    }

    /// Alpha-blended filled rectangle, clipped.
    pub fn blend_rect(&mut self, x: i32, y: i32, w: i32, h: i32, color: GfxColor, alpha: u8) {
        if w <= 0 || h <= 0 {
            return;
        }
        let x0 = x.max(0);
        let y0 = y.max(0);
        let x1 = (x + w).min(self.width as i32);
        let y1 = (y + h).min(self.height as i32);
        for yy in y0..y1 {
            for xx in x0..x1 {
                self.blend_pixel(xx, yy, color, alpha);
            }
        }
    }

    /// One-pixel outline rectangle, clipped.
    pub fn draw_rect(&mut self, x: i32, y: i32, w: i32, h: i32, color: GfxColor) {
        if w <= 0 || h <= 0 {
            return;
        }
        self.fill_rect(x, y, w, 1, color);
        self.fill_rect(x, y + h - 1, w, 1, color);
        self.fill_rect(x, y, 1, h, color);
        self.fill_rect(x + w - 1, y, 1, h, color);
    }

    /// Straight line (Bresenham), clipped per pixel.
    #[allow(clippy::too_many_arguments)]
    pub fn draw_line(&mut self, x0: i32, y0: i32, x1: i32, y1: i32, color: GfxColor) {
        let mut x = x0;
        let mut y = y0;
        let dx = (x1 - x0).abs();
        let sx = if x0 < x1 { 1 } else { -1 };
        let dy = -(y1 - y0).abs();
        let sy = if y0 < y1 { 1 } else { -1 };
        let mut err = dx + dy;
        loop {
            self.set_pixel(x, y, color);
            if x == x1 && y == y1 {
                break;
            }
            let e2 = 2 * err;
            if e2 >= dy {
                err += dy;
                x += sx;
            }
            if e2 <= dx {
                err += dx;
                y += sy;
            }
        }
    }

    /// Midpoint circle outline centred at `(cx, cy)`.
    pub fn draw_circle(&mut self, cx: i32, cy: i32, r: u32, color: GfxColor) {
        let r = r as i32;
        let mut x = r;
        let mut y = 0i32;
        let mut err = 1 - r;
        while x >= y {
            for (dx, dy) in [
                (x, y),
                (y, x),
                (-y, x),
                (-x, y),
                (-x, -y),
                (-y, -x),
                (y, -x),
                (x, -y),
            ] {
                self.set_pixel(cx + dx, cy + dy, color);
            }
            y += 1;
            if err < 0 {
                err += 2 * y + 1;
            } else {
                x -= 1;
                err += 2 * (y - x) + 1;
            }
        }
    }

    fn isqrt(n: u32) -> u32 {
        if n == 0 {
            return 0;
        }
        let mut x = n;
        let mut y = (x + 1) / 2;
        while y < x {
            x = y;
            y = (x + n / x) / 2;
        }
        x
    }

    /// Filled circle centred at `(cx, cy)`.
    pub fn fill_circle(&mut self, cx: i32, cy: i32, r: u32, color: GfxColor) {
        let r = r as i32;
        for dy in -r..=r {
            let rem = r * r - dy * dy;
            if rem < 0 {
                continue;
            }
            let dx = Self::isqrt(rem as u32) as i32;
            self.fill_rect(cx - dx, cy + dy, 2 * dx + 1, 1, color);
        }
    }

    /// Copy `src` so its (0,0) lands at `(dx, dy)`, clipped.
    pub fn blit(&mut self, src: &Framebuffer, dx: i32, dy: i32) {
        self.blit_impl(src, dx, dy, None);
    }

    /// Like [`Self::blit`], skipping `key`-coloured pixels.
    pub fn blit_key(&mut self, src: &Framebuffer, dx: i32, dy: i32, key: GfxColor) {
        self.blit_impl(src, dx, dy, Some(key));
    }

    fn blit_impl(&mut self, src: &Framebuffer, dx: i32, dy: i32, key: Option<GfxColor>) {
        for sy in 0..src.height as i32 {
            let ty = dy + sy;
            if ty < 0 || ty >= self.height as i32 {
                continue;
            }
            for sx in 0..src.width as i32 {
                let tx = dx + sx;
                if tx < 0 || tx >= self.width as i32 {
                    continue;
                }
                let px = src.pixels[sy as usize * src.stride as usize + sx as usize];
                if Some(px) == key {
                    continue;
                }
                self.set_pixel(tx, ty, px);
            }
        }
    }

    /// Draw one glyph with its top-left at `(x, y)`.
    pub fn draw_glyph(&mut self, x: i32, y: i32, glyph: &[u8], font: &BitmapFont, color: GfxColor) {
        let bpr = font.bytes_per_row();
        for row in 0..font.height as usize {
            let Some(bytes) = glyph.get(row * bpr..(row + 1) * bpr) else {
                break;
            };
            for col in 0..font.width as usize {
                if bytes[col / 8] & (0x80 >> (col % 8)) != 0 {
                    self.set_pixel(x + col as i32, y + row as i32, color);
                }
            }
        }
    }

    /// Draw monospace text; returns the x just past the last
    /// cell. Unsupported bytes render as '?' when available.
    pub fn draw_text(
        &mut self,
        x: i32,
        y: i32,
        text: &str,
        font: &BitmapFont,
        color: GfxColor,
    ) -> i32 {
        let mut cx = x;
        for &byte in text.as_bytes() {
            let glyph = font
                .glyph(u32::from(byte))
                .or_else(|| font.glyph(u32::from(b'?')));
            if let Some(g) = glyph {
                self.draw_glyph(cx, y, g, font, color);
            }
            cx += font.width as i32;
        }
        cx
    }

    /// Draw one glyph, writing only pixels inside `clip`.
    pub fn draw_glyph_clipped(
        &mut self,
        x: i32,
        y: i32,
        glyph: &[u8],
        font: &BitmapFont,
        color: GfxColor,
        clip: Rect,
    ) {
        let bpr = font.bytes_per_row();
        for row in 0..font.height as usize {
            let Some(bytes) = glyph.get(row * bpr..(row + 1) * bpr) else {
                break;
            };
            for col in 0..font.width as usize {
                if bytes[col / 8] & (0x80 >> (col % 8)) != 0 {
                    let (px, py) = (x + col as i32, y + row as i32);
                    if clip.contains(px, py) {
                        self.set_pixel(px, py, color);
                    }
                }
            }
        }
    }

    /// Monospace text clipped to `clip` (window bodies,
    /// taskbar buttons); returns the x past the last cell.
    pub fn draw_text_clipped(
        &mut self,
        x: i32,
        y: i32,
        text: &str,
        font: &BitmapFont,
        color: GfxColor,
        clip: Rect,
    ) -> i32 {
        let mut cx = x;
        for &byte in text.as_bytes() {
            let glyph = font
                .glyph(u32::from(byte))
                .or_else(|| font.glyph(u32::from(b'?')));
            if let Some(g) = glyph {
                self.draw_glyph_clipped(cx, y, g, font, color, clip);
            }
            cx += font.width as i32;
        }
        cx
    }

    /// FNV-1a checksum over the visible pixels (deterministic
    /// across boots for identical renders).
    pub fn checksum(&self) -> u32 {
        let mut hash: u32 = 0x811C_9DC5;
        for y in 0..self.height as usize {
            let start = y * self.stride as usize;
            for &px in &self.pixels[start..start + self.width as usize] {
                for byte in px.to_le_bytes() {
                    hash ^= u32::from(byte);
                    hash = hash.wrapping_mul(0x0100_0193);
                }
            }
        }
        hash
    }
}

/// A monospace bitmap font: row-major glyphs, MSB = leftmost
/// pixel, `ceil(width/8)` bytes per row.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct BitmapFont<'a> {
    pub width: u32,
    pub height: u32,
    pub first_codepoint: u32,
    pub glyphs: &'a [u8],
}

impl<'a> BitmapFont<'a> {
    /// Bytes per glyph row.
    pub fn bytes_per_row(&self) -> usize {
        ((self.width + 7) / 8) as usize
    }

    /// Bytes per glyph.
    pub fn glyph_size(&self) -> usize {
        self.bytes_per_row() * self.height as usize
    }

    /// Number of whole glyphs present.
    pub fn glyph_count(&self) -> usize {
        let size = self.glyph_size();
        if size == 0 {
            0
        } else {
            self.glyphs.len() / size
        }
    }

    /// Glyph bitmap for `codepoint`, if covered.
    pub fn glyph(&self, codepoint: u32) -> Option<&'a [u8]> {
        let idx = codepoint.checked_sub(self.first_codepoint)? as usize;
        let size = self.glyph_size();
        if size == 0 {
            return None;
        }
        self.glyphs.get(idx * size..(idx + 1) * size)
    }
}

/// Built-in font geometry: 16x20 cells, codepoints 32..127.
pub const BUILTIN_FONT_WIDTH: u32 = 16;
pub const BUILTIN_FONT_HEIGHT: u32 = 20;

/// Built-in glyphs (95 x 40 bytes), extracted from DejaVu Sans
/// Mono at build time by `scripts/make-font.py` — that script's
/// output is this committed binary, the single source of truth
/// shared with the ESP PSF2 file. DejaVu fonts are freely
/// redistributable under their permissive licence.
pub const BUILTIN_FONT_DATA: &[u8] = include_bytes!("../../assets/font16x20.bin");

/// The always-available fallback font.
pub fn builtin_font() -> BitmapFont<'static> {
    BitmapFont {
        width: BUILTIN_FONT_WIDTH,
        height: BUILTIN_FONT_HEIGHT,
        first_codepoint: 32,
        glyphs: BUILTIN_FONT_DATA,
    }
}

/// Parse a PSF2 console font (magic 0x864AB572, version 0).
pub fn parse_psf2(data: &[u8]) -> Result<BitmapFont<'_>, GfxError> {
    if data.len() < 32 {
        return Err(GfxError::Truncated);
    }
    let rd = |off: usize| -> u32 {
        u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
    };
    if rd(0) != 0x864A_B572 {
        return Err(GfxError::BadMagic);
    }
    if rd(4) != 0 {
        return Err(GfxError::Unsupported);
    }
    let header_size = rd(8) as usize;
    let glyph_count = rd(16) as usize;
    let char_size = rd(20) as usize;
    let height = rd(24);
    let width = rd(28);
    if width == 0 || height == 0 || char_size == 0 {
        return Err(GfxError::InvalidDimensions);
    }
    let expect = ((width + 7) / 8) as usize * height as usize;
    if char_size != expect {
        return Err(GfxError::InvalidArgument);
    }
    if header_size < 32 {
        return Err(GfxError::InvalidArgument);
    }
    let total = header_size
        .checked_add(
            glyph_count
                .checked_mul(char_size)
                .ok_or(GfxError::InvalidArgument)?,
        )
        .ok_or(GfxError::InvalidArgument)?;
    if total > data.len() {
        return Err(GfxError::Truncated);
    }
    Ok(BitmapFont {
        width,
        height,
        first_codepoint: 0,
        glyphs: &data[header_size..total],
    })
}

// ---------------------------------------------------------------------
// Window manager + compositor (M12) — a small packed z-ordered
// window list with focus, move/resize, damage tracking, and a
// painter's-algorithm compositor over the M11 framebuffer, plus
// PS/2 mouse packet decoding and the desktop cursor sprite.
// Pure logic: the kernel owns the PS/2 ports and the flush.
// ---------------------------------------------------------------------

/// Vertical gradient channel interpolation (mirrors the
/// kernel's boot-pattern helper).
pub fn gradient_channel(top: u32, bottom: u32, y: u32, height: u32) -> u8 {
    if height <= 1 {
        return top as u8;
    }
    let t = y.min(height - 1);
    ((top * (height - 1 - t) + bottom * t) / (height - 1)) as u8
}

/// Axis-aligned rectangle with signed origin (may be partly
/// off-screen; `w`/`h` are clamped non-negative).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

impl Rect {
    /// The empty rectangle.
    pub const EMPTY: Rect = Rect {
        x: 0,
        y: 0,
        w: 0,
        h: 0,
    };

    /// New rectangle (negative sizes clamp to 0).
    pub fn new(x: i32, y: i32, w: i32, h: i32) -> Self {
        Self {
            x,
            y,
            w: w.max(0),
            h: h.max(0),
        }
    }

    /// Exclusive right edge (`x + w`).
    pub fn right(&self) -> i32 {
        self.x + self.w
    }

    /// Exclusive bottom edge (`y + h`).
    pub fn bottom(&self) -> i32 {
        self.y + self.h
    }

    /// True when the rectangle covers no pixels.
    pub fn is_empty(&self) -> bool {
        self.w <= 0 || self.h <= 0
    }

    /// Does `(px, py)` fall inside (exclusive far edges)?
    pub fn contains(&self, px: i32, py: i32) -> bool {
        px >= self.x && px < self.right() && py >= self.y && py < self.bottom()
    }

    /// Do the rectangles overlap with positive area?
    pub fn intersects(&self, other: &Rect) -> bool {
        !self.intersection(other).is_empty()
    }

    /// Overlapping region, or `EMPTY`.
    pub fn intersection(&self, other: &Rect) -> Rect {
        let x = self.x.max(other.x);
        let y = self.y.max(other.y);
        let r = self.right().min(other.right());
        let b = self.bottom().min(other.bottom());
        if r <= x || b <= y {
            Rect::EMPTY
        } else {
            Rect::new(x, y, r - x, b - y)
        }
    }

    /// Smallest rectangle containing both (empty acts as identity).
    pub fn union(&self, other: &Rect) -> Rect {
        if self.is_empty() {
            return *other;
        }
        if other.is_empty() {
            return *self;
        }
        let x = self.x.min(other.x);
        let y = self.y.min(other.y);
        let r = self.right().max(other.right());
        let b = self.bottom().max(other.bottom());
        Rect::new(x, y, r - x, b - y)
    }

    /// Shrink/reposition to lie inside a `sw`x`sh` screen.
    pub fn clamped_to(&self, sw: i32, sh: i32) -> Rect {
        let w = self.w.min(sw.max(0));
        let h = self.h.min(sh.max(0));
        let x = self.x.clamp(0, (sw - w).max(0));
        let y = self.y.clamp(0, (sh - h).max(0));
        Rect::new(x, y, w, h)
    }
}

/// Maximum simultaneously open windows.
pub const MAX_WINDOWS: usize = 8;
/// Title storage (bytes); longer titles truncate.
pub const WINDOW_TITLE_MAX: usize = 31;

/// One desktop window (value type; manager owns the list).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Window {
    pub id: u32,
    pub rect: Rect,
    pub title: [u8; WINDOW_TITLE_MAX],
    pub title_len: u8,
    pub body: GfxColor,
}

impl Window {
    /// Title as UTF-8 (lossy empty on invalid bytes).
    pub fn title_str(&self) -> &str {
        core::str::from_utf8(&self.title[..self.title_len as usize]).unwrap_or("")
    }

    fn set_title(&mut self, title: &str) {
        let bytes = title.as_bytes();
        let n = bytes.len().min(WINDOW_TITLE_MAX);
        self.title[..n].copy_from_slice(&bytes[..n]);
        self.title_len = n as u8;
    }
}

/// Packed z-ordered windows (index 0 = bottom) with a single
/// damage accumulator: every mutation unions the affected
/// area so the compositor caller knows what to repaint.
#[derive(Clone, Debug)]
pub struct WindowManager {
    windows: [Option<Window>; MAX_WINDOWS],
    count: usize,
    next_id: u32,
    focused: Option<u32>,
    damage: Rect,
    damage_valid: bool,
}

impl Default for WindowManager {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowManager {
    /// An empty manager (no windows, no damage, no focus).
    pub const fn new() -> Self {
        Self {
            windows: [None; MAX_WINDOWS],
            count: 0,
            next_id: 1,
            focused: None,
            damage: Rect::EMPTY,
            damage_valid: false,
        }
    }

    fn index_of(&self, id: u32) -> Option<usize> {
        (0..self.count).find(|&i| self.windows[i].map(|w| w.id) == Some(id))
    }

    fn add_damage(&mut self, rect: Rect) {
        if rect.is_empty() {
            return;
        }
        self.damage = if self.damage_valid {
            self.damage.union(&rect)
        } else {
            rect
        };
        self.damage_valid = true;
    }

    /// Open a window on top of the stack; returns its id.
    pub fn create(&mut self, rect: Rect, title: &str, body: GfxColor) -> Option<u32> {
        if self.count >= MAX_WINDOWS {
            return None;
        }
        let id = self.next_id;
        self.next_id += 1;
        let mut window = Window {
            id,
            rect,
            title: [0; WINDOW_TITLE_MAX],
            title_len: 0,
            body,
        };
        window.set_title(title);
        self.windows[self.count] = Some(window);
        self.count += 1;
        if self.focused.is_none() {
            self.focused = Some(id);
        }
        self.add_damage(rect);
        Some(id)
    }

    /// Close a window; focus falls to the new topmost window.
    pub fn close(&mut self, id: u32) -> bool {
        let Some(idx) = self.index_of(id) else {
            return false;
        };
        let rect = self.windows[idx].map(|w| w.rect).unwrap_or(Rect::EMPTY);
        for i in idx..self.count - 1 {
            self.windows[i] = self.windows[i + 1];
        }
        self.count -= 1;
        self.windows[self.count] = None;
        if self.focused == Some(id) {
            self.focused = (self.count > 0)
                .then(|| self.windows[self.count - 1].map(|w| w.id))
                .flatten();
        }
        self.add_damage(rect);
        true
    }

    /// Raise a window to the top and focus it.
    pub fn focus(&mut self, id: u32) -> bool {
        let Some(idx) = self.index_of(id) else {
            return false;
        };
        let window = match self.windows[idx] {
            Some(w) => w,
            None => return false,
        };
        if idx != self.count - 1 {
            for i in idx..self.count - 1 {
                self.windows[i] = self.windows[i + 1];
            }
            self.windows[self.count - 1] = Some(window);
        }
        self.focused = Some(id);
        self.add_damage(window.rect);
        true
    }

    /// Move a window by a delta; damage covers old and new.
    pub fn move_by(&mut self, id: u32, dx: i32, dy: i32) -> bool {
        let Some(idx) = self.index_of(id) else {
            return false;
        };
        let Some(mut w) = self.windows[idx] else {
            return false;
        };
        let old = w.rect;
        w.rect.x += dx;
        w.rect.y += dy;
        self.add_damage(old.union(&w.rect));
        self.windows[idx] = Some(w);
        true
    }

    /// Resize a window (top-left fixed), damage covers both.
    pub fn resize(&mut self, id: u32, w: i32, h: i32) -> bool {
        let Some(idx) = self.index_of(id) else {
            return false;
        };
        let Some(mut win) = self.windows[idx] else {
            return false;
        };
        let old = win.rect;
        win.rect.w = w.max(0);
        win.rect.h = h.max(0);
        self.add_damage(old.union(&win.rect));
        self.windows[idx] = Some(win);
        true
    }

    /// Set a window's rectangle outright.
    pub fn set_rect(&mut self, id: u32, rect: Rect) -> bool {
        let Some(idx) = self.index_of(id) else {
            return false;
        };
        let Some(mut win) = self.windows[idx] else {
            return false;
        };
        self.add_damage(win.rect.union(&rect));
        win.rect = rect;
        self.windows[idx] = Some(win);
        true
    }

    /// Clamp every window inside a `sw`x`sh` screen.
    pub fn clamp_all(&mut self, sw: i32, sh: i32) {
        for i in 0..self.count {
            if let Some(mut win) = self.windows[i] {
                let clamped = win.rect.clamped_to(sw, sh);
                if clamped != win.rect {
                    self.add_damage(win.rect.union(&clamped));
                    win.rect = clamped;
                    self.windows[i] = Some(win);
                }
            }
        }
    }

    /// Look a window up by id (copy).
    pub fn get(&self, id: u32) -> Option<Window> {
        self.index_of(id).and_then(|i| self.windows[i])
    }

    /// Window at z position `z` (0 = bottom), if any.
    pub fn window_at_z(&self, z: usize) -> Option<Window> {
        if z >= self.count {
            return None;
        }
        self.windows[z]
    }

    /// Number of open windows.
    pub fn count(&self) -> usize {
        self.count
    }

    /// Focused window id, if any.
    pub fn focused(&self) -> Option<u32> {
        self.focused
    }

    /// Accumulated damage since the last clear.
    pub fn damage(&self) -> Option<Rect> {
        if self.damage_valid {
            Some(self.damage)
        } else {
            None
        }
    }

    /// Reset the damage accumulator (after repaint+flush).
    pub fn clear_damage(&mut self) {
        self.damage = Rect::EMPTY;
        self.damage_valid = false;
    }
}

/// Desktop colour theme for the compositor.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Theme {
    pub bg_top: GfxColor,
    pub bg_bottom: GfxColor,
    pub title_focused: GfxColor,
    pub title_unfocused: GfxColor,
    pub border: GfxColor,
    pub title_text: GfxColor,
}

/// Title bar height in pixels.
pub const TITLE_BAR_H: i32 = 28;

/// The M12 boot theme (navy desktop, cyan focus accent).
pub const DEFAULT_THEME: Theme = Theme {
    bg_top: rgb(25, 33, 58),
    bg_bottom: rgb(10, 84, 80),
    title_focused: rgb(14, 116, 144),
    title_unfocused: rgb(51, 65, 85),
    border: rgb(148, 163, 184),
    title_text: rgb(240, 244, 248),
};

/// Accent palette selectable in Settings (M24); index 0 is
/// the boot default cyan, matching `DEFAULT_THEME`.
pub const ACCENT_COLORS: [GfxColor; 6] = [
    rgb(14, 116, 144),
    rgb(22, 163, 74),
    rgb(217, 119, 6),
    rgb(219, 39, 119),
    rgb(124, 58, 237),
    rgb(220, 38, 38),
];

/// Accent color for a config/settings index; out-of-range
/// indices fall back to the boot default (index 0).
pub fn accent_color(accent: u32) -> GfxColor {
    ACCENT_COLORS
        .get(accent as usize)
        .copied()
        .unwrap_or(ACCENT_COLORS[0])
}

impl Theme {
    /// Theme variant with the focused title bar tinted by
    /// the accent palette index (M24).
    pub fn with_accent(self, accent: u32) -> Theme {
        Theme {
            title_focused: accent_color(accent),
            ..self
        }
    }
}

/// Paint only the desktop background gradient.
pub fn paint_background(fb: &mut Framebuffer, theme: &Theme) {
    let w = fb.width() as i32;
    let top = (theme.bg_top >> 16) & 0xFF;
    let top_g = (theme.bg_top >> 8) & 0xFF;
    let top_b = theme.bg_top & 0xFF;
    let bot = (theme.bg_bottom >> 16) & 0xFF;
    let bot_g = (theme.bg_bottom >> 8) & 0xFF;
    let bot_b = theme.bg_bottom & 0xFF;
    for y in 0..fb.height() {
        let c = rgb(
            gradient_channel(top, bot, y, fb.height()),
            gradient_channel(top_g, bot_g, y, fb.height()),
            gradient_channel(top_b, bot_b, y, fb.height()),
        );
        fb.fill_rect(0, y as i32, w, 1, c);
    }
}

/// Paint only the windows (bottom to top): body, title bar,
/// border, title text, window-control squares.
pub fn paint_windows(fb: &mut Framebuffer, wm: &WindowManager, theme: &Theme) {
    let font = builtin_font();
    for z in 0..wm.count() {
        let Some(win) = wm.window_at_z(z) else {
            continue;
        };
        let r = win.rect;
        if r.is_empty() {
            continue;
        }
        fb.fill_rect(r.x, r.y, r.w, r.h, win.body);
        let bar_color = if wm.focused() == Some(win.id) {
            theme.title_focused
        } else {
            theme.title_unfocused
        };
        fb.fill_rect(r.x, r.y, r.w, TITLE_BAR_H.min(r.h), bar_color);
        fb.draw_rect(r.x, r.y, r.w, r.h, theme.border);
        fb.draw_text(r.x + 8, r.y + 4, win.title_str(), &font, theme.title_text);
        // Window controls: minimise / maximise / close squares.
        for i in 0..3i32 {
            let cx = r.right() - 16 - (2 - i) * 16;
            fb.draw_rect(cx, r.y + 8, 12, 12, theme.title_text);
        }
    }
}

/// Paint the desktop: background gradient, then each window
/// bottom to top. Fully clipped by the framebuffer; damage
/// bookkeeping stays with the caller.
pub fn composite(fb: &mut Framebuffer, wm: &WindowManager, theme: &Theme) {
    paint_background(fb, theme);
    paint_windows(fb, wm, theme);
}

/// One decoded PS/2 mouse movement packet. `dy` follows the
/// device convention (positive = up); screen code negates it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MousePacket {
    pub dx: i32,
    pub dy: i32,
    pub left: bool,
    pub right: bool,
    pub middle: bool,
}

fn sign_extend_9(sign_bit_set: bool, value: u8) -> i32 {
    let v = i32::from(value) | if sign_bit_set { 0x100 } else { 0 };
    if v >= 0x100 {
        v - 0x200
    } else {
        v
    }
}

/// Decode a 3-byte PS/2 mouse packet; `None` when the sync
/// bit (byte0 bit3) is missing (stream desynchronised).
pub fn decode_mouse_packet(bytes: &[u8; 3]) -> Option<MousePacket> {
    if bytes[0] & 0x08 == 0 {
        return None;
    }
    Some(MousePacket {
        dx: sign_extend_9(bytes[0] & 0x10 != 0, bytes[1]),
        dy: sign_extend_9(bytes[0] & 0x20 != 0, bytes[2]),
        left: bytes[0] & 0x01 != 0,
        right: bytes[0] & 0x02 != 0,
        middle: bytes[0] & 0x04 != 0,
    })
}

/// Absolute pointer state, clamped to the screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MouseState {
    pub x: i32,
    pub y: i32,
    pub left: bool,
    pub right: bool,
    pub middle: bool,
}

impl MouseState {
    /// Pointer at `(x, y)`, no buttons pressed.
    pub fn new(x: i32, y: i32) -> Self {
        Self {
            x,
            y,
            left: false,
            right: false,
            middle: false,
        }
    }

    /// Apply one packet against a `sw`x`sh` screen (PS/2 dy
    /// is up-positive, hence the negation for screen y).
    pub fn update(&mut self, packet: &MousePacket, sw: i32, sh: i32) {
        self.x = (self.x + packet.dx).clamp(0, (sw - 1).max(0));
        self.y = (self.y - packet.dy).clamp(0, (sh - 1).max(0));
        self.left = packet.left;
        self.right = packet.right;
        self.middle = packet.middle;
    }
}

/// Desktop cursor sprite: 12x18 arrow, MSB = leftmost pixel.
pub const CURSOR_BITS: [u16; 18] = [
    0x800, 0xC00, 0xA00, 0x900, 0x880, 0x840, 0x860, 0x850, 0x848, 0x844, 0x842, 0x841, 0x900,
    0x980, 0x940, 0x920, 0x910, 0x900,
];

/// Draw the arrow cursor with its hot spot at `(x, y)`.
pub fn draw_cursor(fb: &mut Framebuffer, x: i32, y: i32, color: GfxColor) {
    for (row, bits) in CURSOR_BITS.iter().enumerate() {
        for col in 0..12 {
            if bits & (0x800 >> col) != 0 {
                fb.set_pixel(x + col, y + row as i32, color);
            }
        }
    }
}

// ---------------------------------------------------------------------
// Original SuperOS Desktop (M13) — the shell itself: desktop
// icons, taskbar with start button/window buttons/clock,
// start menu, window contents (terminal text, ESP file
// listing, about panel), and click routing (hit-testing in
// start-button → menu → taskbar → windows → icons order).
// All interaction logic is host-tested; the kernel feeds it
// real data (ESP listing, network address, PIT clock) and
// scripted clicks during the boot proof.
// ---------------------------------------------------------------------

/// Taskbar height in pixels.
pub const TASKBAR_H: i32 = 36;
/// Start-menu item height in pixels.
pub const MENU_ITEM_H: i32 = 40;
/// Start-menu width in pixels.
pub const START_MENU_W: i32 = 200;
/// Terminal/content line slots retained per window type.
pub const CONTENT_LINES: usize = 8;
/// Characters retained per content line.
pub const CONTENT_LINE_MAX: usize = 48;

/// Applications the shell can launch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppKind {
    Terminal,
    Files,
    About,
    Install,
    Settings,
    Monitor,
    Tasks,
}

impl AppKind {
    /// Window title for the app.
    pub fn title(self) -> &'static str {
        match self {
            AppKind::Terminal => "Terminal",
            AppKind::Files => "Files",
            AppKind::About => "About SuperOS",
            AppKind::Install => "SuperOS Installer",
            AppKind::Settings => "Settings",
            AppKind::Monitor => "System Monitor",
            AppKind::Tasks => "Task Monitor",
        }
    }

    /// Window body colour for the app.
    pub fn body_color(self) -> GfxColor {
        match self {
            AppKind::Terminal => rgb(15, 23, 42),
            AppKind::Files => rgb(30, 41, 59),
            AppKind::About => rgb(59, 40, 78),
            AppKind::Install => rgb(20, 184, 166),
            AppKind::Settings => rgb(76, 29, 149),
            AppKind::Monitor => rgb(8, 47, 73),
            AppKind::Tasks => rgb(6, 78, 59),
        }
    }
}

/// What a desktop icon represents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IconKind {
    Folder,
    File,
    Computer,
    App(AppKind),
}

impl IconKind {
    /// App opened by activating this icon.
    pub fn app(self) -> AppKind {
        match self {
            IconKind::Folder | IconKind::File => AppKind::Files,
            IconKind::Computer => AppKind::About,
            IconKind::App(app) => app,
        }
    }
}

/// Result of routing one click through the shell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DesktopAction {
    /// Nothing claimed the click (desktop background).
    None,
    /// A window was focused (raised).
    FocusWindow(u32),
    /// An application should be opened (or focused if open).
    OpenApp(AppKind),
    /// An icon was selected (first click).
    SelectIcon(u32),
    /// The start menu toggled.
    ToggleStart,
    /// The Shutdown menu entry was activated.
    Shutdown,
    /// The Terminal `install` command was entered; the host
    /// shell should run the installer phase and report back
    /// by pushing a result line into the terminal (M19).
    InstallRequest,
    /// The Terminal `note <text>` command was entered; the
    /// host shell should write the pending note text to
    /// /NOTE.TXT on the ESP and report back (M20).
    NoteRequest,
    /// The Terminal `del` command was entered; the host shell
    /// should delete /NOTE.TXT and report back (M20).
    DeleteNoteRequest,
    /// The Terminal `mkdir <path>` command was entered; the
    /// host shell should create the pending directory (M23).
    MkdirRequest,
    /// The Terminal `mv <src> <dst>` command was entered; the
    /// host shell should rename/move the pending paths (M23).
    RenameRequest,
    /// The Terminal `rmdir <path>` command was entered; the
    /// host shell should remove the pending empty directory
    /// (M23).
    RmdirRequest,
    /// A Settings accent swatch was clicked; the host shell
    /// should write the new accent back to /SUPEROS.CFG and
    /// report the outcome (M24).
    AccentRequest,
    /// The Terminal `switch <user>` command was entered; the
    /// host shell should switch the current profile when the
    /// pending name is configured and write /SUPEROS.CFG
    /// back (M25).
    SwitchUserRequest,
    /// The Terminal `poweroff` command was entered; the host
    /// shell should shut the machine down (ACPI S5) (M28).
    PoweroffRequest,
    /// A Files listing entry was activated (index into the
    /// current listing; entry 0 may be the ".." pseudo-entry).
    FilesActivate(usize),
    /// Back out of the file view, or up one directory.
    FilesBack,
    /// A window's close button was activated.
    CloseWindow(u32),
}

/// One desktop icon (glyph + label cell).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DesktopIcon {
    pub id: u32,
    pub kind: IconKind,
    pub label: [u8; 24],
    pub label_len: u8,
    pub rect: Rect,
}

impl DesktopIcon {
    /// Label as UTF-8 ("" on invalid bytes).
    pub fn label_str(&self) -> &str {
        core::str::from_utf8(&self.label[..self.label_len as usize]).unwrap_or("")
    }
}

/// Start-menu entry (app launch or shutdown).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MenuEntry {
    App(AppKind),
    Shutdown,
}

/// The seven start-menu entries, top to bottom.
pub const START_MENU: [MenuEntry; 7] = [
    MenuEntry::App(AppKind::Terminal),
    MenuEntry::App(AppKind::Files),
    MenuEntry::App(AppKind::About),
    MenuEntry::App(AppKind::Settings),
    MenuEntry::App(AppKind::Monitor),
    MenuEntry::App(AppKind::Tasks),
    MenuEntry::Shutdown,
];

/// Format a dotted-quad IPv4 address into `out`
/// (at most "255.255.255.255"); returns the byte length.
pub fn format_ipv4(ip: Ipv4Addr, out: &mut [u8; 16]) -> usize {
    let mut n = 0;
    for (i, octet) in ip.iter().enumerate() {
        if i > 0 {
            out[n] = b'.';
            n += 1;
        }
        let mut v = u32::from(*octet);
        let mut digits = [0u8; 3];
        let mut d = 0;
        loop {
            digits[d] = b'0' + (v % 10) as u8;
            d += 1;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        while d > 0 {
            d -= 1;
            out[n] = digits[d];
            n += 1;
        }
    }
    n
}

/// Format seconds as `HH:MM:SS` (hours wrap at 24) into `buf`;
/// returns the byte count written (8 when buf is large enough).
pub fn format_hms(secs: u32, buf: &mut [u8]) -> usize {
    if buf.len() < 8 {
        return 0;
    }
    let h = (secs / 3600) % 24;
    let m = (secs / 60) % 60;
    let s = secs % 60;
    let d = |v: u32| [b'0' + (v / 10) as u8, b'0' + (v % 10) as u8];
    buf[0..2].copy_from_slice(&d(h));
    buf[2] = b':';
    buf[3..5].copy_from_slice(&d(m));
    buf[5] = b':';
    buf[6..8].copy_from_slice(&d(s));
    8
}

fn copy_lines(
    dst: &mut [[u8; CONTENT_LINE_MAX]; CONTENT_LINES],
    count: &mut usize,
    lines: &[&str],
) {
    *count = 0;
    for line in lines.iter().take(CONTENT_LINES) {
        let bytes = line.as_bytes();
        let n = bytes.len().min(CONTENT_LINE_MAX);
        dst[*count][..n].copy_from_slice(&bytes[..n]);
        for b in &mut dst[*count][n..] {
            *b = 0;
        }
        *count += 1;
    }
}

fn line_str(line: &[u8; CONTENT_LINE_MAX]) -> &str {
    let end = line.iter().position(|&b| b == 0).unwrap_or(line.len());
    core::str::from_utf8(&line[..end]).unwrap_or("")
}

// ---------------------------------------------------------------------
// M15: audio math — PC-speaker PIT divisors, a sine table/sample
// generator for PCM buffers, and the boot jingle.
// ---------------------------------------------------------------------

/// PIT channel input clock (Hz); channel 2 drives the PC speaker.
pub const PIT_INPUT_HZ: u32 = 1_193_182;

/// PIT divisor for `freq_hz`: `round(input / freq)` clamped to
/// the 16-bit hardware range [2, 65535]; `None` for 0 Hz.
pub fn speaker_divisor(freq_hz: u32) -> Option<u16> {
    if freq_hz == 0 {
        return None;
    }
    let d = (PIT_INPUT_HZ + freq_hz / 2) / freq_hz;
    Some(d.clamp(2, 65_535) as u16)
}

/// One full sine period in 64 steps, scaled to i16 full scale.
pub const SINE_TABLE: [i16; 64] = [
    0, 3212, 6393, 9512, 12539, 15446, 18204, 20787, 23170, 25329, 27245, 28898, 30273, 31356,
    32137, 32609, 32767, 32609, 32137, 31356, 30273, 28898, 27245, 25329, 23170, 20787, 18204,
    15446, 12539, 9512, 6393, 3212, 0, -3212, -6393, -9512, -12539, -15446, -18204, -20787, -23170,
    -25329, -27245, -28898, -30273, -31356, -32137, -32609, -32767, -32609, -32137, -31356, -30273,
    -28898, -27245, -25329, -23170, -20787, -18204, -15446, -12539, -9512, -6393, -3212,
];

/// Sine sample `index` for `freq_hz` at `sample_rate`, scaled to
/// `amplitude` (integer math; 0 for a zero rate/frequency).
pub fn sine_sample(index: usize, freq_hz: u32, sample_rate: u32, amplitude: i16) -> i16 {
    if sample_rate == 0 || freq_hz == 0 {
        return 0;
    }
    let phase = (index as u64 * u64::from(freq_hz) * 64 / u64::from(sample_rate)) % 64;
    let v = i32::from(SINE_TABLE[phase as usize]);
    (v * i32::from(amplitude) / 32767) as i16
}

/// Boot jingle: (frequency Hz, duration ms) note pairs (C5 E5 G5 C6).
pub const BOOT_JINGLE: [(u32, u32); 4] = [(523, 140), (659, 140), (784, 140), (1047, 280)];

/// Silence inserted between jingle notes (ms).
pub const BOOT_JINGLE_GAP_MS: u32 = 40;

// ---------------------------------------------------------------------
// ACPI power management (M16): RSDP/root-table/FADT parsing, the
// DSDT _S5 sleep-type scan, HPET helpers, and a PCI function
// counter. All parsers are pure and bounds-checked; firmware
// bytes are never trusted for indexing.
// ---------------------------------------------------------------------

/// Parsed RSDP (Root System Description Pointer) fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RsdpInfo {
    /// Structure revision (0 = ACPI 1.0, 2 = ACPI 2.0+).
    pub revision: u8,
    /// RSDT physical address (ACPI 1.0 root table).
    pub rsdt_address: u32,
    /// XSDT physical address; 0 on ACPI 1.0 (revision < 2).
    pub xsdt_address: u64,
    /// Total RSDP length in bytes (20 for v1, 36 for v2+).
    pub length: usize,
}

/// Parse an RSDP slice. Requires the "RSD PTR " signature and
/// enough bytes for the revision's fields; checksum validation
/// is separate (`acpi_checksum_ok` over the declared length).
pub fn parse_rsdp(bytes: &[u8]) -> Option<RsdpInfo> {
    if !bytes.starts_with(b"RSD PTR ") || bytes.len() < 20 {
        return None;
    }
    let revision = bytes[15];
    let rsdt_address = u32::from_le_bytes(bytes.get(16..20)?.try_into().ok()?);
    if revision >= 2 {
        if bytes.len() < 36 {
            return None;
        }
        let length_field = u32::from_le_bytes(bytes.get(20..24)?.try_into().ok()?) as usize;
        let xsdt_address = u64::from_le_bytes(bytes.get(24..32)?.try_into().ok()?);
        Some(RsdpInfo {
            revision,
            rsdt_address,
            xsdt_address,
            length: if length_field >= 36 { length_field } else { 36 },
        })
    } else {
        Some(RsdpInfo {
            revision,
            rsdt_address,
            xsdt_address: 0,
            length: 20,
        })
    }
}

/// ACPI table checksum: true when the bytes sum to 0 mod 256.
pub fn acpi_checksum_ok(bytes: &[u8]) -> bool {
    !bytes.is_empty() && bytes.iter().fold(0u8, |acc, &b| acc.wrapping_add(b)) == 0
}

/// Byte length of the fixed ACPI table header (signature
/// through creator revision) prefixing every root table.
pub const ACPI_TABLE_HEADER_LEN: usize = 36;

/// Number of entries in an RSDT (4-byte entries) or XSDT
/// (8-byte entries) root table slice.
pub fn acpi_root_entry_count(table: &[u8], entry_size: usize) -> usize {
    if table.len() < ACPI_TABLE_HEADER_LEN || !(entry_size == 4 || entry_size == 8) {
        return 0;
    }
    (table.len() - ACPI_TABLE_HEADER_LEN) / entry_size
}

/// Physical address of root-table entry `index`, if present.
pub fn acpi_root_entry_address(table: &[u8], index: usize, entry_size: usize) -> Option<u64> {
    let offset = ACPI_TABLE_HEADER_LEN.checked_add(index.checked_mul(entry_size)?)?;
    let raw = table.get(offset..offset.checked_add(entry_size)?)?;
    match entry_size {
        4 => Some(u64::from(u32::from_le_bytes(raw.try_into().ok()?))),
        8 => Some(u64::from_le_bytes(raw.try_into().ok()?)),
        _ => None,
    }
}

/// The FADT (FACP) fields the power code needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FadtInfo {
    /// DSDT physical address (32-bit FADT field).
    pub dsdt_address: u32,
    /// PM1a event block I/O port.
    pub pm1a_evt_blk: u32,
    /// PM1a control block I/O port (S5 shutdown writes go here).
    pub pm1a_cnt_blk: u32,
    /// PM1b control block I/O port, or 0 when absent.
    pub pm1b_cnt_blk: u32,
    /// FADT flags word.
    pub flags: u32,
    /// RESET_REG generic-address space identifier.
    pub reset_register_space: u8,
    /// RESET_REG value to write for a system reset.
    pub reset_value: u8,
    /// RESET_REG address (e.g. port 0xCF9).
    pub reset_address: u64,
}

impl FadtInfo {
    /// FADT flags bit 10: the RESET_REG field is valid.
    pub fn reset_register_supported(&self) -> bool {
        self.flags & (1 << 10) != 0
    }
}

/// Parse a FADT slice. ACPI 1.0 FADTs are 116 bytes; 2.0+
/// extends the table (RESET_VALUE lands at offset 122). The
/// fields through Flags end at offset 110 and are always
/// read; the RESET_REG tail is read only when present
/// (absent fields report as 0).
pub fn parse_fadt(bytes: &[u8]) -> Option<FadtInfo> {
    if !bytes.starts_with(b"FACP") || bytes.len() < 110 {
        return None;
    }
    let u32_at = |off: usize| -> Option<u32> {
        Some(u32::from_le_bytes(
            bytes.get(off..off + 4)?.try_into().ok()?,
        ))
    };
    let reset_address = match bytes.get(114..122) {
        Some(raw) => u64::from_le_bytes(raw.try_into().ok()?),
        None => 0,
    };
    Some(FadtInfo {
        dsdt_address: u32_at(40)?,
        pm1a_evt_blk: u32_at(56)?,
        pm1a_cnt_blk: u32_at(64)?,
        pm1b_cnt_blk: u32_at(68)?,
        flags: u32_at(106)?,
        reset_register_space: bytes.get(110).copied().unwrap_or(0),
        reset_value: bytes.get(122).copied().unwrap_or(0),
        reset_address,
    })
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// AML PkgLength field size in bytes from its lead byte
/// (low 6 bits are value bits, top 2 bits count follow bytes).
fn aml_pkg_length_size(lead: u8) -> usize {
    1 + usize::from(lead >> 6)
}

/// Read one AML integer constant (ZeroOp/OneOp/ByteConst/
/// WordConst/DWordConst/QWordConst) starting at `*pos`.
fn read_aml_integer(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    let op = *bytes.get(*pos)?;
    *pos += 1;
    match op {
        0x00 => Some(0),
        0x01 => Some(1),
        0x0A => {
            let v = *bytes.get(*pos)?;
            *pos += 1;
            Some(u64::from(v))
        }
        0x0B => {
            let s = bytes.get(*pos..*pos + 2)?;
            *pos += 2;
            Some(u64::from(u16::from_le_bytes(s.try_into().ok()?)))
        }
        0x0C => {
            let s = bytes.get(*pos..*pos + 4)?;
            *pos += 4;
            Some(u64::from(u32::from_le_bytes(s.try_into().ok()?)))
        }
        0x0E => {
            let s = bytes.get(*pos..*pos + 8)?;
            *pos += 8;
            Some(u64::from_le_bytes(s.try_into().ok()?))
        }
        _ => None,
    }
}

/// Try to parse the Package object that must follow an `_S5`
/// name segment at `name_pos`, extracting its first two
/// integer elements as the (SLP_TYPa, SLP_TYPb) sleep values.
fn try_parse_s5_package(dsdt: &[u8], name_pos: usize) -> Option<(u8, u8)> {
    let mut pos = name_pos.checked_add(4)?;
    if *dsdt.get(pos)? != 0x12 {
        return None; // not a PackageOp (0x12)
    }
    pos += 1;
    let lead = *dsdt.get(pos)?;
    pos += aml_pkg_length_size(lead);
    let count = *dsdt.get(pos)?;
    if count < 2 {
        return None;
    }
    pos += 1;
    let type_a = read_aml_integer(dsdt, &mut pos)?;
    let type_b = read_aml_integer(dsdt, &mut pos)?;
    if type_a > 7 || type_b > 7 {
        return None; // valid sleep types are 0..=7 (0 = unsupported)
    }
    // Note: (0, 0) is a legitimate declaration on some
    // firmware (QEMU's generated DSDT declares _S5 types as 0
    // and its PM1_CNT handler treats SLP_TYP=0 as soft-off),
    // so zero types are returned like any other value.
    Some((type_a as u8, type_b as u8))
}

/// Find the `_S5` object's sleep-type package in a DSDT AML
/// blob. Scans for the "_S5" name segment; a candidate only
/// counts when a well-formed two-integer Package follows it
/// (both values <= 7), so stray bytes/strings cannot produce
/// a false positive — the first valid definition wins.
pub fn find_s5_sleep_types(dsdt: &[u8]) -> Option<(u8, u8)> {
    let needle: &[u8] = b"_S5";
    let mut search_from = 0usize;
    while search_from + needle.len() <= dsdt.len() {
        let rel = find_subslice(dsdt.get(search_from..)?, needle)?;
        let name_pos = search_from + rel;
        search_from = name_pos + 1;
        if let Some(types) = try_parse_s5_package(dsdt, name_pos) {
            return Some(types);
        }
    }
    None
}

/// True when the 4-character AML name segment (e.g. `_BST`,
/// `_BIF`, `BAT0`) appears anywhere in the AML blob.
pub fn aml_name_present(dsdt: &[u8], segment: &[u8; 4]) -> bool {
    find_subslice(dsdt, segment).is_some()
}

/// PM1_CNT value that requests sleep type `slp_typ`:
/// SLP_TYP in bits 12:10, SLP_EN (bit 13) set.
pub fn s5_pm1_cnt_value(slp_typ: u8) -> u16 {
    ((u16::from(slp_typ) & 0x7) << 10) | (1 << 13)
}

/// MMIO base address from an HPET table's base-address GAS
/// (system-memory space only; see layout notes in the body).
pub fn hpet_base_address(table: &[u8]) -> Option<u64> {
    if !table.starts_with(b"HPET") || table.len() < 52 {
        return None;
    }
    // Spec layout: 36-byte header, 32-bit Event Timer Block
    // Identifier, GAS at offset 40 (space byte; address at 44).
    // Some firmware pads the identifier to 64 bits (GAS at 44,
    // address at 48); that layout is accepted too when the spec
    // layout does not yield a sane (nonzero, page-aligned,
    // sub-4GiB) memory base.
    let sane = |addr: u64| addr != 0 && addr < 0x1_0000_0000 && addr & 0xFFF == 0;
    if table[40] == 0 {
        if let Some(raw) = table.get(44..52) {
            let addr = u64::from_le_bytes(raw.try_into().ok()?);
            if sane(addr) {
                return Some(addr);
            }
        }
    }
    if table.len() >= 56 && table[44] == 0 {
        let addr = u64::from_le_bytes(table.get(48..56)?.try_into().ok()?);
        if sane(addr) {
            return Some(addr);
        }
    }
    None
}

/// Number of timers from an HPET capabilities register
/// (bits 36:32 hold count-1).
pub fn hpet_num_timers(capabilities: u64) -> u32 {
    (((capabilities >> 32) & 0x1F) + 1) as u32
}

/// Count present PCI functions across all buses, mirroring
/// `find_pci_device`'s multifunction walk.
pub fn count_pci_functions<C: PciConfigSpace>(cfg: &C) -> usize {
    let mut count = 0usize;
    for bus in 0..=255u8 {
        for device in 0..32u8 {
            let loc0 = PciLoc {
                bus,
                device,
                function: 0,
            };
            let info0 = read_pci_device(cfg, loc0);
            if info0.vendor_id == 0xFFFF {
                continue;
            }
            count += 1;
            if info0.header_type & 0x80 != 0 {
                for function in 1..8u8 {
                    let loc = PciLoc {
                        bus,
                        device,
                        function,
                    };
                    if read_pci_device(cfg, loc).vendor_id != 0xFFFF {
                        count += 1;
                    }
                }
            }
        }
    }
    count
}

/// Vertical pitch between window content lines (px).
pub const CONTENT_PITCH: i32 = 24;
/// Terminal prompt prefix drawn before the input line.
pub const TERM_PROMPT: &str = "user@superOS:~$ ";
/// Max characters held in the terminal input buffer.
pub const TERM_INPUT_MAX: usize = 32;
/// History lines retained behind the terminal prompt (the
/// prompt itself always gets the next line slot).
pub const TERM_HISTORY_MAX: usize = 7;

/// One entry in a Files-window directory listing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FilesEntry {
    /// Entry name bytes (8.3 FAT names from the ESP).
    pub name: [u8; 24],
    /// Valid name byte count.
    pub len: u8,
    /// File size in bytes (0 for directories).
    pub size: u32,
    /// True for directories.
    pub is_dir: bool,
}

impl FilesEntry {
    /// Empty entry (len 0).
    pub const EMPTY: Self = Self {
        name: [0; 24],
        len: 0,
        size: 0,
        is_dir: false,
    };

    /// Build an entry from a name/size/kind triple.
    pub fn new(name: &str, size: u32, is_dir: bool) -> Self {
        let mut e = Self::EMPTY;
        let bytes = name.as_bytes();
        let n = bytes.len().min(e.name.len());
        e.name[..n].copy_from_slice(&bytes[..n]);
        e.len = n as u8;
        e.size = size;
        e.is_dir = is_dir;
        e
    }

    /// Entry name as UTF-8 ("" on invalid bytes).
    pub fn name_str(&self) -> &str {
        let end = (self.len as usize).min(self.name.len());
        core::str::from_utf8(&self.name[..end]).unwrap_or("")
    }
}

/// Kernel-supplied system facts shown by the About window and
/// answered by the Terminal (`ip`, `devices`, `uptime`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SystemInfo {
    /// IPv4 summary line ("10.0.2.15/24 gw 10.0.2.2").
    pub ip: [u8; 48],
    /// Valid ip byte count.
    pub ip_len: u8,
    /// CPU description ("x86_64 UEFI", or the CPUID brand).
    pub cpu: [u8; 32],
    /// Valid cpu byte count.
    pub cpu_len: u8,
    /// Entries on the ESP root volume.
    pub esp_entries: usize,
    /// Initialised devices / total devices in the registry.
    pub devices_ready: usize,
    pub devices_total: usize,
    /// Ring-3 user tasks.
    pub tasks: usize,
    /// Configured user name (from /SUPEROS.CFG, M20).
    pub user: [u8; 16],
    /// Valid user byte count.
    pub user_len: u8,
}

impl SystemInfo {
    /// All-zero info (About falls back to placeholder text).
    pub const EMPTY: Self = Self {
        ip: [0; 48],
        ip_len: 0,
        cpu: [0; 32],
        cpu_len: 0,
        esp_entries: 0,
        devices_ready: 0,
        devices_total: 0,
        tasks: 0,
        user: [0; 16],
        user_len: 0,
    };

    /// Build from plain values (strings truncated to fit).
    pub fn new(
        ip: &str,
        cpu: &str,
        esp_entries: usize,
        devices_ready: usize,
        devices_total: usize,
        tasks: usize,
    ) -> Self {
        let mut s = Self::EMPTY;
        let ib = ip.as_bytes();
        let n = ib.len().min(s.ip.len());
        s.ip[..n].copy_from_slice(&ib[..n]);
        s.ip_len = n as u8;
        let cb = cpu.as_bytes();
        let n = cb.len().min(s.cpu.len());
        s.cpu[..n].copy_from_slice(&cb[..n]);
        s.cpu_len = n as u8;
        s.esp_entries = esp_entries;
        s.devices_ready = devices_ready;
        s.devices_total = devices_total;
        s.tasks = tasks;
        s
    }

    /// IP summary as UTF-8 ("" when unset).
    pub fn ip_str(&self) -> &str {
        let end = (self.ip_len as usize).min(self.ip.len());
        core::str::from_utf8(&self.ip[..end]).unwrap_or("")
    }

    /// CPU description as UTF-8 ("" when unset).
    pub fn cpu_str(&self) -> &str {
        let end = (self.cpu_len as usize).min(self.cpu.len());
        core::str::from_utf8(&self.cpu[..end]).unwrap_or("")
    }

    /// Set the configured user name (truncated to fit).
    pub fn set_user(&mut self, user: &[u8]) {
        self.user = [0; 16];
        let n = user.len().min(15);
        self.user[..n].copy_from_slice(&user[..n]);
        self.user_len = n as u8;
    }

    /// Configured user name as UTF-8 ("" when unset).
    pub fn user_str(&self) -> &str {
        let end = (self.user_len as usize).min(self.user.len());
        core::str::from_utf8(&self.user[..end]).unwrap_or("")
    }
}

/// Append a decimal `u64` to a fixed content line at `pos`.
fn line_put_dec64(dst: &mut [u8; CONTENT_LINE_MAX], pos: &mut usize, mut v: u64) {
    let mut tmp = [0u8; 20];
    let mut n = 0usize;
    if v == 0 {
        tmp[0] = b'0';
        n = 1;
    }
    while v > 0 {
        tmp[n] = b'0' + (v % 10) as u8;
        n += 1;
        v /= 10;
    }
    while n > 0 {
        n -= 1;
        if *pos < dst.len() {
            dst[*pos] = tmp[n];
            *pos += 1;
        }
    }
}

fn line_put_ipv4(dst: &mut [u8; CONTENT_LINE_MAX], pos: &mut usize, ip: Ipv4Addr) {
    let mut buf = [0u8; 16];
    let n = format_ipv4(ip, &mut buf);
    if let Ok(s) = core::str::from_utf8(&buf[..n]) {
        line_put(dst, pos, s);
    }
}

/// Append `s` to a fixed content line at `pos` (clamped).
fn line_put(dst: &mut [u8; CONTENT_LINE_MAX], pos: &mut usize, s: &str) {
    for &b in s.as_bytes() {
        if *pos < dst.len() {
            dst[*pos] = b;
            *pos += 1;
        }
    }
}

/// Append a decimal `u32` to a fixed content line at `pos`.
fn line_put_dec(dst: &mut [u8; CONTENT_LINE_MAX], pos: &mut usize, mut v: u32) {
    let mut tmp = [0u8; 10];
    let mut n = 0usize;
    if v == 0 {
        tmp[0] = b'0';
        n = 1;
    } else {
        while v > 0 && n < tmp.len() {
            tmp[n] = b'0' + (v % 10) as u8;
            v /= 10;
            n += 1;
        }
    }
    while n > 0 {
        n -= 1;
        if *pos < dst.len() {
            dst[*pos] = tmp[n];
            *pos += 1;
        }
    }
}

/// Close-button hit rectangle for a window: the rightmost of
/// the three title-bar control squares painted by
/// `paint_windows` (12×12 at `right-16, y+8`).
pub fn window_close_rect(win: &Window) -> Rect {
    Rect::new(win.rect.right() - 16, win.rect.y + 8, 12, 12)
}

/// One task's scheduler statistics for the Task Monitor
/// app (M47); `state` uses the kernel's TASK_* codes
/// (0 free, 1 ready, 2 running, 3 finished, 4 faulted).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TaskStat {
    /// Task id.
    pub id: u8,
    /// Scheduler state code.
    pub state: u8,
    /// LAPIC ticks consumed.
    pub ticks: u32,
    /// Times switched in.
    pub switches: u32,
}

impl TaskStat {
    /// Zero statistic (free-slot placeholder).
    pub const EMPTY: TaskStat = TaskStat {
        id: 0,
        state: 0,
        ticks: 0,
        switches: 0,
    };
}

/// Maximum task statistics one monitor snapshot carries.
pub const TASK_STAT_MAX: usize = 32;

/// Live system-monitor snapshot (M42): network identity,
/// indicator state, frame counters, and uptime. The shell
/// loop rebuilds it from kernel statics and hands it to
/// `Desktop::set_system_monitor`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MonitorInfo {
    /// Configured IPv4 address.
    pub ip: Ipv4Addr,
    /// Subnet mask.
    pub mask: Ipv4Addr,
    /// Default gateway.
    pub gateway: Ipv4Addr,
    /// DNS server the stack uses (M37).
    pub dns: Ipv4Addr,
    /// Taskbar indicator state.
    pub indicator: NetIndicator,
    /// Frames transmitted since boot.
    pub tx_packets: u64,
    /// Bytes transmitted since boot (Ethernet frames).
    pub tx_bytes: u64,
    /// Frames received since boot.
    pub rx_packets: u64,
    /// Bytes received since boot (Ethernet frames).
    pub rx_bytes: u64,
    /// Seconds since boot (PIT).
    pub uptime_secs: u32,
}

impl MonitorInfo {
    /// All-zero snapshot (offline, no traffic).
    pub const EMPTY: MonitorInfo = MonitorInfo {
        ip: [0, 0, 0, 0],
        mask: [0, 0, 0, 0],
        gateway: [0, 0, 0, 0],
        dns: [0, 0, 0, 0],
        indicator: NetIndicator::Offline,
        tx_packets: 0,
        tx_bytes: 0,
        rx_packets: 0,
        rx_bytes: 0,
        uptime_secs: 0,
    };
}

/// Taskbar network indicator state (M39): whether the
/// stack has an IPv4 address and has resolved its gateway.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum NetIndicator {
    /// No IPv4 configured (no link, DHCP, or fallback).
    Offline = 0,
    /// IPv4 configured, gateway not yet ARP-resolved.
    Local = 1,
    /// IPv4 configured and gateway resolved (reachable).
    Online = 2,
}

impl NetIndicator {
    /// Derive the indicator from stack facts.
    pub fn from_parts(ip_configured: bool, gateway_resolved: bool) -> Self {
        if !ip_configured {
            NetIndicator::Offline
        } else if gateway_resolved {
            NetIndicator::Online
        } else {
            NetIndicator::Local
        }
    }
}

/// The desktop shell: window manager + icons + taskbar +
/// start menu + per-app window contents.
#[derive(Clone, Debug)]
pub struct Desktop {
    wm: WindowManager,
    icons: [Option<DesktopIcon>; 8],
    icon_count: usize,
    next_icon_id: u32,
    selected_icon: Option<u32>,
    start_open: bool,
    clock_secs: u32,
    net_indicator: NetIndicator,
    net_ip: Ipv4Addr,
    window_apps: [Option<(u32, AppKind)>; MAX_WINDOWS],
    sys: SystemInfo,
    terminal_lines: [[u8; CONTENT_LINE_MAX]; CONTENT_LINES],
    terminal_count: usize,
    term_input: [u8; TERM_INPUT_MAX],
    term_input_len: usize,
    files_path: [u8; 64],
    files_path_len: u8,
    files_entries: [FilesEntry; 8],
    files_count: usize,
    viewing_file: bool,
    view_name: [u8; 24],
    view_name_len: u8,
    view_lines: [[u8; CONTENT_LINE_MAX]; CONTENT_LINES],
    view_count: usize,
    about_lines: [[u8; CONTENT_LINE_MAX]; CONTENT_LINES],
    about_count: usize,
    monitor_info: MonitorInfo,
    monitor_lines: [[u8; CONTENT_LINE_MAX]; CONTENT_LINES],
    monitor_count: usize,
    task_lines: [[u8; CONTENT_LINE_MAX]; CONTENT_LINES],
    task_count: usize,
    drag_id: Option<u32>,
    drag_last_x: i32,
    drag_last_y: i32,
    press_close: Option<u32>,
    install_requested: bool,
    install_status: InstallStatus,
    pending_note: [u8; TERM_INPUT_MAX],
    pending_note_len: usize,
    note_requested: bool,
    del_requested: bool,
    pending_path: [u8; TERM_INPUT_MAX],
    pending_path_len: usize,
    pending_path2: [u8; TERM_INPUT_MAX],
    pending_path2_len: usize,
    mkdir_requested: bool,
    rename_requested: bool,
    rmdir_requested: bool,
    accent: u32,
    config_save: ConfigSaveStatus,
    profiles: [[u8; 16]; 4],
    profile_count: usize,
    switch_requested: bool,
    poweroff_requested: bool,
}

impl Default for Desktop {
    fn default() -> Self {
        Self::new()
    }
}

impl Desktop {
    /// An empty desktop (no windows/icons yet).
    pub fn new() -> Self {
        Self {
            wm: WindowManager::new(),
            icons: [None; 8],
            icon_count: 0,
            next_icon_id: 1,
            selected_icon: None,
            start_open: false,
            clock_secs: 0,
            net_indicator: NetIndicator::Offline,
            net_ip: [0, 0, 0, 0],
            window_apps: [None; MAX_WINDOWS],
            sys: SystemInfo::EMPTY,
            terminal_lines: [[0; CONTENT_LINE_MAX]; CONTENT_LINES],
            terminal_count: 0,
            term_input: [0; TERM_INPUT_MAX],
            term_input_len: 0,
            files_path: [0; 64],
            files_path_len: 0,
            files_entries: [FilesEntry::EMPTY; 8],
            files_count: 0,
            viewing_file: false,
            view_name: [0; 24],
            view_name_len: 0,
            view_lines: [[0; CONTENT_LINE_MAX]; CONTENT_LINES],
            view_count: 0,
            about_lines: [[0; CONTENT_LINE_MAX]; CONTENT_LINES],
            about_count: 0,
            monitor_info: MonitorInfo::EMPTY,
            monitor_lines: [[0; CONTENT_LINE_MAX]; CONTENT_LINES],
            monitor_count: 0,
            task_lines: [[0; CONTENT_LINE_MAX]; CONTENT_LINES],
            task_count: 0,
            drag_id: None,
            drag_last_x: 0,
            drag_last_y: 0,
            press_close: None,
            install_requested: false,
            install_status: InstallStatus::NotRun,
            pending_note: [0; TERM_INPUT_MAX],
            pending_note_len: 0,
            note_requested: false,
            del_requested: false,
            pending_path: [0; TERM_INPUT_MAX],
            pending_path_len: 0,
            pending_path2: [0; TERM_INPUT_MAX],
            pending_path2_len: 0,
            mkdir_requested: false,
            rename_requested: false,
            rmdir_requested: false,
            accent: 0,
            config_save: ConfigSaveStatus::Idle,
            profiles: [[0; 16]; 4],
            profile_count: 0,
            switch_requested: false,
            poweroff_requested: false,
        }
    }

    /// The underlying window manager.
    pub fn wm(&self) -> &WindowManager {
        &self.wm
    }

    /// Mutable window manager (kernel-driven arrangement).
    pub fn wm_mut(&mut self) -> &mut WindowManager {
        &mut self.wm
    }

    /// The start menu is currently open.
    pub fn start_open(&self) -> bool {
        self.start_open
    }

    /// Currently selected icon id, if any.
    pub fn selected_icon(&self) -> Option<u32> {
        self.selected_icon
    }

    /// Add a desktop icon with its glyph cell at `(x, y)`.
    pub fn add_icon(&mut self, kind: IconKind, label: &str, x: i32, y: i32) -> Option<u32> {
        if self.icon_count >= self.icons.len() {
            return None;
        }
        let id = self.next_icon_id;
        self.next_icon_id += 1;
        let mut icon = DesktopIcon {
            id,
            kind,
            label: [0; 24],
            label_len: 0,
            rect: Rect::new(x, y, 56, 92),
        };
        let bytes = label.as_bytes();
        let n = bytes.len().min(icon.label.len());
        icon.label[..n].copy_from_slice(&bytes[..n]);
        icon.label_len = n as u8;
        icon.rect.w = (n as i32 * 16 + 8).max(56);
        self.icons[self.icon_count] = Some(icon);
        self.icon_count += 1;
        Some(id)
    }

    /// Hit rectangle of an icon id.
    pub fn icon_rect(&self, id: u32) -> Option<Rect> {
        self.icons
            .iter()
            .flatten()
            .find(|i| i.id == id)
            .map(|i| i.rect)
    }

    /// Set the taskbar clock (seconds since boot).
    pub fn set_clock_secs(&mut self, secs: u32) {
        self.clock_secs = secs;
    }

    /// Set the taskbar network indicator (M39).
    pub fn set_net_status(&mut self, state: NetIndicator, ip: Ipv4Addr) {
        self.net_indicator = state;
        self.net_ip = ip;
    }

    /// Install a fresh system-monitor snapshot (M42) and
    /// regenerate the monitor window body lines from it.
    pub fn set_system_monitor(&mut self, info: MonitorInfo) {
        self.monitor_info = info;
        self.monitor_count = 8;
        let mut line = [0u8; CONTENT_LINE_MAX];
        let mut pos = 0usize;
        line_put(&mut line, &mut pos, "State: ");
        line_put(
            &mut line,
            &mut pos,
            match info.indicator {
                NetIndicator::Offline => "offline",
                NetIndicator::Local => "local",
                NetIndicator::Online => "online",
            },
        );
        self.monitor_lines[0] = line;
        let mut put_ip_line = |slot: usize, label: &str, ip: Ipv4Addr| {
            let mut line = [0u8; CONTENT_LINE_MAX];
            let mut pos = 0usize;
            line_put(&mut line, &mut pos, label);
            line_put_ipv4(&mut line, &mut pos, ip);
            self.monitor_lines[slot] = line;
        };
        put_ip_line(1, "IPv4 ", info.ip);
        put_ip_line(2, "Netmask ", info.mask);
        put_ip_line(3, "Gateway ", info.gateway);
        put_ip_line(4, "DNS ", info.dns);
        let mut put_counters = |slot: usize, label: &str, packets: u64, bytes: u64| {
            let mut line = [0u8; CONTENT_LINE_MAX];
            let mut pos = 0usize;
            line_put(&mut line, &mut pos, label);
            line_put_dec64(&mut line, &mut pos, packets);
            line_put(&mut line, &mut pos, " pkts ");
            line_put_dec64(&mut line, &mut pos, bytes);
            line_put(&mut line, &mut pos, " B");
            self.monitor_lines[slot] = line;
        };
        put_counters(5, "TX ", info.tx_packets, info.tx_bytes);
        put_counters(6, "RX ", info.rx_packets, info.rx_bytes);
        let mut line = [0u8; CONTENT_LINE_MAX];
        let mut pos = 0usize;
        let mut hm = [0u8; 8];
        let n = format_hms(info.uptime_secs, &mut hm);
        line_put(&mut line, &mut pos, "Uptime ");
        if let Ok(s) = core::str::from_utf8(&hm[..n]) {
            line_put(&mut line, &mut pos, s);
        }
        self.monitor_lines[7] = line;
    }

    /// Install a task-statistics snapshot (M47) and
    /// regenerate the eight Task Monitor summary lines.
    pub fn set_task_monitor(&mut self, stats: &[TaskStat]) {
        let mut running = 0u64;
        let mut ready = 0u64;
        let mut finished = 0u64;
        let mut faulted = 0u64;
        let mut ticks = 0u64;
        let mut switches = 0u64;
        let mut top = TaskStat::EMPTY;
        for st in stats {
            match st.state {
                1 => ready += 1,
                2 => running += 1,
                3 => finished += 1,
                4 => faulted += 1,
                _ => {}
            }
            ticks += u64::from(st.ticks);
            switches += u64::from(st.switches);
            if st.ticks > top.ticks {
                top = *st;
            }
        }
        self.task_count = 8;
        let mut put = |slot: usize, label: &str, v: u64| {
            let mut line = [0u8; CONTENT_LINE_MAX];
            let mut pos = 0usize;
            line_put(&mut line, &mut pos, label);
            line_put_dec64(&mut line, &mut pos, v);
            self.task_lines[slot] = line;
        };
        put(0, "Tasks ", stats.len() as u64);
        put(1, "Running ", running);
        put(2, "Ready ", ready);
        put(3, "Finished ", finished);
        put(4, "Faulted ", faulted);
        put(5, "Ticks ", ticks);
        put(6, "Switches ", switches);
        let mut line = [0u8; CONTENT_LINE_MAX];
        let mut pos = 0usize;
        line_put(&mut line, &mut pos, "Top T");
        line_put_dec64(&mut line, &mut pos, u64::from(top.id));
        line_put(&mut line, &mut pos, " ");
        line_put_dec64(&mut line, &mut pos, u64::from(top.ticks));
        line_put(&mut line, &mut pos, "t");
        self.task_lines[7] = line;
    }

    /// Terminal window text lines (truncated to fit).
    pub fn set_terminal_lines(&mut self, lines: &[&str]) {
        self.terminal_count = 0;
        self.term_input_len = 0;
        self.term_input = [0; TERM_INPUT_MAX];
        for line in lines {
            self.term_push_line(line);
        }
    }

    fn sync_apps(&mut self) {
        for slot in &mut self.window_apps {
            if let Some((id, _)) = *slot {
                if self.wm.get(id).is_none() {
                    *slot = None;
                }
            }
        }
    }

    /// App behind a window id, if tracked.
    pub fn app_of_window(&self, id: u32) -> Option<AppKind> {
        self.window_apps
            .iter()
            .flatten()
            .find(|(wid, _)| *wid == id)
            .map(|(_, app)| *app)
    }

    /// Open an app window (or focus it if already open).
    pub fn open_app(&mut self, app: AppKind, rect: Rect) -> Option<u32> {
        self.sync_apps();
        for slot in &self.window_apps {
            if let Some((id, kind)) = *slot {
                if kind == app && self.wm.get(id).is_some() {
                    self.wm.focus(id);
                    return Some(id);
                }
            }
        }
        let id = self.wm.create(rect, app.title(), app.body_color())?;
        for slot in &mut self.window_apps {
            if slot.is_none() {
                *slot = Some((id, app));
                break;
            }
        }
        self.wm.focus(id);
        Some(id)
    }

    /// Close a window by id (through the manager).
    pub fn close_window(&mut self, id: u32) -> bool {
        let ok = self.wm.close(id);
        self.sync_apps();
        ok
    }

    /// Focus the next window up the z-order (wrapping).
    pub fn focus_next(&mut self) -> bool {
        if self.wm.count() == 0 {
            return false;
        }
        let current = self
            .wm
            .focused()
            .and_then(|fid| {
                (0..self.wm.count()).find(|&z| self.wm.window_at_z(z).map(|w| w.id) == Some(fid))
            })
            .unwrap_or(usize::MAX);
        let next_z = if current + 1 >= self.wm.count() {
            0
        } else {
            current + 1
        };
        match self.wm.window_at_z(next_z) {
            Some(w) => self.wm.focus(w.id),
            None => false,
        }
    }

    /// Start-button rectangle for a screen of height `sh`.
    pub fn start_button_rect(sh: i32) -> Rect {
        Rect::new(8, sh - TASKBAR_H + 6, 88, 24)
    }

    /// Start-menu panel rectangle for screen height `sh`.
    pub fn start_menu_rect(sh: i32) -> Rect {
        Rect::new(
            8,
            sh - TASKBAR_H - MENU_ITEM_H * START_MENU.len() as i32,
            START_MENU_W,
            MENU_ITEM_H * START_MENU.len() as i32,
        )
    }

    /// Taskbar button rectangle for z-index `z`.
    pub fn taskbar_button_rect(z: usize, sh: i32) -> Rect {
        Rect::new(108 + z as i32 * 140, sh - TASKBAR_H + 6, 132, 24)
    }

    /// Route a click at `(x, y)` on a `sw`x`sh` screen.
    /// Focus side effects are applied immediately; the
    /// returned action tells the caller what happened.
    pub fn click(&mut self, x: i32, y: i32, sw: i32, sh: i32) -> DesktopAction {
        self.sync_apps();
        if Self::start_button_rect(sh).contains(x, y) {
            self.start_open = !self.start_open;
            return DesktopAction::ToggleStart;
        }
        if self.start_open {
            let menu = Self::start_menu_rect(sh);
            if menu.contains(x, y) {
                let idx = ((y - menu.y) / MENU_ITEM_H) as usize;
                self.start_open = false;
                return match START_MENU[idx] {
                    MenuEntry::App(app) => DesktopAction::OpenApp(app),
                    MenuEntry::Shutdown => DesktopAction::Shutdown,
                };
            }
        }
        let _ = sw;
        for z in 0..self.wm.count() {
            if Self::taskbar_button_rect(z, sh).contains(x, y) {
                if let Some(w) = self.wm.window_at_z(z) {
                    self.wm.focus(w.id);
                    return DesktopAction::FocusWindow(w.id);
                }
            }
        }
        for z in (0..self.wm.count()).rev() {
            if let Some(w) = self.wm.window_at_z(z) {
                if w.rect.contains(x, y) {
                    let id = w.id;
                    if window_close_rect(&w).contains(x, y) {
                        self.wm.focus(id);
                        self.wm.close(id);
                        self.sync_apps();
                        return DesktopAction::CloseWindow(id);
                    }
                    self.wm.focus(id);
                    if self.app_of_window(id) == Some(AppKind::Files) {
                        if let Some(action) = self.files_hit(&w, x, y) {
                            return action;
                        }
                    }
                    if self.app_of_window(id) == Some(AppKind::Install)
                        && Self::install_button_rect(&w.rect).contains(x, y)
                    {
                        return DesktopAction::InstallRequest;
                    }
                    if self.app_of_window(id) == Some(AppKind::Settings) {
                        for i in 0..ACCENT_COLORS.len() {
                            if Self::settings_swatch_rect(&w.rect, i).contains(x, y) {
                                self.accent = i as u32;
                                self.config_save = ConfigSaveStatus::Idle;
                                return DesktopAction::AccentRequest;
                            }
                        }
                    }
                    return DesktopAction::FocusWindow(id);
                }
            }
        }
        for icon in self.icons.iter().flatten() {
            if icon.rect.contains(x, y) {
                if self.selected_icon == Some(icon.id) {
                    self.selected_icon = None;
                    return DesktopAction::OpenApp(icon.kind.app());
                }
                self.selected_icon = Some(icon.id);
                return DesktopAction::SelectIcon(icon.id);
            }
        }
        self.start_open = false;
        self.selected_icon = None;
        DesktopAction::None
    }

    /// Install kernel-supplied system facts (About + Terminal).
    pub fn set_system_info(&mut self, info: SystemInfo) {
        self.sys = info;
    }

    /// Rebuild the About window lines from the system facts and
    /// the current clock. Called by `render` so the uptime line
    /// is always live.
    pub fn refresh_about(&mut self) {
        let sys = self.sys;
        let clock = self.clock_secs;
        self.about_count = 0;

        let mut line = [0u8; CONTENT_LINE_MAX];
        let mut pos = 0usize;
        line_put(&mut line, &mut pos, "SuperOS 1.9.0");
        self.about_push(&line);

        line = [0; CONTENT_LINE_MAX];
        pos = 0;
        line_put(
            &mut line,
            &mut pos,
            if sys.cpu_len > 0 {
                sys.cpu_str()
            } else {
                "x86_64 UEFI"
            },
        );
        self.about_push(&line);

        if sys.user_len > 0 {
            line = [0; CONTENT_LINE_MAX];
            pos = 0;
            line_put(&mut line, &mut pos, sys.user_str());
            self.about_push(&line);
        }

        line = [0; CONTENT_LINE_MAX];
        pos = 0;
        line_put(
            &mut line,
            &mut pos,
            if sys.ip_len > 0 {
                sys.ip_str()
            } else {
                "IPv4 none (network down)"
            },
        );
        self.about_push(&line);

        line = [0; CONTENT_LINE_MAX];
        pos = 0;
        line_put(&mut line, &mut pos, "Devices ");
        line_put_dec(&mut line, &mut pos, sys.devices_ready as u32);
        line_put(&mut line, &mut pos, "/");
        line_put_dec(&mut line, &mut pos, sys.devices_total as u32);
        self.about_push(&line);

        line = [0; CONTENT_LINE_MAX];
        pos = 0;
        line_put(&mut line, &mut pos, "Tasks ");
        line_put_dec(&mut line, &mut pos, sys.tasks as u32);
        self.about_push(&line);

        line = [0; CONTENT_LINE_MAX];
        pos = 0;
        line_put(&mut line, &mut pos, "ESP entries ");
        line_put_dec(&mut line, &mut pos, sys.esp_entries as u32);
        self.about_push(&line);

        line = [0; CONTENT_LINE_MAX];
        pos = 0;
        let mut hm = [0u8; 8];
        format_hms(clock, &mut hm);
        line_put(&mut line, &mut pos, "Uptime ");
        line_put(&mut line, &mut pos, core::str::from_utf8(&hm).unwrap_or(""));
        self.about_push(&line);

        line = [0; CONTENT_LINE_MAX];
        pos = 0;
        line_put(&mut line, &mut pos, "M15 Audio and Multimedia");
        self.about_push(&line);
    }

    fn about_push(&mut self, line: &[u8; CONTENT_LINE_MAX]) {
        if self.about_count < self.about_lines.len() {
            self.about_lines[self.about_count] = *line;
            self.about_count += 1;
        }
    }

    /// Append one line to the terminal history, scrolling the
    /// oldest line out when the history is full. The prompt
    /// line is always drawn after the retained history.
    pub fn term_push_line(&mut self, text: &str) {
        if self.terminal_count >= TERM_HISTORY_MAX {
            self.terminal_lines.copy_within(1..self.terminal_count, 0);
            self.terminal_count -= 1;
        }
        let slot = &mut self.terminal_lines[self.terminal_count];
        let bytes = text.as_bytes();
        let n = bytes.len().min(CONTENT_LINE_MAX);
        slot[..n].copy_from_slice(&bytes[..n]);
        slot[n..].fill(0);
        self.terminal_count += 1;
    }

    /// Current terminal input being typed (prompt excluded).
    pub fn terminal_input_str(&self) -> &str {
        let n = self.term_input_len.min(TERM_INPUT_MAX);
        core::str::from_utf8(&self.term_input[..n]).unwrap_or("")
    }

    /// One retained terminal history line, by index.
    /// About window line `i` as text (None when out of range).
    pub fn about_line(&self, i: usize) -> Option<&str> {
        if i < self.about_count {
            self.about_lines.get(i).map(line_str)
        } else {
            None
        }
    }

    pub fn terminal_line(&self, i: usize) -> Option<&str> {
        if i < self.terminal_count {
            self.terminal_lines.get(i).map(line_str)
        } else {
            None
        }
    }

    /// Number of retained terminal history lines.
    pub fn terminal_history_count(&self) -> usize {
        self.terminal_count
    }

    fn focused_app(&self) -> Option<AppKind> {
        self.wm.focused().and_then(|id| self.app_of_window(id))
    }

    /// Route one keyboard event into the shell. Tab cycles
    /// window focus, Esc closes the start menu, and when the
    /// Terminal is focused, printable keys edit its input line
    /// and Enter executes the command.
    pub fn key_event(&mut self, ev: KeyEvent) -> DesktopAction {
        if !ev.pressed {
            return DesktopAction::None;
        }
        self.sync_apps();
        match ev.ascii {
            27 => {
                self.start_open = false;
                self.selected_icon = None;
                DesktopAction::None
            }
            b'\t' => {
                if self.focus_next() {
                    match self.wm.focused() {
                        Some(id) => DesktopAction::FocusWindow(id),
                        None => DesktopAction::None,
                    }
                } else {
                    DesktopAction::None
                }
            }
            b'\n' => {
                if self.focused_app() == Some(AppKind::Terminal) {
                    self.execute_terminal();
                    if self.install_requested {
                        self.install_requested = false;
                        return DesktopAction::InstallRequest;
                    }
                    if self.note_requested {
                        self.note_requested = false;
                        return DesktopAction::NoteRequest;
                    }
                    if self.del_requested {
                        self.del_requested = false;
                        return DesktopAction::DeleteNoteRequest;
                    }
                    if self.mkdir_requested {
                        self.mkdir_requested = false;
                        return DesktopAction::MkdirRequest;
                    }
                    if self.rename_requested {
                        self.rename_requested = false;
                        return DesktopAction::RenameRequest;
                    }
                    if self.rmdir_requested {
                        self.rmdir_requested = false;
                        return DesktopAction::RmdirRequest;
                    }
                    if self.switch_requested {
                        self.switch_requested = false;
                        return DesktopAction::SwitchUserRequest;
                    }
                    if self.poweroff_requested {
                        self.poweroff_requested = false;
                        return DesktopAction::PoweroffRequest;
                    }
                }
                DesktopAction::None
            }
            8 => {
                if self.focused_app() == Some(AppKind::Terminal) && self.term_input_len > 0 {
                    self.term_input_len -= 1;
                }
                DesktopAction::None
            }
            32..=126 => {
                if self.focused_app() == Some(AppKind::Terminal)
                    && self.term_input_len < TERM_INPUT_MAX
                {
                    self.term_input[self.term_input_len] = ev.ascii;
                    self.term_input_len += 1;
                }
                DesktopAction::None
            }
            _ => DesktopAction::None,
        }
    }

    /// Execute the terminal input line: echo it into the
    /// history, clear the input, then run the command.
    fn execute_terminal(&mut self) {
        // Snapshot echo line, command word and argument into
        // locals so the appends below need no borrows of self.
        let input_len = self.term_input_len.min(TERM_INPUT_MAX);
        let mut echo = [0u8; CONTENT_LINE_MAX];
        echo[..TERM_PROMPT.len()].copy_from_slice(TERM_PROMPT.as_bytes());
        echo[TERM_PROMPT.len()..TERM_PROMPT.len() + input_len]
            .copy_from_slice(&self.term_input[..input_len]);
        let echo_len = TERM_PROMPT.len() + input_len;

        let split = self.term_input[..input_len]
            .iter()
            .position(|&b| b == b' ')
            .unwrap_or(input_len);
        let mut cmd = [0u8; TERM_INPUT_MAX];
        cmd[..split].copy_from_slice(&self.term_input[..split]);
        let cmd_len = split;

        let mut arg_start = split;
        while arg_start < input_len && self.term_input[arg_start] == b' ' {
            arg_start += 1;
        }
        let mut arg = [0u8; TERM_INPUT_MAX];
        let arg_len = input_len - arg_start;
        arg[..arg_len].copy_from_slice(&self.term_input[arg_start..input_len]);

        self.term_input_len = 0;
        self.term_input = [0; TERM_INPUT_MAX];

        let cmd = &cmd[..cmd_len];
        if cmd == b"clear" {
            self.terminal_count = 0;
            return;
        }

        let echo_text = core::str::from_utf8(&echo[..echo_len]).unwrap_or("");
        self.term_push_line(echo_text);

        if cmd == b"help" {
            self.term_push_line("cmds: help echo ip ls ver uptime devices clear");
            self.term_push_line("install - install SuperOS to a target disk");
            self.term_push_line("note <text> / del - NOTE.TXT file ops");
            self.term_push_line("mkdir <dir> / mv <src> <dst> / rmdir <dir>");
            self.term_push_line("switch <user> - switch user profile");
            self.term_push_line("poweroff - shut down (ACPI S5)");
        } else if cmd == b"echo" {
            let arg_text = core::str::from_utf8(&arg[..arg_len]).unwrap_or("");
            self.term_push_line(arg_text);
        } else if cmd == b"ip" {
            let sys = self.sys;
            if sys.ip_len > 0 {
                self.term_push_line(sys.ip_str());
            } else {
                self.term_push_line("ip: none (network down)");
            }
        } else if cmd == b"ls" {
            let entries = self.files_entries;
            let count = self.files_count.min(entries.len());
            if count == 0 {
                self.term_push_line("(empty)");
            } else {
                for entry in entries[..count].iter() {
                    let mut line = [0u8; CONTENT_LINE_MAX];
                    let mut pos = 0usize;
                    line_put(&mut line, &mut pos, entry.name_str());
                    if entry.is_dir && entry.name_str() != ".." {
                        line_put(&mut line, &mut pos, "/");
                    }
                    let text = core::str::from_utf8(&line[..pos]).unwrap_or("");
                    self.term_push_line(text);
                }
            }
        } else if cmd == b"install" {
            self.install_requested = true;
            self.term_push_line("install: starting installer...");
        } else if cmd == b"note" {
            if arg_len == 0 {
                self.term_push_line("note: usage: note <text>");
            } else {
                self.pending_note = [0; TERM_INPUT_MAX];
                self.pending_note[..arg_len].copy_from_slice(&arg[..arg_len]);
                self.pending_note_len = arg_len;
                self.note_requested = true;
                self.term_push_line("note: writing NOTE.TXT...");
            }
        } else if cmd == b"del" {
            self.del_requested = true;
            self.term_push_line("del: removing NOTE.TXT...");
        } else if cmd == b"mkdir" {
            if arg_len == 0 {
                self.term_push_line("mkdir: usage: mkdir <dir>");
            } else {
                self.pending_path = [0; TERM_INPUT_MAX];
                self.pending_path[..arg_len].copy_from_slice(&arg[..arg_len]);
                self.pending_path_len = arg_len;
                self.mkdir_requested = true;
                self.term_push_line("mkdir: creating directory...");
            }
        } else if cmd == b"rmdir" {
            if arg_len == 0 {
                self.term_push_line("rmdir: usage: rmdir <dir>");
            } else {
                self.pending_path = [0; TERM_INPUT_MAX];
                self.pending_path[..arg_len].copy_from_slice(&arg[..arg_len]);
                self.pending_path_len = arg_len;
                self.rmdir_requested = true;
                self.term_push_line("rmdir: removing directory...");
            }
        } else if cmd == b"poweroff" {
            self.poweroff_requested = true;
            self.term_push_line("poweroff: shutting down...");
        } else if cmd == b"switch" {
            // First token of the argument is the profile name.
            let end = arg[..arg_len]
                .iter()
                .position(|&b| b == b' ')
                .unwrap_or(arg_len);
            if end == 0 {
                self.term_push_line("switch: usage: switch <user>");
            } else {
                self.pending_path = [0; TERM_INPUT_MAX];
                self.pending_path[..end].copy_from_slice(&arg[..end]);
                self.pending_path_len = end;
                self.switch_requested = true;
                self.term_push_line("switch: switching user...");
            }
        } else if cmd == b"mv" {
            let sp = arg[..arg_len].iter().position(|&b| b == b' ');
            let mut dst_start = arg_len;
            if let Some(pos) = sp {
                dst_start = pos + 1;
                while dst_start < arg_len && arg[dst_start] == b' ' {
                    dst_start += 1;
                }
            }
            if sp == Some(0) || dst_start >= arg_len {
                self.term_push_line("mv: usage: mv <src> <dst>");
            } else {
                let src_len = sp.unwrap_or(arg_len);
                self.pending_path = [0; TERM_INPUT_MAX];
                self.pending_path[..src_len].copy_from_slice(&arg[..src_len]);
                self.pending_path_len = src_len;
                self.pending_path2 = [0; TERM_INPUT_MAX];
                let dst_len = arg_len - dst_start;
                self.pending_path2[..dst_len].copy_from_slice(&arg[dst_start..arg_len]);
                self.pending_path2_len = dst_len;
                self.rename_requested = true;
                self.term_push_line("mv: moving...");
            }
        } else if cmd == b"ver" {
            self.term_push_line(SUPEROS_VERSION_LINE);
        } else if cmd == b"uptime" {
            let mut hm = [0u8; 8];
            format_hms(self.clock_secs, &mut hm);
            let mut line = [0u8; CONTENT_LINE_MAX];
            let mut pos = 0usize;
            line_put(&mut line, &mut pos, "uptime ");
            line_put(&mut line, &mut pos, core::str::from_utf8(&hm).unwrap_or(""));
            let text = core::str::from_utf8(&line[..pos]).unwrap_or("");
            self.term_push_line(text);
        } else if cmd == b"devices" {
            let sys = self.sys;
            let mut line = [0u8; CONTENT_LINE_MAX];
            let mut pos = 0usize;
            line_put(&mut line, &mut pos, "devices ");
            line_put_dec(&mut line, &mut pos, sys.devices_ready as u32);
            line_put(&mut line, &mut pos, "/");
            line_put_dec(&mut line, &mut pos, sys.devices_total as u32);
            let text = core::str::from_utf8(&line[..pos]).unwrap_or("");
            self.term_push_line(text);
        } else if cmd.is_empty() {
            // Bare Enter: the echoed prompt line is the output.
        } else {
            let mut line = [0u8; CONTENT_LINE_MAX];
            let mut pos = 0usize;
            line_put(&mut line, &mut pos, "sh: unknown command: ");
            line_put(&mut line, &mut pos, core::str::from_utf8(cmd).unwrap_or(""));
            let text = core::str::from_utf8(&line[..pos]).unwrap_or("");
            self.term_push_line(text);
        }
    }

    /// Replace the Files listing: current path label plus up to
    /// eight entries (entry 0 may be the ".." pseudo-entry).
    pub fn set_files_listing(&mut self, path: &str, entries: &[FilesEntry]) {
        let bytes = path.as_bytes();
        let n = bytes.len().min(self.files_path.len());
        self.files_path[..n].copy_from_slice(&bytes[..n]);
        self.files_path[n..].fill(0);
        self.files_path_len = n as u8;
        let count = entries.len().min(self.files_entries.len());
        self.files_entries[..count].copy_from_slice(&entries[..count]);
        self.files_count = count;
        self.viewing_file = false;
    }

    /// Show a file's text lines in the Files window (the entry
    /// list is retained; `show_listing` returns to it).
    pub fn show_file(&mut self, name: &str, lines: &[&str]) {
        let bytes = name.as_bytes();
        let n = bytes.len().min(self.view_name.len());
        self.view_name[..n].copy_from_slice(&bytes[..n]);
        self.view_name[n..].fill(0);
        self.view_name_len = n as u8;
        copy_lines(&mut self.view_lines, &mut self.view_count, lines);
        self.viewing_file = true;
    }

    /// Leave the file view and show the directory listing again.
    pub fn show_listing(&mut self) {
        self.viewing_file = false;
    }

    /// True while the Files window shows a file, not a listing.
    pub fn is_viewing_file(&self) -> bool {
        self.viewing_file
    }

    /// Entry `idx` of the current listing (for kernel routing
    /// of `DesktopAction::FilesActivate`).
    pub fn files_entry(&self, idx: usize) -> Option<FilesEntry> {
        if idx < self.files_count {
            Some(self.files_entries[idx])
        } else {
            None
        }
    }

    /// Number of entries in the current Files listing.
    pub fn files_entry_count(&self) -> usize {
        self.files_count
    }

    /// Current Files path label ("/", "/EFI", ...).
    pub fn files_path_str(&self) -> &str {
        let end = (self.files_path_len as usize).min(self.files_path.len());
        core::str::from_utf8(&self.files_path[..end]).unwrap_or("")
    }

    /// Map a click inside the Files window body to a navigation
    /// action: the header row (or any row while viewing a file)
    /// goes back; entry rows activate their entry.
    fn files_hit(&self, win: &Window, x: i32, y: i32) -> Option<DesktopAction> {
        if x < win.rect.x + 1 || x >= win.rect.right() - 1 {
            return None;
        }
        let text_top = win.rect.y + TITLE_BAR_H + 10;
        if y < text_top || y >= win.rect.bottom() - 1 {
            return None;
        }
        if self.viewing_file {
            return Some(DesktopAction::FilesBack);
        }
        let line = ((y - text_top) / CONTENT_PITCH) as usize;
        if line == 0 {
            return Some(DesktopAction::FilesBack);
        }
        let idx = line - 1;
        if idx < self.files_count {
            Some(DesktopAction::FilesActivate(idx))
        } else {
            None
        }
    }

    fn draw_files(&self, fb: &mut Framebuffer, win: &Window, font: &BitmapFont, clip: Rect) {
        let color = rgb(226, 232, 240);
        let x = win.rect.x + 10;
        let y0 = win.rect.y + TITLE_BAR_H + 10;
        let header: &str = if self.viewing_file {
            let end = (self.view_name_len as usize).min(self.view_name.len());
            core::str::from_utf8(&self.view_name[..end]).unwrap_or("")
        } else {
            self.files_path_str()
        };
        fb.draw_text_clipped(x, y0, header, font, color, clip);
        if self.viewing_file {
            for (i, line) in self.view_lines.iter().enumerate().take(self.view_count) {
                fb.draw_text_clipped(
                    x,
                    y0 + (i as i32 + 1) * CONTENT_PITCH,
                    line_str(line),
                    font,
                    color,
                    clip,
                );
            }
        } else {
            for (i, entry) in self.files_entries.iter().take(self.files_count).enumerate() {
                let mut line = [0u8; CONTENT_LINE_MAX];
                let mut pos = 0usize;
                line_put(&mut line, &mut pos, entry.name_str());
                if entry.name_str() == ".." {
                    // Parent pseudo-entry: plain "..".
                } else if entry.is_dir {
                    line_put(&mut line, &mut pos, "/");
                } else {
                    line_put(&mut line, &mut pos, " ");
                    line_put_dec(&mut line, &mut pos, entry.size);
                }
                let text = core::str::from_utf8(&line[..pos]).unwrap_or("");
                fb.draw_text_clipped(
                    x,
                    y0 + (i as i32 + 1) * CONTENT_PITCH,
                    text,
                    font,
                    color,
                    clip,
                );
            }
        }
    }

    fn draw_terminal_prompt(
        &self,
        fb: &mut Framebuffer,
        win: &Window,
        font: &BitmapFont,
        color: GfxColor,
        clip: Rect,
    ) {
        if self.terminal_count >= CONTENT_LINES {
            return;
        }
        let mut line = [0u8; CONTENT_LINE_MAX];
        line[..TERM_PROMPT.len()].copy_from_slice(TERM_PROMPT.as_bytes());
        let ilen = self.term_input_len.min(TERM_INPUT_MAX);
        line[TERM_PROMPT.len()..TERM_PROMPT.len() + ilen].copy_from_slice(&self.term_input[..ilen]);
        let text = core::str::from_utf8(&line[..TERM_PROMPT.len() + ilen]).unwrap_or("");
        fb.draw_text_clipped(
            win.rect.x + 10,
            win.rect.y + TITLE_BAR_H + 10 + self.terminal_count as i32 * CONTENT_PITCH,
            text,
            font,
            color,
            clip,
        );
    }

    /// Left pointer press: focus the topmost window under the
    /// point; on a title bar (outside the close button) begin a
    /// drag, on the close button arm it for `pointer_up`.
    pub fn pointer_down(&mut self, x: i32, y: i32) -> DesktopAction {
        self.sync_apps();
        self.drag_id = None;
        self.press_close = None;
        for z in (0..self.wm.count()).rev() {
            if let Some(w) = self.wm.window_at_z(z) {
                if w.rect.contains(x, y) {
                    let id = w.id;
                    self.wm.focus(id);
                    if window_close_rect(&w).contains(x, y) {
                        self.press_close = Some(id);
                    } else if y < w.rect.y + TITLE_BAR_H {
                        self.drag_id = Some(id);
                        self.drag_last_x = x;
                        self.drag_last_y = y;
                    }
                    return DesktopAction::FocusWindow(id);
                }
            }
        }
        DesktopAction::None
    }

    /// Pointer motion: while dragging, move the window by the
    /// pointer delta. Returns true when a window moved.
    pub fn pointer_move(&mut self, x: i32, y: i32) -> bool {
        let Some(id) = self.drag_id else {
            return false;
        };
        let dx = x - self.drag_last_x;
        let dy = y - self.drag_last_y;
        self.drag_last_x = x;
        self.drag_last_y = y;
        if dx == 0 && dy == 0 {
            return false;
        }
        self.wm.move_by(id, dx, dy)
    }

    /// Left pointer release: finish a close-button press (when
    /// released over the button), finish a drag (clamping the
    /// window on-screen), otherwise route a full click.
    pub fn pointer_up(&mut self, x: i32, y: i32, sw: i32, sh: i32) -> DesktopAction {
        if let Some(id) = self.press_close.take() {
            if let Some(w) = self.wm.get(id) {
                if window_close_rect(&w).contains(x, y) {
                    self.wm.close(id);
                    self.sync_apps();
                    return DesktopAction::CloseWindow(id);
                }
            }
        }
        if let Some(id) = self.drag_id.take() {
            self.wm.clamp_all(sw, sh);
            return DesktopAction::FocusWindow(id);
        }
        self.click(x, y, sw, sh)
    }

    /// Window currently being dragged by the pointer, if any.
    pub fn dragging(&self) -> Option<u32> {
        self.drag_id
    }

    fn lines_for(&self, app: AppKind) -> (&[[u8; CONTENT_LINE_MAX]], usize, GfxColor) {
        match app {
            AppKind::Terminal => (&self.terminal_lines, self.terminal_count, rgb(74, 222, 128)),
            AppKind::Files => (&self.view_lines[..0], 0, rgb(226, 232, 240)),
            AppKind::About => (&self.about_lines, self.about_count, rgb(252, 211, 77)),
            AppKind::Install => (&self.about_lines[..0], 0, rgb(45, 212, 191)),
            AppKind::Settings => (&self.about_lines[..0], 0, rgb(196, 181, 253)),
            AppKind::Monitor => (&self.monitor_lines, self.monitor_count, rgb(125, 211, 252)),
            AppKind::Tasks => (&self.task_lines, self.task_count, rgb(167, 243, 208)),
        }
    }

    fn draw_contents(&self, fb: &mut Framebuffer) {
        let font = builtin_font();
        for (id, app) in self.window_apps.iter().flatten().copied() {
            let Some(win) = self.wm.get(id) else {
                continue;
            };
            let clip = Rect::new(
                win.rect.x + 1,
                win.rect.y + TITLE_BAR_H + 1,
                win.rect.w - 2,
                win.rect.h - TITLE_BAR_H - 2,
            );
            match app {
                AppKind::Files => self.draw_files(fb, &win, &font, clip),
                AppKind::Terminal => {
                    let (lines, count, color) = self.lines_for(app);
                    for (i, line) in lines.iter().enumerate().take(count) {
                        fb.draw_text_clipped(
                            win.rect.x + 10,
                            win.rect.y + TITLE_BAR_H + 10 + i as i32 * CONTENT_PITCH,
                            line_str(line),
                            &font,
                            color,
                            clip,
                        );
                    }
                    self.draw_terminal_prompt(fb, &win, &font, color, clip);
                }
                AppKind::Install => self.draw_install(fb, &win, &font, clip),
                AppKind::Settings => self.draw_settings(fb, &win, &font, clip),
                AppKind::About | AppKind::Monitor | AppKind::Tasks => {
                    let (lines, count, color) = self.lines_for(app);
                    for (i, line) in lines.iter().enumerate().take(count) {
                        fb.draw_text_clipped(
                            win.rect.x + 10,
                            win.rect.y + TITLE_BAR_H + 10 + i as i32 * CONTENT_PITCH,
                            line_str(line),
                            &font,
                            color,
                            clip,
                        );
                    }
                }
            }
        }
    }

    fn draw_icon_glyph(fb: &mut Framebuffer, icon: &DesktopIcon) {
        let (x, y) = (icon.rect.x, icon.rect.y);
        match icon.kind {
            IconKind::Folder => {
                let amber = rgb(245, 158, 11);
                fb.fill_rect(x + 4, y + 8, 18, 8, amber);
                fb.fill_rect(x + 2, y + 14, 44, 30, amber);
                fb.draw_rect(x + 2, y + 14, 44, 30, rgb(120, 53, 15));
            }
            IconKind::File => {
                fb.fill_rect(x + 10, y + 2, 28, 40, rgb(226, 232, 240));
                fb.draw_rect(x + 10, y + 2, 28, 40, rgb(100, 116, 139));
                for i in 0..3 {
                    fb.fill_rect(x + 15, y + 12 + i * 9, 18, 3, rgb(100, 116, 139));
                }
            }
            IconKind::Computer => {
                fb.fill_rect(x + 2, y + 4, 44, 30, rgb(51, 65, 85));
                fb.fill_rect(x + 6, y + 8, 36, 22, rgb(56, 189, 248));
                fb.fill_rect(x + 19, y + 34, 10, 5, rgb(51, 65, 85));
                fb.fill_rect(x + 11, y + 39, 26, 3, rgb(51, 65, 85));
            }
            IconKind::App(app) => {
                fb.fill_rect(x + 6, y + 4, 36, 36, app.body_color());
                fb.draw_rect(x + 6, y + 4, 36, 36, rgb(226, 232, 240));
                let letter = match app {
                    AppKind::Terminal => "T",
                    AppKind::Files => "F",
                    AppKind::About => "A",
                    AppKind::Install => "I",
                    AppKind::Settings => "S",
                    AppKind::Monitor => "M",
                    AppKind::Tasks => "T",
                };
                fb.draw_text(x + 16, y + 14, letter, &builtin_font(), rgb(240, 244, 248));
            }
        }
        fb.draw_text(
            x + 4,
            y + 50,
            icon.label_str(),
            &builtin_font(),
            rgb(240, 244, 248),
        );
    }

    fn draw_icons(&self, fb: &mut Framebuffer) {
        for icon in self.icons.iter().flatten() {
            if self.selected_icon == Some(icon.id) {
                fb.blend_rect(
                    icon.rect.x,
                    icon.rect.y,
                    icon.rect.w,
                    icon.rect.h,
                    rgb(255, 255, 255),
                    48,
                );
            }
            Self::draw_icon_glyph(fb, icon);
        }
    }

    fn draw_taskbar(&self, fb: &mut Framebuffer) {
        let (w, h) = (fb.width() as i32, fb.height() as i32);
        let y0 = h - TASKBAR_H;
        let font = builtin_font();
        fb.fill_rect(0, y0, w, TASKBAR_H, rgb(15, 23, 42));
        fb.fill_rect(0, y0, w, 2, rgb(14, 116, 144));
        let start_rect = Self::start_button_rect(h);
        fb.fill_rect(
            start_rect.x,
            start_rect.y,
            start_rect.w,
            start_rect.h,
            rgb(14, 116, 144),
        );
        fb.draw_text(
            start_rect.x + 8,
            start_rect.y + 2,
            "Start",
            &font,
            rgb(240, 244, 248),
        );
        for z in 0..self.wm.count() {
            let Some(win) = self.wm.window_at_z(z) else {
                continue;
            };
            let rect = Self::taskbar_button_rect(z, h);
            let color = if self.wm.focused() == Some(win.id) {
                rgb(14, 116, 144)
            } else {
                rgb(30, 41, 59)
            };
            fb.fill_rect(rect.x, rect.y, rect.w, rect.h, color);
            fb.draw_text_clipped(
                rect.x + 8,
                rect.y + 2,
                win.title_str(),
                &font,
                rgb(240, 244, 248),
                rect,
            );
        }
        let mut clock = [0u8; 8];
        let n = format_hms(self.clock_secs, &mut clock);
        if let Ok(text) = core::str::from_utf8(&clock[..n]) {
            fb.draw_text(w - 118, y0 + 8, text, &font, rgb(240, 244, 248));
        }
        // M39 network indicator: status dot + address (or
        // "NO NET") left of the clock, right-aligned to a
        // fixed gutter so the clock never shifts position.
        let dot_color = match self.net_indicator {
            NetIndicator::Online => rgb(34, 197, 94),
            NetIndicator::Local => rgb(245, 158, 11),
            NetIndicator::Offline => rgb(100, 116, 139),
        };
        let mut net_buf = [0u8; 16];
        let net_len = match self.net_indicator {
            NetIndicator::Offline => {
                net_buf[..6].copy_from_slice(b"NO NET");
                6
            }
            _ => format_ipv4(self.net_ip, &mut net_buf),
        };
        let text_w = net_len as i32 * font.width as i32;
        let text_x = w - 118 - 16 - text_w;
        fb.fill_rect(text_x - 24, y0 + 10, 12, 12, dot_color);
        if let Ok(text) = core::str::from_utf8(&net_buf[..net_len]) {
            let text_color = if self.net_indicator == NetIndicator::Offline {
                rgb(148, 163, 184)
            } else {
                rgb(240, 244, 248)
            };
            fb.draw_text(text_x, y0 + 8, text, &font, text_color);
        }
    }

    fn draw_start_menu(&self, fb: &mut Framebuffer) {
        let h = fb.height() as i32;
        let menu = Self::start_menu_rect(h);
        let font = builtin_font();
        fb.fill_rect(menu.x, menu.y, menu.w, menu.h, rgb(22, 38, 59));
        fb.draw_rect(menu.x, menu.y, menu.w, menu.h, rgb(148, 163, 184));
        for (i, entry) in START_MENU.iter().enumerate() {
            let y = menu.y + i as i32 * MENU_ITEM_H;
            let (label, color) = match entry {
                MenuEntry::App(app) => (app.title(), app.body_color()),
                MenuEntry::Shutdown => ("Shutdown", rgb(185, 28, 28)),
            };
            fb.fill_rect(menu.x + 10, y + 8, 24, 24, color);
            fb.draw_text(menu.x + 44, y + 10, label, &font, rgb(240, 244, 248));
        }
    }

    /// Paint the full desktop: background, icons, windows with
    /// contents, taskbar, and the start menu when open.
    pub fn render(&mut self, fb: &mut Framebuffer, theme: &Theme) {
        self.sync_apps();
        self.refresh_about();
        paint_background(fb, theme);
        self.draw_icons(fb);
        paint_windows(fb, &self.wm, theme);
        self.draw_contents(fb);
        self.draw_taskbar(fb);
        if self.start_open {
            self.draw_start_menu(fb);
        }
    }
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

    fn descriptor_full(ty: u32, phys: u64, pages: u64) -> [u8; 48] {
        let mut d = [0u8; 48];
        d[0..4].copy_from_slice(&ty.to_le_bytes());
        d[8..16].copy_from_slice(&phys.to_le_bytes());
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
        // Full reconstruction across every base byte lane,
        // including a realistic BSS address with bits 24..32
        // set (the lane a previous encoder dropped).
        for base in [
            0x401000u64,
            0x1_0000_2000,
            0x0DEE_D038,
            0x1234_5678_9ABC_D000,
        ] {
            let (lo, hi) = tss_descriptor_pair(base, 103);
            let rebuilt = ((lo >> 16) & 0x00FF_FFFF) | (((lo >> 56) & 0xFF) << 24) | (hi << 32);
            assert_eq!(rebuilt, base, "base {base:#x}");
        }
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
    #[test]
    fn find_usable_region_skips_low_and_nonconventional() {
        let mut map = [0u8; 48 * 3];
        // Huge loader-data region: wrong type, must be skipped.
        map[0..48].copy_from_slice(&descriptor_full(3, 0x10_0000, 0x1_0000));
        // Conventional but only 2 MiB starting at 1 MiB: a 1 MiB
        // window at >= 16 MiB does not fit inside it.
        map[48..96].copy_from_slice(&descriptor_full(7, 0x10_0000, 0x200));
        // The winner: conventional, 16 MiB at 64 MiB.
        map[96..144].copy_from_slice(&descriptor_full(7, 0x400_0000, 0x1000));
        assert_eq!(
            find_usable_region(&map, 48, 0x100_0000, 0x10_0000, 0x1_0000_0000),
            Some((0x400_0000, 0x10_0000))
        );
    }

    #[test]
    fn find_usable_region_aligns_up_inside_big_region() {
        let mut map = [0u8; 48];
        map[..48].copy_from_slice(&descriptor_full(7, 0x10_0000, 0x1_0000));
        assert_eq!(
            find_usable_region(&map, 48, 0x100_0000, 0x10_0000, 0x1_0000_0000),
            Some((0x100_0000, 0x10_0000))
        );
    }

    #[test]
    fn find_usable_region_respects_max_end_and_bad_inputs() {
        let mut map = [0u8; 48];
        map[..48].copy_from_slice(&descriptor_full(7, 0x100_0000, 0x1000));
        // Window would end 512 KiB past max_end.
        assert_eq!(
            find_usable_region(&map, 48, 0x100_0000, 0x10_0000, 0x100_0000 + 0x8_0000),
            None
        );
        assert_eq!(find_usable_region(&map, 32, 0, 4096, u64::MAX), None);
        assert_eq!(find_usable_region(&map, 48, 0, 0, u64::MAX), None);
        assert_eq!(find_usable_region(&[], 48, 0, 4096, u64::MAX), None);
    }

    fn heap_partition_ok(h: &HeapArena) -> bool {
        if !h.is_ready() {
            return h.capacity == 0;
        }
        let mut off = 0u64;
        for b in &h.blocks[..h.count] {
            if b.start != off || b.size == 0 || b.size % 16 != 0 {
                return false;
            }
            off += b.size;
        }
        off == h.capacity
    }

    #[test]
    fn heap_init_aligns_inward_and_rejects_tiny() {
        let mut h = HeapArena::new();
        assert!(!h.is_ready());
        assert_eq!(h.alloc(16, 16), None);
        assert_eq!(h.stats().capacity, 0);
        assert!(!h.init(0x10_0000, 16));
        assert!(!h.is_ready());
        assert!(h.init(0x1003, 64 * 1024));
        assert_eq!(h.start(), 0x1010);
        assert_eq!(h.alloc(24, 8), Some(0x1020));
        assert!(heap_partition_ok(&h));
    }

    #[test]
    fn heap_alloc_alignment_and_nonoverlap() {
        let mut h = HeapArena::new();
        assert!(h.init(0x10_0000, 1024 * 1024));
        let a = h.alloc(100, 16).unwrap();
        let b = h.alloc(37, 64).unwrap();
        let c = h.alloc(128, 4096).unwrap();
        assert_eq!(a % 16, 0);
        assert_eq!(b % 64, 0);
        assert_eq!(c % 4096, 0);
        let spans = [(a, 100), (b, 37), (c, 128)];
        for i in 0..spans.len() {
            for j in i + 1..spans.len() {
                let (s1, n1) = spans[i];
                let (s2, n2) = spans[j];
                assert!(s1 + n1 <= s2 || s2 + n2 <= s1, "overlap {spans:?}");
            }
        }
        assert!(heap_partition_ok(&h));
    }

    #[test]
    fn heap_free_reuses_best_fit_hole() {
        let mut h = HeapArena::new();
        assert!(h.init(0x20_0000, 256 * 1024));
        let x = h.alloc(8192, 16).unwrap();
        let _sep1 = h.alloc(16, 16).unwrap();
        let y = h.alloc(1024, 16).unwrap();
        let _sep2 = h.alloc(16, 16).unwrap();
        let _z = h.alloc(4096, 16).unwrap();
        assert!(h.free(x));
        assert!(h.free(y));
        // The 1024-byte hole fits 512 with far less remainder
        // than the 8192-byte hole, so best-fit must pick y.
        assert_eq!(h.alloc(512, 16), Some(y));
        assert!(heap_partition_ok(&h));
    }

    #[test]
    fn heap_coalesces_back_to_whole_arena() {
        let mut h = HeapArena::new();
        assert!(h.init(0x30_0000, 64 * 1024));
        let a = h.alloc(1000, 16).unwrap();
        let b = h.alloc(2000, 16).unwrap();
        let c = h.alloc(3000, 16).unwrap();
        assert!(h.free(b));
        assert!(heap_partition_ok(&h));
        assert!(h.free(a));
        assert!(h.free(c));
        let st = h.stats();
        assert_eq!(st.blocks, 1);
        assert_eq!(st.free_bytes, st.capacity);
        assert_eq!(st.largest_free_block, st.capacity);
        assert_eq!(st.live_allocations, 0);
        let whole = h.alloc(st.capacity - 16, 16).unwrap();
        assert!(h.free(whole));
        assert!(heap_partition_ok(&h));
    }

    #[test]
    fn heap_double_and_wild_free_rejected() {
        let mut h = HeapArena::new();
        assert!(h.init(0x40_0000, 64 * 1024));
        let a = h.alloc(128, 16).unwrap();
        assert!(h.free(a));
        assert!(!h.free(a)); // double free: counted, harmless
        assert!(!h.free(h.start() + 8)); // interior/wild pointer
        assert!(!h.free(0));
        assert_eq!(h.stats().invalid_frees, 2);
        assert!(heap_partition_ok(&h));
    }

    #[test]
    fn heap_rejects_bad_requests_without_mutating() {
        let mut h = HeapArena::new();
        assert!(h.init(0x50_0000, 64 * 1024));
        let before = h.stats();
        assert_eq!(h.alloc(0, 16), None);
        assert_eq!(h.alloc(64, 3), None); // not a power of two
        assert_eq!(h.alloc(64, 8192), None); // past HEAP_MAX_ALIGN
        assert_eq!(h.alloc(h.capacity() + 1, 16), None);
        assert_eq!(h.alloc(h.capacity(), 16), None); // header needs room
        assert_eq!(h.stats(), before);
    }

    #[test]
    fn heap_peak_and_stats_track_lifetime() {
        let mut h = HeapArena::new();
        assert!(h.init(0x60_0000, 64 * 1024));
        let a = h.alloc(100, 16).unwrap();
        let _b = h.alloc(200, 16).unwrap();
        let st = h.stats();
        assert_eq!(st.live_allocations, 2);
        assert_eq!(st.peak_live_bytes, 300);
        assert_eq!(st.used_bytes + st.free_bytes, st.capacity);
        assert!(h.free(a));
        let st = h.stats();
        assert_eq!(st.live_allocations, 1);
        assert_eq!(st.peak_live_bytes, 300); // high-water mark sticks
        assert!(heap_partition_ok(&h));
    }

    #[test]
    fn heap_many_small_allocations_then_free_all() {
        let mut h = HeapArena::new();
        assert!(h.init(0x70_0000, 1024 * 1024));
        let mut ptrs = [0u64; 512];
        let mut prev = 0u64;
        for slot in ptrs.iter_mut() {
            let p = h.alloc(16, 16).unwrap();
            assert!(p > prev);
            prev = p;
            *slot = p;
        }
        for &p in ptrs.iter().rev() {
            assert!(h.free(p));
        }
        let st = h.stats();
        assert_eq!(st.live_allocations, 0);
        assert_eq!(st.blocks, 1);
        assert!(heap_partition_ok(&h));
    }
    #[test]
    fn ioapic_entry_fixed_edge_active_high() {
        let (lo, hi) = ioapic_entry(
            33,
            0,
            IOAPIC_DELIVERY_FIXED,
            IOAPIC_POLARITY_ACTIVE_HIGH,
            IOAPIC_TRIGGER_EDGE,
            false,
        );
        assert_eq!((lo, hi), (33, 0));
        let (lo, hi) = ioapic_entry(
            32,
            2,
            IOAPIC_DELIVERY_FIXED,
            IOAPIC_POLARITY_ACTIVE_HIGH,
            IOAPIC_TRIGGER_EDGE,
            true,
        );
        assert_eq!(lo, 32 | (1 << 16));
        assert_eq!(hi, 2 << 24);
    }

    #[test]
    fn ioapic_entry_encodes_generic_modes() {
        let (lo, hi) = ioapic_entry(
            10,
            3,
            5,
            IOAPIC_POLARITY_ACTIVE_LOW,
            IOAPIC_TRIGGER_LEVEL,
            true,
        );
        assert_eq!(lo, 10 | (5 << 8) | (1 << 13) | (1 << 15) | (1 << 16));
        assert_eq!(hi, 3 << 24);
    }

    #[test]
    fn device_registry_register_find_and_state() {
        let mut reg = DeviceRegistry::new();
        let uart = DeviceInfo {
            name: "uart0",
            bus: "ISA",
            irq: Some(4),
            vector: None,
            driver: "uart16550",
            state: DeviceState::Discovered,
        };
        let kbd = DeviceInfo {
            name: "ps2-keyboard",
            bus: "ISA",
            irq: Some(1),
            vector: Some(33),
            driver: "ps2",
            state: DeviceState::Initialized,
        };
        assert!(reg.register(uart));
        assert!(reg.register(kbd));
        assert!(!reg.register(uart)); // duplicate name
        assert_eq!(reg.count(), 2);
        assert_eq!(reg.initialized_count(), 1);
        assert_eq!(reg.find("uart0").unwrap().driver, "uart16550");
        assert_eq!(reg.find("missing"), None);
        assert_eq!(reg.get(1).unwrap().name, "ps2-keyboard");
        assert_eq!(reg.get(2), None);
        assert!(reg.set_state("uart0", DeviceState::Initialized));
        assert!(!reg.set_state("missing", DeviceState::Failed));
        assert_eq!(reg.initialized_count(), 2);
        assert_eq!(reg.find("uart0").unwrap().state.as_str(), "initialized");
    }

    #[test]
    fn device_registry_rejects_overflow() {
        let mut reg = DeviceRegistry::new();
        let names = [
            "d0", "d1", "d2", "d3", "d4", "d5", "d6", "d7", "d8", "d9", "d10", "d11", "d12", "d13",
            "d14", "d15",
        ];
        for name in names {
            assert!(reg.register(DeviceInfo {
                name,
                bus: "TEST",
                irq: None,
                vector: None,
                driver: "test",
                state: DeviceState::Discovered
            }));
        }
        assert!(!reg.register(DeviceInfo {
            name: "d16",
            bus: "TEST",
            irq: None,
            vector: None,
            driver: "test",
            state: DeviceState::Discovered
        }));
        assert_eq!(reg.count(), MAX_DEVICES);
    }

    #[test]
    fn ps2_decoder_press_release_and_shift() {
        let mut d = Ps2Decoder::new();
        assert_eq!(
            d.feed(0x1E),
            Some(KeyEvent {
                ascii: b'a',
                pressed: true
            })
        );
        assert_eq!(
            d.feed(0x9E),
            Some(KeyEvent {
                ascii: b'a',
                pressed: false
            })
        );
        assert_eq!(d.feed(0x2A), None);
        assert_eq!(
            d.feed(0x1E),
            Some(KeyEvent {
                ascii: b'A',
                pressed: true
            })
        );
        assert_eq!(
            d.feed(0x9E),
            Some(KeyEvent {
                ascii: b'A',
                pressed: false
            })
        );
        assert_eq!(d.feed(0xAA), None);
        assert_eq!(
            d.feed(0x1E),
            Some(KeyEvent {
                ascii: b'a',
                pressed: true
            })
        );
    }

    #[test]
    fn ps2_decoder_caps_and_shifted_digits() {
        let mut d = Ps2Decoder::new();
        assert_eq!(d.feed(0x3A), None); // caps lock press toggles
        assert_eq!(d.feed(0xBA), None);
        assert_eq!(
            d.feed(0x1E),
            Some(KeyEvent {
                ascii: b'A',
                pressed: true
            })
        );
        assert_eq!(d.feed(0x3A), None); // caps off again
        assert_eq!(
            d.feed(0x02),
            Some(KeyEvent {
                ascii: b'1',
                pressed: true
            })
        );
        assert_eq!(d.feed(0x2A), None);
        assert_eq!(
            d.feed(0x02),
            Some(KeyEvent {
                ascii: b'!',
                pressed: true
            })
        );
        assert_eq!(
            d.feed(0x82),
            Some(KeyEvent {
                ascii: b'!',
                pressed: false
            })
        );
    }

    #[test]
    fn ps2_decoder_qwerty_rows_not_alphabetical() {
        // Regression: rows are QWERTY-ordered; range arithmetic
        // from the row's first key mis-maps every later key
        // (caught by the M07 boot self-test at 'b' = 0x30).
        let mut d = Ps2Decoder::new();
        for (code, want) in [
            (0x11u8, b'w'),
            (0x14, b't'),
            (0x19, b'p'),
            (0x1F, b's'),
            (0x23, b'h'),
            (0x26, b'l'),
            (0x2D, b'x'),
            (0x30, b'b'),
            (0x32, b'm'),
        ] {
            assert_eq!(
                d.feed(code),
                Some(KeyEvent {
                    ascii: want,
                    pressed: true
                }),
                "code {code:#x}"
            );
            assert_eq!(
                d.feed(code | 0x80),
                Some(KeyEvent {
                    ascii: want,
                    pressed: false
                }),
                "code {code:#x} release"
            );
        }
    }

    fn ps2_decoder_controls_extended_and_unknown() {
        let mut d = Ps2Decoder::new();
        assert_eq!(d.feed(0xE0), None);
        assert_eq!(d.feed(0x48), None); // extended Up arrow: consumed, no ASCII
        assert_eq!(
            d.feed(0x1C),
            Some(KeyEvent {
                ascii: b'\n',
                pressed: true
            })
        );
        assert_eq!(
            d.feed(0x9C),
            Some(KeyEvent {
                ascii: b'\n',
                pressed: false
            })
        );
        assert_eq!(
            d.feed(0x0E),
            Some(KeyEvent {
                ascii: 8,
                pressed: true
            })
        );
        assert_eq!(
            d.feed(0x39),
            Some(KeyEvent {
                ascii: b' ',
                pressed: true
            })
        );
        assert_eq!(d.feed(0x3B), None); // F1: unmapped in M07
        assert_eq!(
            d.feed(0x1E),
            Some(KeyEvent {
                ascii: b'a',
                pressed: true
            })
        ); // state recovered
    }
    // ----- M08 storage/VFS test fixtures -----
    //
    // A synthetic GPT+FAT32 image mirroring tools/build_image.py:
    // partition at LBA 2048, 70000 sectors, 1 sector/cluster,
    // reserved 32, two FATs. SUPEROS.TXT occupies a deliberately
    // fragmented chain (20 -> 9 -> 30); BOOTX64.EFI a 3-cluster
    // chain (40 -> 41 -> 42). Root also carries a volume label,
    // a deleted entry and an LFN entry that listings must skip.

    const T_PART_FIRST: u64 = 2048;
    const T_PART_SECTORS: u64 = 70_000;
    const T_TXT_CLUSTERS: [u32; 3] = [20, 9, 30];
    const T_EFI_CLUSTERS: [u32; 3] = [40, 41, 42];
    const T_TXT_PHRASE: &[u8] = b"SuperOS M08 storage and VFS self-test file.\n";

    fn t_fat_sectors() -> u32 {
        let mut fat_sectors: u64 = 1;
        for _ in 0..16 {
            let data = T_PART_SECTORS - 32 - 2 * fat_sectors;
            let clusters = data; // 1 sector per cluster
            let needed = (clusters + 2) * 4 / 512 + u64::from((clusters + 2) * 4 % 512 > 0);
            if needed == fat_sectors {
                break;
            }
            fat_sectors = needed;
        }
        fat_sectors as u32
    }

    fn t_part_off() -> usize {
        T_PART_FIRST as usize * SECTOR_SIZE
    }

    fn t_data_off(cluster: u32) -> usize {
        let fat = t_fat_sectors() as usize;
        t_part_off() + (32 + 2 * fat) * SECTOR_SIZE + (cluster - 2) as usize * SECTOR_SIZE
    }

    fn t_put_u16(img: &mut [u8], off: usize, v: u16) {
        img[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }

    fn t_put_u32(img: &mut [u8], off: usize, v: u32) {
        img[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }

    fn t_put_u64(img: &mut [u8], off: usize, v: u64) {
        img[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }

    fn t_name83(base: &str, ext: &str) -> [u8; 11] {
        let mut out = [b' '; 11];
        out[..base.len()].copy_from_slice(base.as_bytes());
        out[8..8 + ext.len()].copy_from_slice(ext.as_bytes());
        out
    }

    fn t_dir_entry(name: &[u8; 11], attr: u8, cluster: u32, size: u32) -> [u8; 32] {
        let mut e = [0u8; 32];
        e[0..11].copy_from_slice(name);
        e[11] = attr;
        t_put_u16(&mut e, 20, (cluster >> 16) as u16);
        t_put_u16(&mut e, 26, cluster as u16);
        t_put_u32(&mut e, 28, size);
        e
    }

    fn t_set_fat(img: &mut [u8], fat_size: u32, cluster: u32, value: u32) {
        let fat1 = t_part_off() + 32 * SECTOR_SIZE;
        let fat2 = fat1 + fat_size as usize * SECTOR_SIZE;
        t_put_u32(img, fat1 + cluster as usize * 4, value);
        t_put_u32(img, fat2 + cluster as usize * 4, value);
    }

    fn t_write_dir(img: &mut [u8], cluster: u32, entries: &[[u8; 32]]) {
        let base = t_data_off(cluster);
        for (i, entry) in entries.iter().enumerate() {
            img[base + i * 32..base + i * 32 + 32].copy_from_slice(entry);
        }
    }

    fn t_write_chain(img: &mut [u8], clusters: &[u32], content: &[u8]) {
        let mut offset = 0usize;
        for &cluster in clusters {
            if offset >= content.len() {
                break;
            }
            let base = t_data_off(cluster);
            let n = core::cmp::min(SECTOR_SIZE, content.len() - offset);
            img[base..base + n].copy_from_slice(&content[offset..offset + n]);
            offset += n;
        }
    }

    fn t_txt_expected() -> Vec<u8> {
        T_TXT_PHRASE.repeat(32)
    }

    fn t_efi_byte(i: usize) -> u8 {
        ((i as u32 * 31 + 7) & 0xFF) as u8
    }

    fn t_efi_expected() -> Vec<u8> {
        (0..1300).map(t_efi_byte).collect()
    }

    fn build_test_image(with_esp: bool) -> Vec<u8> {
        let total_sectors = (T_PART_FIRST + T_PART_SECTORS + 34) as usize;
        let mut img = vec![0u8; total_sectors * SECTOR_SIZE];
        let fat_size = t_fat_sectors();
        // Protective MBR + GPT entries (LBA 2).
        img[510] = 0x55;
        img[511] = 0xAA;
        let entries_base = 2 * SECTOR_SIZE;
        if with_esp {
            img[entries_base..entries_base + 16].copy_from_slice(&[
                0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E,
                0xC9, 0x3B,
            ]);
        }
        img[entries_base + 16..entries_base + 32].copy_from_slice(b"SuperOS-ESP-GUID");
        t_put_u64(&mut img, entries_base + 32, T_PART_FIRST);
        t_put_u64(
            &mut img,
            entries_base + 40,
            T_PART_FIRST + T_PART_SECTORS - 1,
        );
        let entries_crc = crc32(&img[entries_base..entries_base + 128 * 128]);
        // GPT header (LBA 1).
        let h = SECTOR_SIZE;
        img[h..h + 8].copy_from_slice(b"EFI PART");
        t_put_u32(&mut img, h + 8, 0x0001_0000);
        t_put_u32(&mut img, h + 12, 92);
        t_put_u64(&mut img, h + 24, 1);
        t_put_u64(&mut img, h + 32, total_sectors as u64 - 1);
        t_put_u64(&mut img, h + 40, 34);
        t_put_u64(&mut img, h + 48, T_PART_FIRST + T_PART_SECTORS - 1);
        t_put_u64(&mut img, h + 72, 2);
        t_put_u32(&mut img, h + 80, 128);
        t_put_u32(&mut img, h + 84, 128);
        t_put_u32(&mut img, h + 88, entries_crc);
        let header_crc = crc32(&img[h..h + 92]);
        t_put_u32(&mut img, h + 16, header_crc);
        // FAT32 boot sector.
        let p = t_part_off();
        img[p..p + 3].copy_from_slice(&[0xEB, 0x58, 0x90]);
        img[p + 3..p + 11].copy_from_slice(b"SUPEROS ");
        t_put_u16(&mut img, p + 11, SECTOR_SIZE as u16);
        img[p + 13] = 1;
        t_put_u16(&mut img, p + 14, 32);
        img[p + 16] = 2;
        img[p + 21] = 0xF8;
        t_put_u32(&mut img, p + 28, T_PART_FIRST as u32);
        t_put_u32(&mut img, p + 32, T_PART_SECTORS as u32);
        t_put_u32(&mut img, p + 36, fat_size);
        t_put_u32(&mut img, p + 44, 2);
        t_put_u16(&mut img, p + 48, 1);
        t_put_u16(&mut img, p + 50, 6);
        img[p + 66] = 0x29;
        img[p + 71..p + 82].copy_from_slice(b"SUPEROS    ");
        img[p + 82..p + 90].copy_from_slice(b"FAT32   ");
        img[p + 510] = 0x55;
        img[p + 511] = 0xAA;
        // FSInfo + backup boot sector (realism; parser reads BPB).
        t_put_u32(&mut img, p + SECTOR_SIZE, 0x4161_5252);
        t_put_u32(&mut img, p + SECTOR_SIZE + 484, 0x6141_7272);
        t_put_u32(&mut img, p + SECTOR_SIZE + 508, 0xAA55_0000);
        img.copy_within(p..p + SECTOR_SIZE, p + 6 * SECTOR_SIZE);
        // FAT chains.
        t_set_fat(&mut img, fat_size, 0, 0x0FFF_FFF8);
        t_set_fat(&mut img, fat_size, 1, 0xFFFF_FFFF);
        t_set_fat(&mut img, fat_size, 2, 0x0FFF_FFFF);
        t_set_fat(&mut img, fat_size, 3, 0x0FFF_FFFF);
        t_set_fat(&mut img, fat_size, 4, 0x0FFF_FFFF);
        t_set_fat(&mut img, fat_size, T_TXT_CLUSTERS[0], T_TXT_CLUSTERS[1]);
        t_set_fat(&mut img, fat_size, T_TXT_CLUSTERS[1], T_TXT_CLUSTERS[2]);
        t_set_fat(&mut img, fat_size, T_TXT_CLUSTERS[2], 0x0FFF_FFFF);
        t_set_fat(&mut img, fat_size, T_EFI_CLUSTERS[0], T_EFI_CLUSTERS[1]);
        t_set_fat(&mut img, fat_size, T_EFI_CLUSTERS[1], T_EFI_CLUSTERS[2]);
        t_set_fat(&mut img, fat_size, T_EFI_CLUSTERS[2], 0x0FFF_FFFF);
        // Root directory: label, deleted, LFN, TXT, EFI, EMPTY.
        let mut deleted = t_dir_entry(&t_name83("DELETED", "TXT"), 0x20, 50, 10);
        deleted[0] = 0xE5;
        let lfn = t_dir_entry(b"LONGFI~1TXT", FAT_ATTR_LFN, 0, 0);
        t_write_dir(
            &mut img,
            2,
            &[
                t_dir_entry(b"SUPEROS    ", FAT_ATTR_VOLUME_ID, 0, 0),
                deleted,
                lfn,
                t_dir_entry(
                    &t_name83("SUPEROS", "TXT"),
                    0x20,
                    T_TXT_CLUSTERS[0],
                    t_txt_expected().len() as u32,
                ),
                t_dir_entry(&t_name83("EFI", ""), FAT_ATTR_DIRECTORY, 3, 0),
                t_dir_entry(&t_name83("EMPTY", "TXT"), 0x20, 0, 0),
            ],
        );
        t_write_dir(
            &mut img,
            3,
            &[
                t_dir_entry(&t_name83(".", ""), FAT_ATTR_DIRECTORY, 3, 0),
                t_dir_entry(&t_name83("..", ""), FAT_ATTR_DIRECTORY, 0, 0),
                t_dir_entry(&t_name83("BOOT", ""), FAT_ATTR_DIRECTORY, 4, 0),
            ],
        );
        t_write_dir(
            &mut img,
            4,
            &[
                t_dir_entry(&t_name83(".", ""), FAT_ATTR_DIRECTORY, 4, 0),
                t_dir_entry(&t_name83("..", ""), FAT_ATTR_DIRECTORY, 3, 0),
                t_dir_entry(
                    &t_name83("BOOTX64", "EFI"),
                    0x20,
                    T_EFI_CLUSTERS[0],
                    t_efi_expected().len() as u32,
                ),
            ],
        );
        t_write_chain(&mut img, &T_TXT_CLUSTERS, &t_txt_expected());
        t_write_chain(&mut img, &T_EFI_CLUSTERS, &t_efi_expected());
        img
    }

    fn test_image() -> &'static [u8] {
        static IMAGE: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
        IMAGE.get_or_init(|| build_test_image(true))
    }

    fn test_mount() -> VfsMount<SliceBlockDevice<'static>> {
        let img = test_image();
        // SAFETY of the fixture: the OnceLock image lives for the
        // whole test process, hence 'static.
        let dev = SliceBlockDevice::new(img);
        VfsMount::mount(dev).expect("test image mounts")
    }

    #[test]
    fn crc32_matches_standard_vector_and_incremental() {
        assert_eq!(crc32(b""), 0);
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        let mut crc = Crc32::new();
        crc.update(b"1234");
        crc.update(b"56789");
        assert_eq!(crc.finish(), 0xCBF4_3926);
    }

    #[test]
    fn ata_identify_parses_model_and_capacities() {
        let mut words = [0u16; 256];
        let model = b"QEMU HARDDISK                           ";
        // Word k holds chars (2k, 2k+1), first char in high byte.
        for k in 0..20 {
            words[27 + k] = (u16::from(model[2 * k]) << 8) | u16::from(model[2 * k + 1]);
        }
        words[60] = 0x5678;
        words[61] = 0x1234;
        words[83] |= 0x0400;
        words[100] = 0x0001;
        words[101] = 0x0002;
        words[102] = 0x0003;
        words[103] = 0x0004;
        let id = parse_ata_identify(&words);
        assert_eq!(id.model_str(), "QEMU HARDDISK");
        assert_eq!(id.sectors_28, 0x1234_5678);
        assert_eq!(id.sectors_48, 0x0004_0003_0002_0001);
        assert!(id.lba48_supported);
        assert_eq!(id.total_sectors(), 0x1234_5678);
        words[60] = 0;
        words[61] = 0;
        let id48 = parse_ata_identify(&words);
        assert_eq!(id48.total_sectors(), 0x0004_0003_0002_0001);
    }

    #[test]
    fn name83_component_encoding_rules() {
        assert_eq!(
            &name83_from_component("BOOTX64.EFI").unwrap(),
            b"BOOTX64 EFI"
        );
        assert_eq!(&name83_from_component("efi").unwrap(), b"EFI        ");
        assert_eq!(&name83_from_component(".").unwrap(), b".          ");
        assert_eq!(&name83_from_component("..").unwrap(), b"..         ");
        assert!(name83_from_component("").is_err());
        assert!(name83_from_component("TOOLONGNAME.TXT").is_err());
        assert!(name83_from_component("A.TOOLONG").is_err());
        assert!(name83_from_component("A.B.C").is_err());
        assert!(name83_from_component("BAD$.TXT").is_err());
        assert!(name83_from_component("a-b_c.1").is_ok());
    }

    #[test]
    fn gpt_finds_esp_and_rejects_corruption() {
        // Anchor the constant to the spec byte string
        // C12A7328-F81F-11D2-BA4B-00A0C93EC93B (little-endian
        // fields). A transposition here previously made the
        // kernel reject every real ESP (CI run 52711277611).
        assert_eq!(
            ESP_TYPE_GUID,
            [
                0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E,
                0xC9, 0x3B,
            ]
        );
        let dev = SliceBlockDevice::new(test_image());
        let part = find_esp_partition(&dev).expect("ESP present");
        assert_eq!(part.first_lba, T_PART_FIRST);
        assert_eq!(part.last_lba, T_PART_FIRST + T_PART_SECTORS - 1);

        let no_esp = build_test_image(false);
        assert_eq!(
            find_esp_partition(&SliceBlockDevice::new(&no_esp)),
            Err(StorageError::NoEspPartition)
        );

        let mut bad_sig = build_test_image(true);
        bad_sig[SECTOR_SIZE] = b'X';
        assert_eq!(
            find_esp_partition(&SliceBlockDevice::new(&bad_sig)),
            Err(StorageError::BadGptSignature)
        );

        let mut bad_hcrc = build_test_image(true);
        bad_hcrc[SECTOR_SIZE + 40] ^= 0xFF; // inside header CRC range
        assert_eq!(
            find_esp_partition(&SliceBlockDevice::new(&bad_hcrc)),
            Err(StorageError::BadGptCrc)
        );

        let mut bad_ecrc = build_test_image(true);
        bad_ecrc[2 * SECTOR_SIZE + 100] ^= 0xFF; // entries CRC range
        assert_eq!(
            find_esp_partition(&SliceBlockDevice::new(&bad_ecrc)),
            Err(StorageError::BadGptCrc)
        );
    }

    #[test]
    fn fat_mount_reads_label_and_geometry() {
        let vfs = test_mount();
        assert_eq!(vfs.label(), "SUPEROS");
        assert_eq!(vfs.root_cluster(), 2);
        let fat = t_fat_sectors() as u64;
        assert_eq!(
            u64::from(vfs.cluster_count()),
            T_PART_SECTORS - 32 - 2 * fat
        );
        assert!(vfs.cluster_count() >= 65525);
        assert_eq!(vfs.partition().first_lba, T_PART_FIRST);
    }

    #[test]
    fn fat_mount_rejects_bad_boot_sectors() {
        let part = GptPartition {
            first_lba: T_PART_FIRST,
            last_lba: T_PART_FIRST + T_PART_SECTORS - 1,
        };
        let mut bad_sig = build_test_image(true);
        bad_sig[t_part_off() + 511] = 0;
        assert_eq!(
            Fat32Volume::mount(SliceBlockDevice::new(&bad_sig), part).err(),
            Some(StorageError::BadBootSector)
        );
        let mut fat16 = build_test_image(true);
        t_put_u16(&mut fat16, t_part_off() + 17, 512); // fixed root area
        assert_eq!(
            Fat32Volume::mount(SliceBlockDevice::new(&fat16), part).err(),
            Some(StorageError::NotFat32)
        );
        let mut big_sector = build_test_image(true);
        t_put_u16(&mut big_sector, t_part_off() + 11, 1024);
        assert_eq!(
            Fat32Volume::mount(SliceBlockDevice::new(&big_sector), part).err(),
            Some(StorageError::UnsupportedSectorSize)
        );
    }

    #[test]
    fn vfs_root_listing_skips_special_entries() {
        let mut vfs = test_mount();
        let mut names: Vec<String> = Vec::new();
        let mut seen: Vec<(bool, u32)> = Vec::new();
        let count = vfs
            .list_path("/", &mut |e| {
                names.push(e.name_str().to_string());
                seen.push((e.is_directory(), e.size));
                true
            })
            .expect("root lists");
        assert_eq!(count, 3);
        assert_eq!(names, ["SUPEROS.TXT", "EFI", "EMPTY.TXT"]);
        assert_eq!(seen[0], (false, 1408));
        assert_eq!(seen[1], (true, 0));
        assert_eq!(seen[2], (false, 0));
    }

    #[test]
    fn vfs_lookup_nested_case_insensitive_and_dotdot() {
        let mut vfs = test_mount();
        let efi = vfs.lookup("/efi/boot/bootx64.efi").expect("nested file");
        assert_eq!(efi.size, 1300);
        assert_eq!(efi.first_cluster, T_EFI_CLUSTERS[0]);
        assert!(!efi.is_directory());
        let root = vfs.lookup("/").expect("root");
        assert!(root.is_directory());
        assert_eq!(root.first_cluster, 2);
        let via_dotdot = vfs.lookup("/EFI/../SUPEROS.TXT").expect("dotdot to root");
        assert_eq!(via_dotdot.size, 1408);
        assert_eq!(
            vfs.lookup("/SUPEROS.TXT/CHILD"),
            Err(StorageError::NotDirectory)
        );
        assert_eq!(vfs.lookup("/NOPE.TXT"), Err(StorageError::NotFound));
        assert_eq!(
            vfs.lookup("/TOOLONGNAME.TXT"),
            Err(StorageError::InvalidArgument)
        );
    }

    #[test]
    fn vfs_read_at_spans_fragmented_chain() {
        let mut vfs = test_mount();
        let file = vfs.open("/SUPEROS.TXT").expect("open txt");
        let expected = t_txt_expected();
        let mut buf = [0u8; 600];
        let n = vfs.read_at(&file, 500, &mut buf).expect("read_at");
        assert_eq!(n, 600);
        assert_eq!(&buf, &expected[500..1100]);
        let mut tail = [0u8; 100];
        let n = vfs.read_at(&file, 1400, &mut tail).expect("tail read");
        assert_eq!(n, 8);
        assert_eq!(&tail[..8], &expected[1400..1408]);
        let mut end = [0u8; 4];
        assert_eq!(vfs.read_at(&file, 1408, &mut end).expect("eof read"), 0);
    }

    #[test]
    fn vfs_sequential_reads_whole_fragmented_file() {
        let mut vfs = test_mount();
        let mut file = vfs.open("/SUPEROS.TXT").expect("open txt");
        let mut got: Vec<u8> = Vec::new();
        let mut buf = [0u8; 100];
        loop {
            let n = vfs.read(&mut file, &mut buf).expect("sequential read");
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
        }
        assert_eq!(got, t_txt_expected());
        assert_eq!(file.position(), 1408);
        // Rewind and spot-check the cursor reset.
        file.seek_start();
        let mut head = [0u8; 10];
        assert_eq!(vfs.read(&mut file, &mut head).expect("reread"), 10);
        assert_eq!(&head, &T_TXT_PHRASE[..10]);
        // Empty file: immediate EOF on both access styles.
        let mut empty = vfs.open("/EMPTY.TXT").expect("open empty");
        let mut one = [0u8; 1];
        assert_eq!(vfs.read(&mut empty, &mut one).expect("empty read"), 0);
        assert_eq!(vfs.read_at(&empty, 0, &mut one).expect("empty read_at"), 0);
    }

    #[test]
    fn vfs_sequential_reads_nested_file_chain() {
        let mut vfs = test_mount();
        let mut file = vfs.open("/EFI/BOOT/BOOTX64.EFI").expect("open efi");
        let mut got: Vec<u8> = Vec::new();
        let mut buf = [0u8; 333];
        loop {
            let n = vfs.read(&mut file, &mut buf).expect("sequential read");
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
        }
        assert_eq!(got, t_efi_expected());
    }

    #[test]
    fn vfs_nested_listing_and_directory_read_errors() {
        let mut vfs = test_mount();
        let mut names: Vec<String> = Vec::new();
        let count = vfs
            .list_path("/EFI/BOOT", &mut |e| {
                names.push(e.name_str().to_string());
                true
            })
            .expect("boot dir lists");
        assert_eq!(count, 3);
        assert_eq!(names, [".", "..", "BOOTX64.EFI"]);
        let mut dir = vfs.open("/EFI").expect("open dir");
        let mut buf = [0u8; 8];
        assert_eq!(vfs.read(&mut dir, &mut buf), Err(StorageError::IsDirectory));
        assert_eq!(
            vfs.read_at(&dir, 0, &mut buf),
            Err(StorageError::IsDirectory)
        );
        assert_eq!(
            vfs.list_path("/SUPEROS.TXT", &mut |_| true),
            Err(StorageError::NotDirectory)
        );
    }

    #[test]
    fn vfs_directory_chain_loop_is_bounded() {
        let mut img = build_test_image(true);
        // Fill the root sector with live entries (no end
        // marker), then make its FAT chain point at itself:
        // listing must error out after cluster_count steps,
        // never spin forever.
        let filler = t_dir_entry(&t_name83("SUPEROS", "TXT"), 0x20, 20, 1408);
        let root_base = t_data_off(2);
        for i in 0..16 {
            img[root_base + i * 32..root_base + i * 32 + 32].copy_from_slice(&filler);
        }
        t_set_fat(&mut img, t_fat_sectors(), 2, 2);
        let mut vfs = VfsMount::mount(SliceBlockDevice::new(&img)).expect("mount still works");
        let mut reported = 0usize;
        let result = vfs.list_path("/", &mut |_| {
            reported += 1;
            true
        });
        assert_eq!(result, Err(StorageError::BadClusterChain));
        assert!(reported > 0);
    }
    // ----- M09 isolation primitives -----

    #[test]
    fn page_entry_encodes_code_data_and_supervisor() {
        // User code: present+user, read-only, executable (no NX).
        let code = page_entry(0x20_0000, true, false, true).expect("aligned");
        assert_eq!(code, 0x20_0000 | PAGE_PRESENT | PAGE_USER);
        // User data: present+user+writable+NX.
        let data = page_entry(0x21_0000, true, true, false).expect("aligned");
        assert_eq!(
            data,
            0x21_0000 | PAGE_PRESENT | PAGE_USER | PAGE_WRITABLE | PAGE_NX
        );
        // Supervisor stack/heap style leaf: no user bit.
        let sup = page_entry(0x22_0000, false, true, false).expect("aligned");
        assert_eq!(sup & PAGE_USER, 0);
        assert_eq!(sup & PAGE_NX, PAGE_NX);
        // Misaligned physical bases are rejected, never truncated.
        assert_eq!(page_entry(0x20_0800, true, true, false), None);
        assert_eq!(page_table_pointer(0x20_0800), None);
        assert_eq!(
            page_table_pointer(0x30_0000),
            Some(0x30_0000 | PAGE_PRESENT | PAGE_WRITABLE | PAGE_USER)
        );
        assert_eq!(huge_2mib_entry(0x20_0000), 0x20_0083);
        assert_eq!(huge_2mib_entry(0), 0x83);
    }

    #[test]
    fn user_range_window_boundaries_and_overflow() {
        // Whole window and each page inside it are fine.
        assert!(user_range_ok(USER_CODE_VADDR, 0x3000));
        assert!(user_range_ok(USER_CODE_VADDR, 1));
        assert!(user_range_ok(USER_DATA_VADDR, 64));
        assert!(user_range_ok(USER_VADDR_LIMIT, 0)); // empty at end
                                                     // Supervisor addresses below/above the window are not,
                                                     // even by one byte or one page.
        assert!(!user_range_ok(0x100000, 4));
        assert!(!user_range_ok(USER_CODE_VADDR - 1, 1));
        assert!(!user_range_ok(USER_DATA_VADDR, 0x1001));
        assert!(!user_range_ok(USER_VADDR_LIMIT, 1));
        assert!(!user_range_ok(0, 0));
        assert!(!user_range_ok(0, 16));
        // Wrap-around must fail closed.
        assert!(!user_range_ok(u64::MAX - 8, 64));
        assert!(!user_range_ok(USER_CODE_VADDR, u64::MAX));
    }

    #[test]
    fn user_pt_index_maps_window_pages() {
        assert_eq!(USER_STACK_VADDR, USER_CODE_VADDR + 4096);
        assert_eq!(USER_DATA_VADDR, USER_CODE_VADDR + 8192);
        assert_eq!(USER_VADDR_LIMIT, USER_DATA_VADDR + 4096);
        assert_eq!(user_pt_index(USER_CODE_VADDR), Some(0));
        assert_eq!(user_pt_index(USER_STACK_VADDR), Some(1));
        assert_eq!(user_pt_index(USER_DATA_VADDR + 4095), Some(2));
        assert_eq!(user_pt_index(USER_VADDR_LIMIT), None);
        assert_eq!(user_pt_index(0x100000), None);
        assert_eq!(user_pt_index(0), None);
    }

    #[test]
    fn page_fault_classification_table() {
        // Any fault attributed to a user task kills only it,
        // whatever the error-code flavour.
        for err in [0x0u64, 0x6, 0x7, 0x5, 0x2, 0x1] {
            assert_eq!(
                page_fault_action(err, true),
                FaultAction::KillUserTask,
                "err {err:#x}"
            );
            assert_eq!(
                page_fault_action(err, false),
                FaultAction::Fatal,
                "err {err:#x}"
            );
        }
        // Ring-3 write to a supervisor page: W + U/S, not present.
        let sup_write: u64 = 0b110;
        assert!(fault_was_user_access(sup_write));
        assert!(fault_was_write(sup_write));
        assert_eq!(sup_write & 1, 0);
        // Ring-0 read of a missing page: neither bit.
        assert!(!fault_was_user_access(0));
        assert!(!fault_was_write(0));
        // User fetch from a non-present page: U/S only.
        assert!(fault_was_user_access(0b100));
        assert!(!fault_was_write(0b100));
    }

    #[test]
    fn leaf7_ebx_smep_smap_bits_decode() {
        assert_eq!(
            parse_leaf7_ebx(0),
            Leaf7Features {
                smep: false,
                smap: false
            }
        );
        assert_eq!(
            parse_leaf7_ebx(1 << 7),
            Leaf7Features {
                smep: true,
                smap: false
            }
        );
        assert_eq!(
            parse_leaf7_ebx((1 << 21) | (1 << 7) | 0xFFFF_FF00),
            Leaf7Features {
                smep: true,
                smap: true
            }
        );
        assert!(!parse_leaf7_ebx(1 << 6).smep);
        assert!(!parse_leaf7_ebx(1 << 20).smap);
    }
    // ---------------- M10 networking ----------------

    #[test]
    fn internet_checksum_properties() {
        assert_eq!(internet_checksum(&[]), 0xFFFF);
        assert_eq!(internet_checksum(&[0xFF, 0xFF]), 0x0000);
        assert_eq!(internet_checksum(&[0x01]), 0xFEFF);
        // data + its checksum must verify to zero (RFC 1071),
        // odd and even lengths.
        for sample in [
            &[0x00, 0x01, 0xF2, 0x03, 0xF4, 0xF5, 0xF6, 0xF7][..],
            &[0x45, 0x00, 0x00, 0x73, 0x00, 0x00][..],
            &[0x01, 0x02, 0x03][..],
            &[0xAA][..],
        ] {
            let c = internet_checksum(sample);
            let mut wire = [0u8; 16];
            wire[..sample.len()].copy_from_slice(sample);
            // Odd-length data gets an explicit zero pad byte
            // (the checksum routine pads internally the same way).
            let mut at = sample.len();
            if at % 2 == 1 {
                wire[at] = 0;
                at += 1;
            }
            wire[at] = (c >> 8) as u8;
            wire[at + 1] = c as u8;
            assert_eq!(internet_checksum(&wire[..at + 2]), 0);
        }
    }

    #[test]
    fn ethernet_roundtrip_and_padding() {
        let mut frame = [0u8; 128];
        let len = encode_ethernet(
            [0xAA; 6],
            [0xBB; 6],
            ETHERTYPE_IPV4,
            &[1, 2, 3, 4],
            &mut frame,
        )
        .unwrap();
        assert_eq!(len, 60); // 14 + 46 minimum payload
        let (hdr, payload) = parse_ethernet(&frame[..len]).unwrap();
        assert_eq!(hdr.dst, [0xAA; 6]);
        assert_eq!(hdr.src, [0xBB; 6]);
        assert_eq!(hdr.ethertype, ETHERTYPE_IPV4);
        assert_eq!(&payload[0..4], &[1, 2, 3, 4]);
        assert_eq!(payload[4], 0); // zero padding
        assert_eq!(
            encode_ethernet([0; 6], [0; 6], 0x0800, &[0u8; 10], &mut [0u8; 20]),
            Err(NetError::InvalidArgument)
        );
        assert_eq!(parse_ethernet(&[0u8; 10]), Err(NetError::Truncated));
    }

    #[test]
    fn arp_roundtrip_and_rejects() {
        let mut buf = [0u8; 28];
        let n = encode_arp(
            false,
            [1, 2, 3, 4, 5, 6],
            [192, 168, 1, 2],
            [0; 6],
            [192, 168, 1, 1],
            &mut buf,
        )
        .unwrap();
        assert_eq!(n, 28);
        let pkt = parse_arp(&buf).unwrap();
        assert!(!pkt.is_reply);
        assert_eq!(pkt.sender_mac, [1, 2, 3, 4, 5, 6]);
        assert_eq!(pkt.sender_ip, [192, 168, 1, 2]);
        assert_eq!(pkt.target_ip, [192, 168, 1, 1]);
        let mut bad = buf;
        bad[4] = 5; // wrong address length
        assert_eq!(parse_arp(&bad), Err(NetError::BadVersion));
        assert_eq!(parse_arp(&buf[..20]), Err(NetError::Truncated));
    }

    #[test]
    fn ipv4_roundtrip_checksum_and_fragment_flag() {
        let mut buf = [0u8; 64];
        let n = encode_ipv4(
            [10, 0, 2, 15],
            [10, 0, 2, 2],
            IP_PROTO_UDP,
            0x1234,
            64,
            &[9, 8, 7, 6, 5],
            &mut buf,
        )
        .unwrap();
        assert_eq!(n, 25);
        let (hdr, payload) = parse_ipv4(&buf[..n]).unwrap();
        assert_eq!(hdr.total_len, 25);
        assert_eq!(hdr.identification, 0x1234);
        assert_eq!(hdr.protocol, IP_PROTO_UDP);
        assert_eq!(hdr.src, [10, 0, 2, 15]);
        assert_eq!(hdr.dst, [10, 0, 2, 2]);
        assert_eq!(payload, &[9, 8, 7, 6, 5]);
        assert!(!hdr.is_fragment());

        // Corrupt a header byte -> checksum failure.
        let mut bad = buf;
        bad[8] ^= 0xFF;
        assert_eq!(parse_ipv4(&bad[..n]), Err(NetError::BadChecksum));
        // Version 6 -> BadVersion (checked before checksum).
        let mut v6 = buf;
        v6[0] = 0x65;
        assert_eq!(parse_ipv4(&v6[..n]), Err(NetError::BadVersion));
        // MF fragment with a repaired checksum parses + flags.
        let mut frag = buf;
        frag[6] = 0x20; // MF set
        frag[10] = 0;
        frag[11] = 0;
        let c = internet_checksum(&frag[0..20]);
        frag[10] = (c >> 8) as u8;
        frag[11] = c as u8;
        let (fhdr, _) = parse_ipv4(&frag[..n]).unwrap();
        assert!(fhdr.is_fragment());
        // Oversize output buffer is refused.
        assert_eq!(
            encode_ipv4([0; 4], [0; 4], 17, 1, 64, &[0u8; 40], &mut [0u8; 30]),
            Err(NetError::InvalidArgument)
        );
    }

    #[test]
    fn icmp_echo_roundtrip_and_rejects() {
        let mut buf = [0u8; 32];
        let n = encode_icmp_echo(false, 0xBEEF, 7, b"pingdata!", &mut buf).unwrap();
        assert_eq!(n, 17);
        let (is_reply, id, seq, payload) = parse_icmp_echo(&buf[..n]).unwrap();
        assert!(!is_reply);
        assert_eq!((id, seq), (0xBEEF, 7));
        assert_eq!(payload, b"pingdata!");
        let mut bad = buf;
        bad[10] ^= 0x01;
        assert_eq!(parse_icmp_echo(&bad[..n]), Err(NetError::BadChecksum));
        let mut wrong = buf;
        wrong[0] = 3; // destination unreachable, fix checksum
        wrong[2] = 0;
        wrong[3] = 0;
        let c = internet_checksum(&wrong[..n]);
        wrong[2] = (c >> 8) as u8;
        wrong[3] = c as u8;
        assert_eq!(parse_icmp_echo(&wrong[..n]), Err(NetError::Unsupported));
    }

    #[test]
    fn udp_roundtrip_zero_checksum_and_rejects() {
        let mut buf = [0u8; 64];
        let n = encode_udp([10, 0, 2, 15], [10, 0, 2, 2], 68, 67, b"dhcp-ish", &mut buf).unwrap();
        let (sp, dp, payload) = parse_udp(&buf[..n], [10, 0, 2, 15], [10, 0, 2, 2]).unwrap();
        assert_eq!((sp, dp), (68, 67));
        assert_eq!(payload, b"dhcp-ish");
        // Zero checksum is legal in IPv4 UDP.
        let mut zeroed = buf;
        zeroed[6] = 0;
        zeroed[7] = 0;
        assert!(parse_udp(&zeroed[..n], [10, 0, 2, 15], [10, 0, 2, 2]).is_ok());
        // Corruption with a checksum present is caught.
        let mut bad = buf;
        bad[9] ^= 0x40;
        assert_eq!(
            parse_udp(&bad[..n], [10, 0, 2, 15], [10, 0, 2, 2]),
            Err(NetError::BadChecksum)
        );
        // Length field beyond the buffer.
        let mut long = buf;
        long[4] = 0xFF;
        assert_eq!(
            parse_udp(&long[..n], [10, 0, 2, 15], [10, 0, 2, 2]),
            Err(NetError::BadLength)
        );
    }

    #[test]
    fn dhcp_encode_shape_and_offer_parse() {
        let mut buf = [0u8; 512];
        let n = encode_dhcp(&mut buf, 0xAABBCCDD, [0x52, 0x54, 0, 12, 34, 56], 1).unwrap();
        assert_eq!(n, 256);
        assert_eq!(buf[0], 1); // BOOTREQUEST
        assert_eq!(&buf[4..8], &[0xAA, 0xBB, 0xCC, 0xDD]);
        assert_eq!(&buf[28..34], &[0x52, 0x54, 0, 12, 34, 56]);
        assert_eq!(&buf[236..240], &DHCP_MAGIC);
        assert_eq!((buf[240], buf[241], buf[242]), (53, 1, 1)); // DISCOVER

        // Hand-built OFFER.
        let mut offer = [0u8; 300];
        offer[0] = 2;
        offer[16..20].copy_from_slice(&[10, 0, 2, 15]); // yiaddr
        offer[20..24].copy_from_slice(&[10, 0, 2, 9]); // siaddr (opt54 wins)
        offer[236..240].copy_from_slice(&DHCP_MAGIC);
        let opts: [u8; 28] = [
            53, 1, 2, //
            54, 4, 10, 0, 2, 2, //
            1, 4, 255, 255, 255, 0, //
            3, 4, 10, 0, 2, 1, //
            51, 4, 0, 0, 0x1C, 0x20, //
            255,
        ];
        offer[240..240 + opts.len()].copy_from_slice(&opts);
        let parsed = parse_dhcp(&offer).unwrap();
        assert_eq!(parsed.message_type, 2);
        assert_eq!(parsed.yiaddr, [10, 0, 2, 15]);
        assert_eq!(parsed.server_ip, [10, 0, 2, 2]);
        assert_eq!(parsed.subnet_mask, [255, 255, 255, 0]);
        assert_eq!(parsed.router, [10, 0, 2, 1]);
        assert_eq!(parsed.lease_secs, 7200);

        let mut bad_magic = offer;
        bad_magic[237] = 0;
        assert_eq!(parse_dhcp(&bad_magic), Err(NetError::BadVersion));
        assert_eq!(parse_dhcp(&buf[..n]), Err(NetError::BadVersion)); // op=1 ours
    }

    struct MockReg {
        bus: u8,
        dev: u8,
        func: u8,
        off: u8,
        val: u32,
    }

    struct MockPci {
        regs: core::cell::RefCell<[MockReg; 32]>,
        used: core::cell::Cell<usize>,
    }

    impl MockPci {
        fn new() -> Self {
            Self {
                regs: core::cell::RefCell::new(core::array::from_fn(|_| MockReg {
                    bus: 0,
                    dev: 0,
                    func: 0,
                    off: 0,
                    val: 0,
                })),
                used: core::cell::Cell::new(0),
            }
        }
        fn set(&self, bus: u8, dev: u8, func: u8, off: u8, val: u32) {
            let i = self.used.get();
            self.regs.borrow_mut()[i] = MockReg {
                bus,
                dev,
                func,
                off,
                val,
            };
            self.used.set(i + 1);
        }
        fn device(&self, bus: u8, dev: u8, func: u8, vendor: u16, device: u16, header: u32) {
            self.set(
                bus,
                dev,
                func,
                0x00,
                u32::from(device) << 16 | u32::from(vendor),
            );
            self.set(bus, dev, func, 0x04, 0x0000_0007);
            self.set(bus, dev, func, 0x08, 0x0200_0001);
            self.set(bus, dev, func, 0x0C, header);
            self.set(bus, dev, func, 0x10, 0xFEB0_0008);
            self.set(bus, dev, func, 0x14, 0);
        }
    }

    impl PciConfigSpace for MockPci {
        fn config_read_u32(&self, loc: PciLoc, offset: u8) -> u32 {
            for reg in self.regs.borrow().iter().take(self.used.get()) {
                if reg.bus == loc.bus
                    && reg.dev == loc.device
                    && reg.func == loc.function
                    && reg.off == offset
                {
                    return reg.val;
                }
            }
            0xFFFF_FFFF
        }
        fn config_write_u32(&self, loc: PciLoc, offset: u8, value: u32) {
            let mut regs = self.regs.borrow_mut();
            for reg in regs.iter_mut().take(self.used.get()) {
                if reg.bus == loc.bus
                    && reg.dev == loc.device
                    && reg.func == loc.function
                    && reg.off == offset
                {
                    reg.val = value;
                    return;
                }
            }
            drop(regs);
            self.set(loc.bus, loc.device, loc.function, offset, value);
        }
    }

    #[test]
    fn pci_scan_finds_e1000_and_multifunction() {
        let pci = MockPci::new();
        pci.device(0, 3, 0, 0x8086, 0x100E, 0);
        let found = find_pci_device(&pci, 0x8086, 0x100E).unwrap();
        assert_eq!(found.loc.device, 3);
        assert_eq!(found.vendor_id, 0x8086);
        assert_eq!(found.device_id, 0x100E);
        assert_eq!(found.class_code, 0x02);
        assert_eq!(found.subclass, 0x00);
        assert_eq!(found.bar0, 0xFEB0_0008);
        assert_eq!(pci_bar_mmio_base(found.bar0, found.bar1), Some(0xFEB0_0000));
        assert!(find_pci_device(&pci, 0x8086, 0x9999).is_none());

        // Multi-function device: target on function 1.
        let pci2 = MockPci::new();
        pci2.device(0, 5, 0, 0x1234, 0x5678, 0x0080_0000); // hdr type byte2 = 0x80
        pci2.device(0, 5, 1, 0x8086, 0x100E, 0);
        let found2 = find_pci_device(&pci2, 0x8086, 0x100E).unwrap();
        assert_eq!(found2.loc.function, 1);
    }

    #[test]
    fn pci_bar_and_command_helpers() {
        assert_eq!(pci_bar_mmio_base(0xFEB0_0000, 0), Some(0xFEB0_0000));
        assert_eq!(pci_bar_mmio_base(0xFEB0_0008, 0), Some(0xFEB0_0000));
        assert_eq!(pci_bar_mmio_base(0xFEB0_000C, 1), Some(0x1_FEB0_0000));
        assert_eq!(pci_bar_mmio_base(0x0000_C001, 0), None); // I/O BAR
        assert_eq!(pci_enable_mmio_busmaster(0x0000), 0x0006);
        assert_eq!(pci_enable_mmio_busmaster(0x0007), 0x0007);
    }

    struct Segs {
        buf: [[u8; 1600]; 10],
        lens: [usize; 10],
        n: usize,
    }

    impl Segs {
        fn new() -> Self {
            Self {
                buf: [[0; 1600]; 10],
                lens: [0; 10],
                n: 0,
            }
        }
        fn push(&mut self, seg: &[u8]) {
            self.buf[self.n][..seg.len()].copy_from_slice(seg);
            self.lens[self.n] = seg.len();
            self.n += 1;
        }
        fn get(&self, i: usize) -> &[u8] {
            &self.buf[i][..self.lens[i]]
        }
    }

    const TCP_LOCAL: Ipv4Addr = [10, 0, 2, 15];
    const TCP_REMOTE: Ipv4Addr = [10, 0, 2, 2];

    fn peer_segment(seq: u32, ack: u32, flags: u8, payload: &[u8], out: &mut [u8]) -> usize {
        encode_tcp(
            out, TCP_REMOTE, TCP_LOCAL, 7, 12345, seq, ack, flags, 8192, payload,
        )
        .unwrap()
    }

    #[test]
    fn tcp_client_full_exchange_simulation() {
        let mut segs = Segs::new();
        let mut client = TcpClient::new(TCP_LOCAL, 12345, TCP_REMOTE, 7, 1000);
        client.queue_data(b"hello").unwrap();
        {
            let mut emit = |s: &[u8]| segs.push(s);
            client.connect(&mut emit);
        }
        assert_eq!(client.state(), TcpState::SynSent);
        assert_eq!(segs.n, 1);
        let (syn, syn_payload) = parse_tcp(segs.get(0), TCP_LOCAL, TCP_REMOTE).unwrap();
        assert_eq!(syn.seq, 1000);
        assert_eq!(syn.flags & TCP_SYN, TCP_SYN);
        assert!(syn_payload.is_empty());

        // SYN retransmit is identical.
        {
            let mut emit = |s: &[u8]| segs.push(s);
            client.retransmit(&mut emit);
        }
        assert_eq!(segs.get(1), segs.get(0));

        // Peer SYN+ACK (peer seq 5000) -> our ACK + data flight.
        let mut wire = [0u8; 1600];
        let n = peer_segment(5000, 1001, TCP_SYN | TCP_ACK, &[], &mut wire);
        {
            let mut emit = |s: &[u8]| segs.push(s);
            client
                .on_segment(&wire[..n], TCP_REMOTE, TCP_LOCAL, &mut emit)
                .unwrap();
        }
        assert_eq!(client.state(), TcpState::Established);
        assert_eq!(segs.n, 4); // ACK + PSH data
        let (ackseg, _) = parse_tcp(segs.get(2), TCP_LOCAL, TCP_REMOTE).unwrap();
        assert_eq!((ackseg.seq, ackseg.ack), (1001, 5001));
        assert_eq!(ackseg.flags & TCP_PSH, 0);
        let (data, payload) = parse_tcp(segs.get(3), TCP_LOCAL, TCP_REMOTE).unwrap();
        assert_eq!(data.seq, 1001);
        assert_eq!(payload, b"hello");

        // Wrong-port segment is rejected by the tuple filter.
        let mut wire2 = [0u8; 1600];
        let n2 = encode_tcp(
            &mut wire2,
            TCP_REMOTE,
            TCP_LOCAL,
            9999,
            12345,
            5001,
            1006,
            TCP_ACK,
            8192,
            &[],
        )
        .unwrap();
        {
            let mut emit = |s: &[u8]| segs.push(s);
            assert_eq!(
                client.on_segment(&wire2[..n2], TCP_REMOTE, TCP_LOCAL, &mut emit),
                Err(NetError::Unsupported)
            );
        }

        // Peer ACKs our data, then sends "world!" in order.
        let n = peer_segment(5001, 1006, TCP_ACK, &[], &mut wire);
        {
            let mut emit = |s: &[u8]| segs.push(s);
            client
                .on_segment(&wire[..n], TCP_REMOTE, TCP_LOCAL, &mut emit)
                .unwrap();
        }
        // Out-of-order payload (seq 6000) is ignored.
        let n = peer_segment(6000, 1006, TCP_ACK | TCP_PSH, b"nope", &mut wire);
        let before = segs.n;
        {
            let mut emit = |s: &[u8]| segs.push(s);
            client
                .on_segment(&wire[..n], TCP_REMOTE, TCP_LOCAL, &mut emit)
                .unwrap();
        }
        assert_eq!(client.received(), b"");
        assert_eq!(segs.n, before);

        let n = peer_segment(5001, 1006, TCP_ACK | TCP_PSH, b"world!", &mut wire);
        {
            let mut emit = |s: &[u8]| segs.push(s);
            client
                .on_segment(&wire[..n], TCP_REMOTE, TCP_LOCAL, &mut emit)
                .unwrap();
        }
        assert_eq!(client.received(), b"world!");
        let (ackseg, _) = parse_tcp(segs.get(segs.n - 1), TCP_LOCAL, TCP_REMOTE).unwrap();
        assert_eq!(ackseg.ack, 5007);

        // Peer FIN -> CloseWait; our close -> LastAck; peer ACK -> Closed.
        let n = peer_segment(5007, 1006, TCP_FIN | TCP_ACK, &[], &mut wire);
        {
            let mut emit = |s: &[u8]| segs.push(s);
            client
                .on_segment(&wire[..n], TCP_REMOTE, TCP_LOCAL, &mut emit)
                .unwrap();
        }
        assert_eq!(client.state(), TcpState::CloseWait);
        {
            let mut emit = |s: &[u8]| segs.push(s);
            client.close(&mut emit);
        }
        assert_eq!(client.state(), TcpState::LastAck);
        let (finseg, _) = parse_tcp(segs.get(segs.n - 1), TCP_LOCAL, TCP_REMOTE).unwrap();
        assert_eq!(finseg.seq, 1006);
        assert_ne!(finseg.flags & TCP_FIN, 0);
        let n = peer_segment(5008, 1007, TCP_ACK, &[], &mut wire);
        {
            let mut emit = |s: &[u8]| segs.push(s);
            client
                .on_segment(&wire[..n], TCP_REMOTE, TCP_LOCAL, &mut emit)
                .unwrap();
        }
        assert_eq!(client.state(), TcpState::Closed);
        assert!(!client.reset_seen());
    }

    #[test]
    fn tcp_client_rst_and_bad_checksum() {
        let mut segs = Segs::new();
        let mut client = TcpClient::new(TCP_LOCAL, 12345, TCP_REMOTE, 7, 42);
        let mut emit = |s: &[u8]| segs.push(s);
        client.connect(&mut emit);
        drop(emit);
        let mut wire = [0u8; 512];
        let n = peer_segment(900, 43, TCP_RST | TCP_ACK, &[], &mut wire);
        let mut emit2 = |_: &[u8]| {};
        client
            .on_segment(&wire[..n], TCP_REMOTE, TCP_LOCAL, &mut emit2)
            .unwrap();
        assert_eq!(client.state(), TcpState::Closed);
        assert!(client.reset_seen());

        // Corrupt segment -> BadChecksum propagates.
        let mut client2 = TcpClient::new(TCP_LOCAL, 12345, TCP_REMOTE, 7, 42);
        let n = peer_segment(900, 43, TCP_ACK, b"data", &mut wire);
        wire[20] ^= 0xFF;
        assert_eq!(
            client2.on_segment(&wire[..n], TCP_REMOTE, TCP_LOCAL, &mut emit2),
            Err(NetError::BadChecksum)
        );
    }
    // ---------------- M11 graphics ----------------

    #[test]
    fn framebuffer_geometry_and_clipped_pixels() {
        let mut px = [0u32; 64];
        assert!(Framebuffer::new(8, 8, 7, &mut px).is_none()); // stride < width
        assert!(Framebuffer::new(0, 8, 8, &mut px).is_none());
        assert!(Framebuffer::new(8, 8, 8, &mut [0u32; 10]).is_none());
        let mut fb = Framebuffer::new(8, 8, 8, &mut px).unwrap();
        fb.set_pixel(2, 3, 0xAABBCC);
        fb.set_pixel(-1, 0, 0xFF0000); // ignored
        fb.set_pixel(8, 8, 0xFF0000); // ignored
        assert_eq!(fb.get_pixel(2, 3), Some(0xAABBCC));
        assert_eq!(fb.get_pixel(-5, 9), None);
        fb.clear(0x112233);
        assert_eq!(fb.get_pixel(7, 7), Some(0x112233));
        assert_eq!(fb.row(0).len(), 8);
    }

    #[test]
    fn fill_rect_clips_negative_and_overflow() {
        let mut px = [0u32; 64];
        let mut fb = Framebuffer::new(8, 8, 8, &mut px).unwrap();
        fb.fill_rect(-2, -2, 5, 5, 0xFF0000); // covers (0..3, 0..3)
        assert_eq!(fb.get_pixel(0, 0), Some(0xFF0000));
        assert_eq!(fb.get_pixel(2, 2), Some(0xFF0000));
        assert_eq!(fb.get_pixel(3, 0), Some(0));
        assert_eq!(fb.get_pixel(0, 3), Some(0));
        fb.fill_rect(6, 6, 10, 10, 0x00FF00); // covers (6..8, 6..8)
        assert_eq!(fb.get_pixel(7, 7), Some(0x00FF00));
        fb.fill_rect(0, 0, 0, 4, 0xFFFFFF); // zero width: no-op
        fb.fill_rect(0, 0, -3, 4, 0xFFFFFF); // negative width: no-op
        assert_eq!(fb.get_pixel(0, 0), Some(0xFF0000));
    }

    #[test]
    fn draw_rect_outline_only_touches_border() {
        let mut px = [0u32; 100];
        let mut fb = Framebuffer::new(10, 10, 10, &mut px).unwrap();
        fb.draw_rect(2, 2, 5, 4, 0x00FF00);
        assert_eq!(fb.get_pixel(2, 2), Some(0x00FF00));
        assert_eq!(fb.get_pixel(6, 5), Some(0x00FF00));
        assert_eq!(fb.get_pixel(4, 2), Some(0x00FF00));
        assert_eq!(fb.get_pixel(3, 3), Some(0)); // interior untouched
    }

    #[test]
    fn blend_pixel_alpha_endpoints_and_midpoint() {
        let mut px = [0xFFFFFFu32; 4];
        let mut fb = Framebuffer::new(2, 2, 2, &mut px).unwrap();
        fb.blend_pixel(0, 0, 0x000000, 0);
        assert_eq!(fb.get_pixel(0, 0), Some(0xFFFFFF));
        fb.blend_pixel(1, 0, 0x000000, 255);
        assert_eq!(fb.get_pixel(1, 0), Some(0x000000));
        fb.blend_pixel(0, 1, 0x000000, 128);
        assert_eq!(fb.get_pixel(0, 1), Some(0x7F7F7F));
        fb.blend_pixel(1, 1, 0xFF0000, 128);
        assert_eq!(fb.get_pixel(1, 1), Some(0xFF7F7F));
    }

    #[test]
    fn draw_line_horizontal_vertical_diagonal() {
        let mut px = [0u32; 100];
        let mut fb = Framebuffer::new(10, 10, 10, &mut px).unwrap();
        fb.draw_line(0, 0, 9, 0, 1);
        fb.draw_line(0, 9, 0, 2, 2);
        fb.draw_line(2, 2, 5, 5, 3);
        assert_eq!(fb.get_pixel(9, 0), Some(1));
        assert_eq!(fb.get_pixel(5, 0), Some(1));
        assert_eq!(fb.get_pixel(0, 5), Some(2));
        assert_eq!(fb.get_pixel(3, 3), Some(3));
        assert_eq!(fb.get_pixel(5, 5), Some(3));
        assert_eq!(fb.get_pixel(4, 5), Some(0)); // off the diagonal
    }

    #[test]
    fn circles_outline_and_filled() {
        let mut px = [0u32; 121];
        let mut fb = Framebuffer::new(11, 11, 11, &mut px).unwrap();
        fb.draw_circle(5, 5, 4, 0xFF0000);
        assert_eq!(fb.get_pixel(9, 5), Some(0xFF0000));
        assert_eq!(fb.get_pixel(1, 5), Some(0xFF0000));
        assert_eq!(fb.get_pixel(5, 5), Some(0)); // centre hollow
        fb.fill_circle(5, 5, 2, 0x00FF00);
        assert_eq!(fb.get_pixel(5, 5), Some(0x00FF00));
        assert_eq!(fb.get_pixel(7, 5), Some(0x00FF00));
        assert_eq!(fb.get_pixel(8, 5), Some(0)); // outside fill radius
    }

    #[test]
    fn blit_with_clipping_and_color_key() {
        let mut src_px = [0xAA0000u32; 4];
        src_px[1] = 0x00FF00; // key pixel
        src_px[2] = 0x0000AA;
        let src = Framebuffer::new(2, 2, 2, &mut src_px).unwrap();
        let mut dst_px = [0u32; 64];
        let mut dst = Framebuffer::new(8, 8, 8, &mut dst_px).unwrap();
        dst.blit(&src, 3, 3);
        assert_eq!(dst.get_pixel(3, 3), Some(0xAA0000));
        assert_eq!(dst.get_pixel(4, 4), Some(0xAA0000));
        dst.clear(0);
        dst.blit_key(&src, 0, 0, 0x00FF00);
        assert_eq!(dst.get_pixel(1, 0), Some(0)); // key skipped
        assert_eq!(dst.get_pixel(0, 1), Some(0x0000AA));
        dst.blit(&src, -1, -1); // clipped: only (0,0) from src(1,1)
        assert_eq!(dst.get_pixel(0, 0), Some(0xAA0000));
    }

    fn count_color(fb: &Framebuffer, color: u32, x0: i32, y0: i32, w: i32, h: i32) -> usize {
        let mut n = 0;
        for y in y0..y0 + h {
            for x in x0..x0 + w {
                if fb.get_pixel(x, y) == Some(color) {
                    n += 1;
                }
            }
        }
        n
    }

    #[test]
    fn builtin_font_metrics_and_text_rendering() {
        let font = builtin_font();
        assert_eq!(font.width, 16);
        assert_eq!(font.height, 20);
        assert_eq!(font.glyph_count(), 95);
        assert_eq!(font.glyph_size(), 40);
        assert!(font.glyph(u32::from(b'A')).is_some());
        assert!(font.glyph(31).is_none());
        assert!(font.glyph(127).is_none());

        let mut px = [0u32; 64 * 24];
        let mut fb = Framebuffer::new(64, 24, 64, &mut px).unwrap();
        let next = fb.draw_text(0, 0, "A", &font, 0xFFFFFF);
        assert_eq!(next, 16);
        assert!(count_color(&fb, 0xFFFFFF, 0, 0, 16, 20) > 20);
        fb.clear(0);
        fb.draw_text(0, 0, " ", &font, 0xFFFFFF);
        assert_eq!(count_color(&fb, 0xFFFFFF, 0, 0, 16, 20), 0);
        // Unsupported byte renders as '?'.
        fb.draw_text(0, 0, "\u{1}", &font, 0xFFFFFF);
        let qmark = count_color(&fb, 0xFFFFFF, 0, 0, 16, 20);
        fb.clear(0);
        fb.draw_text(0, 0, "?", &font, 0xFFFFFF);
        assert_eq!(qmark, count_color(&fb, 0xFFFFFF, 0, 0, 16, 20));
        assert!(qmark > 0);
    }

    #[test]
    fn psf2_parse_roundtrip_and_rejects() {
        let mut data = [0u8; 32 + 128 * 8];
        let put = |d: &mut [u8], off: usize, v: u32| {
            d[off..off + 4].copy_from_slice(&v.to_le_bytes());
        };
        put(&mut data, 0, 0x864A_B572);
        put(&mut data, 4, 0);
        put(&mut data, 8, 32);
        put(&mut data, 16, 128);
        put(&mut data, 20, 8);
        put(&mut data, 24, 8);
        put(&mut data, 28, 8);
        for b in &mut data[32 + 65 * 8..32 + 66 * 8] {
            *b = 0xFF;
        }
        let font = parse_psf2(&data).unwrap();
        assert_eq!((font.width, font.height), (8, 8));
        assert_eq!(font.first_codepoint, 0);
        assert_eq!(font.glyph_count(), 128);
        assert_eq!(font.glyph(65), Some(&[0xFFu8; 8][..]));
        assert!(font.glyph(200).is_none());

        let mut bad = data;
        bad[0] = 0;
        assert_eq!(parse_psf2(&bad), Err(GfxError::BadMagic));
        assert_eq!(parse_psf2(&data[..40]), Err(GfxError::Truncated));
        let mut v1 = data;
        v1[4] = 1;
        assert_eq!(parse_psf2(&v1), Err(GfxError::Unsupported));
        let mut cs = data;
        cs[20] = 9; // charsize != ceil(8/8)*8
        assert_eq!(parse_psf2(&cs), Err(GfxError::InvalidArgument));
    }

    #[test]
    fn checksum_deterministic_and_sensitive() {
        let mut a = [0u32; 16];
        let mut b = [0u32; 16];
        let fa = Framebuffer::new(4, 4, 4, &mut a).unwrap();
        let fb = Framebuffer::new(4, 4, 4, &mut b).unwrap();
        assert_eq!(fa.checksum(), fb.checksum());
        b[5] = 0xFF0000;
        let fb2 = Framebuffer::new(4, 4, 4, &mut b).unwrap();
        assert_ne!(fa.checksum(), fb2.checksum());
    }
    // ---------------- M12 windows/compositor/mouse ----------------

    #[test]
    fn rect_ops_union_intersection_contains_clamp() {
        let a = Rect::new(0, 0, 10, 10);
        let b = Rect::new(5, 5, 10, 10);
        assert_eq!(a.union(&b), Rect::new(0, 0, 15, 15));
        assert_eq!(a.intersection(&b), Rect::new(5, 5, 5, 5));
        assert!(a.intersects(&b));
        assert!(a.contains(0, 0) && a.contains(9, 9));
        assert!(!a.contains(10, 9) && !a.contains(-1, 0));
        assert_eq!(a.union(&Rect::EMPTY), a);
        assert_eq!(Rect::EMPTY.union(&a), a);
        assert!(Rect::new(20, 20, 5, 5).intersection(&a).is_empty());
        assert_eq!(Rect::new(-5, -5, 0, 0).w, 0);
        // Clamp: oversize shrinks, origin slides back on-screen.
        assert_eq!(
            Rect::new(90, 70, 50, 50).clamped_to(100, 80),
            Rect::new(50, 30, 50, 50)
        );
        assert_eq!(
            Rect::new(10, 10, 500, 500).clamped_to(100, 80),
            Rect::new(0, 0, 100, 80)
        );
        assert_eq!(
            Rect::new(-20, -20, 30, 30).clamped_to(100, 80),
            Rect::new(0, 0, 30, 30)
        );
    }

    fn wm_with_three() -> (WindowManager, u32, u32, u32) {
        let mut wm = WindowManager::new();
        let t = wm
            .create(Rect::new(80, 80, 420, 260), "Terminal", rgb(30, 41, 59))
            .unwrap();
        let f = wm
            .create(Rect::new(360, 180, 380, 240), "Files", rgb(20, 52, 40))
            .unwrap();
        let a = wm
            .create(
                Rect::new(150, 330, 380, 210),
                "About SuperOS",
                rgb(59, 40, 78),
            )
            .unwrap();
        (wm, t, f, a)
    }

    #[test]
    fn window_manager_create_focus_zorder_close() {
        let (mut wm, t, f, a) = wm_with_three();
        assert_eq!(wm.count(), 3);
        assert_eq!(wm.focused(), Some(t)); // first created holds focus
        assert_eq!(wm.window_at_z(2).map(|w| w.id), Some(a));
        assert_eq!(wm.get(f).unwrap().title_str(), "Files");
        // Damage from three creates = bounding union.
        assert_eq!(wm.damage(), Some(Rect::new(80, 80, 660, 460)));

        // Focus raises Terminal to the top.
        assert!(wm.focus(t));
        assert_eq!(wm.window_at_z(2).map(|w| w.id), Some(t));
        assert_eq!(wm.focused(), Some(t));

        // Close the focused window: focus falls to new top (About).
        assert!(wm.close(t));
        assert_eq!(wm.count(), 2);
        assert_eq!(wm.focused(), Some(a));
        assert!(wm.get(t).is_none());
        assert!(!wm.close(9999));
        assert!(!wm.focus(9999));
    }

    #[test]
    fn window_manager_move_resize_damage_accounting() {
        let (mut wm, _t, _f, a) = wm_with_three();
        wm.clear_damage();
        assert_eq!(wm.damage(), None);
        assert!(wm.move_by(a, 10, 6));
        assert_eq!(wm.damage(), Some(Rect::new(150, 330, 390, 216)));
        assert_eq!(
            wm.get(a).map(|w| w.rect),
            Some(Rect::new(160, 336, 380, 210))
        );
        wm.clear_damage();
        assert!(wm.resize(a, 100, 100));
        assert_eq!(wm.damage(), Some(Rect::new(160, 336, 380, 210)));
        assert_eq!(wm.get(a).map(|w| w.rect.h), Some(100));
        // clamp_all slides the shrunken window back inside.
        wm.clamp_all(640, 480);
        let r = wm.get(a).map(|w| w.rect).unwrap();
        assert!(r.x >= 0 && r.right() <= 640 && r.bottom() <= 480);
    }

    #[test]
    fn window_manager_capacity_and_titles() {
        let mut wm = WindowManager::new();
        for i in 0..MAX_WINDOWS {
            assert!(
                wm.create(Rect::new(0, 0, 10, 10), "w", 0).is_some(),
                "create {i}"
            );
        }
        assert!(wm.create(Rect::new(0, 0, 10, 10), "overflow", 0).is_none());
        let mut wm2 = WindowManager::new();
        let id = wm2
            .create(
                Rect::new(0, 0, 10, 10),
                "a very long window title that truncates",
                0,
            )
            .unwrap();
        assert_eq!(wm2.get(id).map(|w| w.title_len), Some(31));
    }

    #[test]
    fn composite_paints_zorder_focus_and_occlusion() {
        let (mut wm, t, _f, _a) = wm_with_three();
        assert!(wm.focus(t)); // Terminal on top
        let mut px = [0u32; 800 * 600];
        let mut fb = Framebuffer::new(800, 600, 800, &mut px).unwrap();
        composite(&mut fb, &wm, &DEFAULT_THEME);
        // Inside Terminal body where it covers Files: Terminal body wins.
        assert_eq!(fb.get_pixel(420, 260), Some(rgb(30, 41, 59)));
        // Files-only area (right of Terminal): Files body.
        assert_eq!(fb.get_pixel(640, 300), Some(rgb(20, 52, 40)));
        // Focused title bar (clear of text/controls).
        assert_eq!(fb.get_pixel(440, 92), Some(DEFAULT_THEME.title_focused));
        // Background corner = gradient top.
        assert_eq!(fb.get_pixel(2, 0), Some(rgb(25, 33, 58)));
    }

    #[test]
    fn composite_unfocused_title_and_border() {
        let (wm, _t, _f, _a) = wm_with_three();
        let mut px = [0u32; 800 * 600];
        let mut fb = Framebuffer::new(800, 600, 800, &mut px).unwrap();
        composite(&mut fb, &wm, &DEFAULT_THEME);
        // Files title bar strip visible right of Terminal (x>500): unfocused.
        // (Terminal was created first and holds focus here.)
        assert_eq!(fb.get_pixel(600, 190), Some(DEFAULT_THEME.title_unfocused));
        // Window border corner.
        assert_eq!(fb.get_pixel(360, 180), Some(DEFAULT_THEME.border));
    }

    #[test]
    fn mouse_packet_decode_sync_sign_buttons() {
        // No movement, left button, sync bit set.
        let p = decode_mouse_packet(&[0x09, 0x00, 0x00]).unwrap();
        assert_eq!(
            p,
            MousePacket {
                dx: 0,
                dy: 0,
                left: true,
                right: false,
                middle: false
            }
        );
        // Missing sync bit -> reject.
        assert!(decode_mouse_packet(&[0x00, 0x05, 0x05]).is_none());
        // dx = -1 (0xFF with sign bit), dy = +1 (0x01, no sign).
        let p = decode_mouse_packet(&[0x18, 0xFF, 0x01]).unwrap();
        assert_eq!((p.dx, p.dy), (-1, 1));
        // dy negative: sign bit5 + value 0xFF -> -1.
        let p = decode_mouse_packet(&[0x28, 0x00, 0xFF]).unwrap();
        assert_eq!(p.dy, -1);
        // 9-bit positive overflow value: 0x20 sign bit clear, X sign clear -> 255.
        let p = decode_mouse_packet(&[0x08, 0xFF, 0x00]).unwrap();
        assert_eq!(p.dx, 255);
    }

    #[test]
    fn mouse_state_clamps_and_inverts_y() {
        let mut s = MouseState::new(100, 100);
        s.update(
            &MousePacket {
                dx: 30,
                dy: 40,
                left: true,
                right: false,
                middle: false,
            },
            320,
            200,
        );
        assert_eq!((s.x, s.y, s.left), (130, 60, true)); // dy up-positive -> y decreases
        s.update(
            &MousePacket {
                dx: 1000,
                dy: -1000,
                left: false,
                right: true,
                middle: false,
            },
            320,
            200,
        );
        assert_eq!((s.x, s.y, s.right), (319, 199, true));
    }

    #[test]
    fn cursor_sprite_draws_arrow() {
        let mut px = [0u32; 64 * 32];
        let mut fb = Framebuffer::new(64, 32, 64, &mut px).unwrap();
        draw_cursor(&mut fb, 10, 10, 0xFFFFFF);
        assert_eq!(fb.get_pixel(10, 10), Some(0xFFFFFF)); // hot-spot corner
        assert_eq!(fb.get_pixel(11, 11), Some(0xFFFFFF));
        assert_eq!(fb.get_pixel(21, 10), Some(0)); // past 12-wide sprite
        let ink = count_color(&fb, 0xFFFFFF, 0, 0, 64, 32);
        assert!(ink >= 40, "ink={ink}");
    }
    // ---------------- M13 desktop shell ----------------

    #[test]
    fn clock_format_hms() {
        let mut buf = [0u8; 8];
        assert_eq!(format_hms(0, &mut buf), 8);
        assert_eq!(&buf, b"00:00:00");
        assert_eq!(format_hms(3661, &mut buf), 8);
        assert_eq!(&buf, b"01:01:01");
        assert_eq!(format_hms(86399, &mut buf), 8);
        assert_eq!(&buf, b"23:59:59");
        assert_eq!(format_hms(90061, &mut buf), 8);
        assert_eq!(&buf, b"01:01:01"); // wraps at 24h
        assert_eq!(format_hms(1, &mut [0u8; 4]), 0);
    }

    #[test]
    fn draw_text_clipped_respects_clip_rect() {
        let mut px = [0u32; 64 * 32];
        let mut fb = Framebuffer::new(64, 32, 64, &mut px).unwrap();
        let font = builtin_font();
        let clip = Rect::new(0, 0, 32, 20);
        fb.draw_text_clipped(0, 0, "WWWWWW", &font, 0xFFFFFF, clip);
        assert_eq!(count_color(&fb, 0xFFFFFF, 32, 0, 32, 32), 0); // nothing past clip
        assert!(count_color(&fb, 0xFFFFFF, 0, 0, 32, 20) > 0);
        assert_eq!(count_color(&fb, 0xFFFFFF, 0, 20, 64, 12), 0); // below clip
    }

    fn demo_desktop() -> (Desktop, u32, u32, u32) {
        let mut desk = Desktop::new();
        let computer = desk
            .add_icon(IconKind::Computer, "Computer", 24, 24)
            .unwrap();
        let folder = desk
            .add_icon(IconKind::Folder, "ESP Drive", 24, 140)
            .unwrap();
        let text_file = desk
            .add_icon(IconKind::File, "SUPEROS.TXT", 24, 256)
            .unwrap();
        (desk, computer, folder, text_file)
    }

    #[test]
    fn desktop_click_start_menu_and_shutdown() {
        let (mut desk, _, _, _) = demo_desktop();
        let (sw, sh) = (1024, 768);
        let sb = Desktop::start_button_rect(sh);
        assert_eq!(
            desk.click(sb.x + 10, sb.y + 10, sw, sh),
            DesktopAction::ToggleStart
        );
        assert!(desk.start_open());
        // Menu item 0 -> Terminal.
        let menu = Desktop::start_menu_rect(sh);
        assert_eq!(
            desk.click(menu.x + 20, menu.y + 20, sw, sh),
            DesktopAction::OpenApp(AppKind::Terminal)
        );
        assert!(!desk.start_open());
        // Reopen, choose Shutdown (item 6; Monitor is item 4, Tasks item 5).
        assert_eq!(
            desk.click(sb.x + 10, sb.y + 10, sw, sh),
            DesktopAction::ToggleStart
        );
        assert_eq!(
            desk.click(menu.x + 20, menu.y + 6 * MENU_ITEM_H + 20, sw, sh),
            DesktopAction::Shutdown
        );
        // Click with menu open on empty desktop closes it.
        assert_eq!(
            desk.click(sb.x + 10, sb.y + 10, sw, sh),
            DesktopAction::ToggleStart
        );
        assert!(desk.start_open());
        assert_eq!(desk.click(900, 100, sw, sh), DesktopAction::None);
        assert!(!desk.start_open());
    }

    #[test]
    fn desktop_icon_select_then_activate() {
        let (mut desk, computer, _folder, _txt) = demo_desktop();
        let r = desk.icon_rect(computer).unwrap();
        assert_eq!(
            desk.click(r.x + 20, r.y + 20, 1024, 768),
            DesktopAction::SelectIcon(computer)
        );
        assert_eq!(desk.selected_icon(), Some(computer));
        assert_eq!(
            desk.click(r.x + 20, r.y + 20, 1024, 768),
            DesktopAction::OpenApp(AppKind::About)
        );
        assert_eq!(desk.selected_icon(), None);
    }

    #[test]
    fn desktop_open_app_focus_and_click_routing() {
        let mut desk = Desktop::new();
        let t = desk
            .open_app(AppKind::Terminal, Rect::new(96, 72, 460, 270))
            .unwrap();
        let f = desk
            .open_app(AppKind::Files, Rect::new(430, 170, 420, 260))
            .unwrap();
        assert_ne!(t, f);
        assert_eq!(desk.wm().count(), 2);
        assert_eq!(desk.wm().focused(), Some(f)); // open focuses newest
                                                  // Re-opening Terminal focuses the same window, no duplicate.
        assert_eq!(
            desk.open_app(AppKind::Terminal, Rect::new(0, 0, 10, 10)),
            Some(t)
        );
        assert_eq!(desk.wm().count(), 2);
        assert_eq!(desk.app_of_window(t), Some(AppKind::Terminal));
        // Click overlap -> topmost (Terminal after re-focus raise).
        assert_eq!(
            desk.click(450, 250, 1024, 768),
            DesktopAction::FocusWindow(t)
        );
        // Click Files-only area.
        assert_eq!(
            desk.click(640, 300, 1024, 768),
            DesktopAction::FocusWindow(f)
        );
        // Taskbar button 0 = bottom of z-order (Terminal, after
        // the Files click raised Files above it).
        let b0 = Desktop::taskbar_button_rect(0, 768);
        assert_eq!(
            desk.click(b0.x + 10, b0.y + 10, 1024, 768),
            DesktopAction::FocusWindow(t)
        );
        // Close + mapping cleanup.
        assert!(desk.close_window(f));
        assert_eq!(desk.app_of_window(f), None);
        assert_eq!(desk.wm().count(), 1);
    }

    #[test]
    fn desktop_focus_next_cycles() {
        let mut desk = Desktop::new();
        assert!(!desk.focus_next());
        let a = desk
            .open_app(AppKind::Terminal, Rect::new(0, 0, 10, 10))
            .unwrap();
        let b = desk
            .open_app(AppKind::Files, Rect::new(0, 0, 10, 10))
            .unwrap();
        let c = desk
            .open_app(AppKind::About, Rect::new(0, 0, 10, 10))
            .unwrap();
        assert_eq!(desk.wm().focused(), Some(c));
        assert!(desk.focus_next());
        assert_eq!(desk.wm().focused(), Some(a)); // wraps
        assert!(desk.focus_next());
        assert_eq!(desk.wm().focused(), Some(b));
    }

    #[test]
    fn net_indicator_derivation_and_render() {
        assert_eq!(
            NetIndicator::from_parts(false, false),
            NetIndicator::Offline
        );
        assert_eq!(NetIndicator::from_parts(false, true), NetIndicator::Offline);
        assert_eq!(NetIndicator::from_parts(true, false), NetIndicator::Local);
        assert_eq!(NetIndicator::from_parts(true, true), NetIndicator::Online);

        let mut buf = [0u8; 16];
        let n = format_ipv4([10, 0, 2, 15], &mut buf);
        assert_eq!(&buf[..n], b"10.0.2.15");
        let n = format_ipv4([0, 0, 0, 0], &mut buf);
        assert_eq!(&buf[..n], b"0.0.0.0");
        let n = format_ipv4([255, 255, 255, 255], &mut buf);
        assert_eq!(&buf[..n], b"255.255.255.255");

        // Render probes at 1024x768: the dot sits left of the
        // right-aligned indicator text (font cell 16 px). For
        // "10.0.2.15" (9 chars) text_x = 1024-118-16-144 = 746,
        // dot_x = 722. For "NO NET" (6 chars) dot_x = 770.
        let (mut desk, _c, _f, _t) = demo_desktop();
        let y0 = 768 - TASKBAR_H;
        let render = |desk: &mut Desktop| {
            let mut px = vec![0u32; 1024 * 768];
            let mut fb = Framebuffer::new(1024, 768, 1024, &mut px).unwrap();
            desk.render(&mut fb, &DEFAULT_THEME);
            fb.get_pixel(728, y0 + 16)
        };
        desk.set_net_status(NetIndicator::Online, [10, 0, 2, 15]);
        assert_eq!(render(&mut desk), Some(rgb(34, 197, 94)));
        desk.set_net_status(NetIndicator::Local, [10, 0, 2, 15]);
        assert_eq!(render(&mut desk), Some(rgb(245, 158, 11)));
        desk.set_net_status(NetIndicator::Offline, [0, 0, 0, 0]);
        assert_eq!(render(&mut desk), Some(rgb(15, 23, 42))); // dot moved
                                                              // Offline dot at its own position is grey.
        let mut px = vec![0u32; 1024 * 768];
        let mut fb = Framebuffer::new(1024, 768, 1024, &mut px).unwrap();
        desk.render(&mut fb, &DEFAULT_THEME);
        assert_eq!(fb.get_pixel(776, y0 + 16), Some(rgb(100, 116, 139)));
    }

    #[test]
    fn system_monitor_lines_and_render() {
        let mut desk = Desktop::new();
        desk.set_system_monitor(MonitorInfo {
            ip: [10, 0, 2, 15],
            mask: [255, 255, 255, 0],
            gateway: [10, 0, 2, 2],
            dns: [10, 0, 2, 3],
            indicator: NetIndicator::Online,
            tx_packets: 1234,
            tx_bytes: 56789,
            rx_packets: 987,
            rx_bytes: 45600,
            uptime_secs: 3723,
        });
        assert_eq!(desk.monitor_count, 8);
        let l = |i: usize| line_str(&desk.monitor_lines[i]);
        assert_eq!(l(0), "State: online");
        assert_eq!(l(1), "IPv4 10.0.2.15");
        assert_eq!(l(2), "Netmask 255.255.255.0");
        assert_eq!(l(3), "Gateway 10.0.2.2");
        assert_eq!(l(4), "DNS 10.0.2.3");
        assert_eq!(l(5), "TX 1234 pkts 56789 B");
        assert_eq!(l(6), "RX 987 pkts 45600 B");
        assert_eq!(l(7), "Uptime 01:02:03");
        assert_eq!(AppKind::Monitor.title(), "System Monitor");
        assert_eq!(AppKind::Monitor.body_color(), rgb(8, 47, 73));
        assert!(START_MENU
            .iter()
            .any(|e| matches!(e, MenuEntry::App(AppKind::Monitor))));
        let _id = desk
            .open_app(AppKind::Monitor, Rect::new(100, 100, 380, 240))
            .unwrap();
        let mut px = vec![0u32; 1024 * 768];
        let mut fb = Framebuffer::new(1024, 768, 1024, &mut px).unwrap();
        desk.render(&mut fb, &DEFAULT_THEME);
        assert!(count_color(&fb, rgb(8, 47, 73), 100, 100, 480, 340) > 100);
    }

    #[test]
    fn task_monitor_lines_and_render() {
        let mut desk = Desktop::new();
        let stats = [
            TaskStat {
                id: 0,
                state: 2,
                ticks: 100,
                switches: 10,
            },
            TaskStat {
                id: 1,
                state: 1,
                ticks: 50,
                switches: 5,
            },
            TaskStat {
                id: 2,
                state: 3,
                ticks: 0,
                switches: 2,
            },
            TaskStat {
                id: 3,
                state: 4,
                ticks: 7,
                switches: 1,
            },
            TaskStat {
                id: 4,
                state: 2,
                ticks: 100,
                switches: 3,
            },
        ];
        desk.set_task_monitor(&stats);
        assert_eq!(desk.task_count, 8);
        let l = |i: usize| line_str(&desk.task_lines[i]);
        assert_eq!(l(0), "Tasks 5");
        assert_eq!(l(1), "Running 2");
        assert_eq!(l(2), "Ready 1");
        assert_eq!(l(3), "Finished 1");
        assert_eq!(l(4), "Faulted 1");
        assert_eq!(l(5), "Ticks 257");
        assert_eq!(l(6), "Switches 21");
        assert_eq!(l(7), "Top T0 100t");
        assert_eq!(AppKind::Tasks.title(), "Task Monitor");
        assert_eq!(AppKind::Tasks.body_color(), rgb(6, 78, 59));
        assert!(START_MENU
            .iter()
            .any(|e| matches!(e, MenuEntry::App(AppKind::Tasks))));
        let _id = desk
            .open_app(AppKind::Tasks, Rect::new(100, 100, 380, 240))
            .unwrap();
        let mut px = vec![0u32; 1024 * 768];
        let mut fb = Framebuffer::new(1024, 768, 1024, &mut px).unwrap();
        desk.render(&mut fb, &DEFAULT_THEME);
        assert!(count_color(&fb, rgb(6, 78, 59), 100, 100, 480, 340) > 100);
    }

    #[test]
    fn desktop_render_scene_probes() {
        let (mut desk, _computer, _folder, _txt) = demo_desktop();
        desk.set_clock_secs(3723); // 01:02:03
        desk.set_terminal_lines(&["SuperOS 0.13.0 kernel", "IPv4 10.0.2.15", "M08/M10 ready"]);
        desk.set_files_listing(
            "/",
            &[
                FilesEntry::new("SUPEROS.TXT", 1408, false),
                FilesEntry::new("FONT.PSF", 3832, false),
                FilesEntry::new("EFI", 0, true),
            ],
        );
        let t = desk
            .open_app(AppKind::Terminal, Rect::new(96, 72, 460, 270))
            .unwrap();
        let _f = desk
            .open_app(AppKind::Files, Rect::new(430, 170, 420, 260))
            .unwrap();
        assert!(desk.focus_next()); // wrap-focus back to Terminal
        assert_eq!(desk.wm().focused(), Some(t));

        let mut px = vec![0u32; 1024 * 768];
        let mut fb = Framebuffer::new(1024, 768, 1024, &mut px).unwrap();
        desk.render(&mut fb, &DEFAULT_THEME);

        // Start button accent (left of its text).
        let sb = Desktop::start_button_rect(768);
        assert_eq!(fb.get_pixel(sb.x + 2, sb.y + 4), Some(rgb(14, 116, 144)));
        // Taskbar background right-bottom.
        assert_eq!(fb.get_pixel(900, 762), Some(rgb(15, 23, 42)));
        // Desktop gradient at top-left corner.
        assert_eq!(fb.get_pixel(2, 0), Some(rgb(25, 33, 58)));
        // Computer icon screen (cyan) and folder body (amber).
        assert_eq!(fb.get_pixel(40, 40), Some(rgb(56, 189, 248)));
        assert_eq!(fb.get_pixel(40, 165), Some(rgb(245, 158, 11)));
        // Focused Terminal title bar, clear of text/controls.
        assert_eq!(fb.get_pixel(440, 92), Some(DEFAULT_THEME.title_focused));
        // Terminal green text ink inside its body.
        let term_ink = count_color(&fb, rgb(74, 222, 128), 100, 106, 440, 220);
        assert!(term_ink > 100, "term_ink={term_ink}");
        // Files listing white ink in the strip Terminal does not cover.
        let files_ink = count_color(&fb, rgb(226, 232, 240), 580, 210, 250, 200);
        assert!(files_ink > 40, "files_ink={files_ink}");
        // Clock ink at the right of the taskbar.
        let clock_ink = count_color(&fb, rgb(240, 244, 248), 1024 - 118, 740, 112, 20);
        assert!(clock_ink > 40, "clock_ink={clock_ink}");

        // Open the start menu and re-render: item square paints.
        let sb2 = Desktop::start_button_rect(768);
        assert_eq!(
            desk.click(sb2.x + 10, sb2.y + 10, 1024, 768),
            DesktopAction::ToggleStart
        );
        desk.render(&mut fb, &DEFAULT_THEME);
        let menu = Desktop::start_menu_rect(768);
        assert_eq!(
            fb.get_pixel(menu.x + 15, menu.y + 15),
            Some(AppKind::Terminal.body_color())
        );
    }

    fn key_ev(ascii: u8) -> KeyEvent {
        KeyEvent {
            ascii,
            pressed: true,
        }
    }

    fn type_into(desk: &mut Desktop, s: &str) {
        for &b in s.as_bytes() {
            desk.key_event(key_ev(b));
        }
        desk.key_event(key_ev(b'\n'));
    }

    fn term_has(desk: &Desktop, needle: &str) -> bool {
        (0..desk.terminal_history_count()).any(|i| {
            desk.terminal_line(i)
                .map(|l| l.contains(needle))
                .unwrap_or(false)
        })
    }

    fn demo_system_info() -> SystemInfo {
        SystemInfo::new("10.0.2.15/24 gw 10.0.2.2", "TestCPU 3000", 3, 11, 11, 3)
    }

    fn demo_root_entries() -> [FilesEntry; 3] {
        [
            FilesEntry::new("SUPEROS.TXT", 1408, false),
            FilesEntry::new("FONT.PSF", 3832, false),
            FilesEntry::new("EFI", 0, true),
        ]
    }

    #[test]
    fn pointer_drag_moves_window_and_release_ends_it() {
        let mut desk = Desktop::new();
        let t = desk
            .open_app(AppKind::Terminal, Rect::new(96, 72, 460, 270))
            .unwrap();
        // Press on the title bar (clear of the control squares).
        assert_eq!(desk.pointer_down(200, 90), DesktopAction::FocusWindow(t));
        assert_eq!(desk.dragging(), Some(t));
        assert!(desk.pointer_move(260, 140));
        assert_eq!(
            desk.wm().get(t).unwrap().rect,
            Rect::new(156, 122, 460, 270)
        );
        assert!(desk.wm().damage().is_some());
        // Release finishes the drag; later motion moves nothing.
        assert_eq!(
            desk.pointer_up(300, 170, 1024, 768),
            DesktopAction::FocusWindow(t)
        );
        assert_eq!(desk.dragging(), None);
        assert!(!desk.pointer_move(400, 300));
        assert_eq!(
            desk.wm().get(t).unwrap().rect,
            Rect::new(156, 122, 460, 270)
        );
    }

    #[test]
    fn pointer_drag_clamps_on_release() {
        let mut desk = Desktop::new();
        let t = desk
            .open_app(AppKind::Terminal, Rect::new(96, 72, 460, 270))
            .unwrap();
        desk.pointer_down(200, 90);
        desk.pointer_move(-400, -300);
        desk.pointer_up(-400, -300, 800, 600);
        let rect = desk.wm().get(t).unwrap().rect;
        assert_eq!(rect.x, 0);
        assert_eq!(rect.y, 0);
    }

    #[test]
    fn pointer_press_release_on_icon_selects_then_opens() {
        let (mut desk, _computer, folder, _txt) = demo_desktop();
        let rect = desk.icon_rect(folder).unwrap();
        let (cx, cy) = (rect.x + 28, rect.y + rect.h / 2);
        assert_eq!(desk.pointer_down(cx, cy), DesktopAction::None);
        assert_eq!(
            desk.pointer_up(cx, cy, 1024, 768),
            DesktopAction::SelectIcon(folder)
        );
        // Second press/release activates: Files opens.
        desk.pointer_down(cx, cy);
        assert_eq!(
            desk.pointer_up(cx, cy, 1024, 768),
            DesktopAction::OpenApp(AppKind::Files)
        );
        let f = desk
            .open_app(AppKind::Files, Rect::new(430, 170, 420, 260))
            .unwrap();
        assert_eq!(desk.wm().count(), 1);
        // Activation cleared the selection: press/release once
        // re-selects, twice re-activates the same window.
        desk.pointer_down(cx, cy);
        assert_eq!(
            desk.pointer_up(cx, cy, 1024, 768),
            DesktopAction::SelectIcon(folder)
        );
        desk.pointer_down(cx, cy);
        assert_eq!(
            desk.pointer_up(cx, cy, 1024, 768),
            DesktopAction::OpenApp(AppKind::Files)
        );
        assert_eq!(
            desk.open_app(AppKind::Files, Rect::new(0, 0, 10, 10)),
            Some(f)
        );
        assert_eq!(desk.wm().count(), 1);
    }

    #[test]
    fn close_button_closes_window_via_click_and_pointer() {
        let mut desk = Desktop::new();
        let t = desk
            .open_app(AppKind::Terminal, Rect::new(96, 72, 460, 270))
            .unwrap();
        let close = window_close_rect(&desk.wm().get(t).unwrap());
        let down = desk.pointer_down(close.x + 6, close.y + 6);
        assert_eq!(down, DesktopAction::FocusWindow(t));
        // Releasing off the button does not close.
        assert_eq!(
            desk.pointer_up(150, 90, 1024, 768),
            DesktopAction::FocusWindow(t)
        );
        assert!(desk.wm().get(t).is_some());
        // Press + release on the button closes it.
        desk.pointer_down(close.x + 6, close.y + 6);
        assert_eq!(
            desk.pointer_up(close.x + 6, close.y + 6, 1024, 768),
            DesktopAction::CloseWindow(t)
        );
        assert!(desk.wm().get(t).is_none());
        assert_eq!(desk.app_of_window(t), None);
        // Plain click routing honours the button too.
        let a = desk
            .open_app(AppKind::About, Rect::new(150, 330, 380, 210))
            .unwrap();
        let close_a = window_close_rect(&desk.wm().get(a).unwrap());
        assert_eq!(
            desk.click(close_a.x + 6, close_a.y + 6, 1024, 768),
            DesktopAction::CloseWindow(a)
        );
        assert_eq!(desk.wm().count(), 0);
    }

    #[test]
    fn terminal_typing_executes_commands() {
        let mut desk = Desktop::new();
        desk.set_system_info(demo_system_info());
        desk.set_files_listing("/", &demo_root_entries());
        desk.set_terminal_lines(&["SuperOS 1.9.0 kernel", "M08/M10 ready"]);
        desk.set_clock_secs(3723); // 01:02:03
        desk.open_app(AppKind::Files, Rect::new(430, 170, 420, 260))
            .unwrap();
        let t = desk
            .open_app(AppKind::Terminal, Rect::new(96, 72, 460, 270))
            .unwrap();
        assert_eq!(desk.wm().focused(), Some(t));

        // Release events never type.
        desk.key_event(KeyEvent {
            ascii: b'x',
            pressed: false,
        });
        assert_eq!(desk.terminal_input_str(), "");

        type_into(&mut desk, "ver");
        assert!(term_has(&desk, "SuperOS 1.9.0 (M56 Stable)"));
        assert!(term_has(&desk, "user@superOS:~$ ver"));
        type_into(&mut desk, "help");
        assert!(term_has(&desk, "cmds: help echo ip ls"));
        type_into(&mut desk, "echo hello world");
        assert!(term_has(&desk, "hello world"));
        type_into(&mut desk, "ip");
        assert!(term_has(&desk, "10.0.2.15/24 gw 10.0.2.2"));
        type_into(&mut desk, "devices");
        assert!(term_has(&desk, "devices 11/11"));
        type_into(&mut desk, "uptime");
        assert!(term_has(&desk, "uptime 01:02:03"));
        type_into(&mut desk, "ls");
        assert!(term_has(&desk, "SUPEROS.TXT"));
        assert!(term_has(&desk, "EFI/"));
        type_into(&mut desk, "xyzzy");
        assert!(term_has(&desk, "sh: unknown command: xyzzy"));
        // Bare Enter echoes another prompt line; at the cap the
        // oldest line scrolls out and the count stays pinned.
        assert_eq!(desk.terminal_history_count(), TERM_HISTORY_MAX);
        desk.key_event(key_ev(b'\n'));
        assert_eq!(desk.terminal_history_count(), TERM_HISTORY_MAX);
        // Clear wipes the history (and leaves a bare prompt).
        type_into(&mut desk, "clear");
        assert_eq!(desk.terminal_history_count(), 0);
        type_into(&mut desk, "ver");
        assert!(term_has(&desk, "SuperOS 1.9.0"));
    }

    #[test]
    fn terminal_backspace_edits_input() {
        let mut desk = Desktop::new();
        desk.open_app(AppKind::Terminal, Rect::new(96, 72, 460, 270))
            .unwrap();
        for &b in b"vex" {
            desk.key_event(key_ev(b));
        }
        assert_eq!(desk.terminal_input_str(), "vex");
        desk.key_event(key_ev(8));
        assert_eq!(desk.terminal_input_str(), "ve");
        desk.key_event(key_ev(b'r'));
        assert_eq!(desk.terminal_input_str(), "ver");
        desk.key_event(key_ev(b'\n'));
        assert!(term_has(&desk, "SuperOS 1.9.0"));
        // Backspace on empty input is a harmless no-op.
        desk.key_event(key_ev(8));
        assert_eq!(desk.terminal_input_str(), "");
    }

    #[test]
    fn terminal_keys_only_land_when_terminal_focused() {
        let mut desk = Desktop::new();
        desk.open_app(AppKind::Terminal, Rect::new(96, 72, 460, 270))
            .unwrap();
        let f = desk
            .open_app(AppKind::Files, Rect::new(430, 170, 420, 260))
            .unwrap();
        assert_eq!(desk.wm().focused(), Some(f));
        type_into(&mut desk, "ver");
        assert_eq!(desk.terminal_input_str(), "");
        assert_eq!(desk.terminal_history_count(), 0);
        // Tab cycles focus back to the Terminal (wraps z-order).
        let action = desk.key_event(key_ev(b'\t'));
        assert_eq!(
            action,
            DesktopAction::FocusWindow(desk.wm().focused().unwrap())
        );
        assert_eq!(
            desk.app_of_window(desk.wm().focused().unwrap()),
            Some(AppKind::Terminal)
        );
        type_into(&mut desk, "ver");
        assert!(term_has(&desk, "SuperOS 1.9.0"));
        // Esc closes an open start menu.
        let sb = Desktop::start_button_rect(768);
        desk.click(sb.x + 10, sb.y + 10, 1024, 768);
        assert!(desk.start_open());
        desk.key_event(key_ev(27));
        assert!(!desk.start_open());
    }

    #[test]
    fn files_clicks_route_navigation_actions() {
        let mut desk = Desktop::new();
        desk.set_files_listing("/", &demo_root_entries());
        let f = desk
            .open_app(AppKind::Files, Rect::new(430, 170, 420, 260))
            .unwrap();
        let text_top = 170 + TITLE_BAR_H + 10;
        // Entry rows: line3 = EFI (header + idx2).
        let y_efi = text_top + 3 * CONTENT_PITCH + 5;
        assert_eq!(
            desk.click(500, y_efi, 1024, 768),
            DesktopAction::FilesActivate(2)
        );
        let entry = desk.files_entry(2).unwrap();
        assert_eq!(entry.name_str(), "EFI");
        assert!(entry.is_dir);
        // Header row goes back.
        assert_eq!(
            desk.click(500, text_top + 5, 1024, 768),
            DesktopAction::FilesBack
        );
        // Title bar and empty rows just focus the window.
        assert_eq!(
            desk.click(500, 180, 1024, 768),
            DesktopAction::FocusWindow(f)
        );
        let y_empty = text_top + 6 * CONTENT_PITCH + 5;
        assert_eq!(
            desk.click(500, y_empty, 1024, 768),
            DesktopAction::FocusWindow(f)
        );
        // Nested listing: ".." is entry 0 on line 1.
        desk.set_files_listing(
            "/EFI",
            &[
                FilesEntry::new("..", 0, true),
                FilesEntry::new("BOOT", 0, true),
            ],
        );
        assert_eq!(desk.files_path_str(), "/EFI");
        let y_parent = text_top + CONTENT_PITCH + 5;
        assert_eq!(
            desk.click(500, y_parent, 1024, 768),
            DesktopAction::FilesActivate(0)
        );
        assert_eq!(desk.files_entry(0).unwrap().name_str(), "..");
        // File view: any body click goes back to the listing.
        desk.show_file("BOOTX64.EFI", &["MZ header line", "second line"]);
        assert!(desk.is_viewing_file());
        assert_eq!(desk.click(500, y_efi, 1024, 768), DesktopAction::FilesBack);
        desk.show_listing();
        assert!(!desk.is_viewing_file());
        assert_eq!(desk.files_entry_count(), 2);
    }

    #[test]
    fn about_refresh_uses_system_info_and_clock() {
        let mut desk = Desktop::new();
        desk.set_system_info(demo_system_info());
        desk.set_clock_secs(65);
        desk.open_app(AppKind::About, Rect::new(150, 330, 380, 210))
            .unwrap();
        let mut px = vec![0u32; 64 * 48];
        let mut fb = Framebuffer::new(64, 48, 64, &mut px).unwrap();
        desk.render(&mut fb, &DEFAULT_THEME);
        let about_line = |i: usize| line_str(&desk.about_lines[i]);
        assert_eq!(about_line(0), "SuperOS 1.9.0");
        assert_eq!(about_line(1), "TestCPU 3000");
        assert_eq!(about_line(2), "10.0.2.15/24 gw 10.0.2.2");
        assert_eq!(about_line(3), "Devices 11/11");
        assert_eq!(about_line(4), "Tasks 3");
        assert_eq!(about_line(5), "ESP entries 3");
        assert_eq!(about_line(6), "Uptime 00:01:05");
        // Clock advances refresh the uptime line on re-render.
        desk.set_clock_secs(3661);
        desk.render(&mut fb, &DEFAULT_THEME);
        assert_eq!(line_str(&desk.about_lines[6]), "Uptime 01:01:01");
        // Fresh desktop (no info installed) uses fallbacks.
        let mut bare = Desktop::new();
        bare.refresh_about();
        assert_eq!(line_str(&bare.about_lines[1]), "x86_64 UEFI");
        assert_eq!(line_str(&bare.about_lines[2]), "IPv4 none (network down)");
    }

    #[test]
    fn render_shows_terminal_prompt_with_input() {
        let (mut desk, _, _, _) = demo_desktop();
        let t = desk
            .open_app(AppKind::Terminal, Rect::new(96, 72, 460, 270))
            .unwrap();
        for &b in b"ver" {
            desk.key_event(key_ev(b));
        }
        assert_eq!(desk.terminal_input_str(), "ver");
        let mut px = vec![0u32; 1024 * 768];
        let mut fb = Framebuffer::new(1024, 768, 1024, &mut px).unwrap();
        desk.render(&mut fb, &DEFAULT_THEME);
        let rect = desk.wm().get(t).unwrap().rect;
        let prompt_y = rect.y + TITLE_BAR_H + 10; // history empty: first row
        assert_eq!(desk.terminal_history_count(), 0);
        let ink = count_color(&fb, rgb(74, 222, 128), rect.x + 10, prompt_y, 320, 20);
        assert!(ink > 100, "prompt ink={ink}");
    }

    #[test]
    fn system_info_and_entry_constructors_truncate() {
        let info = SystemInfo::new(
            "1234567890123456789012345678901234567890123456789012345",
            "12345678901234567890123456789012345",
            3,
            11,
            11,
            3,
        );
        assert_eq!(info.ip_len, 48);
        assert_eq!(info.cpu_len, 32);
        assert_eq!(info.ip_str().len(), 48);
        let entry = FilesEntry::new("123456789012345678901234567890", 9, false);
        assert_eq!(entry.len, 24);
        assert_eq!(entry.name_str().len(), 24);
        assert_eq!(entry.size, 9);
    }

    #[test]
    fn speaker_divisor_math() {
        assert_eq!(speaker_divisor(0), None);
        assert_eq!(speaker_divisor(440), Some(2712));
        assert_eq!(speaker_divisor(100_000), Some(12));
        assert_eq!(speaker_divisor(10), Some(65_535)); // clamped high
        assert_eq!(speaker_divisor(1_000_000), Some(2)); // clamped low
                                                         // Every jingle note has a usable divisor.
        for &(freq, _ms) in BOOT_JINGLE.iter() {
            assert!(speaker_divisor(freq).is_some());
        }
    }

    #[test]
    fn sine_table_and_sample() {
        assert_eq!(SINE_TABLE[0], 0);
        assert_eq!(SINE_TABLE[16], 32767);
        assert_eq!(SINE_TABLE[32], 0);
        assert_eq!(SINE_TABLE[48], -32767);
        // 750 Hz at 48 kHz steps exactly one table entry per sample.
        assert_eq!(sine_sample(16, 750, 48_000, 32767), 32767);
        assert_eq!(sine_sample(48, 750, 48_000, 32767), -32767);
        assert_eq!(sine_sample(0, 440, 48_000, 12000), 0);
        assert_eq!(sine_sample(10, 0, 48_000, 12000), 0);
        assert_eq!(sine_sample(10, 440, 0, 12000), 0);
        // Amplitude scaling follows the table exactly.
        assert_eq!(sine_sample(16, 750, 48_000, 12000), 12000);
        // Output stays within ±amplitude for arbitrary phase.
        for i in 0..2000usize {
            let s = sine_sample(i, 880, 48_000, 12000);
            assert!(s.abs() <= 12000, "sample {i} = {s}");
        }
    }

    #[test]
    fn boot_jingle_is_short_and_positive() {
        let total: u32 = BOOT_JINGLE.iter().map(|&(_, ms)| ms).sum();
        assert!(total > 0 && total <= 1000);
        assert!(BOOT_JINGLE.iter().all(|&(f, ms)| f > 0 && ms > 0));
    }

    fn m16_put_u32(buf: &mut [u8], off: usize, v: u32) {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }

    fn m16_put_u64(buf: &mut [u8], off: usize, v: u64) {
        buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }

    fn m16_fix_csum(buf: &mut [u8]) {
        let sum = buf.iter().fold(0u8, |a, &b| a.wrapping_add(b));
        buf[8] = 0u8.wrapping_sub(sum);
    }

    fn m16_rsdp_v2() -> Vec<u8> {
        let mut b = vec![0u8; 36];
        b[0..8].copy_from_slice(b"RSD PTR ");
        b[15] = 2;
        m16_put_u32(&mut b, 16, 0x000F_1000);
        m16_put_u32(&mut b, 20, 36);
        m16_put_u64(&mut b, 24, 0x0000_0005_0000);
        m16_fix_csum(&mut b);
        b
    }

    #[test]
    fn rsdp_parse_fields_and_checksum() {
        let b = m16_rsdp_v2();
        let info = parse_rsdp(&b).expect("valid rsdp");
        assert_eq!(info.revision, 2);
        assert_eq!(info.rsdt_address, 0x000F_1000);
        assert_eq!(info.xsdt_address, 0x0000_0005_0000);
        assert_eq!(info.length, 36);
        assert!(acpi_checksum_ok(&b));
        let mut bad = b.clone();
        bad[24] ^= 0xFF;
        assert!(!acpi_checksum_ok(&bad));
        assert!(parse_rsdp(&bad).is_some()); // structural parse ignores checksum
        assert!(parse_rsdp(&b[..30]).is_none()); // truncated for v2
        assert!(parse_rsdp(b"NOPE....").is_none());
        assert!(parse_rsdp(&[]).is_none());
        assert!(!acpi_checksum_ok(&[]));
    }

    #[test]
    fn rsdp_v1_has_no_xsdt() {
        let mut b = vec![0u8; 20];
        b[0..8].copy_from_slice(b"RSD PTR ");
        b[15] = 0;
        m16_put_u32(&mut b, 16, 0x1234);
        let info = parse_rsdp(&b).expect("v1 rsdp");
        assert_eq!(info.xsdt_address, 0);
        assert_eq!(info.length, 20);
        assert_eq!(info.rsdt_address, 0x1234);
    }

    #[test]
    fn acpi_root_tables_enumerate_entries() {
        let mut xsdt = vec![0u8; 36 + 16];
        xsdt[0..4].copy_from_slice(b"XSDT");
        m16_put_u64(&mut xsdt, 36, 0x1000);
        m16_put_u64(&mut xsdt, 44, 0x2000);
        assert_eq!(acpi_root_entry_count(&xsdt, 8), 2);
        assert_eq!(acpi_root_entry_address(&xsdt, 0, 8), Some(0x1000));
        assert_eq!(acpi_root_entry_address(&xsdt, 1, 8), Some(0x2000));
        assert_eq!(acpi_root_entry_address(&xsdt, 2, 8), None);

        let mut rsdt = vec![0u8; 36 + 8];
        rsdt[0..4].copy_from_slice(b"RSDT");
        m16_put_u32(&mut rsdt, 36, 0x3000);
        m16_put_u32(&mut rsdt, 40, 0x4000);
        assert_eq!(acpi_root_entry_count(&rsdt, 4), 2);
        assert_eq!(acpi_root_entry_address(&rsdt, 1, 4), Some(0x4000));

        assert_eq!(acpi_root_entry_count(&xsdt, 5), 0);
        assert_eq!(acpi_root_entry_address(&xsdt, 0, 5), None);
        assert_eq!(acpi_root_entry_count(&xsdt[..20], 8), 0);
    }

    fn m16_fadt() -> Vec<u8> {
        let mut b = vec![0u8; 244];
        b[0..4].copy_from_slice(b"FACP");
        m16_put_u32(&mut b, 40, 0x00AB_C000);
        m16_put_u32(&mut b, 56, 0x800);
        m16_put_u32(&mut b, 64, 0x804);
        m16_put_u32(&mut b, 68, 0);
        m16_put_u32(&mut b, 106, (1 << 10) | 1);
        b[110] = 1;
        m16_put_u64(&mut b, 114, 0xCF9);
        b[122] = 6;
        b
    }

    #[test]
    fn fadt_parse_fields() {
        let f = parse_fadt(&m16_fadt()).expect("valid fadt");
        assert_eq!(f.dsdt_address, 0x00AB_C000);
        assert_eq!(f.pm1a_evt_blk, 0x800);
        assert_eq!(f.pm1a_cnt_blk, 0x804);
        assert_eq!(f.pm1b_cnt_blk, 0);
        assert_eq!(f.flags, (1 << 10) | 1);
        assert!(f.reset_register_supported());
        assert_eq!(f.reset_register_space, 1);
        assert_eq!(f.reset_value, 6);
        assert_eq!(f.reset_address, 0xCF9);
        let mut no_reset = m16_fadt();
        m16_put_u32(&mut no_reset, 106, 1);
        assert!(!parse_fadt(&no_reset).unwrap().reset_register_supported());
        // ACPI 1.0 116-byte FADT: core fields present, the
        // RESET_REG tail (address/value at 114+) is absent.
        let short = &m16_fadt()[..116];
        let f1 = parse_fadt(short).expect("1.0 fadt");
        assert_eq!(f1.pm1a_cnt_blk, 0x804);
        assert_eq!(f1.dsdt_address, 0x00AB_C000);
        assert_eq!(f1.reset_address, 0);
        assert_eq!(f1.reset_value, 0);
        assert!(parse_fadt(&m16_fadt()[..100]).is_none());
        let mut bad = m16_fadt();
        bad[0] = b'X';
        assert!(parse_fadt(&bad).is_none());
    }

    fn m16_s5_aml(pkg: &[u8]) -> Vec<u8> {
        let mut v = vec![0x5B, 0x82, 0x2E, 0x99];
        v.push(0x08); // NameOp
        v.extend_from_slice(b"_S5_");
        v.extend_from_slice(pkg);
        v
    }

    #[test]
    fn s5_scan_extracts_sleep_types() {
        let byte_pkg = m16_s5_aml(&[0x12, 0x05, 0x02, 0x0A, 7, 0x0A, 7]);
        assert_eq!(find_s5_sleep_types(&byte_pkg), Some((7, 7)));
        let word_pkg = m16_s5_aml(&[0x12, 0x05, 0x02, 0x0B, 5, 0x00, 0x00]);
        assert_eq!(find_s5_sleep_types(&word_pkg), Some((5, 0)));
        let dword_pkg = m16_s5_aml(&[0x12, 0x07, 0x02, 0x0C, 5, 0, 0, 0, 0x01]);
        assert_eq!(find_s5_sleep_types(&dword_pkg), Some((5, 1)));
        let long_pkg = m16_s5_aml(&[0x12, 0x41, 0x07, 0x02, 0x0A, 7, 0x0A, 7]);
        assert_eq!(find_s5_sleep_types(&long_pkg), Some((7, 7)));
        let bad_type = m16_s5_aml(&[0x12, 0x05, 0x02, 0x0A, 9, 0x0A, 7]);
        assert_eq!(find_s5_sleep_types(&bad_type), None);
        // (0, 0) is a real declaration on QEMU firmware
        // (SLP_TYP 0 = soft-off there) and wins as first match.
        let zero_zero = m16_s5_aml(&[0x12, 0x05, 0x02, 0x00, 0x00]);
        assert_eq!(find_s5_sleep_types(&zero_zero), Some((0, 0)));
        let mut zz_then_valid = zero_zero.clone();
        zz_then_valid.extend_from_slice(&byte_pkg);
        assert_eq!(find_s5_sleep_types(&zz_then_valid), Some((0, 0)));
        // An invalid first definition is skipped for a later valid one.
        let mut both = bad_type.clone();
        both.extend_from_slice(&byte_pkg);
        assert_eq!(find_s5_sleep_types(&both), Some((7, 7)));
        // Stray "_S5" bytes without a Package are not a definition.
        assert_eq!(find_s5_sleep_types(b"xx_S5_yy"), None);
        assert_eq!(find_s5_sleep_types(&[]), None);
    }

    #[test]
    fn s5_pm1_cnt_value_and_aml_names() {
        assert_eq!(s5_pm1_cnt_value(7), 0x3C00);
        assert_eq!(s5_pm1_cnt_value(5), 0x3400);
        assert_eq!(s5_pm1_cnt_value(0), 0x2000);
        let aml: &[u8] = b"...._BST....BAT0";
        assert!(aml_name_present(aml, b"_BST"));
        assert!(aml_name_present(aml, b"BAT0"));
        assert!(!aml_name_present(aml, b"_BIF"));
        assert!(!aml_name_present(&[], b"_BST"));
    }

    #[test]
    fn hpet_table_and_timer_helpers() {
        // Spec layout: GAS space byte at 40, address at 44.
        let mut t = vec![0u8; 64];
        t[0..4].copy_from_slice(b"HPET");
        t[40] = 0;
        m16_put_u64(&mut t, 44, 0xFED0_0000);
        assert_eq!(hpet_base_address(&t), Some(0xFED0_0000));
        t[40] = 1; // system-I/O space: not a memory base we can read
        assert_eq!(hpet_base_address(&t), None);
        // Padded layout: 64-bit identifier, GAS at 44, addr at 48.
        let mut t2 = vec![0u8; 64];
        t2[0..4].copy_from_slice(b"HPET");
        t2[40] = 0x01; // identifier byte: spec probe must not take it
        t2[44] = 0;
        m16_put_u64(&mut t2, 48, 0xFED0_0000);
        assert_eq!(hpet_base_address(&t2), Some(0xFED0_0000));
        assert_eq!(hpet_base_address(&t[..40]), None);
        assert_eq!(hpet_num_timers(0), 1);
        assert_eq!(hpet_num_timers(2u64 << 32), 3);
        assert_eq!(hpet_num_timers(0x1Fu64 << 32), 32);
    }

    #[test]
    fn pci_function_count_walks_multifunction() {
        let pci = MockPci::new();
        pci.device(0, 3, 0, 0x8086, 0x100E, 0x0080_0000); // multifunction
        pci.device(0, 3, 1, 0x8086, 0x2415, 0);
        pci.device(0, 5, 0, 0x1234, 0x1111, 0);
        assert_eq!(count_pci_functions(&pci), 3);
    }

    /// Mutable RAM disk for installer/recovery round-trip tests.
    struct RamDisk {
        data: Vec<u8>,
    }

    impl RamDisk {
        fn new(sectors: usize) -> Self {
            Self {
                data: vec![0u8; sectors * SECTOR_SIZE],
            }
        }
    }

    impl BlockDevice for RamDisk {
        fn sector_count(&self) -> u64 {
            (self.data.len() / SECTOR_SIZE) as u64
        }
        fn read_sectors(&self, lba: u64, dest: &mut [u8]) -> Result<(), StorageError> {
            if dest.is_empty() || dest.len() % SECTOR_SIZE != 0 {
                return Err(StorageError::InvalidArgument);
            }
            let start = (lba as usize)
                .checked_mul(SECTOR_SIZE)
                .ok_or(StorageError::OutOfRange)?;
            let end = start
                .checked_add(dest.len())
                .ok_or(StorageError::OutOfRange)?;
            if end > self.data.len() {
                return Err(StorageError::OutOfRange);
            }
            dest.copy_from_slice(&self.data[start..end]);
            Ok(())
        }
    }

    impl BlockDeviceWrite for RamDisk {
        fn write_sectors(&mut self, lba: u64, src: &[u8]) -> Result<(), StorageError> {
            if src.is_empty() || src.len() % SECTOR_SIZE != 0 {
                return Err(StorageError::InvalidArgument);
            }
            let start = (lba as usize)
                .checked_mul(SECTOR_SIZE)
                .ok_or(StorageError::OutOfRange)?;
            let end = start
                .checked_add(src.len())
                .ok_or(StorageError::OutOfRange)?;
            if end > self.data.len() {
                return Err(StorageError::OutOfRange);
            }
            self.data[start..end].copy_from_slice(src);
            Ok(())
        }
    }

    impl BlockDevice for &RamDisk {
        fn sector_count(&self) -> u64 {
            (**self).sector_count()
        }
        fn read_sectors(&self, lba: u64, dest: &mut [u8]) -> Result<(), StorageError> {
            (**self).read_sectors(lba, dest)
        }
    }

    #[test]
    fn gpt_layout_and_builders() {
        let layout = gpt_layout(131_072).expect("64MiB layout");
        assert_eq!(layout.backup_header_lba, 131_071);
        assert_eq!(layout.backup_entries_lba, 131_039);
        assert_eq!(layout.last_usable_lba, 131_038);
        assert!(gpt_layout(100).is_none());
        let mbr = build_protective_mbr(131_072);
        assert_eq!(mbr[450], 0xEE);
        assert_eq!(mbr[510], 0x55);
        assert_eq!(mbr[511], 0xAA);
        let entry = build_gpt_entry(2048, 131_038, [0x5A; 16], "SuperOS ESP");
        assert_eq!(&entry[0..16], &ESP_TYPE_GUID);
        assert_eq!(entry[56], b'S');
        assert_eq!(entry[57], 0);
        assert_eq!(entry[64], b'r'); // "Super"[4]
        assert_eq!(entry[70], b' '); // "SuperOS ESP"[7]
        let hdr = build_gpt_header(
            &layout,
            1,
            layout.backup_header_lba,
            0x1234_5678,
            [0xA5; 16],
        );
        assert!(gpt_header_crc_ok(&hdr));
        let info = parse_gpt_header(&hdr).expect("header");
        assert_eq!(info.current_lba, 1);
        assert_eq!(info.backup_lba, 131_071);
        assert_eq!(info.entries_lba, 2);
        assert_eq!(info.entries_crc, 0x1234_5678);
        let mut bad = hdr;
        bad[40] ^= 0xFF;
        assert!(!gpt_header_crc_ok(&bad));
        let bhdr = build_gpt_header(
            &layout,
            layout.backup_header_lba,
            1,
            0x1234_5678,
            [0xA5; 16],
        );
        assert!(gpt_header_crc_ok(&bhdr));
        assert_eq!(
            parse_gpt_header(&bhdr).unwrap().entries_lba,
            layout.backup_entries_lba
        );
    }

    #[test]
    fn fat32_layout_and_sectors() {
        let l = fat32_layout(128_991).expect("layout");
        assert!(l.cluster_count >= FAT32_MIN_CLUSTERS);
        assert_eq!(l.root_cluster, 2);
        assert!(fat32_layout(4096).is_none());
        let bs = build_fat_boot_sector(&l, 2048, 0x5355_5053, "SUPEROS");
        assert_eq!(u16::from_le_bytes(bs[11..13].try_into().unwrap()), 512);
        assert_eq!(bs[13], 1);
        assert_eq!(u16::from_le_bytes(bs[14..16].try_into().unwrap()), 32);
        assert_eq!(bs[16], 2);
        assert_eq!(bs[21], 0xF8);
        assert_eq!(
            u32::from_le_bytes(bs[36..40].try_into().unwrap()),
            l.fat_size_sectors
        );
        assert_eq!(u32::from_le_bytes(bs[44..48].try_into().unwrap()), 2);
        assert_eq!(&bs[82..90], b"FAT32   ");
        assert_eq!(bs[510], 0x55);
        assert_eq!(bs[511], 0xAA);
        let fs = build_fsinfo_sector(123, 45);
        assert_eq!(
            u32::from_le_bytes(fs[0..4].try_into().unwrap()),
            0x4161_5252
        );
        assert_eq!(u32::from_le_bytes(fs[488..492].try_into().unwrap()), 123);
        assert_eq!(u32::from_le_bytes(fs[492..496].try_into().unwrap()), 45);
    }

    #[test]
    fn installer_roundtrip_and_recovery() {
        let mut ram = RamDisk::new(131_072);
        let layout = gpt_layout(ram.sector_count()).unwrap();
        write_protective_gpt(
            &mut ram,
            &layout,
            [0xA5; 16],
            layout.first_usable_lba,
            layout.last_usable_lba,
            [0x5A; 16],
            "SuperOS ESP",
        )
        .unwrap();
        let esp_sectors = (layout.last_usable_lba - layout.first_usable_lba + 1) as u32;
        let payload: Vec<u8> = (0..70_000u32).map(|i| (i % 251) as u8).collect();
        {
            let mut w = Fat32Writer::format(
                &mut ram,
                layout.first_usable_lba,
                esp_sectors,
                0x5355_5053,
                "SUPEROS",
            )
            .unwrap();
            w.mkdir("EFI").unwrap();
            w.mkdir("EFI/BOOT").unwrap();
            let mut src: &[u8] = &payload;
            w.write_file(
                "EFI/BOOT/BOOTX64.EFI",
                payload.len() as u64,
                &mut |buf: &mut [u8]| -> Result<usize, StorageError> {
                    let n = core::cmp::min(buf.len(), src.len());
                    buf[..n].copy_from_slice(&src[..n]);
                    src = &src[n..];
                    Ok(n)
                },
            )
            .unwrap();
            let mut txt: &[u8] = b"hello installer";
            w.write_file(
                "SUPEROS.TXT",
                txt.len() as u64,
                &mut |buf: &mut [u8]| -> Result<usize, StorageError> {
                    let n = core::cmp::min(buf.len(), txt.len());
                    buf[..n].copy_from_slice(&txt[..n]);
                    txt = &txt[n..];
                    Ok(n)
                },
            )
            .unwrap();
            w.finalize().unwrap();
        }
        // The M08 reader must find and mount what the writer made.
        let part = find_esp_partition(&ram).unwrap();
        assert_eq!(part.first_lba, layout.first_usable_lba);
        let mut vfs = VfsMount::mount(&ram).unwrap();
        let info = vfs.lookup("/EFI/BOOT/BOOTX64.EFI").unwrap();
        assert_eq!(info.size, 70_000);
        let mut got = vec![0u8; 70_000];
        let mut off = 0u64;
        while (off as usize) < got.len() {
            let n = vfs
                .read_at_path("/EFI/BOOT/BOOTX64.EFI", off, &mut got[off as usize..])
                .unwrap();
            assert!(n > 0);
            off += n as u64;
        }
        assert_eq!(got, payload);
        // Sequential cursor reads must cross cluster boundaries
        // correctly (regression: the cursor used to stay on the
        // first cluster when a read ended exactly on a boundary,
        // repeating sector 0 forever -- caught by the M17 CI
        // host-side verifier after the kernel check passed).
        for chunk in [512usize, 1000, 700, 4096] {
            let mut seq = vfs.open("/EFI/BOOT/BOOTX64.EFI").unwrap();
            let mut got_seq = vec![0u8; 70_000];
            let mut filled = 0usize;
            let mut buf = vec![0u8; chunk];
            loop {
                let n = vfs.read(&mut seq, &mut buf).unwrap();
                if n == 0 {
                    break;
                }
                got_seq[filled..filled + n].copy_from_slice(&buf[..n]);
                filled += n;
            }
            assert_eq!(filled, 70_000);
            assert_eq!(got_seq, payload, "sequential chunk={}", chunk);
        }
        let txt_info = vfs.lookup("/SUPEROS.TXT").unwrap();
        assert_eq!(txt_info.size, 15);
        let mut root_count = 0usize;
        vfs.list_path("/", &mut |_| {
            root_count += 1;
            true
        })
        .unwrap();
        assert_eq!(root_count, 2); // EFI dir + SUPEROS.TXT (label skipped)

        // Simulate primary-header loss, then repair from backup.
        ram.write_sectors(1, &[0u8; SECTOR_SIZE]).unwrap();
        assert!(find_esp_partition(&ram).is_err());
        let layout2 = repair_primary_gpt(&mut ram).expect("repair");
        assert_eq!(layout2.last_usable_lba, layout.last_usable_lba);
        let part2 = find_esp_partition(&ram).expect("esp after repair");
        assert_eq!(part2.first_lba, layout.first_usable_lba);
        let mut vfs2 = VfsMount::mount(&ram).unwrap();
        assert_eq!(vfs2.lookup("/EFI/BOOT/BOOTX64.EFI").unwrap().size, 70_000);
    }

    fn full_report() -> SystemReport {
        SystemReport {
            storage: true,
            isolation: true,
            networking: true,
            graphics: true,
            windows: true,
            desktop: true,
            applications: true,
            audio: true,
            power: true,
            installer: true,
            recovery: true,
            desktop_installer: true,
            install_app: true,
            vfs_write: true,
            config: true,
            vfs_dirs: true,
            settings: true,
            profiles: true,
            file_syscall: true,
            live_session: true,
            user_app: true,
            file_write: true,
            net_syscall: true,
            net_tcp: true,
            tcp_server: true,
            net_ping: true,
            dns_resolve: true,
            http_serve: true,
            net_indicator: true,
            net_http_client: true,
            sysmon: true,
            udp_server: true,
            file_append: true,
            dir_list: true,
            task_monitor: true,
            file_stat: true,
            file_rename: true,
            vfs_mkdir: true,
            file_delete: true,
            dir_list_detailed: true,
            user_cwd: true,
        }
    }

    #[test]
    fn system_report_aggregation() {
        let report = full_report();
        assert_eq!(report.total(), 41);
        assert_eq!(report.ok_count(), 41);
        assert!(report.all_ok());
        assert_eq!(report.first_failed(), None);

        let mut broken = full_report();
        broken.audio = false;
        broken.storage = false;
        assert_eq!(broken.ok_count(), 39);
        assert!(!broken.all_ok());
        assert_eq!(broken.first_failed(), Some("storage"));

        let mut last = full_report();
        last.user_app = false;
        assert_eq!(last.first_failed(), Some("user_app"));

        let mut mid = full_report();
        mid.desktop_installer = false;
        mid.live_session = false;
        assert_eq!(mid.first_failed(), Some("desktop_installer"));
    }

    #[test]
    fn m18_app_protocol_vectors() {
        // Request frame layout: magic, op, arg, reserved (LE).
        let req = pack_m18_request(M18_APP_OP_SUM, 1000);
        assert_eq!(req.len(), M18_REQUEST_LEN);
        assert_eq!(&req[0..4], &M18_APP_MAGIC.to_le_bytes());
        assert_eq!(u32::from_le_bytes(req[4..8].try_into().unwrap()), 1);
        assert_eq!(u32::from_le_bytes(req[8..12].try_into().unwrap()), 1000);
        assert_eq!(&req[12..16], &[0, 0, 0, 0]);

        // Known-answer values (identical transform in the app asm).
        assert_eq!(m18_app_value(M18_APP_OP_SUM, 1000, 8), Some(33_008));
        assert_eq!(
            m18_app_value(M18_APP_OP_XOR, 0x1234_5678, 8),
            Some(0x081f_6a70)
        );
        assert_eq!(m18_app_value(99, 1, 1), None);
        assert_eq!(
            m18_app_checksum(M18_APP_OP_SUM, 8, 1000, 33_008),
            0x8504_8ee3
        );
        assert_eq!(
            m18_app_checksum(M18_APP_OP_XOR, 8, 0x1234_5678, 0x081f_6a70),
            0xcb90_5661
        );

        // Round-trip a well-formed response through pack/unpack.
        let mut frame = [0u8; M18_RESPONSE_LEN];
        frame[0..4].copy_from_slice(&M18_APP_MAGIC.to_le_bytes());
        frame[4..8].copy_from_slice(&M18_APP_OP_XOR.to_le_bytes());
        frame[8..12].copy_from_slice(&8u32.to_le_bytes());
        frame[12..16].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        frame[16..20].copy_from_slice(&0x081f_6a70u32.to_le_bytes());
        frame[20..24].copy_from_slice(&0xcb90_5661u32.to_le_bytes());
        let resp = unpack_m18_response(&frame).expect("response");
        assert_eq!(resp.pid, 8);
        assert!(m18_response_valid(&resp, M18_APP_OP_XOR, 0x1234_5678));
        assert!(!m18_response_valid(&resp, M18_APP_OP_SUM, 0x1234_5678));
        assert!(!m18_response_valid(&resp, M18_APP_OP_XOR, 1000));

        // Tampering anywhere (value or checksum) invalidates.
        let mut tampered = resp;
        tampered.value ^= 1;
        assert!(!m18_response_valid(&tampered, M18_APP_OP_XOR, 0x1234_5678));
        let mut tampered = resp;
        tampered.checksum ^= 1;
        assert!(!m18_response_valid(&tampered, M18_APP_OP_XOR, 0x1234_5678));

        // Short input and bad magic are rejected at parse time.
        assert!(unpack_m18_response(&frame[..23]).is_none());
        let mut bad_magic = frame;
        bad_magic[0] ^= 0xFF;
        assert!(unpack_m18_response(&bad_magic).is_none());
    }

    #[test]
    fn terminal_install_command_requests_action() {
        let mut desk = Desktop::new();
        let _t = desk
            .open_app(AppKind::Terminal, Rect::new(200, 120, 420, 260))
            .unwrap();
        // Type `install` + Enter through the real key path: the
        // Enter must surface InstallRequest exactly once.
        for &b in b"install" {
            desk.key_event(key_ev(b));
        }
        let act = desk.key_event(key_ev(b'\n'));
        assert_eq!(act, DesktopAction::InstallRequest);
        assert!(term_has(&desk, "install: starting"));
        // The host shell runs the installer and reports back by
        // pushing a result line into the terminal.
        desk.term_push_line("install: done (see M17 log lines)");
        assert!(term_has(&desk, "install: done"));
        // The flag was consumed: ordinary commands behave as
        // before, and a second install request works again.
        type_into(&mut desk, "ver");
        assert!(term_has(&desk, "SuperOS 1.9.0"));
        for &b in b"install" {
            desk.key_event(key_ev(b));
        }
        assert_eq!(desk.key_event(key_ev(b'\n')), DesktopAction::InstallRequest);
    }

    #[test]
    fn superos_config_parse() {
        let cfg = SuperOsConfig::parse(b"user=builder\naccent=0\n");
        assert_eq!(cfg.user_str(), "builder");
        assert_eq!(cfg.accent, 0);
        let cfg = SuperOsConfig::parse(b"user=alice\r\naccent=12345\r\nunknown=x\n");
        assert_eq!(cfg.user_str(), "alice");
        assert_eq!(cfg.accent, 12345);
        let cfg = SuperOsConfig::parse(b"");
        assert_eq!(cfg.user_str(), "user");
        assert_eq!(cfg.accent, 0);
        let cfg = SuperOsConfig::parse(b"user=averyverylongusername\naccent=xyz\n");
        assert_eq!(cfg.user_len, 15);
        assert_eq!(cfg.accent, 0);
        let cfg = SuperOsConfig::parse(b"accent=42\nuser=bob");
        assert_eq!(cfg.user_str(), "bob");
        assert_eq!(cfg.accent, 42);
    }

    #[test]
    fn vfs_write_lifecycle() {
        let mut ram = RamDisk::new(131_072);
        let layout = gpt_layout(ram.sector_count()).unwrap();
        write_protective_gpt(
            &mut ram,
            &layout,
            [0xA5; 16],
            layout.first_usable_lba,
            layout.last_usable_lba,
            [0x5A; 16],
            "SuperOS ESP",
        )
        .unwrap();
        let esp_sectors = (layout.last_usable_lba - layout.first_usable_lba + 1) as u32;
        {
            let mut w = Fat32Writer::format(
                &mut ram,
                layout.first_usable_lba,
                esp_sectors,
                0x5355_5053,
                "SUPEROS",
            )
            .unwrap();
            w.mkdir("EFI").unwrap();
            w.mkdir("EFI/BOOT").unwrap();
        }
        let mut vfs = VfsMount::mount(ram).unwrap();
        // Create + read back.
        vfs.write_file_create("/NOTE.TXT", b"beta-ready").unwrap();
        assert_eq!(vfs.lookup("/NOTE.TXT").unwrap().size, 10);
        let mut f = vfs.open("/NOTE.TXT").unwrap();
        let mut buf = [0u8; 64];
        let n = vfs.read(&mut f, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"beta-ready");
        // Overwrite with a multi-cluster payload (chain freed
        // and reallocated; content must round-trip exactly).
        let big: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
        vfs.write_file_create("/NOTE.TXT", &big).unwrap();
        assert_eq!(vfs.lookup("/NOTE.TXT").unwrap().size, 5000);
        let mut f = vfs.open("/NOTE.TXT").unwrap();
        let mut got = vec![0u8; 5000];
        let mut filled = 0usize;
        loop {
            let n = vfs.read(&mut f, &mut got[filled..]).unwrap();
            if n == 0 {
                break;
            }
            filled += n;
        }
        assert_eq!(filled, 5000);
        assert_eq!(got, big);
        // Subdirectory create.
        vfs.write_file_create("/EFI/BOOT/NEW.BIN", &[7u8; 3000])
            .unwrap();
        assert_eq!(vfs.lookup("/EFI/BOOT/NEW.BIN").unwrap().size, 3000);
        // Directories reject writes and deletes.
        assert!(matches!(
            vfs.write_file_create("/EFI", b"x"),
            Err(StorageError::IsDirectory)
        ));
        assert!(matches!(
            vfs.delete_file("/EFI"),
            Err(StorageError::IsDirectory)
        ));
        // Delete lifecycle.
        vfs.delete_file("/NOTE.TXT").unwrap();
        assert!(matches!(
            vfs.lookup("/NOTE.TXT"),
            Err(StorageError::NotFound)
        ));
        assert!(matches!(
            vfs.delete_file("/NOTE.TXT"),
            Err(StorageError::NotFound)
        ));
        // Empty file.
        vfs.write_file_create("/EMPTY.TXT", b"").unwrap();
        assert_eq!(vfs.lookup("/EMPTY.TXT").unwrap().size, 0);
        // Append (M45): creates when missing, extends in place.
        vfs.append_file("/LOG.TXT", b"one\n").unwrap();
        vfs.append_file("/LOG.TXT", b"two\n").unwrap();
        assert_eq!(vfs.lookup("/LOG.TXT").unwrap().size, 8);
        let mut f = vfs.open("/LOG.TXT").unwrap();
        let mut buf = [0u8; 16];
        let n = vfs.read(&mut f, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"one\ntwo\n");
        // Append across cluster boundaries (multi-cluster).
        let base: Vec<u8> = (0..3000u32).map(|i| (i % 251) as u8).collect();
        let extra: Vec<u8> = (3000..7000u32).map(|i| (i % 251) as u8).collect();
        vfs.write_file_create("/BIG.BIN", &base).unwrap();
        vfs.append_file("/BIG.BIN", &extra).unwrap();
        assert_eq!(vfs.lookup("/BIG.BIN").unwrap().size, 7000);
        let mut f = vfs.open("/BIG.BIN").unwrap();
        let mut got = vec![0u8; 7000];
        let mut filled = 0usize;
        loop {
            let n = vfs.read(&mut f, &mut got[filled..]).unwrap();
            if n == 0 {
                break;
            }
            filled += n;
        }
        assert_eq!(filled, 7000);
        let mut expect = base.clone();
        expect.extend_from_slice(&extra);
        assert_eq!(got, expect);
        // Append at an exact cluster boundary allocates fresh.
        let cluster_bytes = (vfs.volume.sectors_per_cluster as usize) * SECTOR_SIZE;
        vfs.write_file_create("/EDGE.BIN", &vec![0xABu8; cluster_bytes])
            .unwrap();
        vfs.append_file("/EDGE.BIN", b"tail").unwrap();
        assert_eq!(
            vfs.lookup("/EDGE.BIN").unwrap().size as usize,
            cluster_bytes + 4
        );
        // Exact seam proof: random-access read across the boundary.
        let mut seam = [0u8; 8];
        let n = vfs
            .read_at_path("/EDGE.BIN", (cluster_bytes - 4) as u64, &mut seam)
            .unwrap();
        assert_eq!(n, 8);
        assert_eq!(&seam, &[0xAB, 0xAB, 0xAB, 0xAB, b't', b'a', b'i', b'l']);
        // Empty append is a no-op; directories reject appends.
        vfs.append_file("/LOG.TXT", b"").unwrap();
        assert_eq!(vfs.lookup("/LOG.TXT").unwrap().size, 8);
        assert!(matches!(
            vfs.append_file("/EFI", b"x"),
            Err(StorageError::IsDirectory)
        ));
        // Newline-joined listing (M46).
        let mut listing = [0u8; 512];
        let n = vfs.list_names("/", &mut listing).unwrap();
        let text = core::str::from_utf8(&listing[..n]).unwrap();
        assert!(text.contains("LOG.TXT\n"));
        assert!(text.contains("BIG.BIN\n"));
        assert!(text.contains("EFI\n"));
        let n = vfs.list_names("/EFI", &mut listing).unwrap();
        let text = core::str::from_utf8(&listing[..n]).unwrap();
        assert!(text.contains("BOOT\n"));
        // Listing a regular file is rejected; tiny buffers truncate.
        assert!(matches!(
            vfs.list_names("/LOG.TXT", &mut listing),
            Err(StorageError::NotDirectory)
        ));
        let mut tiny = [0u8; 4];
        let n = vfs.list_names("/", &mut tiny).unwrap();
        assert!(n <= 4);
    }

    #[test]
    fn terminal_note_and_del_request_actions() {
        let mut desk = Desktop::new();
        let _t = desk
            .open_app(AppKind::Terminal, Rect::new(200, 120, 420, 260))
            .unwrap();
        for &b in b"note beta-ready" {
            desk.key_event(key_ev(b));
        }
        assert_eq!(desk.key_event(key_ev(b'\n')), DesktopAction::NoteRequest);
        assert_eq!(desk.pending_note(), b"beta-ready");
        assert!(term_has(&desk, "note: writing"));
        desk.term_push_line("note: written and verified");
        assert!(term_has(&desk, "note: written"));
        for &b in b"del" {
            desk.key_event(key_ev(b));
        }
        assert_eq!(
            desk.key_event(key_ev(b'\n')),
            DesktopAction::DeleteNoteRequest
        );
        desk.term_push_line("del: NOTE.TXT removed");
        assert!(term_has(&desk, "del: NOTE.TXT removed"));
        // Empty note is a usage error and requests nothing.
        for &b in b"note" {
            desk.key_event(key_ev(b));
        }
        assert_eq!(desk.key_event(key_ev(b'\n')), DesktopAction::None);
        assert!(term_has(&desk, "note: usage"));
    }

    #[test]
    fn install_app_button_requests_installer() {
        let mut desk = Desktop::new();
        let id = desk
            .open_app(AppKind::Install, Rect::new(200, 150, 360, 220))
            .unwrap();
        let win = desk.wm().get(id).unwrap();
        let btn = Desktop::install_button_rect(&win.rect);
        let cx = btn.x + btn.w / 2;
        let cy = btn.y + btn.h / 2;
        desk.pointer_down(cx, cy);
        assert_eq!(
            desk.pointer_up(cx, cy, 1024, 768),
            DesktopAction::InstallRequest
        );
        // A click elsewhere in the window does not trigger it.
        desk.pointer_down(win.rect.x + 5, win.rect.y + 30);
        assert_ne!(
            desk.pointer_up(win.rect.x + 5, win.rect.y + 30, 1024, 768),
            DesktopAction::InstallRequest
        );
        assert_eq!(desk.install_status(), InstallStatus::NotRun);
        desk.set_install_status(true);
        assert_eq!(desk.install_status(), InstallStatus::Done);
        desk.set_install_status(false);
        assert_eq!(desk.install_status(), InstallStatus::Failed);
    }

    #[test]
    fn m18_ipc_soak_rounds() {
        // M21 soak: 256 deterministic rounds of the wire
        // protocol. The test plays the ring-3 app using the
        // lib transforms (the independent asm implementation
        // is proven in the QEMU boot) and checks pack,
        // unpack, echo fields, value, and checksum per round.
        let mut state: u32 = 0x2545_F491;
        let mut next = move || {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            state >> 8
        };
        for round in 0..256u32 {
            let op = if round % 2 == 0 {
                M18_APP_OP_SUM
            } else {
                M18_APP_OP_XOR
            };
            let arg = next();
            let pid = 8;
            let req = pack_m18_request(op, arg);
            assert_eq!(
                u32::from_le_bytes(req[0..4].try_into().unwrap()),
                M18_APP_MAGIC
            );
            assert_eq!(u32::from_le_bytes(req[4..8].try_into().unwrap()), op);
            assert_eq!(u32::from_le_bytes(req[8..12].try_into().unwrap()), arg);
            let value = m18_app_value(op, arg, pid).unwrap();
            let checksum = m18_app_checksum(op, pid, arg, value);
            let mut resp = [0u8; M18_RESPONSE_LEN];
            resp[0..4].copy_from_slice(&M18_APP_MAGIC.to_le_bytes());
            resp[4..8].copy_from_slice(&op.to_le_bytes());
            resp[8..12].copy_from_slice(&pid.to_le_bytes());
            resp[12..16].copy_from_slice(&arg.to_le_bytes());
            resp[16..20].copy_from_slice(&value.to_le_bytes());
            resp[20..24].copy_from_slice(&checksum.to_le_bytes());
            let decoded = unpack_m18_response(&resp).unwrap();
            assert_eq!(decoded.pid, pid);
            assert_eq!(decoded.value, value);
            assert!(m18_response_valid(&decoded, op, arg), "round {}", round);
            // Corruption must be caught: flip a value bit.
            let mut bad = decoded;
            bad.value ^= 1;
            assert!(!m18_response_valid(&bad, op, arg), "round {}", round);
        }
        // Edge args round-trip through the transforms too.
        for arg in [0u32, 1, u32::MAX] {
            for op in [M18_APP_OP_SUM, M18_APP_OP_XOR] {
                let value = m18_app_value(op, arg, 8).unwrap();
                let checksum = m18_app_checksum(op, 8, arg, value);
                let resp = M18AppResponse {
                    op,
                    pid: 8,
                    arg,
                    value,
                    checksum,
                };
                assert!(m18_response_valid(&resp, op, arg));
            }
        }
    }

    #[test]
    fn vfs_mkdir_rename_rmdir() {
        let mut ram = RamDisk::new(131_072);
        let layout = gpt_layout(ram.sector_count()).unwrap();
        write_protective_gpt(
            &mut ram,
            &layout,
            [0xA5; 16],
            layout.first_usable_lba,
            layout.last_usable_lba,
            [0x5A; 16],
            "SuperOS ESP",
        )
        .unwrap();
        let esp_sectors = (layout.last_usable_lba - layout.first_usable_lba + 1) as u32;
        {
            let mut w = Fat32Writer::format(
                &mut ram,
                layout.first_usable_lba,
                esp_sectors,
                0x5355_5053,
                "SUPEROS",
            )
            .unwrap();
            w.mkdir("EFI").unwrap();
        }
        let mut vfs = VfsMount::mount(ram).unwrap();
        // mkdir + lookup + file creation through the new dir.
        vfs.mkdir("/NEWDIR").unwrap();
        assert!(vfs.lookup("/NEWDIR").unwrap().is_directory());
        assert!(matches!(
            vfs.mkdir("/NEWDIR"),
            Err(StorageError::AlreadyExists)
        ));
        vfs.write_file_create("/NEWDIR/A.TXT", b"alpha").unwrap();
        // Rename across directories.
        vfs.rename("/NEWDIR/A.TXT", "/B.TXT").unwrap();
        assert!(matches!(
            vfs.lookup("/NEWDIR/A.TXT"),
            Err(StorageError::NotFound)
        ));
        assert_eq!(vfs.lookup("/B.TXT").unwrap().size, 5);
        // Rename onto an existing file replaces it.
        vfs.write_file_create("/C.TXT", b"see").unwrap();
        vfs.rename("/B.TXT", "/C.TXT").unwrap();
        assert_eq!(vfs.lookup("/C.TXT").unwrap().size, 5);
        assert!(matches!(vfs.lookup("/B.TXT"), Err(StorageError::NotFound)));
        // rmdir: non-empty rejected, empty succeeds.
        vfs.write_file_create("/NEWDIR/X.TXT", b"x").unwrap();
        assert!(matches!(
            vfs.remove_dir("/NEWDIR"),
            Err(StorageError::NotEmpty)
        ));
        vfs.delete_file("/NEWDIR/X.TXT").unwrap();
        vfs.remove_dir("/NEWDIR").unwrap();
        assert!(matches!(vfs.lookup("/NEWDIR"), Err(StorageError::NotFound)));
        // Guards: no moving a dir into itself, no rmdir of
        // root or of a regular file, no renaming the missing.
        vfs.mkdir("/D1").unwrap();
        assert!(matches!(
            vfs.rename("/D1", "/D1/SUB"),
            Err(StorageError::InvalidArgument)
        ));
        assert!(matches!(
            vfs.remove_dir("/"),
            Err(StorageError::InvalidArgument)
        ));
        assert!(matches!(
            vfs.remove_dir("/C.TXT"),
            Err(StorageError::NotDirectory)
        ));
        assert!(matches!(
            vfs.rename("/NOPE.TXT", "/Z.TXT"),
            Err(StorageError::NotFound)
        ));
        // Renamed directory stays fully usable.
        vfs.rename("/D1", "/D2").unwrap();
        vfs.write_file_create("/D2/IN.TXT", b"in").unwrap();
        assert_eq!(vfs.lookup("/D2/IN.TXT").unwrap().size, 2);
        // Deleting a directory frees it for re-creation.
        vfs.delete_file("/D2/IN.TXT").unwrap();
        vfs.remove_dir("/D2").unwrap();
        vfs.mkdir("/D2").unwrap();
        assert!(vfs.lookup("/D2").unwrap().is_directory());
    }

    #[test]
    fn vfs_mkdir_survives_remount() {
        let mut ram = RamDisk::new(131_072);
        let layout = gpt_layout(ram.sector_count()).unwrap();
        write_protective_gpt(
            &mut ram,
            &layout,
            [0xA5; 16],
            layout.first_usable_lba,
            layout.last_usable_lba,
            [0x5A; 16],
            "SuperOS ESP",
        )
        .unwrap();
        let esp_sectors = (layout.last_usable_lba - layout.first_usable_lba + 1) as u32;
        {
            let mut w = Fat32Writer::format(
                &mut ram,
                layout.first_usable_lba,
                esp_sectors,
                0x5355_5053,
                "SUPEROS",
            )
            .unwrap();
            w.mkdir("EFI").unwrap();
        }
        // Mount #1 (syscall-handler pattern): create the dir.
        let ram = {
            let mut vfs = VfsMount::mount(ram).unwrap();
            vfs.mkdir("/M51DIR").unwrap();
            vfs.volume.dev
        };
        // Mount #2 (integration pattern): fresh lookup finds it,
        // and a file can be created inside.
        let ram = {
            let mut vfs = VfsMount::mount(ram).unwrap();
            assert!(vfs.lookup("/M51DIR").unwrap().is_directory());
            vfs.write_file_create("/M51DIR/PROBE.TXT", b"probe")
                .unwrap();
            vfs.volume.dev
        };
        // Mount #3: file persists; cleanup works across mounts.
        {
            let mut vfs = VfsMount::mount(ram).unwrap();
            assert_eq!(vfs.lookup("/M51DIR/PROBE.TXT").unwrap().size, 5);
            vfs.delete_file("/M51DIR/PROBE.TXT").unwrap();
            vfs.remove_dir("/M51DIR").unwrap();
            assert!(matches!(vfs.lookup("/M51DIR"), Err(StorageError::NotFound)));
        }
    }

    #[test]
    fn terminal_mkdir_mv_rmdir_actions() {
        let mut desk = Desktop::new();
        let _t = desk
            .open_app(AppKind::Terminal, Rect::new(200, 120, 420, 260))
            .unwrap();
        for &b in b"mkdir NEWDIR" {
            desk.key_event(key_ev(b));
        }
        assert_eq!(desk.key_event(key_ev(b'\n')), DesktopAction::MkdirRequest);
        assert_eq!(desk.pending_path(), b"NEWDIR");
        assert!(term_has(&desk, "mkdir: creating"));
        desk.term_push_line("mkdir: done");
        for &b in b"mv NOTE.TXT NEWDIR/MOVED.TXT" {
            desk.key_event(key_ev(b));
        }
        assert_eq!(desk.key_event(key_ev(b'\n')), DesktopAction::RenameRequest);
        assert_eq!(desk.pending_path(), b"NOTE.TXT");
        assert_eq!(desk.pending_path2(), b"NEWDIR/MOVED.TXT");
        for &b in b"rmdir NEWDIR" {
            desk.key_event(key_ev(b));
        }
        assert_eq!(desk.key_event(key_ev(b'\n')), DesktopAction::RmdirRequest);
        assert_eq!(desk.pending_path(), b"NEWDIR");
        // Usage errors request nothing.
        for &b in b"mkdir" {
            desk.key_event(key_ev(b));
        }
        assert_eq!(desk.key_event(key_ev(b'\n')), DesktopAction::None);
        assert!(term_has(&desk, "mkdir: usage"));
        for &b in b"mv ONLYONE" {
            desk.key_event(key_ev(b));
        }
        assert_eq!(desk.key_event(key_ev(b'\n')), DesktopAction::None);
        assert!(term_has(&desk, "mv: usage"));
    }

    #[test]
    fn accent_palette_and_theme() {
        assert_eq!(accent_color(0), DEFAULT_THEME.title_focused);
        assert_eq!(accent_color(ACCENT_COLORS.len() as u32), ACCENT_COLORS[0]);
        assert_eq!(accent_color(u32::MAX), ACCENT_COLORS[0]);
        let t = DEFAULT_THEME.with_accent(2);
        assert_eq!(t.title_focused, ACCENT_COLORS[2]);
        assert_eq!(t.title_unfocused, DEFAULT_THEME.title_unfocused);
        assert_eq!(t.bg_top, DEFAULT_THEME.bg_top);
    }

    #[test]
    fn settings_swatch_click_applies_and_saves_config() {
        let mut desk = Desktop::new();
        desk.set_user_name(b"builder");
        assert_eq!(desk.accent(), 0);
        let rect = Rect::new(120, 110, 360, 220);
        assert!(desk.open_app(AppKind::Settings, rect).is_some());
        // Clicking swatch 3 applies it and requests a save.
        let r = Desktop::settings_swatch_rect(&rect, 3);
        let act = desk.click(r.x + r.w / 2, r.y + r.h / 2, 1024, 768);
        assert_eq!(act, DesktopAction::AccentRequest);
        assert_eq!(desk.accent(), 3);
        assert_eq!(desk.theme().title_focused, ACCENT_COLORS[3]);
        assert_eq!(desk.config_save_status(), ConfigSaveStatus::Idle);
        // The config snapshot round-trips through write_to/parse.
        let cfg = desk.superos_config();
        let mut buf = [0u8; 64];
        let n = cfg.write_to(&mut buf);
        assert_eq!(&buf[..n], b"user=builder\nusers=\naccent=3\n");
        let parsed = SuperOsConfig::parse(&buf[..n]);
        assert_eq!(parsed, cfg);
        // Save status transitions.
        desk.set_config_save_status(true);
        assert_eq!(desk.config_save_status(), ConfigSaveStatus::Saved);
        desk.set_config_save_status(false);
        assert_eq!(desk.config_save_status(), ConfigSaveStatus::Failed);
        // A click away from the swatches only focuses; the
        // accent and status are untouched.
        let act = desk.click(rect.x + 30, rect.y + TITLE_BAR_H + 130, 1024, 768);
        assert_ne!(act, DesktopAction::AccentRequest);
        assert_eq!(desk.accent(), 3);
        assert_eq!(desk.config_save_status(), ConfigSaveStatus::Failed);
    }

    #[test]
    fn config_users_list_parse() {
        let cfg = SuperOsConfig::parse(b"user=builder\nusers=builder,alice,guest\naccent=2\n");
        assert_eq!(cfg.user_count, 3);
        assert!(cfg.is_user(b"builder"));
        assert!(cfg.is_user(b"alice"));
        assert!(cfg.is_user(b"guest"));
        assert!(!cfg.is_user(b"mallory"));
        assert!(!cfg.is_user(b""));
        assert_eq!(cfg.accent, 2);
        // Round-trip through write_to is byte-exact.
        let mut buf = [0u8; 128];
        let n = cfg.write_to(&mut buf);
        assert_eq!(
            &buf[..n],
            b"user=builder\nusers=builder,alice,guest\naccent=2\n"
        );
        assert_eq!(SuperOsConfig::parse(&buf[..n]), cfg);
        // No users= line: the single default profile remains.
        let d = SuperOsConfig::parse(b"accent=1\n");
        assert_eq!(d.user_count, 1);
        assert!(d.is_user(b"user"));
        // At most 4 profiles are kept.
        let many = SuperOsConfig::parse(b"users=a,b,c,d,e\n");
        assert_eq!(many.user_count, 4);
        assert!(many.is_user(b"a") && many.is_user(b"d"));
        assert!(!many.is_user(b"e"));
        // Long names truncate to 15 bytes.
        let long = SuperOsConfig::parse(b"users=averyverylongusername\n");
        assert!(long.is_user(b"averyverylongus"));
        assert!(!long.is_user(b"averyverylongusername"));
        // An explicit empty list means zero profiles.
        let none = SuperOsConfig::parse(b"users=\n");
        assert_eq!(none.user_count, 0);
        assert!(!none.is_user(b"user"));
    }

    #[test]
    fn terminal_switch_user_action() {
        let mut desk = Desktop::new();
        let _t = desk
            .open_app(AppKind::Terminal, Rect::new(200, 120, 420, 260))
            .unwrap();
        desk.set_user_name(b"builder");
        let cfg = SuperOsConfig::parse(b"user=builder\nusers=builder,alice\naccent=0\n");
        desk.set_user_profiles(&cfg);
        // `switch alice` surfaces SwitchUserRequest + the name.
        for &b in b"switch alice" {
            desk.key_event(key_ev(b));
        }
        assert_eq!(
            desk.key_event(key_ev(b'\n')),
            DesktopAction::SwitchUserRequest
        );
        assert_eq!(desk.pending_path(), b"alice");
        assert!(term_has(&desk, "switch: switching"));
        // Kernel-side handling for a known profile: apply,
        // persist via the snapshot, About follows.
        assert!(cfg.is_user(desk.pending_path()));
        let mut name = [0u8; 16];
        let nlen = desk.pending_path().len();
        name[..nlen].copy_from_slice(desk.pending_path());
        desk.set_user_name(&name[..nlen]);
        let snap = desk.superos_config();
        assert_eq!(snap.user_str(), "alice");
        assert_eq!(snap.user_count, 2);
        assert!(snap.is_user(b"builder") && snap.is_user(b"alice"));
        desk.refresh_about();
        assert_eq!(desk.about_line(2), Some("alice"));
        // Bare `switch` is a usage error and requests nothing.
        for &b in b"switch" {
            desk.key_event(key_ev(b));
        }
        assert_eq!(desk.key_event(key_ev(b'\n')), DesktopAction::None);
        assert!(term_has(&desk, "switch: usage"));
        // Unknown profiles never validate against the config.
        assert!(!cfg.is_user(b"mallory"));
    }

    #[test]
    fn m26_frame_and_checksum() {
        let data = b"SuperOS file syscall";
        let sum = m26_checksum(data);
        assert_eq!(sum, 1932);
        assert_eq!(m26_checksum(b""), 0);
        let mut frame = [0u8; M26_FRAME_LEN];
        frame[0..4].copy_from_slice(&M26_FRAME_MAGIC.to_le_bytes());
        frame[4..8].copy_from_slice(&(data.len() as u32).to_le_bytes());
        frame[8..12].copy_from_slice(&sum.to_le_bytes());
        frame[12..16].copy_from_slice(&9u32.to_le_bytes());
        assert!(m26_response_valid(&frame, 9, data.len() as u32, sum));
        assert!(!m26_response_valid(&frame, 8, data.len() as u32, sum));
        assert!(!m26_response_valid(&frame, 9, data.len() as u32 + 1, sum));
        assert!(!m26_response_valid(&frame[..8], 9, data.len() as u32, sum));
        let mut bad = frame;
        bad[0] ^= 0xFF;
        assert!(!m26_response_valid(&bad, 9, data.len() as u32, sum));
    }

    #[test]
    fn terminal_poweroff_action() {
        let mut desk = Desktop::new();
        let _t = desk
            .open_app(AppKind::Terminal, Rect::new(200, 120, 420, 260))
            .unwrap();
        for &b in b"poweroff" {
            desk.key_event(key_ev(b));
        }
        assert_eq!(
            desk.key_event(key_ev(b'\n')),
            DesktopAction::PoweroffRequest
        );
        assert!(term_has(&desk, "poweroff: shutting down"));
    }

    #[test]
    fn m29_frame_and_checksum() {
        assert_eq!(M29_PROBE_TEXT.len(), 36);
        assert_eq!(m29_checksum(M29_PROBE_TEXT), 3078);
        assert_eq!(m29_checksum(b""), 0);
        let mut frame = [0u8; M29_FRAME_LEN];
        frame[0..4].copy_from_slice(&M29_FRAME_MAGIC.to_le_bytes());
        frame[4..8].copy_from_slice(&(M29_PROBE_TEXT.len() as u32).to_le_bytes());
        frame[8..12].copy_from_slice(&m29_checksum(M29_PROBE_TEXT).to_le_bytes());
        frame[12..16].copy_from_slice(&10u32.to_le_bytes());
        assert!(m29_response_valid(&frame, 10, 36, 3078));
        assert!(!m29_response_valid(&frame, 9, 36, 3078));
        assert!(!m29_response_valid(&frame[..8], 10, 36, 3078));
        let mut bad = frame;
        bad[0] ^= 0xFF;
        assert!(!m29_response_valid(&bad, 10, 36, 3078));
    }

    #[test]
    fn m30_frame_and_checksum() {
        assert_eq!(M30_PROBE_TEXT.len(), 22);
        assert_eq!(m30_checksum(M30_PROBE_TEXT), 1652);
        assert_eq!(m30_checksum(b""), 0);
        let mut frame = [0u8; M30_FRAME_LEN];
        frame[0..4].copy_from_slice(&M30_FRAME_MAGIC.to_le_bytes());
        frame[4..8].copy_from_slice(&(M30_PROBE_TEXT.len() as u32).to_le_bytes());
        frame[8..12].copy_from_slice(&m30_checksum(M30_PROBE_TEXT).to_le_bytes());
        frame[12..16].copy_from_slice(&11u32.to_le_bytes());
        assert!(m30_response_valid(&frame, 11, 22, 1652));
        assert!(!m30_response_valid(&frame, 10, 22, 1652));
        assert!(!m30_response_valid(&frame[..8], 11, 22, 1652));
        let mut bad = frame;
        bad[3] ^= 0xFF;
        assert!(!m30_response_valid(&bad, 11, 22, 1652));
    }

    #[test]
    fn m32_frame_and_checksum() {
        assert_eq!(M32_PROBE_TEXT.len(), 22);
        assert_eq!(m32_checksum(M32_PROBE_TEXT), 1652);
        assert_eq!(m32_checksum(b""), 0);
        let mut frame = [0u8; M32_FRAME_LEN];
        frame[0..4].copy_from_slice(&M32_FRAME_MAGIC.to_le_bytes());
        frame[4..8].copy_from_slice(&(M32_PROBE_TEXT.len() as u32).to_le_bytes());
        frame[8..12].copy_from_slice(&m32_checksum(M32_PROBE_TEXT).to_le_bytes());
        frame[12..16].copy_from_slice(&12u32.to_le_bytes());
        assert!(m32_response_valid(&frame, 12, 22, 1652));
        assert!(!m32_response_valid(&frame, 11, 22, 1652));
        assert!(!m32_response_valid(&frame[..8], 12, 22, 1652));
        let mut bad = frame;
        bad[3] ^= 0xFF;
        assert!(!m32_response_valid(&bad, 12, 22, 1652));
    }

    #[test]
    fn tcp_listener_passive_open_simulation() {
        let mut segs = Segs::new();
        let mut server = TcpClient::listen(TCP_LOCAL, 10009, 2000);
        assert_eq!(server.state(), TcpState::Listen);
        assert_eq!(server.remote_ip(), [0, 0, 0, 0]);
        assert_eq!(server.remote_port(), 0);
        let mut wire = [0u8; 1600];

        // A bare ACK in Listen is ignored; a SYN to the wrong
        // port is rejected; neither disturbs the listener.
        let n = encode_tcp(
            &mut wire,
            TCP_REMOTE,
            TCP_LOCAL,
            50000,
            10009,
            7000,
            0,
            TCP_ACK,
            8192,
            &[],
        )
        .unwrap();
        {
            let mut emit = |s: &[u8]| segs.push(s);
            server
                .on_segment(&wire[..n], TCP_REMOTE, TCP_LOCAL, &mut emit)
                .unwrap();
        }
        assert_eq!(server.state(), TcpState::Listen);
        assert_eq!(segs.n, 0);
        let n = encode_tcp(
            &mut wire,
            TCP_REMOTE,
            TCP_LOCAL,
            50000,
            9999,
            7000,
            0,
            TCP_SYN,
            8192,
            &[],
        )
        .unwrap();
        {
            let mut emit = |s: &[u8]| segs.push(s);
            assert_eq!(
                server.on_segment(&wire[..n], TCP_REMOTE, TCP_LOCAL, &mut emit),
                Err(NetError::Unsupported)
            );
        }
        assert_eq!(server.state(), TcpState::Listen);

        // SYN -> SYN+ACK, peer learned, SynReceived.
        let n = encode_tcp(
            &mut wire,
            TCP_REMOTE,
            TCP_LOCAL,
            50000,
            10009,
            7000,
            0,
            TCP_SYN,
            8192,
            &[],
        )
        .unwrap();
        {
            let mut emit = |s: &[u8]| segs.push(s);
            server
                .on_segment(&wire[..n], TCP_REMOTE, TCP_LOCAL, &mut emit)
                .unwrap();
        }
        assert_eq!(server.state(), TcpState::SynReceived);
        assert_eq!(server.remote_ip(), TCP_REMOTE);
        assert_eq!(server.remote_port(), 50000);
        assert_eq!(segs.n, 1);
        let (synack, _) = parse_tcp(segs.get(0), TCP_LOCAL, TCP_REMOTE).unwrap();
        assert_eq!(synack.seq, 2000);
        assert_eq!(synack.ack, 7001);
        assert_eq!(synack.flags & (TCP_SYN | TCP_ACK), TCP_SYN | TCP_ACK);
        assert_eq!((synack.src_port, synack.dst_port), (10009, 50000));

        // Duplicate SYN re-sends the identical SYN+ACK.
        {
            let mut emit = |s: &[u8]| segs.push(s);
            server
                .on_segment(&wire[..n], TCP_REMOTE, TCP_LOCAL, &mut emit)
                .unwrap();
        }
        assert_eq!(segs.n, 2);
        assert_eq!(segs.get(1), segs.get(0));

        // Final ACK with piggybacked data -> Established, the
        // data is accepted and ACKed.
        let n = encode_tcp(
            &mut wire,
            TCP_REMOTE,
            TCP_LOCAL,
            50000,
            10009,
            7001,
            2001,
            TCP_ACK | TCP_PSH,
            8192,
            b"ping!",
        )
        .unwrap();
        {
            let mut emit = |s: &[u8]| segs.push(s);
            server
                .on_segment(&wire[..n], TCP_REMOTE, TCP_LOCAL, &mut emit)
                .unwrap();
        }
        assert_eq!(server.state(), TcpState::Established);
        assert_eq!(server.received(), b"ping!");

        // Echo the payload back, then peer FIN -> CloseWait.
        let echo_back: [u8; 5] = server.received().try_into().unwrap();
        server.queue_data(&echo_back).unwrap();
        {
            let mut emit = |s: &[u8]| segs.push(s);
            server.send_pending(&mut emit);
        }
        let (echo, echo_payload) = parse_tcp(segs.get(segs.n - 1), TCP_LOCAL, TCP_REMOTE).unwrap();
        assert_eq!(echo.seq, 2001);
        assert_eq!(echo_payload, b"ping!");
        let n = encode_tcp(
            &mut wire,
            TCP_REMOTE,
            TCP_LOCAL,
            50000,
            10009,
            7006,
            2006,
            TCP_FIN | TCP_ACK,
            8192,
            &[],
        )
        .unwrap();
        {
            let mut emit = |s: &[u8]| segs.push(s);
            server
                .on_segment(&wire[..n], TCP_REMOTE, TCP_LOCAL, &mut emit)
                .unwrap();
        }
        assert_eq!(server.state(), TcpState::CloseWait);
        {
            let mut emit = |s: &[u8]| segs.push(s);
            server.close(&mut emit);
        }
        assert_eq!(server.state(), TcpState::LastAck);
        let n = encode_tcp(
            &mut wire,
            TCP_REMOTE,
            TCP_LOCAL,
            50000,
            10009,
            7007,
            2007,
            TCP_ACK,
            8192,
            &[],
        )
        .unwrap();
        {
            let mut emit = |s: &[u8]| segs.push(s);
            server
                .on_segment(&wire[..n], TCP_REMOTE, TCP_LOCAL, &mut emit)
                .unwrap();
        }
        assert_eq!(server.state(), TcpState::Closed);
        assert!(!server.reset_seen());

        // RST during the handshake kills the pending accept.
        let mut server2 = TcpClient::listen(TCP_LOCAL, 10009, 3000);
        let n = encode_tcp(
            &mut wire,
            TCP_REMOTE,
            TCP_LOCAL,
            50001,
            10009,
            9000,
            0,
            TCP_SYN,
            8192,
            &[],
        )
        .unwrap();
        {
            let mut emit = |s: &[u8]| segs.push(s);
            server2
                .on_segment(&wire[..n], TCP_REMOTE, TCP_LOCAL, &mut emit)
                .unwrap();
        }
        assert_eq!(server2.state(), TcpState::SynReceived);
        let n = encode_tcp(
            &mut wire,
            TCP_REMOTE,
            TCP_LOCAL,
            50001,
            10009,
            9001,
            3001,
            TCP_RST | TCP_ACK,
            8192,
            &[],
        )
        .unwrap();
        {
            let mut emit = |s: &[u8]| segs.push(s);
            server2
                .on_segment(&wire[..n], TCP_REMOTE, TCP_LOCAL, &mut emit)
                .unwrap();
        }
        assert_eq!(server2.state(), TcpState::Closed);
        assert!(server2.reset_seen());
    }

    #[test]
    fn m34_frame_and_checksum() {
        assert_eq!(M34_PROBE_TEXT.len(), 24);
        assert_eq!(m34_checksum(M34_PROBE_TEXT), 1902);
        assert_eq!(m34_checksum(b""), 0);
        let mut frame = [0u8; M34_FRAME_LEN];
        frame[0..4].copy_from_slice(&M34_FRAME_MAGIC.to_le_bytes());
        frame[4..8].copy_from_slice(&(M34_PROBE_TEXT.len() as u32).to_le_bytes());
        frame[8..12].copy_from_slice(&m34_checksum(M34_PROBE_TEXT).to_le_bytes());
        frame[12..16].copy_from_slice(&13u32.to_le_bytes());
        assert!(m34_response_valid(&frame, 13, 24, 1902));
        assert!(!m34_response_valid(&frame, 12, 24, 1902));
        assert!(!m34_response_valid(&frame[..8], 13, 24, 1902));
        let mut bad = frame;
        bad[3] ^= 0xFF;
        assert!(!m34_response_valid(&bad, 13, 24, 1902));
    }

    #[test]
    fn m35_frame_validation() {
        let mut frame = [0u8; M35_FRAME_LEN];
        frame[0..4].copy_from_slice(&M35_FRAME_MAGIC.to_le_bytes());
        frame[4..8].copy_from_slice(&1u32.to_le_bytes());
        frame[8..12].copy_from_slice(&150u32.to_le_bytes());
        frame[12..16].copy_from_slice(&14u32.to_le_bytes());
        assert!(m35_response_valid(&frame, 14));
        assert!(!m35_response_valid(&frame, 13));
        assert!(!m35_response_valid(&frame[..8], 14));
        let mut bad = frame;
        bad[3] ^= 0xFF;
        assert!(!m35_response_valid(&bad, 14));
        let mut slow = frame;
        slow[8..12].copy_from_slice(&301u32.to_le_bytes());
        assert!(!m35_response_valid(&slow, 14));
        let mut two = frame;
        two[4..8].copy_from_slice(&2u32.to_le_bytes());
        assert!(!m35_response_valid(&two, 14));
    }

    #[test]
    fn dns_query_encode_and_response_parse() {
        let mut buf = [0u8; 512];
        let n = encode_dns_query(&mut buf, 0xD053, b"example.com").unwrap();
        assert_eq!(n, 29);
        assert_eq!(get_u16be(&buf, 0), 0xD053);
        assert_eq!(get_u16be(&buf, 2), 0x0100);
        assert_eq!(get_u16be(&buf, 4), 1);
        assert_eq!(&buf[12..25], b"\x07example\x03com\x00");
        assert_eq!(get_u16be(&buf, 25), 1);
        assert_eq!(get_u16be(&buf, 27), 1);
        // Name validation.
        assert!(encode_dns_query(&mut buf, 1, b"").is_err());
        assert!(encode_dns_query(&mut buf, 1, b"a..b").is_err());
        assert!(encode_dns_query(&mut buf, 1, b".a").is_err());
        assert!(encode_dns_query(&mut buf, 1, b"a.").is_err());
        assert!(encode_dns_query(&mut buf, 1, b"bad!name").is_err());
        let long_label = [b'a'; 64];
        assert!(encode_dns_query(&mut buf, 1, &long_label).is_err());
        let long_name = [b'a'; 254];
        assert!(encode_dns_query(&mut buf, 1, &long_name).is_err());
        assert!(encode_dns_query(&mut buf[..20], 1, b"example.com").is_err());

        // Synthetic response: QR set, one A answer via a
        // 0xC00C compression pointer at the question. (The
        // validation asserts above scribbled on buf, so
        // encode the query afresh.)
        let n = encode_dns_query(&mut buf, 0xD053, b"example.com").unwrap();
        let mut resp = [0u8; 512];
        resp[..n].copy_from_slice(&buf[..n]);
        put_u16be(&mut resp, 2, 0x8180);
        put_u16be(&mut resp, 6, 1);
        let mut pos = n;
        resp[pos] = 0xC0;
        resp[pos + 1] = 0x0C;
        pos += 2;
        put_u16be(&mut resp, pos, 1);
        put_u16be(&mut resp, pos + 2, 1);
        put_u32be(&mut resp, pos + 4, 300);
        put_u16be(&mut resp, pos + 8, 4);
        resp[pos + 10..pos + 14].copy_from_slice(&[93, 184, 215, 14]);
        let total = pos + 14;
        assert_eq!(
            parse_dns_response(&resp[..total], 0xD053),
            Ok([93, 184, 215, 14])
        );
        // Wrong id, NXDOMAIN rcode, cleared QR, truncated.
        assert!(parse_dns_response(&resp[..total], 0x1234).is_err());
        let mut nx = resp;
        put_u16be(&mut nx, 2, 0x8183);
        assert!(parse_dns_response(&nx[..total], 0xD053).is_err());
        let mut noqr = resp;
        put_u16be(&mut noqr, 2, 0x0180);
        assert!(parse_dns_response(&noqr[..total], 0xD053).is_err());
        assert!(parse_dns_response(&resp[..total - 2], 0xD053).is_err());
        assert!(parse_dns_response(&resp[..8], 0xD053).is_err());
    }

    #[test]
    fn m37_frame_validation() {
        let mut frame = [0u8; M37_FRAME_LEN];
        frame[0..4].copy_from_slice(&M37_FRAME_MAGIC.to_le_bytes());
        frame[4..8].copy_from_slice(&u32::from_le_bytes([93, 184, 215, 14]).to_le_bytes());
        frame[8..12].copy_from_slice(&0u32.to_le_bytes());
        frame[12..16].copy_from_slice(&15u32.to_le_bytes());
        assert!(m37_response_valid(&frame, 15));
        assert!(!m37_response_valid(&frame, 14));
        assert!(!m37_response_valid(&frame[..8], 15));
        let mut dns_self = frame;
        dns_self[4..8].copy_from_slice(&u32::from_le_bytes([10, 0, 2, 3]).to_le_bytes());
        assert!(!m37_response_valid(&dns_self, 15));
        let mut rcode = frame;
        rcode[8..12].copy_from_slice(&3u32.to_le_bytes());
        assert!(!m37_response_valid(&rcode, 15));
    }

    #[test]
    fn m41_frame_and_checksum() {
        assert_eq!(M41_EXPECTED_RESPONSE.len(), 90);
        assert_eq!(m41_checksum(M41_EXPECTED_RESPONSE), 6826);
        let pid: u32 = 17;
        let mut frame = [0u8; M41_FRAME_LEN];
        frame[0..4].copy_from_slice(&M41_FRAME_MAGIC.to_le_bytes());
        frame[4..8].copy_from_slice(&90u32.to_le_bytes());
        frame[8..12].copy_from_slice(&(6826u32).to_le_bytes());
        frame[12..16].copy_from_slice(&pid.to_le_bytes());
        assert!(m41_response_valid(&frame, pid, 90, 6826));
        assert!(!m41_response_valid(&frame, pid + 1, 90, 6826));
        assert!(!m41_response_valid(&frame[..12], pid, 90, 6826));
    }

    #[test]
    fn m43_frame_and_checksum() {
        assert_eq!(M43_PROBE_TEXT.len(), 24);
        assert_eq!(m43_checksum(M43_PROBE_TEXT), 1904);
        assert_eq!(m43_checksum(b""), 0);
        let pid: u32 = 18;
        let mut frame = [0u8; M43_FRAME_LEN];
        frame[0..4].copy_from_slice(&M43_FRAME_MAGIC.to_le_bytes());
        frame[4..8].copy_from_slice(&24u32.to_le_bytes());
        frame[8..12].copy_from_slice(&1904u32.to_le_bytes());
        frame[12..16].copy_from_slice(&pid.to_le_bytes());
        assert!(m43_response_valid(&frame, pid, 24, 1904));
        assert!(!m43_response_valid(&frame, pid + 1, 24, 1904));
        assert!(!m43_response_valid(&frame[..12], pid, 24, 1904));
    }

    #[test]
    fn m45_frame_and_checksum() {
        assert_eq!(M45_BASE_TEXT.len(), 17);
        assert_eq!(M45_PAYLOAD_TEXT.len(), 20);
        assert_eq!(M45_EXPECTED_TEXT.len(), 57);
        assert_eq!(m45_checksum(M45_EXPECTED_TEXT), 4576);
        assert_eq!(m45_checksum(b""), 0);
        let pid: u32 = 19;
        let mut frame = [0u8; M45_FRAME_LEN];
        frame[0..4].copy_from_slice(&M45_FRAME_MAGIC.to_le_bytes());
        frame[4..8].copy_from_slice(&40u32.to_le_bytes());
        frame[8..12].copy_from_slice(&4576u32.to_le_bytes());
        frame[12..16].copy_from_slice(&pid.to_le_bytes());
        assert!(m45_response_valid(&frame, pid, 40, 4576));
        assert!(!m45_response_valid(&frame, pid + 1, 40, 4576));
        assert!(!m45_response_valid(&frame[..12], pid, 40, 4576));
    }

    #[test]
    fn m46_frame_and_checksum() {
        let sample = b"EFI\nSUPEROS.TXT\n";
        assert_eq!(m46_checksum(sample), 1095);
        assert_eq!(m46_checksum(b""), 0);
        let pid: u32 = 20;
        let mut frame = [0u8; M46_FRAME_LEN];
        frame[0..4].copy_from_slice(&M46_FRAME_MAGIC.to_le_bytes());
        frame[4..8].copy_from_slice(&(sample.len() as u32).to_le_bytes());
        frame[8..12].copy_from_slice(&1095u32.to_le_bytes());
        frame[12..16].copy_from_slice(&pid.to_le_bytes());
        assert!(m46_response_valid(&frame, pid, sample.len() as u32, 1095));
        assert!(!m46_response_valid(
            &frame,
            pid + 1,
            sample.len() as u32,
            1095
        ));
        assert!(!m46_response_valid(
            &frame[..12],
            pid,
            sample.len() as u32,
            1095
        ));
    }

    #[test]
    fn m49_frame_and_checksum() {
        assert_eq!(M49_PROBE_TEXT.len(), 23);
        assert_eq!(m49_checksum(M49_PROBE_TEXT), 1961);
        assert_eq!(m49_checksum(b""), 0);
        let pid: u32 = 21;
        let mut frame = [0u8; M49_FRAME_LEN];
        frame[0..4].copy_from_slice(&M49_FRAME_MAGIC.to_le_bytes());
        frame[4..8].copy_from_slice(&23u32.to_le_bytes());
        frame[8..12].copy_from_slice(&1961u32.to_le_bytes());
        frame[12..16].copy_from_slice(&pid.to_le_bytes());
        assert!(m49_response_valid(&frame, pid, 23, 1961));
        assert!(!m49_response_valid(&frame, pid + 1, 23, 1961));
        assert!(!m49_response_valid(&frame[..12], pid, 23, 1961));
    }

    #[test]
    fn m50_frame_and_checksum() {
        assert_eq!(M50_PROBE_TEXT.len(), 25);
        assert_eq!(m50_checksum(M50_PROBE_TEXT), 2141);
        assert_eq!(m50_checksum(b""), 0);
        let pid: u32 = 22;
        let mut frame = [0u8; M50_FRAME_LEN];
        frame[0..4].copy_from_slice(&M50_FRAME_MAGIC.to_le_bytes());
        frame[4..8].copy_from_slice(&1u32.to_le_bytes());
        frame[8..12].copy_from_slice(&2141u32.to_le_bytes());
        frame[12..16].copy_from_slice(&pid.to_le_bytes());
        assert!(m50_response_valid(&frame, pid, 1, 2141));
        assert!(!m50_response_valid(&frame, pid + 1, 1, 2141));
        assert!(!m50_response_valid(&frame[..12], pid, 1, 2141));
    }

    #[test]
    fn m51_frame_and_checksum() {
        assert_eq!(M51_PROBE_TEXT.len(), 25);
        assert_eq!(m51_checksum(M51_PROBE_TEXT), 2137);
        assert_eq!(m51_checksum(b""), 0);
        let pid: u32 = 23;
        let mut frame = [0u8; M51_FRAME_LEN];
        frame[0..4].copy_from_slice(&M51_FRAME_MAGIC.to_le_bytes());
        frame[4..8].copy_from_slice(&5u32.to_le_bytes());
        frame[8..12].copy_from_slice(&2137u32.to_le_bytes());
        frame[12..16].copy_from_slice(&pid.to_le_bytes());
        assert!(m51_response_valid(&frame, pid, 5, 2137));
        assert!(!m51_response_valid(&frame, pid + 1, 5, 2137));
        assert!(!m51_response_valid(&frame[..12], pid, 5, 2137));
    }

    #[test]
    fn m53_frame_and_checksum() {
        assert_eq!(M53_PROBE_TEXT.len(), 25);
        assert_eq!(m53_checksum(M53_PROBE_TEXT), 2139);
        assert_eq!(m53_checksum(b""), 0);
        let pid: u32 = 24;
        let mut frame = [0u8; M53_FRAME_LEN];
        frame[0..4].copy_from_slice(&M53_FRAME_MAGIC.to_le_bytes());
        frame[4..8].copy_from_slice(&1u32.to_le_bytes());
        frame[8..12].copy_from_slice(&2139u32.to_le_bytes());
        frame[12..16].copy_from_slice(&pid.to_le_bytes());
        assert!(m53_response_valid(&frame, pid, 1, 2139));
        assert!(!m53_response_valid(&frame, pid + 1, 1, 2139));
        assert!(!m53_response_valid(&frame[..12], pid, 1, 2139));
    }

    #[test]
    fn m54_frame_and_entry_checksum() {
        let sup = DirEntryInfo {
            name: *b"SUPEROS.TXT ",
            name_len: 11,
            attr: 0x20,
            first_cluster: 2,
            size: 1408,
        };
        assert_eq!(m54_entry_checksum(&sup), 2303);
        let efi = DirEntryInfo {
            name: *b"EFI         ",
            name_len: 3,
            attr: 0x10,
            first_cluster: 3,
            size: 0,
        };
        assert_eq!(m54_entry_checksum(&efi), 228);
        let pid: u32 = 25;
        let mut frame = [0u8; M54_FRAME_LEN];
        frame[0..4].copy_from_slice(&M54_FRAME_MAGIC.to_le_bytes());
        frame[4..8].copy_from_slice(&2u32.to_le_bytes());
        frame[8..12].copy_from_slice(&2531u32.to_le_bytes());
        frame[12..16].copy_from_slice(&pid.to_le_bytes());
        assert!(m54_response_valid(&frame, pid, 2, 2531));
        assert!(!m54_response_valid(&frame, pid + 1, 2, 2531));
        assert!(!m54_response_valid(&frame[..12], pid, 2, 2531));
    }

    #[test]
    fn m55_frame_checksum_and_resolve() {
        assert_eq!(M55_PROBE_TEXT.len(), 22);
        assert_eq!(m55_checksum(M55_PROBE_TEXT), 1832);
        assert_eq!(m55_checksum(b""), 0);
        let pid: u32 = 26;
        let mut frame = [0u8; M55_FRAME_LEN];
        frame[0..4].copy_from_slice(&M55_FRAME_MAGIC.to_le_bytes());
        frame[4..8].copy_from_slice(&3u32.to_le_bytes());
        frame[8..12].copy_from_slice(&1832u32.to_le_bytes());
        frame[12..16].copy_from_slice(&pid.to_le_bytes());
        assert!(m55_response_valid(&frame, pid, 3, 1832));
        assert!(!m55_response_valid(&frame, pid + 1, 3, 1832));
        assert!(!m55_response_valid(&frame[..12], pid, 3, 1832));
        // Lexical cwd resolution.
        let mut out = [0u8; 96];
        let n = resolve_cwd_path("/", "A.TXT", &mut out).unwrap();
        assert_eq!(&out[..n], b"/A.TXT");
        let n = resolve_cwd_path("/M55DIR", "PROBE.TXT", &mut out).unwrap();
        assert_eq!(&out[..n], b"/M55DIR/PROBE.TXT");
        let n = resolve_cwd_path("/M55DIR", "..", &mut out).unwrap();
        assert_eq!(&out[..n], b"/");
        let n = resolve_cwd_path("/A/B", "../C", &mut out).unwrap();
        assert_eq!(&out[..n], b"/A/C");
        let n = resolve_cwd_path("/A", "/X/Y", &mut out).unwrap();
        assert_eq!(&out[..n], b"/X/Y");
        let n = resolve_cwd_path("/", "/", &mut out).unwrap();
        assert_eq!(&out[..n], b"/");
        let n = resolve_cwd_path("/A/B", "./C/.", &mut out).unwrap();
        assert_eq!(&out[..n], b"/A/B/C");
        let n = resolve_cwd_path("/", "../../Z", &mut out).unwrap();
        assert_eq!(&out[..n], b"/Z");
        let mut tiny = [0u8; 4];
        assert!(resolve_cwd_path("/", "ABCDE", &mut tiny).is_none());
    }

    #[test]
    fn m38_frame_and_checksum() {
        assert_eq!(M38_REQUEST_TEXT.len(), 18);
        assert_eq!(m38_checksum(M38_REQUEST_TEXT), 891);
        assert_eq!(m38_checksum(b""), 0);
        let mut frame = [0u8; M38_FRAME_LEN];
        frame[0..4].copy_from_slice(&M38_FRAME_MAGIC.to_le_bytes());
        frame[4..8].copy_from_slice(&(M38_REQUEST_TEXT.len() as u32).to_le_bytes());
        frame[8..12].copy_from_slice(&m38_checksum(M38_REQUEST_TEXT).to_le_bytes());
        frame[12..16].copy_from_slice(&16u32.to_le_bytes());
        assert!(m38_response_valid(&frame, 16, 18, 891));
        assert!(!m38_response_valid(&frame, 15, 18, 891));
        assert!(!m38_response_valid(&frame[..8], 16, 18, 891));
        let mut bad = frame;
        bad[3] ^= 0xFF;
        assert!(!m38_response_valid(&bad, 16, 18, 891));
    }
}
