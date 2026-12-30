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
}
