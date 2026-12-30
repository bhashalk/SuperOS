//! SuperOS kernel binary — UEFI application entry point (M03).
//!
//! Boot flow:
//! 1. Bring up COM1 serial logging; print firmware info + hello line.
//! 2. Fetch and summarise the UEFI memory map; draw the GOP test pattern.
//! 3. `ExitBootServices` — deliberately first, while firmware state
//!    is pristine. Firmware's MpInitLib wakes APs during its exit
//!    path; its stub triple-faults once firmware tables are replaced.
//! 4. Install our own GDT (lgdt + segment reloads) and IDT (lidt) with
//!    assembly stubs, remap the PICs, program the PIT at ~100 Hz, and
//!    enable paging with our own identity tables (0-4 GiB, 1 GiB pages).
//! 5. M03: CPUID feature detection, LAPIC/IOAPIC initialisation,
//!    LAPIC-timer arming (vector 64) and serial AP bring-up via
//!    INIT/SIPI (trampoline at physical 0x8000). Then the M04 scheduler
//!    preempts between bootstrap and worker tasks on LAPIC ticks.
//!    Ring-3 tasks enter via SYSCALL; IPC mailboxes connect tasks (M05).
//!    Heap arena is carved from UEFI conventional memory (M06).
//!    Per-task page tables isolate ring-3 processes (M09, below).
//!    M07: IOAPIC routes IRQ0/IRQ1, PS/2 keyboard driver, device registry.
//!    M08: ATA PIO block driver mounts the GPT ESP FAT32 volume
//!    through the VFS and self-tests lookup + chain reads.
//! 6. Self-tests: heap allocation (M06); driver framework (M07); `int3` proves the IDT exception path (handler resumes);
//!    unmasking IRQ0 + `sti` + `hlt` proves the timer interrupt path.
//! 7. Emit the boot-success marker on serial and halt.

#![no_std]
#![no_main]
// UEFI struct layouts must mirror the firmware ABI exactly, including
// fields these milestones do not read yet.
#![allow(dead_code)]

use core::alloc::{GlobalAlloc, Layout};
use core::arch::asm;
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::fmt::{self, Write as _};
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};
use superos_kernel::{
    brand_string, fault_was_user_access, fault_was_write, find_usable_region, huge_1gib_entry,
    huge_2mib_entry, ioapic_entry, make_idt_entry, memory_map_summary, pack_pixel, page_entry,
    page_fault_action, page_table_pointer, parse_address_sizes, parse_ata_identify,
    parse_extended_leaf, parse_leaf1, parse_leaf7_ebx, parse_logical_processors, syscall_star_msr,
    tss_descriptor_pair, user_pt_index, user_range_ok, AtaIdentify, BlockDevice, Crc32, DeviceInfo,
    DeviceRegistry, DeviceState, FaultAction, HeapArena, HeapStats, KeyEvent, Ps2Decoder,
    StorageError, TablePointer, VfsMount, AP_TRAMPOLINE_ADDR, AP_TRAMPOLINE_VECTOR, BOOT_OK_MARKER,
    IDT_GATE_INTERRUPT, IOAPIC_DELIVERY_FIXED, IOAPIC_POLARITY_ACTIVE_HIGH, IOAPIC_TRIGGER_EDGE,
    KERNEL_CODE_SELECTOR, KERNEL_DATA_SELECTOR, KERNEL_GDT, KERNEL_TSS_SELECTOR, MAX_CPUS,
    PAGE_PRESENT, PAGE_WRITABLE, PIXEL_FORMAT_BGR, PIXEL_FORMAT_RGB, SECTOR_SIZE,
    USER_CODE_SELECTOR, USER_CODE_VADDR, USER_DATA_SELECTOR, USER_DATA_VADDR, USER_STACK_VADDR,
    USER_VADDR_LIMIT,
};

extern crate alloc;

use alloc::{boxed::Box, string::String, vec::Vec};

mod stubs;
use stubs::superos_stub_address;

type Status = usize;
type Handle = *mut c_void;

const EFI_SUCCESS: Status = 0;
const SERIAL_BASE: u16 = 0x3F8; // COM1
const DEBUG_EXIT_PORT: u16 = 0xF4; // QEMU isa-debug-exit (harmless elsewhere)

const MEMORY_MAP_CAPACITY: usize = 32 * 1024;

/// Timer ticks delivered by the PIT IRQ0 handler (vector 32).
static TICKS: AtomicU64 = AtomicU64::new(0);

// ---------------------------------------------------------------------
// Raw port I/O and interrupt flags (x86_64)
// ---------------------------------------------------------------------

unsafe fn outb(port: u16, value: u8) {
    asm!("out dx, al", in("dx") port, in("al") value, options(nomem, nostack, preserves_flags));
}

unsafe fn inb(port: u16) -> u8 {
    let value: u8;
    asm!("in al, dx", in("dx") port, out("al") value, options(nomem, nostack, preserves_flags));
    value
}

/// Tiny delay for legacy PIC programming (write to the unused port 0x80).
fn io_wait() {
    unsafe { outb(0x80, 0) };
}

fn disable_interrupts() {
    unsafe {
        asm!("cli", options(nomem, nostack));
    }
}

fn enable_interrupts() {
    unsafe {
        asm!("sti", options(nomem, nostack));
    }
}

/// Minimal polled 16550 UART writer for COM1 (115200 8N1).
struct SerialPort;

impl SerialPort {
    fn init() {
        unsafe {
            outb(SERIAL_BASE + 1, 0x00); // disable UART interrupts
            outb(SERIAL_BASE + 3, 0x80); // set DLAB (divisor latch access)
            outb(SERIAL_BASE, 0x01); // divisor low byte: 1 -> 115200 baud
            outb(SERIAL_BASE + 1, 0x00); // divisor high byte
            outb(SERIAL_BASE + 3, 0x03); // 8 data bits, no parity, 1 stop bit
            outb(SERIAL_BASE + 4, 0x03); // DTR + RTS asserted
            outb(SERIAL_BASE + 2, 0x00); // FIFO off: crash logs must never lose buffered bytes
        }
    }

    fn write_byte(&self, byte: u8) {
        while unsafe { inb(SERIAL_BASE + 5) } & 0x20 == 0 {
            // Wait for the transmit holding register to drain.
        }
        unsafe { outb(SERIAL_BASE, byte) };
    }
}

impl fmt::Write for SerialPort {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for byte in s.bytes() {
            self.write_byte(byte);
        }
        Ok(())
    }
}

/// Ask QEMU (isa-debug-exit device) to terminate. The emulator exits with
/// status `(code << 1) | 1`. On real hardware this writes to an unused
/// port and is ignored.
fn debug_exit(code: u8) {
    unsafe { outb(DEBUG_EXIT_PORT, code) };
}

fn hang_forever() -> ! {
    disable_interrupts();
    loop {
        unsafe {
            asm!("hlt", options(nomem, nostack, preserves_flags));
        }
    }
}

// ---------------------------------------------------------------------
// UEFI data structures (subset, x86_64 offsets verified by asserts)
// ---------------------------------------------------------------------

#[repr(C)]
struct TableHeader {
    signature: u64,
    revision: u32,
    header_size: u32,
    crc32: u32,
    reserved: u32,
}

#[repr(C)]
struct Guid {
    a: u32,
    b: u16,
    c: u16,
    d: [u8; 8],
}

/// `EFI_GRAPHICS_OUTPUT_PROTOCOL` GUID.
const GOP_GUID: Guid = Guid {
    a: 0x9042_a9de,
    b: 0x23dc,
    c: 0x4a38,
    d: [0x96, 0xfb, 0x7a, 0xde, 0xd0, 0x80, 0x51, 0x6a],
};

#[repr(C)]
pub struct SystemTable {
    header: TableHeader,
    firmware_vendor: *const u16,
    firmware_revision: u32,
    console_in_handle: Handle,
    con_in: *mut c_void,
    console_out_handle: Handle,
    con_out: *mut SimpleTextOutputProtocol,
    standard_error_handle: Handle,
    std_err: *mut c_void,
    runtime_services: *mut c_void,
    boot_services: *mut BootServices,
    number_of_table_entries: usize,
    configuration_table: *mut c_void,
}

type OutputStringFn =
    unsafe extern "efiapi" fn(*mut SimpleTextOutputProtocol, *const u16) -> Status;

#[repr(C)]
struct SimpleTextOutputProtocol {
    reset: usize,
    output_string: OutputStringFn,
    test_string: usize,
    query_mode: usize,
    set_mode: usize,
    set_attribute: usize,
    clear_screen: usize,
    set_cursor_position: usize,
    enable_cursor: usize,
    mode: *mut c_void,
}

type GetMemoryMapFn =
    unsafe extern "efiapi" fn(*mut usize, *mut u8, *mut usize, *mut usize, *mut u32) -> Status;
type ExitBootServicesFn = unsafe extern "efiapi" fn(Handle, usize) -> Status;
type LocateProtocolFn =
    unsafe extern "efiapi" fn(*const Guid, *const c_void, *mut *mut c_void) -> Status;

#[repr(C)]
struct BootServices {
    header: TableHeader,
    raise_tpl: usize,
    restore_tpl: usize,
    allocate_pages: usize,
    free_pages: usize,
    get_memory_map: GetMemoryMapFn,
    allocate_pool: usize,
    free_pool: usize,
    create_event: usize,
    set_timer: usize,
    wait_for_event: usize,
    signal_event: usize,
    close_event: usize,
    check_event: usize,
    install_protocol_interface: usize,
    reinstall_protocol_interface: usize,
    uninstall_protocol_interface: usize,
    handle_protocol: usize,
    reserved: usize,
    register_protocol_notify: usize,
    locate_handle: usize,
    locate_device_path: usize,
    install_configuration_table: usize,
    load_image: usize,
    start_image: usize,
    exit: usize,
    unload_image: usize,
    exit_boot_services: ExitBootServicesFn,
    get_next_monotonic_count: usize,
    stall: usize,
    set_watchdog_timer: usize,
    connect_controller: usize,
    disconnect_controller: usize,
    open_protocol: usize,
    close_protocol: usize,
    open_protocol_information: usize,
    protocols_per_handle: usize,
    locate_handle_buffer: usize,
    locate_protocol: LocateProtocolFn,
    install_multiple_protocol_interfaces: usize,
    uninstall_multiple_protocol_interfaces: usize,
    calculate_crc32: usize,
    copy_mem: usize,
    set_mem: usize,
    create_event_ex: usize,
}

#[repr(C)]
struct GraphicsOutput {
    query_mode: usize,
    set_mode: usize,
    blt: usize,
    mode: *mut GopMode,
}

#[repr(C)]
struct GopMode {
    max_mode: u32,
    mode: u32,
    info: *const GopModeInfo,
    size_of_info: usize,
    frame_buffer_base: u64,
    frame_buffer_size: usize,
}

#[repr(C)]
struct GopModeInfo {
    version: u32,
    horizontal_resolution: u32,
    vertical_resolution: u32,
    pixel_format: u32,
    pixel_information: [u32; 4],
    pixels_per_scan_line: u32,
}

// ABI layout checks: if any of these fail, the struct definitions above
// no longer match the UEFI specification and the build must stop.
const _: () = {
    assert!(core::mem::offset_of!(SystemTable, con_out) == 64);
    assert!(core::mem::offset_of!(SystemTable, boot_services) == 96);
    assert!(core::mem::offset_of!(SimpleTextOutputProtocol, output_string) == 8);
    assert!(core::mem::offset_of!(BootServices, get_memory_map) == 56);
    assert!(core::mem::offset_of!(BootServices, exit_boot_services) == 232);
    assert!(core::mem::offset_of!(BootServices, locate_protocol) == 320);
    assert!(core::mem::offset_of!(GopMode, frame_buffer_base) == 24);
    assert!(core::mem::offset_of!(GopMode, frame_buffer_size) == 32);
    assert!(core::mem::offset_of!(GopModeInfo, pixels_per_scan_line) == 32);
};

// ---------------------------------------------------------------------
// Firmware helpers
// ---------------------------------------------------------------------

/// Call `GetMemoryMap` into `buf`. Returns `(map_size, map_key, desc_size)`.
unsafe fn fetch_memory_map(
    bs: &BootServices,
    buf: *mut u8,
    capacity: usize,
) -> Option<(usize, usize, usize)> {
    let mut size = capacity;
    let mut key = 0usize;
    let mut desc_size = 0usize;
    let mut version = 0u32;
    let status =
        unsafe { (bs.get_memory_map)(&mut size, buf, &mut key, &mut desc_size, &mut version) };
    if status == EFI_SUCCESS {
        Some((size, key, desc_size))
    } else {
        None
    }
}

fn con_print(sop: *mut SimpleTextOutputProtocol, text: &str) {
    if sop.is_null() {
        return;
    }
    let mut buf = [0u16; 256];
    let mut i = 0usize;
    for unit in text.encode_utf16() {
        if i < buf.len() - 1 {
            buf[i] = unit;
            i += 1;
        }
    }
    let output_string = unsafe { &*sop }.output_string;
    let _ = unsafe { output_string(sop, buf.as_ptr()) };
}

fn lerp_channel(top: u32, bottom: u32, y: u32, height: u32) -> u8 {
    if height <= 1 {
        return top as u8;
    }
    let t = y.min(height - 1);
    ((top * (height - 1 - t) + bottom * t) / (height - 1)) as u8
}

/// Draw the M01 test pattern into the GOP linear framebuffer:
/// vertical sky-to-navy gradient, white border, three brand bars.
fn draw_pattern(serial: &mut SerialPort, bs: &BootServices) -> bool {
    let mut iface: *mut c_void = core::ptr::null_mut();
    let status = unsafe { (bs.locate_protocol)(&GOP_GUID, core::ptr::null(), &mut iface) };
    if status != EFI_SUCCESS || iface.is_null() {
        let _ = writeln!(serial, "gop: not available (status {:#x})", status);
        return false;
    }
    let gop = unsafe { &*(iface as *const GraphicsOutput) };
    if gop.mode.is_null() {
        let _ = writeln!(serial, "gop: null mode pointer");
        return false;
    }
    let mode = unsafe { &*gop.mode };
    if mode.info.is_null() {
        let _ = writeln!(serial, "gop: null mode info pointer");
        return false;
    }
    let info = unsafe { &*mode.info };
    let width = info.horizontal_resolution;
    let height = info.vertical_resolution;
    let stride = info.pixels_per_scan_line;
    let format = info.pixel_format;
    let _ = writeln!(
        serial,
        "gop: mode {} {}x{} format {} fb {:#x} size {} bytes",
        mode.mode, width, height, format, mode.frame_buffer_base, mode.frame_buffer_size
    );
    if width == 0 || height == 0 || stride == 0 {
        let _ = writeln!(serial, "gop: invalid geometry");
        return false;
    }
    if format != PIXEL_FORMAT_BGR && format != PIXEL_FORMAT_RGB {
        let _ = writeln!(serial, "gop: unsupported pixel format, skipping pattern");
        return false;
    }
    if mode.frame_buffer_base == 0 || mode.frame_buffer_size == 0 {
        let _ = writeln!(serial, "gop: no linear framebuffer (BltOnly mode?)");
        return false;
    }

    let framebuffer = mode.frame_buffer_base as *mut u32;
    let pixel_limit = (mode.frame_buffer_size / 4).min((stride * height) as usize);
    let border: u32 = 8;
    let bar_top = height * 3 / 5;
    let bar_height: u32 = 18;
    let bar_left = width / 4;
    let bar_right = width * 3 / 4;

    for y in 0..height {
        let r = lerp_channel(56, 11, y, height);
        let g = lerp_channel(189, 27, y, height);
        let b = lerp_channel(248, 58, y, height);
        for x in 0..width {
            let index = (y * stride + x) as usize;
            if index >= pixel_limit {
                break;
            }
            let (pr, pg, pb) =
                if x < border || y < border || x + border >= width || y + border >= height {
                    (226, 232, 240)
                } else if y >= bar_top && y < bar_top + bar_height && x >= bar_left && x < bar_right
                {
                    let segment = ((x - bar_left) * 3 / (bar_right - bar_left).max(1)).min(2);
                    match segment {
                        0 => (34, 211, 238),
                        1 => (59, 130, 246),
                        _ => (248, 250, 252),
                    }
                } else {
                    (r, g, b)
                };
            let pixel = pack_pixel(format, pr, pg, pb);
            unsafe {
                framebuffer.add(index).write_volatile(pixel);
            }
        }
    }
    let _ = writeln!(serial, "gop: framebuffer pattern drawn");
    true
}

// ---------------------------------------------------------------------
// CPU foundations (M02): GDT, IDT, PIC/PIT, paging
// ---------------------------------------------------------------------

static mut KERNEL_GDT_TABLE: [u64; 7] = KERNEL_GDT;
static mut IDT_ENTRIES: [[u8; 16]; 256] = [[0; 16]; 256];

#[repr(C, align(4096))]
struct PageTables {
    pml4: [u64; 512],
    pdpt: [u64; 512],
}

static mut PAGE_TABLES: PageTables = PageTables {
    pml4: [0; 512],
    pdpt: [0; 512],
};

/// 64-bit TSS (104 bytes). Only `rsp0` is used in M05: the kernel
/// stack for ring-3 -> ring-0 exception/interrupt delivery.
// Intel lays the TSS out packed: rsp0 sits at byte offset 4
// (unaligned), so the struct must be packed to land the fields
// on the offsets the CPU reads and to total exactly 104 bytes.
#[repr(C, packed)]
struct Tss {
    reserved0: u32,
    rsp0: u64,
    rsp1: u64,
    rsp2: u64,
    reserved1: u64,
    ist: [u64; 7],
    reserved2: u64,
    reserved3: u16,
    iomap_base: u16,
}

impl Tss {
    const EMPTY: Self = Self {
        reserved0: 0,
        rsp0: 0,
        rsp1: 0,
        rsp2: 0,
        reserved1: 0,
        ist: [0; 7],
        reserved2: 0,
        reserved3: 0,
        iomap_base: 104, // no I/O bitmap follows the TSS
    };
}

const _: () = assert!(core::mem::size_of::<Tss>() == 104);

/// Per-CPU TSS copies; only slot 0 (the BSP) is loaded in M05.
static mut PERCPU_TSS: [Tss; MAX_CPUS] = [const { Tss::EMPTY }; MAX_CPUS];

unsafe fn lgdt(pointer: *const TablePointer) {
    asm!("lgdt [{ptr}]", ptr = in(reg) pointer, options(nostack, preserves_flags));
}

unsafe fn lidt(pointer: *const TablePointer) {
    asm!("lidt [{ptr}]", ptr = in(reg) pointer, options(nostack, preserves_flags));
}

unsafe fn sgdt(pointer: *mut TablePointer) {
    asm!("sgdt [{ptr}]", ptr = in(reg) pointer, options(nostack, preserves_flags));
}

unsafe fn sidt(pointer: *mut TablePointer) {
    asm!("sidt [{ptr}]", ptr = in(reg) pointer, options(nostack, preserves_flags));
}

/// Reload DS/ES/SS/FS/GS with the kernel data selector.
///
/// # Safety
/// The caller must have already loaded a GDT containing
/// `KERNEL_DATA_SELECTOR`. Interrupts should be disabled: loading SS
/// inhibits interrupts until the next instruction by design.
unsafe fn reload_data_segments() {
    asm!(
        "mov ds, ax",
        "mov es, ax",
        "mov ss, ax",
        "mov fs, ax",
        "mov gs, ax",
        in("ax") KERNEL_DATA_SELECTOR,
        options(nomem, nostack, preserves_flags)
    );
}

/// Reload CS by far-returning to the local label right after `retf`.
/// A numeric label is used instead of `[rip + 2]` arithmetic: the
/// LLVM assembler may relax a RIP-relative lea from disp32 to disp8,
/// which would silently shift the return address by a few bytes.
///
/// # Safety
/// The caller must have already loaded a GDT containing `selector`.
#[inline(never)] // single emission for the numeric label below
unsafe fn reload_code_segment(selector: u16) {
    // REX.W far return (retfq): pops a 64-bit RIP and a 64-bit CS, so
    // both pushed values are full registers. (Plain retf #GPs in QEMU;
    // see M02 CI runs 52698685574 / 52698881004.)
    asm!(
        "push {sel}",
        "lea rax, [rip + 2f]",
        "push rax",
        "retfq",
        "2:",
        sel = in(reg) selector as u64,
        lateout("rax") _,
    );
    let mut serial = SerialPort;
    let _ = writeln!(serial, "M02: retf survived (cs {:#x} loaded)", selector);
}

fn load_gdt(serial: &mut SerialPort) {
    let _ = writeln!(serial, "M02: loading GDT (lgdt)...");
    // Fill the TSS descriptor pair (entries 5-6) for the BSP TSS.
    let tss_base = (unsafe { core::ptr::addr_of!(PERCPU_TSS[0]) }) as u64;
    let (tss_lo, tss_hi) = tss_descriptor_pair(tss_base, 103);
    unsafe {
        let table = core::ptr::addr_of_mut!(KERNEL_GDT_TABLE);
        (*table)[5] = tss_lo;
        (*table)[6] = tss_hi;
    }
    let base = core::ptr::addr_of!(KERNEL_GDT_TABLE).addr() as u64;
    let pointer = TablePointer::gdt(base, KERNEL_GDT.len());
    // SAFETY: `pointer` refers to a live stack TablePointer describing
    // the static KERNEL_GDT_TABLE, which outlives the call.
    unsafe { lgdt(&pointer) };
    let _ = writeln!(serial, "M02: lgdt done, reloading data segments");
    // SAFETY: the needed selector was just installed by lgdt above.
    unsafe { reload_data_segments() };
    let current_cs: u16;
    unsafe {
        asm!("mov ax, cs", out("ax") current_cs, options(nomem, nostack, preserves_flags));
    }
    let _ = writeln!(
        serial,
        "M02: reloading code segment (retfq): current cs {:#x} -> {:#x}",
        current_cs, KERNEL_CODE_SELECTOR
    );
    // SAFETY: same as above, for the kernel code selector.
    unsafe { reload_code_segment(KERNEL_CODE_SELECTOR) };
    let _ = writeln!(serial, "M02: GDT active");
    // Load the task register (BSP only; APs never enter ring 3 in
    // M05, and ring-0 delivery does not consult the TSS).
    unsafe {
        asm!(
            "ltr ax",
            in("ax") KERNEL_TSS_SELECTOR,
            options(nomem, nostack, preserves_flags)
        );
    }
}

fn build_and_load_idt(serial: &mut SerialPort) {
    let idt = core::ptr::addr_of_mut!(IDT_ENTRIES);
    for vector in 0..48u8 {
        let entry = make_idt_entry(
            superos_stub_address(vector),
            KERNEL_CODE_SELECTOR,
            IDT_GATE_INTERRUPT,
        );
        // SAFETY: `vector` < 48, in bounds for the 256-entry table.
        unsafe {
            (*idt)[vector as usize] = entry;
        }
    }
    // M03: LAPIC timer (64), IPI (65) and spurious (255) gates.
    for vector in [64u8, 65, 255] {
        let entry = make_idt_entry(
            superos_stub_address(vector),
            KERNEL_CODE_SELECTOR,
            IDT_GATE_INTERRUPT,
        );
        // SAFETY: every listed vector is < 256, in bounds for the table.
        unsafe {
            (*idt)[vector as usize] = entry;
        }
    }
    // Published so APs can lidt the same table (see ap_entry_inner).
    IDT_BASE_ADDR.store(idt.addr() as u64, Ordering::Relaxed);
    let pointer = TablePointer::idt(idt.addr() as u64);
    // SAFETY: `pointer` describes the static IDT_ENTRIES table, which
    // outlives the call and is never moved afterwards.
    unsafe { lidt(&pointer) };
    let _ = writeln!(
        serial,
        "M02: IDT loaded (vectors 0-47, 64, 65, 255 installed)"
    );
}

/// Remap both 8259 PICs to vectors 32-47 and mask every IRQ line.
/// The timer is unmasked later, after boot services are exited.
fn pic_remap_and_mask_all() {
    unsafe {
        outb(0x20, 0x11); // master ICW1: init + ICW4 follows
        io_wait();
        outb(0xA0, 0x11); // slave ICW1
        io_wait();
        outb(0x21, 0x20); // master ICW2: IRQ0-7 -> vectors 32-39
        outb(0xA1, 0x28); // slave ICW2:  IRQ8-15 -> vectors 40-47
        io_wait();
        outb(0x21, 0x04); // master ICW3: slave on IRQ2
        outb(0xA1, 0x02); // slave ICW3: cascade identity
        io_wait();
        outb(0x21, 0x01); // ICW4: 8086 mode
        outb(0xA1, 0x01);
        io_wait();
        outb(0x21, 0xFF); // mask all master lines
        outb(0xA1, 0xFF); // mask all slave lines
    }
}

/// Program PIT channel 0 to ~100 Hz (square-wave mode 3).
fn pit_program_100hz() {
    const DIVISOR: u16 = 11_932; // 1_193_182 Hz timer input / 100 Hz
    unsafe {
        outb(0x43, 0x36); // channel 0, lobyte+hibyte, mode 3, binary
        outb(0x40, (DIVISOR & 0xFF) as u8);
        outb(0x40, (DIVISOR >> 8) as u8);
    }
}

/// Build page tables that identity-map 0..4 GiB with 1 GiB pages and
/// switch paging on (CR3 -> CR4.PAE -> CR0.PG|WP).
///
/// # Safety
/// Must be called with interrupts disabled. All currently executing
/// code/stack/framebuffer addresses stay identical under the new
/// tables, so the firmware can keep running until ExitBootServices.
unsafe fn enable_identity_paging() {
    let tables = core::ptr::addr_of_mut!(PAGE_TABLES);
    unsafe {
        // Zero explicitly instead of trusting BSS zero-initialisation.
        core::ptr::write_bytes(tables, 0, 1);
        let base = tables.addr() as u64;
        let pdpt_base = base + 4096;
        // M09: the shared kernel identity map is supervisor-only
        // at every level. Ring-3 processes get private page
        // tables (per-task CR3, built in create_user_task) whose
        // user leaves are the only user pages in the system;
        // everything else — kernel code/stack/heap/MMIO — stays
        // supervisor under every CR3.
        for i in 0..4u64 {
            (*tables).pdpt[i as usize] = huge_1gib_entry(i << 30);
        }
        (*tables).pml4[0] = pdpt_base | PAGE_PRESENT | PAGE_WRITABLE;

        asm!("mov cr3, {addr}", addr = in(reg) base, options(nomem, nostack, preserves_flags));

        let mut cr4: u64;
        asm!("mov {dst}, cr4", dst = out(reg) cr4, options(nomem, nostack, preserves_flags));
        cr4 |= 1 << 5; // PAE (must be set while paging is still off)
        asm!("mov cr4, {src}", src = in(reg) cr4, options(nomem, nostack, preserves_flags));

        let mut cr0: u64;
        asm!("mov {dst}, cr0", dst = out(reg) cr0, options(nomem, nostack, preserves_flags));
        cr0 |= (1 << 31) | (1 << 16); // PG | WP (PE stays set)
        asm!("mov cr0, {src}", src = in(reg) cr0, options(nomem, nostack, preserves_flags));
    }
    // Paging is live. SMEP goes on only now, and only when
    // CPUID reports it: setting CR4.SMEP with CR0.PG clear
    // raises #GP (CI run 52712831231), and setting an
    // unsupported feature bit raises #GP even with paging on
    // (CI run 52713174772 died at exactly this write on the
    // QEMU 2.5 CPU model). SMAP stays off for now: syscall
    // user buffers are range-validated instead; stac/clac
    // wrappers arrive with the syscall surface.
    let mut serial = SerialPort;
    let _ = writeln!(serial, "M02: paging on (supervisor identity active)");
    if parse_leaf7_ebx(cpuid_count(7, 0).ebx).smep {
        unsafe {
            let mut cr4: u64;
            asm!("mov {dst}, cr4", dst = out(reg) cr4, options(nomem, nostack, preserves_flags));
            cr4 |= 1 << 20; // SMEP: ring 0 must never execute user pages
            asm!("mov cr4, {src}", src = in(reg) cr4, options(nomem, nostack, preserves_flags));
        }
        let _ = writeln!(serial, "M02: SMEP enabled (CPUID leaf 7)");
    } else {
        let _ = writeln!(serial, "M02: SMEP not reported by CPUID - skipped");
    }
}

// ---------------------------------------------------------------------
// Kernel heap (M06) — global allocator over a UEFI-memory arena
// ---------------------------------------------------------------------

/// Heap arena size carved from conventional memory at boot.
const HEAP_SIZE: u64 = 1024 * 1024;
/// The arena must sit at or above 16 MiB: clear of the AP
/// trampoline (0x8000), low firmware structures, and the M05
/// user-program page (0x400000).
const HEAP_MIN_BASE: u64 = 0x100_0000;
/// The arena must end inside the identity-mapped 0..4 GiB window.
const HEAP_MAX_END: u64 = 0x1_0000_0000;

/// `#[global_allocator]` for the kernel: a spin-locked wrapper
/// around the pure `HeapArena` metadata allocator (see lib.rs).
/// Lock contention between tasks resolves by timer preemption
/// (allocations never spin with interrupts off in task context);
/// nothing allocates from interrupt handlers.
struct KernelAllocator {
    arena: UnsafeCell<HeapArena>,
    lock: AtomicBool,
    ready: AtomicBool,
}

// SAFETY: the UnsafeCell is only accessed under `lock`, and the
// lock/ready flags are atomic.
unsafe impl Sync for KernelAllocator {}

impl KernelAllocator {
    const fn new() -> Self {
        Self {
            arena: UnsafeCell::new(HeapArena::new()),
            lock: AtomicBool::new(false),
            ready: AtomicBool::new(false),
        }
    }

    fn acquire(&self) {
        while self
            .lock
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
    }

    fn release(&self) {
        self.lock.store(false, Ordering::Release);
    }

    /// Claim `[base, base + size)` as the arena and zero it, so
    /// firmware leftovers from previous use never leak into
    /// kernel allocations.
    ///
    /// # Safety
    /// `base..base+size` must be exclusively kernel-owned RAM
    /// (from an `EFIConventionalMemory` descriptor, post
    /// `ExitBootServices`), identity-mapped and writable, and
    /// must not overlap any live kernel/firmware structure.
    /// Called once, single-threaded, at boot.
    unsafe fn init(&self, base: u64, size: u64) -> bool {
        self.acquire();
        // SAFETY: `lock` is held; init only writes metadata.
        let ok = unsafe { &mut *self.arena.get() }.init(base, size);
        if ok {
            // SAFETY: per the caller contract above.
            unsafe { core::ptr::write_bytes(base as *mut u8, 0, size as usize) };
            self.ready.store(true, Ordering::Release);
        }
        self.release();
        ok
    }

    fn alloc_addr(&self, size: u64, align: u64) -> Option<u64> {
        if !self.ready.load(Ordering::Acquire) {
            return None;
        }
        self.acquire();
        // SAFETY: `lock` is held, so this is the only accessor.
        let result = unsafe { &mut *self.arena.get() }.alloc(size, align);
        self.release();
        result
    }

    fn free_addr(&self, addr: u64) -> bool {
        if !self.ready.load(Ordering::Acquire) {
            return false;
        }
        self.acquire();
        // SAFETY: `lock` is held, so this is the only accessor.
        let freed = unsafe { &mut *self.arena.get() }.free(addr);
        self.release();
        freed
    }

    fn stats(&self) -> HeapStats {
        self.acquire();
        // SAFETY: `lock` is held, so this is the only accessor.
        let stats = unsafe { &*self.arena.get() }.stats();
        self.release();
        stats
    }
}

#[global_allocator]
static KERNEL_ALLOCATOR: KernelAllocator = KernelAllocator::new();

// SAFETY: `alloc` returns the arena payload for `layout`
// (zeroed, or null on failure) and `dealloc` only releases
// pointers `alloc` produced, per the GlobalAlloc contract.
// Zeroing on alloc and on free is deliberate hardening: stale
// heap contents never leak into a new allocation, and freed
// payloads do not retain secrets.
unsafe impl GlobalAlloc for KernelAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.size() == 0 {
            return core::ptr::without_provenance_mut(layout.align());
        }
        let Some(addr) = self.alloc_addr(layout.size() as u64, layout.align() as u64) else {
            return core::ptr::null_mut();
        };
        let ptr = addr as *mut u8;
        // SAFETY: `addr` is a fresh arena payload of layout.size().
        unsafe { core::ptr::write_bytes(ptr, 0, layout.size()) };
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ptr.is_null() || layout.size() == 0 {
            return;
        }
        // SAFETY: `ptr` came from `alloc` with this layout.
        unsafe { core::ptr::write_bytes(ptr, 0, layout.size()) };
        let _ = self.free_addr(ptr as u64);
    }
}

/// Carve the heap arena out of the firmware memory-map snapshot
/// and install it as the global allocator. The snapshot was
/// taken before `ExitBootServices`; `EFIConventionalMemory` in
/// it stays free afterwards, which makes the choice
/// conservative (post-EBS `BootServices*` memory could be
/// reclaimed later by a physical frame allocator).
fn init_kernel_heap(
    serial: &mut SerialPort,
    map_ptr: *const u8,
    map_len: usize,
    map_desc_size: usize,
) -> bool {
    if map_ptr.is_null() || map_len == 0 {
        let _ = writeln!(serial, "M06: heap unavailable (no firmware memory map)");
        return false;
    }
    // SAFETY: `map_ptr`/`map_len` describe the live MEM_MAP static
    // buffer filled by fetch_memory_map earlier in boot.
    let map = unsafe { core::slice::from_raw_parts(map_ptr, map_len) };
    let Some((base, size)) =
        find_usable_region(map, map_desc_size, HEAP_MIN_BASE, HEAP_SIZE, HEAP_MAX_END)
    else {
        let _ = writeln!(
            serial,
            "M06: heap unavailable (no suitable conventional region)"
        );
        return false;
    };
    // SAFETY: the region is conventional (free) RAM from the
    // firmware map, at/above 16 MiB and below 4 GiB, inside one
    // descriptor — it cannot overlap the kernel image, page
    // tables, GOP framebuffer, trampoline (0x8000) or the user
    // program page (0x400000), none of which are conventional.
    let ok = unsafe { KERNEL_ALLOCATOR.init(base, size) };
    if ok {
        let _ = writeln!(
            serial,
            "M06: heap arena at {:#x} ({} KiB) carved from UEFI conventional memory",
            base,
            size / 1024
        );
    } else {
        let _ = writeln!(serial, "M06: heap unavailable (arena init failed)");
    }
    ok
}

/// Boot-time allocator exercise: aligned raw allocations, the
/// `alloc` crate containers (Box/Vec/String through the global
/// allocator), the double-free guard, slot reuse, and stats.
/// Returns a heap-allocated string kept alive by the caller for
/// the rest of boot, so later evidence can prove the allocator
/// survived scheduler and syscall activity.
fn heap_self_test(serial: &mut SerialPort) -> String {
    let mut ok = true;
    let mut retained = String::new();

    let raw1 = KERNEL_ALLOCATOR.alloc_addr(128, 64);
    match raw1 {
        Some(addr) if addr % 64 == 0 => {
            // SAFETY: fresh 128-byte arena payload.
            unsafe { core::ptr::write_bytes(addr as *mut u8, 0xC3, 128) };
            // SAFETY: same payload, first/last byte just written.
            let first = unsafe { core::ptr::read(addr as *const u8) };
            let last = unsafe { core::ptr::read((addr as *const u8).add(127)) };
            ok &= first == 0xC3 && last == 0xC3;
        }
        _ => ok = false,
    }

    let raw2 = KERNEL_ALLOCATOR.alloc_addr(4096, 4096);
    match raw2 {
        Some(addr) if addr % 4096 == 0 => {
            // SAFETY: fresh 4096-byte arena payload.
            unsafe { core::ptr::write_bytes(addr as *mut u8, 0x5A, 4096) };
        }
        _ => ok = false,
    }

    {
        let boxed = Box::new([0xA5u8; 64]);
        ok &= boxed[0] == 0xA5 && boxed[63] == 0xA5;
        let mut numbers: Vec<u32> = Vec::new();
        for i in 0..100 {
            numbers.push(i);
        }
        ok &= numbers.iter().sum::<u32>() == 4950;
        let mut text = String::with_capacity(32);
        text.push_str("SuperOS");
        ok &= text.as_str() == "SuperOS";
    } // Box/Vec/String all freed here through the global allocator.

    retained.push_str("SuperOS heap retained");
    ok &= retained.as_str() == "SuperOS heap retained";

    // Double-free guard: first free succeeds, second is a counted
    // no-op (exercised on the metadata allocator directly).
    if let Some(addr) = raw1 {
        ok &= KERNEL_ALLOCATOR.free_addr(addr);
        ok &= !KERNEL_ALLOCATOR.free_addr(addr);
    } else {
        ok = false;
    }

    // Freed slots are reusable.
    let reuse = KERNEL_ALLOCATOR.alloc_addr(128, 64);
    ok &= reuse.is_some_and(|addr| addr % 64 == 0);
    if let Some(addr) = raw2 {
        ok &= KERNEL_ALLOCATOR.free_addr(addr);
    }
    if let Some(addr) = reuse {
        ok &= KERNEL_ALLOCATOR.free_addr(addr);
    }

    let st = KERNEL_ALLOCATOR.stats();
    ok &= st.live_allocations == 1; // only `retained` remains
    ok &= st.invalid_frees >= 1;
    ok &= st.capacity == HEAP_SIZE;
    let _ = writeln!(
        serial,
        "M06: heap self-test ok={} (raw aligned allocs, Box/Vec/String, double-free guard, reuse)",
        ok
    );
    let _ = writeln!(
        serial,
        "M06: heap stats capacity={} KiB used={} KiB free={} KiB largest_free={} KiB live={} peak_live={} B blocks={} invalid_frees={}",
        st.capacity / 1024,
        st.used_bytes / 1024,
        st.free_bytes / 1024,
        st.largest_free_block / 1024,
        st.live_allocations,
        st.peak_live_bytes,
        st.blocks,
        st.invalid_frees
    );
    retained
}

// ---------------------------------------------------------------------
// Driver framework (M07) — IOAPIC routing, PS/2 keyboard, registry
// ---------------------------------------------------------------------

/// IOAPIC register-window base (legacy PC architecture).
const IOAPIC_BASE_ADDR: u64 = 0xFEC0_0000;
/// ISA IRQ lines routed by this milestone.
const IRQ_PIT: u32 = 0;
const IRQ_PS2_KEYBOARD: u32 = 1;
/// IDT vectors the routed IRQs land on (same numbers the legacy
/// PIC used, so handler bookkeeping stays uniform).
const VECTOR_IRQ0: u8 = 32;
const VECTOR_IRQ1: u8 = 33;

/// True once IRQ0/IRQ1 redirection entries have been programmed
/// and read back successfully. The interrupt handler uses this
/// to pick the EOI path: LAPIC EOI for IOAPIC deliveries, PIC
/// EOI for legacy ExtINT deliveries (the fallback if routing
/// ever fails verification at boot).
static IOAPIC_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Send EOI to the BSP local APIC (IOAPIC-delivered interrupts).
fn lapic_eoi() {
    let base = LAPIC_BASE_ADDR.load(Ordering::Relaxed);
    if base != 0 {
        Apic::new(base).write(LAPIC_EOI, 0);
    }
}

/// IOAPIC register-window driver: select-then-access via
/// `IOAPICSEL` (base+0x00) and `IOWIN` (base+0x10) per the spec.
struct Ioapic {
    base: u64,
}

impl Ioapic {
    fn new(base: u64) -> Self {
        Self { base }
    }

    fn read_reg(&self, index: u32) -> u32 {
        unsafe {
            core::ptr::write_volatile(self.base as *mut u32, index);
            core::ptr::read_volatile((self.base + 0x10) as *const u32)
        }
    }

    fn write_reg(&self, index: u32, value: u32) {
        unsafe {
            core::ptr::write_volatile(self.base as *mut u32, index);
            core::ptr::write_volatile((self.base + 0x10) as *mut u32, value);
        }
    }

    fn id(&self) -> u32 {
        (self.read_reg(0) >> 24) & 0xF
    }

    fn version(&self) -> u32 {
        self.read_reg(1)
    }

    fn redirection_entries(&self) -> u32 {
        ((self.version() >> 16) & 0xFF) + 1
    }

    fn write_entry(&self, pin: u32, lo: u32, hi: u32) {
        self.write_reg(0x10 + 2 * pin, lo);
        self.write_reg(0x11 + 2 * pin, hi);
    }

    fn read_entry(&self, pin: u32) -> (u32, u32) {
        (self.read_reg(0x10 + 2 * pin), self.read_reg(0x11 + 2 * pin))
    }

    /// Compare a read-back entry with the expected one, ignoring
    /// the read-only delivery-status (bit 12) and remote-IRR
    /// (bit 14) bits, whose values hardware owns.
    fn entry_matches(&self, pin: u32, expected_lo: u32, expected_hi: u32) -> bool {
        let (lo, hi) = self.read_entry(pin);
        let hw_owned = (1 << 12) | (1 << 14);
        lo & !hw_owned == expected_lo & !hw_owned && hi == expected_hi
    }

    /// Program `pin` -> `vector` (fixed delivery, active-high,
    /// edge-triggered, physical destination) and verify by
    /// read-back. The entry is first written masked and checked,
    /// then written in its final mask state and checked again;
    /// on any mismatch it is left masked and false is returned.
    fn route(&self, pin: u32, vector: u8, dest_apic: u8, initially_masked: bool) -> bool {
        let (masked_lo, hi) = ioapic_entry(
            vector,
            dest_apic,
            IOAPIC_DELIVERY_FIXED,
            IOAPIC_POLARITY_ACTIVE_HIGH,
            IOAPIC_TRIGGER_EDGE,
            true,
        );
        self.write_entry(pin, masked_lo, hi);
        if !self.entry_matches(pin, masked_lo, hi) {
            return false;
        }
        let (final_lo, _) = ioapic_entry(
            vector,
            dest_apic,
            IOAPIC_DELIVERY_FIXED,
            IOAPIC_POLARITY_ACTIVE_HIGH,
            IOAPIC_TRIGGER_EDGE,
            initially_masked,
        );
        self.write_entry(pin, final_lo, hi);
        if self.entry_matches(pin, final_lo, hi) {
            true
        } else {
            self.write_entry(pin, masked_lo, hi);
            false
        }
    }

    fn set_masked(&self, pin: u32, masked: bool) {
        let (lo, hi) = self.read_entry(pin);
        let lo = if masked {
            lo | (1 << 16)
        } else {
            lo & !(1 << 16)
        };
        self.write_entry(pin, lo, hi);
    }
}

// ----- PS/2 keyboard (ISA IRQ1) -----

const PS2_DATA_PORT: u16 = 0x60;
const PS2_STATUS_PORT: u16 = 0x64;

/// The decoder is touched only by the IRQ1 handler and by the
/// boot decoder self-test, which runs with interrupts disabled
/// before the first `sti` — so no locking is needed.
static mut PS2_DECODER: Ps2Decoder = Ps2Decoder::new();

const KEY_RING_CAPACITY: usize = 64;
static KEY_RING_ASCII: [AtomicU8; KEY_RING_CAPACITY] =
    [const { AtomicU8::new(0) }; KEY_RING_CAPACITY];
static KEY_RING_PRESSED: [AtomicBool; KEY_RING_CAPACITY] =
    [const { AtomicBool::new(false) }; KEY_RING_CAPACITY];
/// Monotonic producer (handler) index.
static KEY_HEAD: AtomicU64 = AtomicU64::new(0);
/// Monotonic consumer (task) index.
static KEY_TAIL: AtomicU64 = AtomicU64::new(0);
/// Events dropped because the ring was full.
static KEY_DROPPED: AtomicU64 = AtomicU64::new(0);

fn key_ring_push(event: KeyEvent) {
    let head = KEY_HEAD.load(Ordering::Relaxed);
    let tail = KEY_TAIL.load(Ordering::Acquire);
    if head.wrapping_sub(tail) >= KEY_RING_CAPACITY as u64 {
        KEY_DROPPED.fetch_add(1, Ordering::Relaxed);
        return;
    }
    let slot = (head % KEY_RING_CAPACITY as u64) as usize;
    KEY_RING_ASCII[slot].store(event.ascii, Ordering::Relaxed);
    KEY_RING_PRESSED[slot].store(event.pressed, Ordering::Relaxed);
    KEY_HEAD.store(head + 1, Ordering::Release);
}

fn key_ring_pop() -> Option<KeyEvent> {
    let tail = KEY_TAIL.load(Ordering::Relaxed);
    let head = KEY_HEAD.load(Ordering::Acquire);
    if tail == head {
        return None;
    }
    let slot = (tail % KEY_RING_CAPACITY as u64) as usize;
    let event = KeyEvent {
        ascii: KEY_RING_ASCII[slot].load(Ordering::Relaxed),
        pressed: KEY_RING_PRESSED[slot].load(Ordering::Relaxed),
    };
    KEY_TAIL.store(tail + 1, Ordering::Release);
    Some(event)
}

/// Shared byte path for the IRQ handler and the self-test.
fn ps2_feed_byte(byte: u8) {
    // SAFETY: see the PS2_DECODER note above (handler-only, or
    // boot self-test with interrupts off).
    let decoder = unsafe { &mut *core::ptr::addr_of_mut!(PS2_DECODER) };
    if let Some(event) = decoder.feed(byte) {
        key_ring_push(event);
    }
}

/// IRQ1 handler body: drain one byte if the controller has one.
fn ps2_irq_handler() {
    // SAFETY: port I/O to the i8042 registers.
    if unsafe { inb(PS2_STATUS_PORT) } & 1 != 0 {
        let byte = unsafe { inb(PS2_DATA_PORT) };
        ps2_feed_byte(byte);
    }
}

fn ps2_wait_input_empty() -> bool {
    for _ in 0..10_000 {
        // SAFETY: port I/O to the i8042 registers.
        if unsafe { inb(PS2_STATUS_PORT) } & 2 == 0 {
            return true;
        }
    }
    false
}

fn ps2_read_byte_bounded() -> Option<u8> {
    for _ in 0..10_000 {
        // SAFETY: port I/O to the i8042 registers.
        if unsafe { inb(PS2_STATUS_PORT) } & 1 != 0 {
            return Some(unsafe { inb(PS2_DATA_PORT) });
        }
    }
    None
}

fn ps2_write(port: u16, value: u8) -> bool {
    if !ps2_wait_input_empty() {
        return false;
    }
    unsafe { outb(port, value) };
    true
}

fn ps2_flush_output() {
    for _ in 0..256 {
        // SAFETY: port I/O to the i8042 registers.
        if unsafe { inb(PS2_STATUS_PORT) } & 1 == 0 {
            break;
        }
        let _ = unsafe { inb(PS2_DATA_PORT) };
    }
}

/// Initialise the i8042 first port and the keyboard: flush stale
/// output (an absent controller floats the status port at 0xFF,
/// which fails every bounded wait), enable the interface, start
/// scanning (expect ACK 0xFA), and set the config byte's
/// keyboard-IRQ-enable bit. Returns true only on a clean ACK.
fn ps2_init(serial: &mut SerialPort) -> bool {
    ps2_flush_output();
    // 0xAE (enable first port) is a controller command -> 0x64.
    if !ps2_write(PS2_STATUS_PORT, 0xAE) {
        let _ = writeln!(
            serial,
            "M07: ps2 keyboard absent (controller write timed out)"
        );
        return false;
    }
    // 0xF4 (enable scanning) is a *device* command -> data port
    // 0x60. Sending it to 0x64 is an unknown controller command
    // and the keyboard never ACKs (CI run 52709167343 hung here;
    // diagnostic run 52709446108 localized it via stage prints).
    if !ps2_write(PS2_DATA_PORT, 0xF4) {
        let _ = writeln!(
            serial,
            "M07: ps2 keyboard absent (enable-scan write timed out)"
        );
        return false;
    }
    let ack = ps2_read_byte_bounded();
    if !ps2_write(PS2_STATUS_PORT, 0x20) {
        let _ = writeln!(serial, "M07: ps2 keyboard absent (config read timed out)");
        return false;
    }
    let Some(mut config) = ps2_read_byte_bounded() else {
        let _ = writeln!(serial, "M07: ps2 keyboard absent (config byte timed out)");
        return false;
    };
    config |= 0x01; // keyboard IRQ enable
    if !ps2_write(PS2_STATUS_PORT, 0x60) || !ps2_write(PS2_DATA_PORT, config) {
        let _ = writeln!(serial, "M07: ps2 keyboard absent (config write timed out)");
        return false;
    }
    ps2_flush_output();
    let status = unsafe { inb(PS2_STATUS_PORT) };
    let ok = ack == Some(0xFA);
    let _ = writeln!(
        serial,
        "M07: ps2 keyboard {} (ack={:?} config={:#x} status={:#x})",
        if ok { "present" } else { "no ACK" },
        ack,
        config,
        status
    );
    ok
}

/// Exercise decoder + ring with synthetic Set-1 bytes through
/// the exact path the IRQ handler uses. Runs with interrupts
/// disabled (before the first `sti`), so it cannot race the
/// handler; any real keys pending in the ring are flushed first.
fn ps2_decoder_self_test(serial: &mut SerialPort) -> bool {
    while key_ring_pop().is_some() {}
    for byte in [0x2A, 0x1E, 0x9E, 0xAA, 0x30, 0xB0, 0x1C, 0x9C] {
        ps2_feed_byte(byte);
    }
    let expected = [
        KeyEvent {
            ascii: b'A',
            pressed: true,
        },
        KeyEvent {
            ascii: b'A',
            pressed: false,
        },
        KeyEvent {
            ascii: b'b',
            pressed: true,
        },
        KeyEvent {
            ascii: b'b',
            pressed: false,
        },
        KeyEvent {
            ascii: b'\n',
            pressed: true,
        },
        KeyEvent {
            ascii: b'\n',
            pressed: false,
        },
    ];
    let mut ok = true;
    for want in expected {
        ok &= key_ring_pop() == Some(want);
    }
    ok &= key_ring_pop().is_none();
    let _ = writeln!(
        serial,
        "M07: ps2 decoder self-test ok={} (synthetic shift+A, b, enter via IRQ ring)",
        ok
    );
    ok
}

// ----- Device registry (BSP boot-time) -----

/// Boot-time device table. Only the BSP touches it, before the
/// scheduler starts (plus read-only counter queries later), so
/// plain statics suffice in M07.
static mut DEVICE_REGISTRY: DeviceRegistry = DeviceRegistry::new();

fn register_device(info: DeviceInfo) -> bool {
    // SAFETY: BSP boot path, interrupts off, no other accessors.
    unsafe { (*core::ptr::addr_of_mut!(DEVICE_REGISTRY)).register(info) }
}

fn device_registry_get(index: usize) -> Option<DeviceInfo> {
    // SAFETY: BSP boot path; the returned info is copied out.
    unsafe { &*core::ptr::addr_of!(DEVICE_REGISTRY) }.get(index)
}

fn device_registry_count() -> usize {
    // SAFETY: BSP boot path; scalar copied out.
    unsafe { &*core::ptr::addr_of!(DEVICE_REGISTRY) }.count()
}

fn device_registry_initialized_count() -> usize {
    // SAFETY: read-only scalar query from bootstrap task code;
    // no registration happens after boot.
    unsafe { &*core::ptr::addr_of!(DEVICE_REGISTRY) }.initialized_count()
}

fn device_state(ready: bool) -> DeviceState {
    if ready {
        DeviceState::Initialized
    } else {
        DeviceState::Failed
    }
}

/// Register every device this boot brought up (or tried to) and
/// dump the table. The PIT/IRQ0 line is Initialized either way:
/// the timer is programmed unconditionally and delivered via
/// IOAPIC when routing verified, via the legacy PIC otherwise.
fn driver_framework_init(
    serial: &mut SerialPort,
    lapic_ready: bool,
    ioapic_ready: bool,
    gop_ready: bool,
    ps2_ready: bool,
    storage_ready: bool,
) {
    let devices = [
        DeviceInfo {
            name: "ioapic",
            bus: "CPU",
            irq: None,
            vector: None,
            driver: "ioapic",
            state: device_state(ioapic_ready),
        },
        DeviceInfo {
            name: "pit",
            bus: "ISA",
            irq: Some(0),
            vector: Some(VECTOR_IRQ0),
            driver: "i8254",
            state: DeviceState::Initialized,
        },
        DeviceInfo {
            name: "lapic-timer",
            bus: "CPU",
            irq: None,
            vector: Some(64),
            driver: "local-apic",
            state: device_state(lapic_ready),
        },
        DeviceInfo {
            name: "ps2-keyboard",
            bus: "ISA",
            irq: Some(1),
            vector: Some(VECTOR_IRQ1),
            driver: "ps2",
            state: device_state(ps2_ready),
        },
        DeviceInfo {
            name: "uart0",
            bus: "ISA",
            irq: Some(4),
            vector: None,
            driver: "uart16550-poll",
            state: DeviceState::Initialized,
        },
        DeviceInfo {
            name: "gop",
            bus: "UEFI",
            irq: None,
            vector: None,
            driver: "gop",
            state: device_state(gop_ready),
        },
        DeviceInfo {
            name: "ata0",
            bus: "ATA",
            irq: None,
            vector: None,
            driver: "ata-pio",
            state: device_state(storage_ready),
        },
        DeviceInfo {
            name: "esp-fat32",
            bus: "ATA",
            irq: None,
            vector: None,
            driver: "fat32",
            state: device_state(storage_ready),
        },
    ];
    for device in devices {
        let _ = register_device(device);
    }
    let count = device_registry_count();
    let _ = writeln!(serial, "M07: driver framework registered {} devices", count);
    for index in 0..count {
        if let Some(device) = device_registry_get(index) {
            let _ = writeln!(
                serial,
                "M07: device {} bus={} irq={} vector={} driver={} state={}",
                device.name,
                device.bus,
                device.irq.map_or(-1, i16::from),
                device.vector.map_or(-1, i16::from),
                device.driver,
                device.state.as_str()
            );
        }
    }
}

// ---------------------------------------------------------------------
// ATA PIO block driver + storage/VFS boot self-test (M08)
//
// The boot disk is the QEMU/real IDE primary master. After
// ExitBootServices the firmware no longer drives it, so the
// kernel polls it directly over the legacy task-file ports.
// Every wait is bounded (the M07 lesson: an unbounded port
// poll can eat the whole boot window on a missing device),
// and reads are sector-at-a-time LBA28 PIO — slow but ample
// for boot-time filesystem verification, and identical in
// behaviour on QEMU and hardware. The GPT/FAT32/VFS logic
// itself lives in lib.rs and is host-tested; this layer is
// only IDENTIFY, sector transport, and the boot self-test
// that exercises lookup + chain reads against the ESP.
// ---------------------------------------------------------------------

const ATA_BASE_PRIMARY: u16 = 0x1F0;
const ATA_REG_DATA: u16 = 0;
const ATA_REG_FEATURES: u16 = 1;
const ATA_REG_SECTOR_COUNT: u16 = 2;
const ATA_REG_LBA_LO: u16 = 3;
const ATA_REG_LBA_MID: u16 = 4;
const ATA_REG_LBA_HI: u16 = 5;
const ATA_REG_DRIVE_HEAD: u16 = 6;
const ATA_REG_STATUS: u16 = 7;
const ATA_REG_COMMAND: u16 = 7;
const ATA_REG_CONTROL: u16 = 6; // offset from base: alternate status

const ATA_CMD_READ_SECTORS: u8 = 0x20;
const ATA_CMD_IDENTIFY: u8 = 0xEC;

const ATA_SR_BSY: u8 = 0x80;
const ATA_SR_DRDY: u8 = 0x40;
const ATA_SR_DF: u8 = 0x20;
const ATA_SR_DRQ: u8 = 0x08;
const ATA_SR_ERR: u8 = 0x01;

/// Bound for every status poll below. QEMU answers in a
/// handful of polls; a missing device surfaces as a timeout
/// (error return) instead of a hung boot.
const ATA_POLL_LIMIT: u32 = 1_000_000;

unsafe fn inw(port: u16) -> u16 {
    let value: u16;
    asm!("in ax, dx", in("dx") port, out("ax") value, options(nomem, nostack, preserves_flags));
    value
}

/// 400 ns delay after drive select: four reads of the
/// alternate-status register (the canonical no-side-effect
/// delay on the legacy bus).
fn ata_delay_400ns(base: u16) {
    for _ in 0..4 {
        let _ = unsafe { inb(base + ATA_REG_CONTROL) };
    }
}

fn ata_wait_not_busy(base: u16) -> Result<(), StorageError> {
    for _ in 0..ATA_POLL_LIMIT {
        let status = unsafe { inb(base + ATA_REG_STATUS) };
        if status & (ATA_SR_ERR | ATA_SR_DF) != 0 {
            return Err(StorageError::Io);
        }
        if status & ATA_SR_BSY == 0 {
            return Ok(());
        }
    }
    Err(StorageError::Io)
}

fn ata_wait_drq(base: u16) -> Result<(), StorageError> {
    for _ in 0..ATA_POLL_LIMIT {
        let status = unsafe { inb(base + ATA_REG_STATUS) };
        if status & (ATA_SR_ERR | ATA_SR_DF) != 0 {
            return Err(StorageError::Io);
        }
        if status & ATA_SR_BSY == 0 && status & ATA_SR_DRQ != 0 {
            return Ok(());
        }
    }
    Err(StorageError::Io)
}

/// Read one 512-byte sector (256 words) from the data port.
fn ata_read_sector_words(base: u16, dest: &mut [u8]) {
    debug_assert_eq!(dest.len(), SECTOR_SIZE);
    for i in 0..SECTOR_SIZE / 2 {
        let word = unsafe { inw(base + ATA_REG_DATA) };
        dest[2 * i] = word as u8;
        dest[2 * i + 1] = (word >> 8) as u8;
    }
}

/// Sector-at-a-time LBA28 PIO reads of the primary master.
fn ata_read_sectors_pio(base: u16, lba: u64, dest: &mut [u8]) -> Result<(), StorageError> {
    if dest.is_empty() || dest.len() % SECTOR_SIZE != 0 {
        return Err(StorageError::InvalidArgument);
    }
    for (index, chunk) in dest.chunks_mut(SECTOR_SIZE).enumerate() {
        let sector = lba + index as u64;
        ata_wait_not_busy(base)?;
        unsafe {
            // LBA mode (bit 6), master (bit 4 = 0), top LBA bits.
            outb(
                base + ATA_REG_DRIVE_HEAD,
                0xE0 | ((sector >> 24) as u8 & 0x0F),
            );
            ata_delay_400ns(base);
            outb(base + ATA_REG_FEATURES, 0);
            outb(base + ATA_REG_SECTOR_COUNT, 1);
            outb(base + ATA_REG_LBA_LO, sector as u8);
            outb(base + ATA_REG_LBA_MID, (sector >> 8) as u8);
            outb(base + ATA_REG_LBA_HI, (sector >> 16) as u8);
            outb(base + ATA_REG_COMMAND, ATA_CMD_READ_SECTORS);
        }
        ata_wait_drq(base)?;
        ata_read_sector_words(base, chunk);
    }
    Ok(())
}

/// Polled ATA PIO block device for the primary master.
/// `sectors` is the LBA28-addressable capacity.
#[derive(Debug, Clone, Copy)]
struct AtaBlockDevice {
    base: u16,
    sectors: u64,
}

impl BlockDevice for AtaBlockDevice {
    fn sector_count(&self) -> u64 {
        self.sectors
    }

    fn read_sectors(&self, lba: u64, dest: &mut [u8]) -> Result<(), StorageError> {
        if dest.is_empty() || dest.len() % SECTOR_SIZE != 0 {
            return Err(StorageError::InvalidArgument);
        }
        let count = (dest.len() / SECTOR_SIZE) as u64;
        let end = lba
            .checked_add(count)
            .ok_or(StorageError::InvalidArgument)?;
        if end > self.sectors || lba > 0x0FFF_FFFF {
            return Err(StorageError::OutOfRange);
        }
        ata_read_sectors_pio(self.base, lba, dest)
    }
}

/// Probe the primary master with IDENTIFY DRIVE. Returns the
/// device (bounded to its LBA28 capacity) plus the decoded
/// identify block. Every failure path logs and returns None —
/// storage is probed before the scheduler starts, and an
/// absent disk degrades boot instead of hanging it.
fn ata_probe(serial: &mut SerialPort) -> Option<(AtaBlockDevice, AtaIdentify)> {
    let base = ATA_BASE_PRIMARY;
    unsafe { outb(base + ATA_REG_DRIVE_HEAD, 0xA0) }; // master, CHS bits don't care
    ata_delay_400ns(base);
    let status = unsafe { inb(base + ATA_REG_STATUS) };
    if status == 0xFF {
        let _ = writeln!(serial, "M08: ATA primary master absent (floating bus)");
        return None;
    }
    if ata_wait_not_busy(base).is_err() {
        let _ = writeln!(serial, "M08: ATA primary master not ready (busy/error)");
        return None;
    }
    unsafe {
        outb(base + ATA_REG_SECTOR_COUNT, 0);
        outb(base + ATA_REG_LBA_LO, 0);
        outb(base + ATA_REG_LBA_MID, 0);
        outb(base + ATA_REG_LBA_HI, 0);
        outb(base + ATA_REG_COMMAND, ATA_CMD_IDENTIFY);
    }
    if ata_wait_not_busy(base).is_err() || ata_wait_drq(base).is_err() {
        let _ = writeln!(serial, "M08: ATA IDENTIFY failed (not an ATA disk?)");
        return None;
    }
    let mut words = [0u16; 256];
    for slot in words.iter_mut() {
        *slot = unsafe { inw(base + ATA_REG_DATA) };
    }
    let identify = parse_ata_identify(&words);
    let total = identify.total_sectors();
    if total == 0 {
        let _ = writeln!(serial, "M08: ATA IDENTIFY reports zero capacity");
        return None;
    }
    // Transport is LBA28 PIO in M08; clamp the advertised
    // capacity to what that addressing can reach.
    let sectors = if identify.sectors_28 > 0 {
        u64::from(identify.sectors_28)
    } else {
        core::cmp::min(total, 0x1000_0000)
    };
    let _ = writeln!(
        serial,
        "M08: ATA model='{}' sectors28={} sectors48={} lba48={}",
        identify.model_str(),
        identify.sectors_28,
        identify.sectors_48,
        identify.lba48_supported
    );
    Some((AtaBlockDevice { base, sectors }, identify))
}

/// Expected content of the ESP's /SUPEROS.TXT test file. The
/// image builder (tools/build_image.py) writes exactly 32
/// repetitions of this 44-byte phrase (1408 bytes, spanning
/// three 512-byte clusters), so the kernel can verify the
/// bytes it reads back without trusting the writer.
const M08_TXT_PHRASE: &[u8] = b"SuperOS M08 storage and VFS self-test file.\n";
const M08_TXT_REPEATS: u64 = 32;

/// Boot storage bring-up: probe ATA, mount the GPT ESP's
/// FAT32 volume through the VFS, then prove the whole stack
/// by listing the root directory, streaming /SUPEROS.TXT
/// (byte-exact pattern check), and reading
/// /EFI/BOOT/BOOTX64.EFI (MZ + PE/x86-64 header checks and a
/// full-content CRC32 over its FAT chain). Returns the live
/// mount on success so the caller can retain it; `None` on
/// any failure (boot continues degraded, CI gates on the
/// `ok=true` line).
fn storage_init(serial: &mut SerialPort) -> Option<VfsMount<AtaBlockDevice>> {
    let _ = writeln!(serial, "M08: probing ATA primary master (PIO)...");
    let (dev, _identify) = ata_probe(serial)?;
    let mut vfs = match VfsMount::mount(dev) {
        Ok(vfs) => vfs,
        Err(err) => {
            let _ = writeln!(serial, "M08: VFS mount failed error={}", err.as_str());
            return None;
        }
    };
    let part = vfs.partition();
    let _ = writeln!(
        serial,
        "M08: GPT ESP LBA {}..{} mounted fat32 label='{}' clusters={} root_cluster={} spc={}",
        part.first_lba,
        part.last_lba,
        vfs.label(),
        vfs.cluster_count(),
        vfs.root_cluster(),
        vfs.sectors_per_cluster()
    );
    let mut ok = true;

    // Root listing: expect the volume label skipped, leaving
    // SUPEROS.TXT and EFI (the builder's root contents; the
    // host-test fixture additionally carries an EMPTY.TXT).
    let mut root_count = 0usize;
    let mut saw_txt = false;
    let mut saw_efi = false;
    match vfs.list_path("/", &mut |entry| {
        let _ = writeln!(
            serial,
            "M08: root entry '{}' {} size={} cluster={}",
            entry.name_str(),
            if entry.is_directory() { "dir" } else { "file" },
            entry.size,
            entry.first_cluster
        );
        match entry.name_str() {
            "SUPEROS.TXT" => saw_txt = true,
            "EFI" => saw_efi = true,
            _ => {}
        }
        true
    }) {
        Ok(count) => root_count = count,
        Err(err) => {
            let _ = writeln!(serial, "M08: root listing failed error={}", err.as_str());
            ok = false;
        }
    }
    ok &= saw_txt && saw_efi && root_count == 2;

    // /SUPEROS.TXT: size, byte-exact phrase repetitions, CRC.
    let mut txt_ok = false;
    match vfs.open("/SUPEROS.TXT") {
        Ok(mut file) => {
            let expected_size = (M08_TXT_PHRASE.len() as u64 * M08_TXT_REPEATS) as u32;
            let mut crc = Crc32::new();
            let mut pos = 0u64;
            let mut good = file.size == expected_size && !file.is_directory;
            let mut buf = [0u8; 100];
            loop {
                match vfs.read(&mut file, &mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        crc.update(&buf[..n]);
                        for &byte in &buf[..n] {
                            if byte != M08_TXT_PHRASE[(pos % M08_TXT_PHRASE.len() as u64) as usize]
                            {
                                good = false;
                            }
                            pos += 1;
                        }
                    }
                    Err(err) => {
                        let _ = writeln!(
                            serial,
                            "M08: SUPEROS.TXT read failed error={}",
                            err.as_str()
                        );
                        good = false;
                        break;
                    }
                }
            }
            txt_ok = good && pos == u64::from(file.size);
            let _ = writeln!(
                serial,
                "M08: file /SUPEROS.TXT size={} crc32={:#010x} content_ok={}",
                file.size,
                crc.finish(),
                txt_ok
            );
        }
        Err(err) => {
            let _ = writeln!(
                serial,
                "M08: open /SUPEROS.TXT failed error={}",
                err.as_str()
            );
        }
    }
    ok &= txt_ok;

    // /EFI/BOOT/BOOTX64.EFI: nested lookup, MZ/PE/x86-64
    // header validation, then a full sequential CRC32 pass
    // over the file's FAT chain.
    let mut efi_ok = false;
    match vfs.open("/EFI/BOOT/BOOTX64.EFI") {
        Ok(mut file) => {
            let mut header_ok = file.size >= 4096 && !file.is_directory;
            let mut hdr = [0u8; 64];
            let n = vfs.read_at(&file, 0, &mut hdr).unwrap_or(0);
            header_ok &= n == 64 && &hdr[0..2] == b"MZ";
            let pe_off = if n >= 64 {
                u32::from_le_bytes([hdr[0x3C], hdr[0x3D], hdr[0x3E], hdr[0x3F]])
            } else {
                0
            };
            header_ok &= pe_off > 0 && u64::from(pe_off) + 6 <= u64::from(file.size);
            let mut sig = [0u8; 6];
            let sn = if header_ok {
                vfs.read_at(&file, u64::from(pe_off), &mut sig).unwrap_or(0)
            } else {
                0
            };
            let machine = if sn == 6 {
                u16::from_le_bytes([sig[4], sig[5]])
            } else {
                0
            };
            header_ok &= sn == 6 && &sig[0..4] == b"PE\0\0" && machine == 0x8664;
            let mut crc = Crc32::new();
            let mut total = 0u64;
            let mut good = header_ok;
            let mut buf = [0u8; SECTOR_SIZE];
            loop {
                match vfs.read(&mut file, &mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        crc.update(&buf[..n]);
                        total += n as u64;
                    }
                    Err(err) => {
                        let _ = writeln!(
                            serial,
                            "M08: BOOTX64.EFI read failed error={}",
                            err.as_str()
                        );
                        good = false;
                        break;
                    }
                }
            }
            good &= total == u64::from(file.size);
            efi_ok = good;
            let _ = writeln!(
                serial,
                "M08: file /EFI/BOOT/BOOTX64.EFI size={} crc32={:#010x} mz_pe_x64={} chain_ok={}",
                file.size,
                crc.finish(),
                header_ok,
                total == u64::from(file.size)
            );
        }
        Err(err) => {
            let _ = writeln!(
                serial,
                "M08: open /EFI/BOOT/BOOTX64.EFI failed error={}",
                err.as_str()
            );
        }
    }
    ok &= efi_ok;

    let _ = writeln!(
        serial,
        "M08: storage+vfs verified ok={} (ATA PIO + GPT ESP + FAT32 + VFS lookup/read)",
        ok
    );
    if ok {
        Some(vfs)
    } else {
        None
    }
}

// ---------------------------------------------------------------------
// Interrupt/exception dispatcher (called from the asm common stub)
// ---------------------------------------------------------------------

/// Stack frame built by the CPU + stubs + register saves; layout must
/// match `superos_common_handler` in `stubs.rs`. Field order is the
/// ascending stack order starting at the saved RBP slot.
#[repr(C)]
pub struct InterruptFrame {
    saved_rbp: u64,
    saved_r11: u64,
    saved_r10: u64,
    saved_r9: u64,
    saved_r8: u64,
    saved_rdi: u64,
    saved_rsi: u64,
    saved_rdx: u64,
    saved_rcx: u64,
    saved_rax: u64,
    vector: u64,
    error_code: u64,
    rip: u64,
    cs: u64,
    rflags: u64,
}

/// Page-fault path (vector 14). A fault attributed to a user
/// task terminates that task: the fault is recorded against it
/// and we schedule away forever — the faulting ring-3 context
/// is never resumed (its saved context stays dormant because
/// the scheduler only picks Ready tasks). A ring-0 fault is a
/// kernel bug and keeps the fail-stop behaviour.
///
/// # Safety
/// `frame` must point to a valid `InterruptFrame` (see
/// `superos_kernel_handler`).
fn handle_page_fault(frame: &InterruptFrame) -> ! {
    let cr2: u64;
    unsafe {
        asm!("mov {dst}, cr2", dst = out(reg) cr2, options(nomem, nostack, preserves_flags));
    }
    let cur = CURRENT_TASK.load(Ordering::Relaxed) as usize;
    let from_user_task = TASKS[cur].cr3.load(Ordering::Relaxed) != 0;
    match page_fault_action(frame.error_code, from_user_task) {
        FaultAction::KillUserTask => {
            TASKS[cur].fault_va.store(cr2, Ordering::Relaxed);
            TASKS[cur]
                .fault_err
                .store(frame.error_code, Ordering::Relaxed);
            TASKS[cur].fault_rip.store(frame.rip, Ordering::Relaxed);
            TASKS[cur].state.store(TASK_FAULTED, Ordering::Relaxed);
            let mut serial = SerialPort;
            let _ = writeln!(
                serial,
                "M09: user task {} page fault va={:#x} err={:#x} rip={:#x} cs={:#x} - task terminated",
                cur, cr2, frame.error_code, frame.rip, frame.cs
            );
            loop {
                scheduler_yield();
            }
        }
        FaultAction::Fatal => {
            let mut serial = SerialPort;
            let _ = writeln!(
                serial,
                "SUPEROS FATAL EXCEPTION vec=14 err={:#x} rip={:#x} cs={:#x} rflags={:#x}",
                frame.error_code, frame.rip, frame.cs, frame.rflags
            );
            let _ = writeln!(serial, "SUPEROS #PF faulting address CR2={:#x}", cr2);
            debug_exit(0xEE);
            hang_forever()
        }
    }
}

/// Rust side of the interrupt common stub. Vector 32 (timer IRQ)
/// and vector 33 (PS/2 keyboard) EOI to the LAPIC when IOAPIC
/// routing is active (M07), else to the legacy PIC; vector 64
/// (LAPIC timer) ticks and EOIs to the LAPIC; vectors 65/255 are
/// accepted silently; vector 3 (#BP) logs
/// and returns so execution resumes; every other exception is fatal
/// and halts the machine.
///
/// The `sysv64` ABI is deliberate: this target's default `extern "C"`
/// is the Microsoft x64 convention (first argument in RCX), while the
/// assembly stub passes the frame pointer in RDI (System V). CI run
/// 52699088754 caught the mismatch (handler read a stale RCX).
///
/// # Safety
/// `frame` must point to a valid `InterruptFrame` built by the stub.
#[no_mangle]
pub unsafe extern "sysv64" fn superos_kernel_handler(frame: *const InterruptFrame) {
    let frame = unsafe { &*frame };
    match frame.vector {
        32 => {
            TICKS.fetch_add(1, Ordering::Relaxed);
            if IOAPIC_ACTIVE.load(Ordering::Relaxed) {
                lapic_eoi();
            } else {
                unsafe { outb(0x20, 0x20) }; // EOI to master PIC
            }
        }
        33 => {
            ps2_irq_handler();
            if IOAPIC_ACTIVE.load(Ordering::Relaxed) {
                lapic_eoi();
            } else {
                unsafe { outb(0x20, 0x20) }; // EOI to master PIC
            }
        }
        34..=47 => {
            if IOAPIC_ACTIVE.load(Ordering::Relaxed) {
                lapic_eoi();
            } else if frame.vector != 39 && frame.vector != 47 {
                // Vectors 39/47 also signal spurious PIC interrupts,
                // which must not be EOI'd (legacy path only).
                unsafe {
                    if frame.vector >= 40 {
                        outb(0xA0, 0x20); // EOI to slave PIC first
                    }
                    outb(0x20, 0x20); // then to master PIC
                }
            }
        }
        64 => {
            // LAPIC timer (M03 self-test): count it and EOI the LAPIC.
            LAPIC_TICKS.fetch_add(1, Ordering::Relaxed);
            let base = LAPIC_BASE_ADDR.load(Ordering::Relaxed);
            if base != 0 {
                Apic::new(base).write(LAPIC_EOI, 0);
                // Only the BSP schedules in M04; AP timers stay masked.
                if Apic::new(base).id() == 0 {
                    scheduler_on_tick();
                }
            }
        }
        14 => {
            // #PF (M09): user-task faults terminate the task;
            // ring-0 faults fail-stop. Never returns.
            handle_page_fault(frame);
        }
        65 => {
            // IPI vector: reserved, nothing to do in M03.
        }
        255 => {
            // LAPIC spurious interrupt (enabled vector): no EOI per spec.
        }
        3 => {
            let mut serial = SerialPort;
            let _ = writeln!(
                serial,
                "M02: #BP at rip {:#x} cs {:#x} - resuming",
                frame.rip, frame.cs
            );
        }
        _ => {
            let mut serial = SerialPort;
            let _ = writeln!(
                serial,
                "SUPEROS FATAL EXCEPTION vec={} err={:#x} rip={:#x} cs={:#x} rflags={:#x}",
                frame.vector, frame.error_code, frame.rip, frame.cs, frame.rflags
            );
            if frame.vector == 14 {
                let cr2: u64;
                unsafe {
                    asm!("mov {dst}, cr2", dst = out(reg) cr2, options(nomem, nostack, preserves_flags));
                }
                let _ = writeln!(serial, "SUPEROS #PF faulting address CR2={:#x}", cr2);
            }
            debug_exit(0xEE);
            hang_forever();
        }
    }
}

// ---------------------------------------------------------------------
// CPU architecture, APIC and SMP (M03)
// ---------------------------------------------------------------------

/// AP startup trampoline binary, linked at physical 0x8000.
/// Regenerate with `scripts/build-trampoline.sh` (see `boot/ap_trampoline.s`).
static TRAMPOLINE_BIN: &[u8] = include_bytes!("../../boot/ap_trampoline.bin");

#[derive(Debug, Clone, Copy)]
struct CpuidRegs {
    eax: u32,
    ebx: u32,
    ecx: u32,
    edx: u32,
}

fn cpuid_count(leaf: u32, subleaf: u32) -> CpuidRegs {
    let (eax, ebx, ecx, edx): (u32, u32, u32, u32);
    unsafe {
        // EBX is callee-saved and reserved by LLVM as an asm operand,
        // so it is preserved around the instruction and copied out.
        asm!(
            "push rbx",
            "cpuid",
            "mov {ebx_out:e}, ebx",
            "pop rbx",
            in("eax") leaf,
            in("ecx") subleaf,
            lateout("eax") eax,
            ebx_out = out(reg) ebx,
            lateout("ecx") ecx,
            out("edx") edx,
            options(nomem, preserves_flags)
        );
    }
    CpuidRegs { eax, ebx, ecx, edx }
}

fn rdtsc() -> u64 {
    let lo: u32;
    let hi: u32;
    unsafe {
        asm!(
            "rdtsc",
            out("eax") lo,
            out("edx") hi,
            options(nomem, nostack, preserves_flags)
        );
    }
    (u64::from(hi) << 32) | u64::from(lo)
}

fn rdmsr(msr: u32) -> u64 {
    let lo: u32;
    let hi: u32;
    unsafe {
        asm!(
            "rdmsr",
            in("ecx") msr,
            out("eax") lo,
            out("edx") hi,
            options(nomem, nostack, preserves_flags)
        );
    }
    (u64::from(hi) << 32) | u64::from(lo)
}

#[allow(dead_code)] // kept for later milestones (x2APIC enable, etc.)
fn wrmsr(msr: u32, value: u64) {
    unsafe {
        asm!(
            "wrmsr",
            in("ecx") msr,
            in("eax") value as u32,
            in("edx") (value >> 32) as u32,
            options(nomem, nostack, preserves_flags)
        );
    }
}

fn read_cr3() -> u64 {
    let value: u64;
    unsafe {
        asm!(
            "mov {dst}, cr3",
            dst = out(reg) value,
            options(nomem, nostack, preserves_flags)
        );
    }
    value
}

/// Busy-wait for `cycles` TSC cycles (INIT/SIPI settling delays).
fn wait_tsc_cycles(cycles: u64) {
    if cycles == 0 {
        return;
    }
    let start = rdtsc();
    while rdtsc().wrapping_sub(start) < cycles {
        core::hint::spin_loop();
    }
}

// LAPIC register offsets (xAPIC MMIO window).
const LAPIC_ID: u32 = 0x20;
const LAPIC_VERSION: u32 = 0x30;
const LAPIC_EOI: u32 = 0xB0;
const LAPIC_SVR: u32 = 0xF0;
const LAPIC_ESR: u32 = 0x280;
const LAPIC_ICR0: u32 = 0x300;
const LAPIC_ICR1: u32 = 0x310;
const LAPIC_LVT_TIMER: u32 = 0x320;
const LAPIC_LINT0: u32 = 0x350;
const LAPIC_LINT1: u32 = 0x360;
const LAPIC_LVT_ERROR: u32 = 0x370;
const LAPIC_TIMER_INIT: u32 = 0x380;
const LAPIC_TIMER_CURRENT: u32 = 0x390;
const LAPIC_TIMER_DIVIDE: u32 = 0x3E0;

/// Volatile MMIO access to a local APIC register file. The same type
/// reads the IOAPIC register window at 0xFEC0_0000.
struct Apic {
    base: u64,
}

impl Apic {
    fn new(base: u64) -> Self {
        Self { base }
    }

    fn read(&self, offset: u32) -> u32 {
        unsafe { core::ptr::read_volatile((self.base + u64::from(offset)) as *const u32) }
    }

    fn write(&self, offset: u32, value: u32) {
        unsafe { core::ptr::write_volatile((self.base + u64::from(offset)) as *mut u32, value) }
    }

    fn id(&self) -> u32 {
        self.read(LAPIC_ID) >> 24
    }

    fn version(&self) -> u32 {
        self.read(LAPIC_VERSION)
    }

    /// Write an ICR (high word first), waiting a bounded time for the
    /// previous command to finish. Returns false if the bus stayed busy.
    fn icr_write(&self, dest_id: u32, low: u32) -> bool {
        for _ in 0..1_000_000u32 {
            if self.read(LAPIC_ICR1) & (1 << 12) == 0 {
                break;
            }
            core::hint::spin_loop();
        }
        if self.read(LAPIC_ICR1) & (1 << 12) != 0 {
            return false;
        }
        self.write(LAPIC_ICR1, (dest_id & 0xFF) << 24);
        self.write(LAPIC_ICR0, low);
        true
    }

    /// INIT IPI (delivery mode 5, level asserted): resets the target AP.
    fn send_init(&self, dest_id: u32) -> bool {
        self.icr_write(dest_id, 0x4500)
    }

    /// Startup IPI (delivery mode 6): the vector selects the trampoline page.
    fn send_sipi(&self, dest_id: u32, vector: u32) -> bool {
        self.icr_write(dest_id, 0x4600 | (vector & 0xFF))
    }
}

/// BSP LAPIC base, published for the interrupt handler's EOI path.
static LAPIC_BASE_ADDR: AtomicU64 = AtomicU64::new(0);
/// LAPIC timer ticks seen on vector 64 (M03 self-test evidence).
static LAPIC_TICKS: AtomicU64 = AtomicU64::new(0);
/// BSP IDT base, published so APs can lidt the same table.
static IDT_BASE_ADDR: AtomicU64 = AtomicU64::new(0);
/// Per-AP "reached long mode" handshake flags, indexed by LAPIC id.
static AP_ONLINE: [AtomicBool; MAX_CPUS] = [const { AtomicBool::new(false) }; MAX_CPUS];
/// Number of APs that reported in (diagnostics only).
static AP_ONLINE_COUNT: AtomicU32 = AtomicU32::new(0);
/// Progress counters for AP pinned workers (M04 evidence), by LAPIC id.
static AP_WORK_COUNTERS: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];

#[repr(align(16))]
struct ApStack([u8; 16 * 1024]);

/// One 16 KiB stack per CPU; APs switch to theirs inside `ap_entry`.
static AP_STACKS: [ApStack; MAX_CPUS] = [const { ApStack([0; 16 * 1024]) }; MAX_CPUS];

fn ap_stack_top(index: usize) -> u64 {
    let capped = index.min(MAX_CPUS - 1);
    let base = core::ptr::addr_of!(AP_STACKS[capped].0) as u64;
    (base + 16 * 1024) & !0xF
}

/// Measure the TSC frequency with PIT channel 2 (polled, no IRQ needed).
/// Returns 0 when measurement fails; callers fall back gracefully.
fn calibrate_tsc_hz() -> u64 {
    const PIT_INPUT_HZ: u64 = 1_193_182;
    const COUNT: u64 = 0xFFFF;
    unsafe {
        outb(0x43, 0xB0); // channel 2, lobyte/hibyte, mode 0
        outb(0x42, 0xFF);
        outb(0x42, 0xFF);
        // Open the channel-2 gate, keep the speaker muted.
        outb(0x61, (inb(0x61) & !0x02) | 0x01);
        let start = rdtsc();
        let mut fired = false;
        // Counting takes ~55 ms; the bound only guards a dead PIT
        // (2e10 cycles is seconds on any x86_64 TSC).
        while rdtsc().wrapping_sub(start) < 20_000_000_000 {
            if inb(0x61) & 0x20 != 0 {
                fired = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !fired {
            return 0;
        }
        let delta = rdtsc().wrapping_sub(start);
        delta.saturating_mul(PIT_INPUT_HZ) / COUNT
    }
}

/// Measure the LAPIC timer frequency over a short TSC window.
/// Programs the timer masked with divide-by-1 and a maximal initial
/// count; the window is far shorter than one 2^32-count wrap at any
/// plausible timer frequency, so no wrap handling is needed.
fn calibrate_lapic_hz(apic: &Apic, tsc_hz: u64) -> u64 {
    apic.write(LAPIC_ESR, 0);
    let _ = apic.read(LAPIC_ESR);
    apic.write(LAPIC_LVT_TIMER, 0x1_0000); // masked, periodic
    apic.write(LAPIC_TIMER_DIVIDE, 0xB); // divide by 1
    apic.write(LAPIC_TIMER_INIT, 0xFFFF_FFFF);
    let start = rdtsc();
    while rdtsc().wrapping_sub(start) < 10_000_000 {
        core::hint::spin_loop();
    }
    let elapsed = rdtsc().wrapping_sub(start);
    let current = u64::from(apic.read(LAPIC_TIMER_CURRENT));
    let ticks = 0xFFFF_FFFFu64 - current;
    if tsc_hz == 0 || elapsed == 0 {
        return 0;
    }
    ticks.saturating_mul(tsc_hz) / elapsed
}

/// Silent CS reload for APs (mirrors the M02 `retfq` pattern without
/// the BSP-only serial diagnostics).
///
/// # Safety
/// `selector` must exist in the just-loaded GDT.
#[inline(never)] // single emission for the numeric label below
unsafe fn reload_code_segment_ap(selector: u16) {
    asm!(
        "push {sel}",
        "lea rax, [rip + 2f]",
        "push rax",
        "retfq",
        "2:",
        sel = in(reg) u64::from(selector),
        lateout("rax") _,
    );
}

/// Install the kernel GDT on an AP (no logging: serial is BSP-owned
/// while an AP is still waking up). The task register is
/// deliberately not loaded on APs: they never enter ring 3 in M05,
/// and ring-0 interrupt delivery does not consult the TSS.
fn apply_kernel_gdt_ap() {
    let base = core::ptr::addr_of!(KERNEL_GDT_TABLE).addr() as u64;
    let pointer = TablePointer::gdt(base, KERNEL_GDT.len());
    // SAFETY: `pointer` describes the static KERNEL_GDT_TABLE, and the
    // selectors reloaded below exist in it (same as the BSP path).
    unsafe {
        lgdt(&pointer);
        reload_data_segments();
        reload_code_segment_ap(KERNEL_CODE_SELECTOR);
    }
}

/// 64-bit landing pad for APs, reached by far jump from the trampoline
/// (which runs on its own GDT and a shared temporary stack).
///
/// The `sysv64` convention is nominal only: this entry takes no
/// arguments — the AP identifies itself through its LAPIC instead.
#[no_mangle]
pub extern "sysv64" fn ap_entry() -> ! {
    let lapic_base = rdmsr(0x1B) & 0xFFFF_F000;
    let apic = Apic::new(lapic_base);
    let id = apic.id();
    // Enable this AP's LAPIC with every LVT masked (timer/error/lint).
    apic.write(LAPIC_ESR, 0);
    let _ = apic.read(LAPIC_ESR);
    apic.write(LAPIC_SVR, 0x100 | 255);
    apic.write(LAPIC_LVT_TIMER, 0x1_0000);
    apic.write(LAPIC_LVT_ERROR, 0x1_0000);
    apic.write(LAPIC_LINT0, 0x1_0000);
    apic.write(LAPIC_LINT1, 0x1_0000);

    let stack_top = ap_stack_top(id as usize);
    // Switch to this CPU's own stack and hand over, SysV-aligned:
    // rsp is 16-aligned before the call, so the callee observes
    // rsp = 8 (mod 16) exactly as the ABI requires. The callee never
    // returns, so there is no epilogue to worry about.
    unsafe {
        asm!(
            "mov rsp, {sp}",
            "and rsp, -16",
            "call {inner}",
            sp = in(reg) stack_top,
            in("edi") id,
            inner = sym ap_entry_inner,
            options(noreturn),
        );
    }
}

/// AP continuation on its private stack: kernel GDT + shared IDT,
/// handshake flag for the BSP, then a pinned worker loop (M04).
extern "sysv64" fn ap_entry_inner(id: u32) -> ! {
    apply_kernel_gdt_ap();
    let idt_base = IDT_BASE_ADDR.load(Ordering::Relaxed);
    if idt_base != 0 {
        let pointer = TablePointer::idt(idt_base);
        // SAFETY: the BSP built and published this IDT before SIPI.
        unsafe { lidt(&pointer) };
    }
    let slot = (id as usize).min(MAX_CPUS - 1);
    AP_ONLINE[slot].store(true, Ordering::Relaxed);
    let _ = AP_ONLINE_COUNT.fetch_add(1, Ordering::Relaxed);
    let mut serial = SerialPort;
    let _ = writeln!(
        serial,
        "M03: AP LAPIC id {} in long mode (kernel GDT loaded)",
        id
    );
    // Pinned worker (M04): APs are not preempted yet; this loop just
    // progresses a counter the BSP reads as execution evidence.
    loop {
        AP_WORK_COUNTERS[slot].fetch_add(1, Ordering::Relaxed);
        for _ in 0..10_000 {
            core::hint::spin_loop();
        }
    }
}

// ---------------------------------------------------------------------
// Scheduler (M04): static task table, preemptive round-robin on the BSP
// ---------------------------------------------------------------------

/// Maximum tasks tracked by the BSP scheduler (bootstrap + workers).
const MAX_TASKS: usize = 8;
/// Tasks scheduled on the BSP: bootstrap (0), kernel workers 1-4,
/// and the three M09 ring-3 tasks (5 alpha, 6 beta, 7 attacker).
const BSP_TASK_COUNT: usize = 8;
/// LAPIC-timer ticks per time slice (~10 ms each, so ~50 ms quanta).
const QUANTUM_TICKS: u32 = 5;

const TASK_FREE: u8 = 0;
const TASK_READY: u8 = 1;
const TASK_RUNNING: u8 = 2;
const TASK_FINISHED: u8 = 3;
/// Terminated by a page fault (M09). Never scheduled again.
const TASK_FAULTED: u8 = 4;

/// One schedulable unit. Fields are atomic: the timer handler,
/// cooperative yield paths and evidence reporting touch them from
/// different task contexts. `entry_addr` holds the entry function
/// address (written once at creation, before the task is Ready).
struct Task {
    state: AtomicU8,
    saved_rsp: AtomicU64,
    kstack_top: AtomicU64,
    entry_addr: AtomicU64,
    /// CR3 of the task's address space; 0 = shared kernel tables.
    /// Nonzero only for ring-3 tasks (M09 per-process tables).
    cr3: AtomicU64,
    /// Recorded page fault (M09): CR2, error code, faulting RIP.
    fault_va: AtomicU64,
    fault_err: AtomicU64,
    fault_rip: AtomicU64,
    ticks: AtomicU64,
    slice: AtomicU32,
    work: AtomicU64,
    switches_in: AtomicU64,
}

static TASKS: [Task; MAX_TASKS] = [const {
    Task {
        state: AtomicU8::new(TASK_FREE),
        saved_rsp: AtomicU64::new(0),
        kstack_top: AtomicU64::new(0),
        entry_addr: AtomicU64::new(0),
        cr3: AtomicU64::new(0),
        fault_va: AtomicU64::new(0),
        fault_err: AtomicU64::new(0),
        fault_rip: AtomicU64::new(0),
        ticks: AtomicU64::new(0),
        slice: AtomicU32::new(0),
        work: AtomicU64::new(0),
        switches_in: AtomicU64::new(0),
    }
}; MAX_TASKS];

#[repr(align(16))]
struct TaskStack([u8; 8 * 1024]);

/// One stack per task (the bootstrap task keeps the boot stack).
static TASK_STACKS: [TaskStack; MAX_TASKS] = [const { TaskStack([0; 8 * 1024]) }; MAX_TASKS];

/// Task currently running on the BSP.
static CURRENT_TASK: AtomicU32 = AtomicU32::new(0);
/// Scheduler critical-section lock (try-lock from the tick handler).
static SCHED_LOCK: AtomicBool = AtomicBool::new(false);

fn task_stack_top(id: usize) -> u64 {
    let capped = id.min(MAX_TASKS - 1);
    let base = core::ptr::addr_of!(TASK_STACKS[capped].0) as u64;
    (base + 8 * 1024) & !0xF
}

/// Fabricate a first-time stack for `swtch` to land on: six zeroed
/// callee-saved slots plus a return address into `task_start`. The
/// layout leaves the entry stack pointer at 8 (mod 16), as the ABI
/// requires at function entry.
fn task_stack_init(id: usize) -> u64 {
    let top = task_stack_top(id);
    let slot = |off: u64| (top - off) as *mut u64;
    unsafe {
        slot(16).write(task_start as *const () as u64); // return target
        slot(24).write(0); // rbp
        slot(32).write(0); // rbx
        slot(40).write(0); // r12
        slot(48).write(0); // r13
        slot(56).write(0); // r14
        slot(64).write(0); // r15
    }
    top - 64
}

fn scheduler_init() {
    for task in TASKS.iter() {
        task.state.store(TASK_FREE, Ordering::Relaxed);
        task.saved_rsp.store(0, Ordering::Relaxed);
        task.kstack_top.store(0, Ordering::Relaxed);
        task.entry_addr.store(0, Ordering::Relaxed);
        task.cr3.store(0, Ordering::Relaxed);
        task.fault_va.store(0, Ordering::Relaxed);
        task.fault_err.store(0, Ordering::Relaxed);
        task.fault_rip.store(0, Ordering::Relaxed);
        task.ticks.store(0, Ordering::Relaxed);
        task.slice.store(0, Ordering::Relaxed);
        task.work.store(0, Ordering::Relaxed);
        task.switches_in.store(0, Ordering::Relaxed);
    }
    // Bootstrap kernel-stack top for ring-0 entry (TSS RSP0/syscall):
    // a margin above the current RSP, still inside the boot stack.
    let rsp: u64;
    unsafe {
        asm!(
            "mov {dst}, rsp",
            dst = out(reg) rsp,
            options(nomem, nostack, preserves_flags)
        );
    }
    TASKS[0]
        .kstack_top
        .store((rsp & !0xF) + 0x8000, Ordering::Relaxed);
    TASKS[0].state.store(TASK_RUNNING, Ordering::Relaxed);
    activate_task(0);
}

/// Publish `id` as the running task: current id, the syscall-entry
/// kernel-stack top and the TSS RSP0 used by ring-3 -> ring-0
/// exception/interrupt delivery.
fn activate_task(id: u32) {
    CURRENT_TASK.store(id, Ordering::Relaxed);
    let ksp = TASKS[id as usize].kstack_top.load(Ordering::Relaxed);
    SYSCALL_KERNEL_RSP.store(ksp, Ordering::Relaxed);
    // SAFETY: PERCPU_TSS is a static mut array; the BSP is the only
    // CPU that schedules, and slot 0 is its TSS.
    unsafe {
        // RSP0 lives at byte offset 4 in the packed Intel TSS.
        let tss0 = core::ptr::addr_of_mut!(PERCPU_TSS[0]) as *mut u8;
        (tss0.add(4) as *mut u64).write_unaligned(ksp);
    }
    // M09: enter the incoming task's address space before the
    // context switch lands there. Kernel tasks (cr3 == 0) share
    // the master supervisor tables; ring-3 tasks use their
    // private tables. Either way the currently executing kernel
    // code and stack are supervisor identity-mapped, so the
    // switch is safe mid-path, and the CR3 write flushes
    // non-global TLB entries.
    let task_cr3 = TASKS[id as usize].cr3.load(Ordering::Relaxed);
    let target_cr3 = if task_cr3 != 0 {
        task_cr3
    } else {
        core::ptr::addr_of!(PAGE_TABLES) as u64
    };
    unsafe {
        asm!("mov cr3, {addr}", addr = in(reg) target_cr3, options(nomem, nostack, preserves_flags));
    }
}

/// Register a Ready task with a fabricated first stack.
/// Call with interrupts disabled (no tick can interleave the setup).
fn create_task(id: usize, entry: fn()) {
    TASKS[id]
        .entry_addr
        .store(entry as *const () as u64, Ordering::Relaxed);
    TASKS[id]
        .saved_rsp
        .store(task_stack_init(id), Ordering::Relaxed);
    TASKS[id]
        .kstack_top
        .store(task_stack_top(id), Ordering::Relaxed);
    TASKS[id].state.store(TASK_READY, Ordering::Relaxed);
}

/// First entry point of every created task (entered via `swtch` ret).
extern "sysv64" fn task_start() -> ! {
    enable_interrupts();
    let id = CURRENT_TASK.load(Ordering::Relaxed) as usize;
    let entry_addr = TASKS[id].entry_addr.load(Ordering::Relaxed);
    let entry: fn() = unsafe { core::mem::transmute(entry_addr as *const ()) };
    entry();
    TASKS[id].state.store(TASK_FINISHED, Ordering::Relaxed);
    loop {
        scheduler_yield();
    }
}

/// Worker body: progress a counter forever (preempted by ticks).
fn worker_main() {
    let id = CURRENT_TASK.load(Ordering::Relaxed) as usize;
    loop {
        TASKS[id].work.fetch_add(1, Ordering::Relaxed);
        for _ in 0..1_000 {
            core::hint::spin_loop();
        }
    }
}

/// Round-robin scan for the next Ready task after `cur` (BSP queue).
fn pick_next(cur: usize) -> Option<usize> {
    for k in 1..BSP_TASK_COUNT {
        let cand = (cur + k) % BSP_TASK_COUNT;
        if TASKS[cand].state.load(Ordering::Relaxed) == TASK_READY {
            return Some(cand);
        }
    }
    None
}

/// Switch stacks between two BSP tasks. `superos_swtch` saves the
/// current stack pointer into the old task's slot and loads the new
/// task's; the call returns in the *new* task's context, and the old
/// task resumes at this same call site when switched back to.
fn switch_context(old_id: usize, new_id: usize) {
    let old_slot = core::ptr::addr_of!(TASKS[old_id].saved_rsp) as *mut u64;
    let new_slot = core::ptr::addr_of!(TASKS[new_id].saved_rsp) as *const u64;
    // SAFETY: both slots hold valid saved stack pointers (fabricated
    // by task_stack_init or captured by an earlier swtch).
    unsafe { superos_swtch(old_slot, new_slot) };
}

/// Timer-tick scheduling (called from the vector-64 handler on the
/// BSP). Try-locks so a tick arriving inside a scheduler critical
/// section simply defers to the next tick instead of deadlocking.
/// The lock is released *before* `swtch`: the incoming task may be
/// entering for the first time (fabricated stack), so there is no
/// resuming handler to release it later. No tick can land between
/// release and switch — interrupts are off in these paths.
fn scheduler_on_tick() {
    if SCHED_LOCK
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        return;
    }
    let cur = CURRENT_TASK.load(Ordering::Relaxed) as usize;
    TASKS[cur].ticks.fetch_add(1, Ordering::Relaxed);
    let slice = TASKS[cur].slice.fetch_add(1, Ordering::Relaxed) + 1;
    if slice < QUANTUM_TICKS {
        SCHED_LOCK.store(false, Ordering::Release);
        return;
    }
    TASKS[cur].slice.store(0, Ordering::Relaxed);
    match pick_next(cur) {
        None => SCHED_LOCK.store(false, Ordering::Release),
        Some(nxt) => {
            TASKS[cur].state.store(TASK_READY, Ordering::Relaxed);
            TASKS[nxt].state.store(TASK_RUNNING, Ordering::Relaxed);
            TASKS[nxt].slice.store(0, Ordering::Relaxed);
            TASKS[nxt].switches_in.fetch_add(1, Ordering::Relaxed);
            activate_task(nxt as u32);
            SCHED_LOCK.store(false, Ordering::Release);
            switch_context(cur, nxt);
            // Resumed in this task's context after being switched back.
        }
    }
}

/// Cooperative switch (finished tasks park here). Acquires the
/// scheduler lock with interrupts off; the lock is always free when
/// task code runs, because a resuming task releases it before it
/// returns to ordinary code.
fn scheduler_yield() {
    disable_interrupts();
    while SCHED_LOCK
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    let cur = CURRENT_TASK.load(Ordering::Relaxed) as usize;
    match pick_next(cur) {
        None => {
            SCHED_LOCK.store(false, Ordering::Release);
            enable_interrupts();
        }
        Some(nxt) => {
            if TASKS[cur].state.load(Ordering::Relaxed) == TASK_RUNNING {
                TASKS[cur].state.store(TASK_READY, Ordering::Relaxed);
            }
            TASKS[nxt].state.store(TASK_RUNNING, Ordering::Relaxed);
            TASKS[nxt].switches_in.fetch_add(1, Ordering::Relaxed);
            activate_task(nxt as u32);
            SCHED_LOCK.store(false, Ordering::Release);
            switch_context(cur, nxt);
            enable_interrupts();
        }
    }
}

core::arch::global_asm!(
    ".global superos_swtch",
    "superos_swtch:",
    "push rbp",
    "push rbx",
    "push r12",
    "push r13",
    "push r14",
    "push r15",
    "mov [rdi], rsp",
    "mov rsp, [rsi]",
    "pop r15",
    "pop r14",
    "pop r13",
    "pop r12",
    "pop rbx",
    "pop rbp",
    "ret",
);

extern "sysv64" {
    /// Defined in the asm block above.
    fn superos_swtch(old_ctx: *mut u64, new_ctx: *const u64);
}

// ---------------------------------------------------------------------
// Syscalls and IPC (M05)
// ---------------------------------------------------------------------

/// First ring-3 task id (kernel workers are 1..5). Alpha and beta
/// run the same isolation-checker binary with different preset
/// data-page magics; the attacker runs the fault program.
const USER_FIRST_TASK_ID: usize = 5;
const ALPHA_TASK_ID: usize = USER_FIRST_TASK_ID;
const BETA_TASK_ID: usize = USER_FIRST_TASK_ID + 1;
const ATTACKER_TASK_ID: usize = USER_FIRST_TASK_ID + 2;
/// Ring-3 slots owning a private address space (pool index).
const USER_TASK_COUNT: usize = 3;
/// Per-task preset magics written into each data page at load.
const ALPHA_MAGIC: u32 = 0xC0FF_EE01;
const BETA_MAGIC: u32 = 0xC0FF_EE02;

/// Isolation-checker program (`user/m09_generic.s`, linked at
/// USER_CODE_VADDR) run by both alpha and beta.
static GENERIC_PROGRAM: &[u8] = include_bytes!("../../user/m09_generic.bin");
/// Attacker program (`user/m09_attacker.s`): rejected bad-pointer
/// syscall, IPC report, then a supervisor write that must fault.
static ATTACKER_PROGRAM: &[u8] = include_bytes!("../../user/m09_attacker.bin");

const SYS_EXIT: u64 = 0;
const SYS_WRITE: u64 = 1;
const SYS_YIELD: u64 = 2;
const SYS_GETPID: u64 = 3;
const SYS_IPC_SEND: u64 = 4;
const SYS_IPC_RECV: u64 = 5;

/// Saved user RSP, written/read by the `syscall_entry` asm stub.
#[no_mangle]
static SYSCALL_USER_RSP: AtomicU64 = AtomicU64::new(0);
/// Kernel-stack top for the current task, read by `syscall_entry`.
/// Updated on every task activation (`activate_task`).
#[no_mangle]
static SYSCALL_KERNEL_RSP: AtomicU64 = AtomicU64::new(0);

/// One page-aligned physical page. Used for the per-task code,
/// stack and data pages: under identity mapping their address
/// is both the loader's supervisor alias and the exact base
/// the page-table leaves point at.
#[repr(align(4096))]
struct PhysPage([u8; 4096]);

/// Per-task physical code pages (loaded once at creation).
static mut USER_CODE_PAGES: [PhysPage; USER_TASK_COUNT] =
    [const { PhysPage([0; 4096]) }; USER_TASK_COUNT];
/// Per-task physical stack pages (ring-3 RSP lives here).
static mut USER_STACK_PAGES: [PhysPage; USER_TASK_COUNT] =
    [const { PhysPage([0; 4096]) }; USER_TASK_COUNT];
/// Per-task physical data pages (preset + program scratch).
static mut USER_DATA_PAGES: [PhysPage; USER_TASK_COUNT] =
    [const { PhysPage([0; 4096]) }; USER_TASK_COUNT];

/// One private address space's table set: PML4 + the three
/// tables below its first entry. 16 KiB per user task.
#[repr(align(4096))]
struct UserPageTables {
    pml4: [u64; 512],
    pdpt: [u64; 512],
    pd: [u64; 512],
    pt: [u64; 512],
}

static mut USER_PAGE_TABLES: [UserPageTables; USER_TASK_COUNT] = [const {
    UserPageTables {
        pml4: [0; 512],
        pdpt: [0; 512],
        pd: [0; 512],
        pt: [0; 512],
    }
}; USER_TASK_COUNT];

/// Build slot `slot`'s private tables: kernel supervisor space
/// cloned from the master tables, with PML4[0] replaced by a
/// private subtree that replicates the first GiB of identity
/// mapping at 2 MiB granularity and maps the task's own code
/// (read-only, executable), stack and data (read-write, NX)
/// pages at the shared ring-3 VAs. Supervisor leaves refuse
/// ring-3 access no matter which task's CR3 is loaded.
///
/// # Safety
/// Call with paging on and interrupts off, before the tables
/// are referenced by any CR3.
unsafe fn build_user_tables(slot: usize, code_phys: u64, stack_phys: u64, data_phys: u64) {
    let tables = core::ptr::addr_of_mut!(USER_PAGE_TABLES[slot]);
    let master = core::ptr::addr_of!(PAGE_TABLES);
    unsafe {
        core::ptr::write_bytes(tables, 0, 1);
        let t = &mut *tables;
        let m = &*master;
        // Kernel half: PML4[1..] cloned verbatim (no user pages
        // live there); PML4[0] is the private subtree below.
        t.pml4[1..].copy_from_slice(&m.pml4[1..]);
        let pdpt_phys = core::ptr::addr_of!(t.pdpt) as u64;
        let pd_phys = core::ptr::addr_of!(t.pd) as u64;
        let pt_phys = core::ptr::addr_of!(t.pt) as u64;
        t.pml4[0] = page_table_pointer(pdpt_phys).unwrap_or(0);
        // PDPT[1..4]: the master's 1 GiB supervisor leaves
        // (VA 1..4 GiB: heap-adjacent RAM, GOP, APIC MMIO).
        t.pdpt[1..4].copy_from_slice(&m.pdpt[1..4]);
        t.pdpt[0] = page_table_pointer(pd_phys).unwrap_or(0);
        // PD: 2 MiB supervisor identity leaves for VA 0..1 GiB,
        // except PD[2] (VA 4..6 MiB) which points at the PT
        // holding this task's ring-3 pages.
        for i in 0..512usize {
            t.pd[i] = huge_2mib_entry(i as u64 * 0x20_0000);
        }
        t.pd[2] = page_table_pointer(pt_phys).unwrap_or(0);
        // PT: supervisor identity leaves everywhere except the
        // task's three pages (W^X: code RO+X, stack/data RW+NX).
        for i in 0..512usize {
            if i < 3 {
                continue;
            }
            let va = 0x40_0000 + i as u64 * 4096;
            t.pt[i] = page_entry(va, false, true, false).unwrap_or(0);
        }
        let ci = user_pt_index(USER_CODE_VADDR).unwrap_or(0);
        let si = user_pt_index(USER_STACK_VADDR).unwrap_or(0);
        let di = user_pt_index(USER_DATA_VADDR).unwrap_or(0);
        t.pt[ci] = page_entry(code_phys, true, false, true).unwrap_or(0);
        t.pt[si] = page_entry(stack_phys, true, true, false).unwrap_or(0);
        t.pt[di] = page_entry(data_phys, true, true, false).unwrap_or(0);
    }
}

/// Ring-3 stack top VA (one past the stack page; pushes grow down).
const USER_STACK_TOP_VA: u64 = USER_STACK_VADDR + 4096;

/// Fabricated first stack for a ring-3 task: a `swtch` landing pad
/// whose return address runs `user_start_tramp` (a bare `iretq`),
/// with a privilege-change iret frame below it (user RIP/CS/RFLAGS/
/// RSP/SS). Slot offsets mirror `task_stack_init`. Runs under the
/// task's private CR3 (loaded by `activate_task` before `swtch`).
fn task_stack_init_user(id: usize) -> u64 {
    let top = task_stack_top(id);
    let slot = |off: u64| (top - off) as *mut u64;
    unsafe {
        slot(8).write(u64::from(USER_DATA_SELECTOR)); // ss
        slot(16).write(USER_STACK_TOP_VA); // rsp
        slot(24).write(0x202); // rflags: IF=1
        slot(32).write(u64::from(USER_CODE_SELECTOR)); // cs
        slot(40).write(USER_CODE_VADDR); // rip
        slot(48).write(user_start_tramp as *const () as u64); // swtch ret target
        slot(56).write(0); // rbp
        slot(64).write(0); // rbx
        slot(72).write(0); // r12
        slot(80).write(0); // r13
        slot(88).write(0); // r14
        slot(96).write(0); // r15
    }
    top - 96
}

/// Load a ring-3 program into slot `slot`'s private address
/// space, preset its data page with `data_prefix`, build its
/// tables, and register the task Ready. Call with interrupts
/// disabled (same rule as `create_task`).
fn create_user_task(id: usize, slot: usize, program: &[u8], data_prefix: &[u8]) {
    assert!(slot < USER_TASK_COUNT && program.len() <= 4096 && data_prefix.len() <= 4096);
    let (code_phys, stack_phys, data_phys) = unsafe {
        let code = core::ptr::addr_of!(USER_CODE_PAGES[slot].0) as *mut u8;
        let stack = core::ptr::addr_of!(USER_STACK_PAGES[slot].0) as *mut u8;
        let data = core::ptr::addr_of!(USER_DATA_PAGES[slot].0) as *mut u8;
        core::ptr::write_bytes(code, 0, 4096);
        core::ptr::write_bytes(stack, 0, 4096);
        core::ptr::write_bytes(data, 0, 4096);
        core::ptr::copy_nonoverlapping(program.as_ptr(), code, program.len());
        core::ptr::copy_nonoverlapping(data_prefix.as_ptr(), data, data_prefix.len());
        (code as u64, stack as u64, data as u64)
    };
    // SAFETY: paging is on, the identity supervisor alias above
    // is how the loader reached these pages, and no CR3 has
    // been pointed at these tables yet.
    unsafe { build_user_tables(slot, code_phys, stack_phys, data_phys) };
    let cr3 = unsafe { core::ptr::addr_of!(USER_PAGE_TABLES[slot].pml4) } as u64;
    TASKS[id].cr3.store(cr3, Ordering::Relaxed);
    TASKS[id]
        .saved_rsp
        .store(task_stack_init_user(id), Ordering::Relaxed);
    TASKS[id]
        .kstack_top
        .store(task_stack_top(id), Ordering::Relaxed);
    TASKS[id].state.store(TASK_READY, Ordering::Relaxed);
}

/// Read one dword of a user task's private data page through
/// its supervisor identity alias (bootstrap-side inspection of
/// what a ring-3 task actually left in its own pages).
fn user_data_word(slot: usize, word_index: usize) -> u32 {
    let base = unsafe { core::ptr::addr_of!(USER_DATA_PAGES[slot].0) } as *const u32;
    // SAFETY: slot < USER_TASK_COUNT (checked by callers' ids);
    // the page is page-aligned, word_index 0..1024 covers it.
    unsafe { core::ptr::read_volatile(base.add(word_index)) }
}

/// One-slot mailbox per task: fixed 64-byte payloads, spinlock
/// guarded. The length word is published with Release/store and
/// observed with Acquire/load, so payload bytes written before the
/// length store are visible to the receiver.
const MAILBOX_CAPACITY: usize = 64;

struct Mailbox {
    lock: AtomicBool,
    len: AtomicU64,
    data: [AtomicU8; MAILBOX_CAPACITY],
}

static MAILBOXES: [Mailbox; MAX_TASKS] = [const {
    Mailbox {
        lock: AtomicBool::new(false),
        len: AtomicU64::new(0),
        data: [const { AtomicU8::new(0) }; MAILBOX_CAPACITY],
    }
}; MAX_TASKS];

/// Copy `len` bytes from `src` into `dest`'s mailbox (overwrites any
/// unread message). `src` must be a validated user pointer or a
/// known kernel buffer (identity-mapped either way in M05).
fn mailbox_send(dest: usize, src: *const u8, len: u64) -> bool {
    if dest >= BSP_TASK_COUNT || len > MAILBOX_CAPACITY as u64 {
        return false;
    }
    let mb = &MAILBOXES[dest];
    while mb
        .lock
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    for i in 0..len as usize {
        // SAFETY: callers validate the source range.
        let byte = unsafe { core::ptr::read_volatile(src.add(i)) };
        mb.data[i].store(byte, Ordering::Relaxed);
    }
    mb.len.store(len, Ordering::Release);
    mb.lock.store(false, Ordering::Release);
    true
}

/// Copy the oldest (only) message for `task` into `dst`, returning
/// the copied length, or `u64::MAX` (-1) when the mailbox is empty.
fn mailbox_recv(task: usize, dst: *mut u8, cap: u64) -> u64 {
    let mb = &MAILBOXES[task];
    while mb
        .lock
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    let len = mb.len.load(Ordering::Acquire);
    if len == 0 {
        mb.lock.store(false, Ordering::Release);
        return u64::MAX;
    }
    let n = len.min(cap);
    for i in 0..n as usize {
        // SAFETY: callers validate the destination range.
        unsafe {
            dst.add(i)
                .write_volatile(mb.data[i].load(Ordering::Relaxed))
        };
    }
    mb.len.store(0, Ordering::Release);
    mb.lock.store(false, Ordering::Release);
    n
}

/// Syscall gate dispatcher, entered from the `syscall_entry` asm
/// stub with SysV arguments (number, arg1, arg2, arg3) already
/// shuffled into place. Returns the result in RAX (user view).
/// SYS_EXIT never returns here: it finishes the task and yields
/// forever, so control only comes back if the task is rescheduled
/// (it is not — Finished tasks are never picked again).
#[no_mangle]
pub extern "sysv64" fn syscall_dispatch(nr: u64, a1: u64, a2: u64, a3: u64) -> u64 {
    let cur = CURRENT_TASK.load(Ordering::Relaxed) as usize;
    match nr {
        SYS_EXIT => {
            TASKS[cur].state.store(TASK_FINISHED, Ordering::Relaxed);
            loop {
                scheduler_yield();
            }
        }
        SYS_WRITE => {
            // The fd argument is ignored: serial is the only output.
            if !user_range_ok(a2, a3) {
                return u64::MAX;
            }
            let serial = SerialPort;
            for i in 0..a3 as usize {
                // SAFETY: range validated above; identity-mapped RAM.
                let byte = unsafe { core::ptr::read_volatile((a2 as *const u8).add(i)) };
                serial.write_byte(byte);
            }
            a3
        }
        SYS_YIELD => {
            scheduler_yield();
            0
        }
        SYS_GETPID => u64::from(cur as u32),
        SYS_IPC_SEND => {
            if !user_range_ok(a2, a3) || a3 == 0 || a3 > MAILBOX_CAPACITY as u64 {
                return u64::MAX;
            }
            if mailbox_send(a1 as usize, a2 as *const u8, a3) {
                a3
            } else {
                u64::MAX
            }
        }
        SYS_IPC_RECV => {
            if !user_range_ok(a1, a2) || a2 == 0 || a2 > 4096 {
                return u64::MAX;
            }
            // Blocking receive, implemented as a yield loop (the
            // sender runs during our yields). Bounded by ~1000
            // LAPIC ticks (~10 s) so a broken peer surfaces as -1
            // instead of a hang; a yield-count bound would depend
            // on how fast this CPU happens to context-switch.
            let start = LAPIC_TICKS.load(Ordering::Relaxed);
            loop {
                let got = mailbox_recv(cur, a1 as *mut u8, a2);
                if got != u64::MAX {
                    return got;
                }
                if LAPIC_TICKS.load(Ordering::Relaxed).wrapping_sub(start) >= 1000 {
                    return u64::MAX;
                }
                scheduler_yield();
            }
        }
        _ => u64::MAX,
    }
}

core::arch::global_asm!(
    ".global syscall_entry",
    "syscall_entry:",
    "swapgs",
    "mov [rip + SYSCALL_USER_RSP], rsp",
    "mov rsp, [rip + SYSCALL_KERNEL_RSP]",
    "push r11",
    "push rcx",
    "push r10",
    "push r9",
    "push r8",
    "push rdx",
    "push rsi",
    "push rdi",
    "push rbp",
    "mov rbp, rsp",
    "mov r8, rsi",
    "mov r9, rdx",
    "mov r10, rdi",
    "mov rdi, rax",
    "mov rsi, r10",
    "mov rdx, r8",
    "mov rcx, r9",
    "and rsp, -16",
    "call syscall_dispatch",
    "mov rsp, rbp",
    "pop rbp",
    "pop rdi",
    "pop rsi",
    "pop rdx",
    "pop r8",
    "pop r9",
    "pop r10",
    "pop rcx",
    "pop r11",
    "mov rsp, [rip + SYSCALL_USER_RSP]",
    "swapgs",
    "sysretq",
    ".global user_start_tramp",
    "user_start_tramp:",
    "iretq",
);

extern "C" {
    /// Defined in the asm block above (address taken only).
    fn syscall_entry();
    /// Defined in the asm block above (address taken only).
    fn user_start_tramp();
}

// ---------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------

#[no_mangle]
// Firmware entry points cannot be `unsafe fn` (the caller is UEFI
// firmware); the spec guarantees valid table/handle pointers, which
// the SAFETY comment in the body relies on.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub extern "efiapi" fn efi_main(image_handle: Handle, system_table: *mut SystemTable) -> Status {
    // SAFETY: the UEFI specification guarantees that firmware hands the
    // entry point a valid EFI_SYSTEM_TABLE pointer (and the image
    // handle). `boot` performs every other firmware access through
    // null-checked, layout-asserted tables.
    unsafe { boot(image_handle, system_table) }
}

/// Kernel boot sequence.
///
/// # Safety
/// `system_table` must point to a valid `EFI_SYSTEM_TABLE` and
/// `image_handle` to this image's handle, as guaranteed by UEFI
/// firmware when it invokes the entry point.
unsafe fn boot(image_handle: Handle, system_table: *mut SystemTable) -> Status {
    disable_interrupts();
    SerialPort::init();
    let mut serial = SerialPort;

    let _ = writeln!(
        serial,
        "SuperOS 0.9.0 (M09 Process Isolation and Security) starting on x86_64"
    );
    // Firmware table pointers (diagnostics for the EBS/AP interaction).
    let mut fw_gdt = TablePointer::new(0, 0);
    let mut fw_idt = TablePointer::new(0, 0);
    unsafe {
        sgdt(&mut fw_gdt);
        sidt(&mut fw_idt);
    }
    // TablePointer is packed: copy fields out before formatting.
    let (fw_gdt_base, fw_gdt_limit, fw_idt_base, fw_idt_limit) =
        (fw_gdt.base, fw_gdt.limit, fw_idt.base, fw_idt.limit);
    let _ = writeln!(
        serial,
        "M03: fw gdt base={:#x} limit={} idt base={:#x} limit={}",
        fw_gdt_base, fw_gdt_limit, fw_idt_base, fw_idt_limit
    );
    if system_table.is_null() {
        let _ = writeln!(serial, "FATAL: null system table");
        hang_forever();
    }
    let st = unsafe { &*system_table };
    if st.boot_services.is_null() {
        let _ = writeln!(serial, "FATAL: null boot services table");
        hang_forever();
    }
    let bs = unsafe { &*st.boot_services };

    // Firmware identification (diagnostics only).
    let _ = write!(serial, "firmware: ");
    if !st.firmware_vendor.is_null() {
        let mut p = st.firmware_vendor;
        loop {
            let c = unsafe { *p };
            if c == 0 {
                break;
            }
            let ch = if c < 128 { c as u8 as char } else { '?' };
            let _ = write!(serial, "{}", ch);
            p = unsafe { p.add(1) };
        }
    }
    let _ = writeln!(serial, " rev {:#x}", st.firmware_revision);

    con_print(st.con_out, "SuperOS kernel booting...\r\n");

    // Memory map. A static buffer avoids needing a heap this early.
    static mut MEM_MAP: [u8; MEMORY_MAP_CAPACITY] = [0; MEMORY_MAP_CAPACITY];
    let map_ptr = core::ptr::addr_of_mut!(MEM_MAP) as *mut u8;
    let mut mem_map_len = 0usize;
    let mut mem_map_desc_size = 0usize;
    match unsafe { fetch_memory_map(bs, map_ptr, MEMORY_MAP_CAPACITY) } {
        Some((size, _key, desc_size)) => {
            mem_map_len = size;
            mem_map_desc_size = desc_size;
            let bytes = unsafe { core::slice::from_raw_parts(map_ptr, size) };
            let summary = memory_map_summary(bytes, desc_size);
            let _ = writeln!(
                serial,
                "memmap: {} entries, descriptor {} bytes",
                summary.entries, desc_size
            );
            let _ = writeln!(
                serial,
                "memmap: usable {} MiB of {} MiB total",
                summary.usable_bytes() / 1024 / 1024,
                summary.total_bytes() / 1024 / 1024
            );
        }
        None => {
            let _ = writeln!(serial, "memmap: GetMemoryMap failed");
        }
    }

    let gop_ready = draw_pattern(&mut serial, bs);

    // Hand the machine over first, while firmware state is pristine
    // (rationale at the M02+M03 setup below). The map key can go
    // stale if firmware allocates in between, so re-fetch and retry.
    let mut exited = false;
    for _ in 0..8 {
        if let Some((size, key, desc_size)) =
            unsafe { fetch_memory_map(bs, map_ptr, MEMORY_MAP_CAPACITY) }
        {
            // Keep the snapshot the successful exit used: the map
            // buffer now holds exactly this fetch's descriptors.
            mem_map_len = size;
            mem_map_desc_size = desc_size;
            let status = unsafe { (bs.exit_boot_services)(image_handle, key) };
            if status == EFI_SUCCESS {
                exited = true;
                break;
            }
        }
    }
    if !exited {
        let _ = writeln!(serial, "ERROR: ExitBootServices failed");
        hang_forever();
    }
    let _ = writeln!(serial, "boot services exited; kernel in control");
    disable_interrupts(); // firmware may have returned with IF=1

    // M02+M03 CPU control: our GDT, IDT, PIC/PIT, page tables, APIC
    // and SMP bring-up. This runs after ExitBootServices on purpose:
    // firmware's MpInitLib wakes APs with INIT/SIPI during its exit
    // path, and its wakeup stub triple-faults once our GDT/IDT/PIC
    // replace the firmware ones (CI runs 52701342059, 52701557352,
    // 52701825838 — AP executing the stub at physical 0x87000 with
    // IDTR reset to 0). Exiting with pristine firmware state is
    // clean; afterwards firmware never runs again. Interrupts stay
    // disabled (set at entry, re-asserted after the exit), so no
    // delivery can land between ExitBootServices and our lidt.
    build_and_load_idt(&mut serial);
    load_gdt(&mut serial);

    pic_remap_and_mask_all();
    pit_program_100hz();
    let _ = writeln!(
        serial,
        "M02: PIC remapped (IRQ0-7 -> vectors 32-39), PIT at 100 Hz"
    );

    // SAFETY: interrupts are disabled; running code/stack/framebuffer
    // remain at identical addresses under the identity map.
    unsafe { enable_identity_paging() };
    let _ = writeln!(
        serial,
        "M02: paging enabled (identity map 0..4 GiB, 1 GiB pages)"
    );

    // ---- M06: carve the heap arena from the memory-map snapshot.
    // Identity paging is live, so the conventional-memory region
    // is directly reachable; the MEM_MAP snapshot in the static
    // buffer is still valid (conventional memory stays free
    // after ExitBootServices).
    let heap_ok = init_kernel_heap(&mut serial, map_ptr, mem_map_len, mem_map_desc_size);
    let mut retained_heap_string = String::new();
    if heap_ok {
        retained_heap_string = heap_self_test(&mut serial);
    }

    // ---- M03: CPUID + LAPIC/IOAPIC init + SMP bring-up ----
    // Firmware has exited by now (see the boot-order note at the
    // M02+M03 setup), so the INIT/SIPI below cannot collide with
    // firmware's own AP management. Our identity paging is live,
    // making APIC MMIO directly reachable at its physical address.
    let leaf0 = cpuid_count(0, 0);
    let max_leaf = leaf0.eax;
    let features = if max_leaf >= 1 {
        let regs = cpuid_count(1, 0);
        parse_leaf1(regs.edx, regs.ecx, regs.ebx)
    } else {
        superos_kernel::CpuFeatures::default()
    };
    let ext_max = cpuid_count(0x8000_0000, 0).eax;
    let ext_features = if ext_max >= 0x8000_0001 {
        parse_extended_leaf(cpuid_count(0x8000_0001, 0).edx)
    } else {
        superos_kernel::ExtendedFeatures::default()
    };
    let (phys_bits, virt_bits) = if ext_max >= 0x8000_0008 {
        parse_address_sizes(cpuid_count(0x8000_0008, 0).eax)
    } else {
        (0, 0)
    };
    let leaf_b_logical = if max_leaf >= 0xB {
        parse_logical_processors(cpuid_count(0xB, 0).ebx)
    } else {
        0
    };
    let brand = if ext_max >= 0x8000_0004 {
        let paint = |leaf: u32| {
            let r = cpuid_count(leaf, 0);
            [r.eax, r.ebx, r.ecx, r.edx]
        };
        brand_string([paint(0x8000_0002), paint(0x8000_0003), paint(0x8000_0004)])
    } else {
        [0u8; 48]
    };
    let brand_len = brand.iter().position(|&b| b == 0).unwrap_or(brand.len());
    let brand_text = core::str::from_utf8(&brand[..brand_len])
        .unwrap_or("")
        .trim();
    let _ = writeln!(serial, "M03: cpu0 '{}'", brand_text);
    let _ = writeln!(
        serial,
        "M03: features apic={} x2apic={} tsc={} msr={} htt={} max_ids={} leafB_logical={} long_mode={} nx={} syscall={} phys_bits={} virt_bits={}",
        features.has_apic,
        features.has_x2apic,
        features.has_tsc,
        features.has_msr,
        features.hyperthreading,
        features.max_logical_apic_ids,
        leaf_b_logical,
        ext_features.has_long_mode,
        ext_features.has_nx,
        ext_features.has_syscall,
        phys_bits,
        virt_bits
    );

    let cpu_count = if leaf_b_logical > 1 {
        leaf_b_logical
    } else if u32::from(features.max_logical_apic_ids) > 1 {
        u32::from(features.max_logical_apic_ids)
    } else {
        1
    }
    .min(MAX_CPUS as u32)
    .max(1);

    let mut lapic_ready = false;
    let mut ioapic_route_ok = false;
    if features.has_apic && ext_features.has_long_mode {
        // LAPIC base from IA32_APIC_BASE; we always drive the xAPIC
        // MMIO window (x2APIC mode is reported, not enabled, in M03).
        let apic_base_msr = rdmsr(0x1B);
        let lapic_base = apic_base_msr & 0xFFFF_F000;
        let x2apic_mode = apic_base_msr & (1 << 10) != 0;
        LAPIC_BASE_ADDR.store(lapic_base, Ordering::Relaxed);
        let apic = Apic::new(lapic_base);
        // Enable the BSP LAPIC: spurious vector 255, LINT/error masked.
        apic.write(LAPIC_ESR, 0);
        let _ = apic.read(LAPIC_ESR);
        apic.write(LAPIC_SVR, 0x100 | 255);
        // LINT0 stays as firmware left it: the legacy PIC reaches the
        // BSP as ExtINT through LINT0, and the IRQ0 self-test depends
        // on that path. APs mask their own LINTs in ap_entry.
        apic.write(LAPIC_LVT_ERROR, 0x1_0000);
        let _ = writeln!(
            serial,
            "M03: LAPIC id={} version={:#x} base={:#x} x2apic_mode={} (xAPIC MMIO used)",
            apic.id(),
            apic.version(),
            lapic_base,
            x2apic_mode
        );

        // IOAPIC discovery + M07 IRQ routing (IRQ0/IRQ1 -> BSP).
        let ioapic = Ioapic::new(IOAPIC_BASE_ADDR);
        let ioapic_id = ioapic.id();
        let ioapic_version = ioapic.version();
        let ioapic_entries = ioapic.redirection_entries();
        let _ = writeln!(
            serial,
            "M03: IOAPIC id={} version={:#x} redirection_entries={}",
            ioapic_id, ioapic_version, ioapic_entries
        );
        if ioapic_entries >= 2 {
            let dest_apic = apic.id() as u8;
            let pit_routed = ioapic.route(IRQ_PIT, VECTOR_IRQ0, dest_apic, false);
            let kbd_routed = ioapic.route(IRQ_PS2_KEYBOARD, VECTOR_IRQ1, dest_apic, true);
            ioapic_route_ok = pit_routed && kbd_routed;
            if ioapic_route_ok {
                IOAPIC_ACTIVE.store(true, Ordering::Release);
            }
            let _ = writeln!(
                serial,
                "M07: IOAPIC routed IRQ0->vector32 (dest APIC {}), IRQ1->vector33 masked pending ps2 init, verified={}",
                dest_apic, ioapic_route_ok
            );
        } else {
            let _ = writeln!(
                serial,
                "M07: IOAPIC routing skipped ({} redirection entries)",
                ioapic_entries
            );
        }

        // Frequency calibration (best effort; fallbacks keep boot alive).
        let tsc_hz = calibrate_tsc_hz();
        let lapic_hz = calibrate_lapic_hz(&apic, tsc_hz);
        let _ = writeln!(
            serial,
            "M03: calibration tsc={} Hz lapic_timer={} Hz",
            tsc_hz, lapic_hz
        );
        let lapic_init_10ms = if lapic_hz >= 100 {
            (lapic_hz / 100) as u32
        } else {
            1_000_000
        };
        apic.write(LAPIC_TIMER_INIT, lapic_init_10ms);
        apic.write(LAPIC_LVT_TIMER, 64 | (1 << 17)); // vector 64, periodic
        let _ = writeln!(
            serial,
            "M03: LAPIC timer armed (vector 64, periodic, initial count {})",
            lapic_init_10ms
        );
        lapic_ready = true;

        // AP bring-up: one AP at a time through the shared trampoline.
        // Patch offsets come from the trampoline build (see
        // scripts/build-trampoline.sh): the imm32 of `movl $imm32, %eax`
        // (cr3_slot) and of `ljmp $0x18, $imm32` (entry_slot).
        const CR3_IMM_OFFSET: u64 = 0x67;
        const ENTRY_IMM_OFFSET: u64 = 0x88;
        unsafe {
            core::ptr::copy_nonoverlapping(
                TRAMPOLINE_BIN.as_ptr(),
                AP_TRAMPOLINE_ADDR as *mut u8,
                TRAMPOLINE_BIN.len(),
            );
            let cr3 = read_cr3();
            core::ptr::write_unaligned(
                (AP_TRAMPOLINE_ADDR + CR3_IMM_OFFSET) as *mut u32,
                cr3 as u32,
            );
            core::ptr::write_unaligned(
                (AP_TRAMPOLINE_ADDR + ENTRY_IMM_OFFSET) as *mut u32,
                ap_entry as *const () as usize as u32,
            );
        }
        let _ = writeln!(
            serial,
            "M03: trampoline at {:#x} ({} bytes), cr3={:#x} entry={:#x}",
            AP_TRAMPOLINE_ADDR,
            TRAMPOLINE_BIN.len(),
            read_cr3(),
            ap_entry as *const () as usize
        );
        let ms_cycles = if tsc_hz > 0 { tsc_hz / 1000 } else { 1_000_000 };
        let mut online: u32 = 1; // the BSP
        for dest_id in 1..cpu_count {
            if !apic.send_init(dest_id) {
                let _ = writeln!(serial, "M03: AP {} INIT not delivered (ICR busy)", dest_id);
                continue;
            }
            wait_tsc_cycles(10 * ms_cycles);
            let _ = apic.send_sipi(dest_id, AP_TRAMPOLINE_VECTOR);
            wait_tsc_cycles(ms_cycles);
            let _ = apic.send_sipi(dest_id, AP_TRAMPOLINE_VECTOR);
            // Poll for the AP long-mode handshake (bounded ~100 ms).
            let start = rdtsc();
            while rdtsc().wrapping_sub(start) < 100 * ms_cycles {
                if AP_ONLINE[dest_id as usize].load(Ordering::Relaxed) {
                    break;
                }
                core::hint::spin_loop();
            }
            if AP_ONLINE[dest_id as usize].load(Ordering::Relaxed) {
                online += 1;
                let _ = writeln!(
                    serial,
                    "M03: AP {} online (LAPIC id {})",
                    online - 1,
                    dest_id
                );
            } else {
                let _ = writeln!(serial, "M03: AP {} did not start (timeout)", dest_id);
            }
        }
        let _ = writeln!(
            serial,
            "M03: CPUs online: {}/{} (BSP + APs)",
            online, cpu_count
        );
    } else {
        let _ = writeln!(
            serial,
            "M03: APIC/long-mode unavailable - single core only (apic={} long_mode={})",
            features.has_apic, ext_features.has_long_mode
        );
    }

    // ---- M08: ATA PIO + GPT/FAT32/VFS mount (interrupts still off;
    // the polling driver needs no IRQ). The mount is retained in
    // `_storage_vfs` for the rest of boot; later milestones will
    // expose it to tasks once locking/syscalls catch up.
    let storage_vfs = storage_init(&mut serial);
    let storage_ready = storage_vfs.is_some();
    let _storage_vfs = storage_vfs;

    // ---- M07: PS/2 keyboard init + device registry (before first sti,
    // so the decoder self-test cannot race the IRQ1 handler).
    let ps2_ready = ps2_init(&mut serial);
    if ps2_ready {
        if ioapic_route_ok {
            Ioapic::new(IOAPIC_BASE_ADDR).set_masked(IRQ_PS2_KEYBOARD, false);
            let _ = writeln!(
                serial,
                "M07: ps2 keyboard IRQ1 unmasked via IOAPIC vector 33"
            );
        } else {
            unsafe { outb(0x21, 0xFD) }; // master PIC: unmask IRQ1 only
            let _ = writeln!(
                serial,
                "M07: ps2 keyboard IRQ1 unmasked via legacy PIC (IOAPIC routing unavailable)"
            );
        }
    }
    driver_framework_init(
        &mut serial,
        lapic_ready,
        ioapic_route_ok,
        gop_ready,
        ps2_ready,
        storage_ready,
    );
    let ps2_decoder_ok = if ps2_ready {
        ps2_decoder_self_test(&mut serial)
    } else {
        false
    };

    // M02 self-test 1: the IDT/politics exception path. Our #BP handler
    // logs and returns, so execution resumes at the next instruction.
    let _ = writeln!(serial, "M02: triggering int3 self-test");
    unsafe {
        asm!("int3", options(nomem, nostack, preserves_flags));
    }
    let _ = writeln!(serial, "M02: int3 returned - exception path verified");

    // M02 self-test 2: the timer interrupt path. IRQ0 arrives via
    // the IOAPIC (vector 32, entry already unmasked, PIC fully
    // masked) when M07 routing verified, else via legacy PIC
    // ExtINT exactly as in M02. The wait is bounded (hlt also
    // wakes on the LAPIC timer): on an IOAPIC timeout we dump the
    // entry/LAPIC state and fall back to the legacy PIC path so
    // a routing problem degrades instead of hanging boot.
    if !ioapic_route_ok {
        let pic_mask: u8 = if ps2_ready { 0xFC } else { 0xFE };
        unsafe { outb(0x21, pic_mask) }; // master PIC: unmask IRQ0 (+IRQ1 if ps2)
    }
    enable_interrupts();
    let _ = writeln!(serial, "M02: waiting for timer ticks (IRQ0)...");
    let mut attempts = 0u32;
    while TICKS.load(Ordering::Relaxed) < 20 && attempts < 200 {
        unsafe {
            asm!("hlt", options(nomem, nostack, preserves_flags));
        }
        attempts += 1;
    }
    let mut used_pic_fallback = false;
    if TICKS.load(Ordering::Relaxed) < 20 && ioapic_route_ok {
        let (entry_lo, entry_hi) = Ioapic::new(IOAPIC_BASE_ADDR).read_entry(IRQ_PIT);
        let lapic_base = LAPIC_BASE_ADDR.load(Ordering::Relaxed);
        let (irr1, isr1, tpr, svr, lint0) = if lapic_base != 0 {
            let lapic = Apic::new(lapic_base);
            (
                lapic.read(0x210),
                lapic.read(0x110),
                lapic.read(0x080),
                lapic.read(LAPIC_SVR),
                lapic.read(LAPIC_LINT0),
            )
        } else {
            (0, 0, 0, 0, 0)
        };
        let _ = writeln!(
            serial,
            "M07: IRQ0 IOAPIC timeout ticks={} entry0={:#x}/{:#x} irr1={:#x} isr1={:#x} tpr={:#x} svr={:#x} lint0={:#x} (falling back to legacy PIC)",
            TICKS.load(Ordering::Relaxed),
            entry_lo,
            entry_hi,
            irr1,
            isr1,
            tpr,
            svr,
            lint0
        );
        Ioapic::new(IOAPIC_BASE_ADDR).set_masked(IRQ_PIT, true);
        IOAPIC_ACTIVE.store(false, Ordering::Release);
        let pic_mask: u8 = if ps2_ready { 0xFC } else { 0xFE };
        unsafe { outb(0x21, pic_mask) }; // legacy PIC: unmask IRQ0 (+IRQ1 if ps2)
        used_pic_fallback = true;
        attempts = 0;
        while TICKS.load(Ordering::Relaxed) < 20 && attempts < 500 {
            unsafe {
                asm!("hlt", options(nomem, nostack, preserves_flags));
            }
            attempts += 1;
        }
    }
    disable_interrupts();
    if ioapic_route_ok && !used_pic_fallback {
        Ioapic::new(IOAPIC_BASE_ADDR).set_masked(IRQ_PIT, true);
    } else {
        let pic_mask: u8 = if ps2_ready { 0xFD } else { 0xFF };
        unsafe { outb(0x21, pic_mask) }; // re-mask IRQ0 (keep IRQ1 if ps2)
    }
    let irq_source = if used_pic_fallback {
        "PIC-fallback"
    } else if ioapic_route_ok {
        "IOAPIC"
    } else {
        "PIC"
    };
    let _ = writeln!(
        serial,
        "M02: timer IRQ0 fired {} ticks at ~100 Hz - IDT/{} verified",
        TICKS.load(Ordering::Relaxed),
        irq_source
    );
    // ---- M04: preemptive round-robin scheduler (BSP) ----
    // Workers are created with interrupts off; enabling them lets
    // the LAPIC timer (vector 64, ~10 ms) start preempting between
    // the bootstrap task (0) and workers 1..BSP_TASK_COUNT.
    scheduler_init();
    for id in 1..USER_FIRST_TASK_ID {
        create_task(id, worker_main);
    }
    // Arm the SYSCALL gate (M05 mechanism): STAR derives the
    // SYSRET selectors from the kernel data selector (see the
    // GDT layout in lib.rs).
    {
        wrmsr(
            0xC000_0081,
            syscall_star_msr(KERNEL_CODE_SELECTOR, KERNEL_DATA_SELECTOR),
        );
        wrmsr(0xC000_0082, syscall_entry as *const () as u64); // LSTAR
        wrmsr(0xC000_0084, 0x600); // SFMASK: clear IF + DF on entry
        wrmsr(0xC000_0080, rdmsr(0xC000_0080) | 1); // EFER.SCE
        wrmsr(0xC000_0102, 0); // KERNEL_GS_BASE (swapgs target; unused yet)
    }
    // M09: three ring-3 tasks, each in its own address space.
    create_user_task(
        ALPHA_TASK_ID,
        0,
        GENERIC_PROGRAM,
        &ALPHA_MAGIC.to_le_bytes(),
    );
    create_user_task(BETA_TASK_ID, 1, GENERIC_PROGRAM, &BETA_MAGIC.to_le_bytes());
    create_user_task(ATTACKER_TASK_ID, 2, ATTACKER_PROGRAM, b"");
    let _ = writeln!(
        serial,
        "M04: scheduler starting (preemptive round-robin, quantum {} LAPIC ticks, {} BSP tasks)",
        QUANTUM_TICKS, BSP_TASK_COUNT
    );
    enable_interrupts();
    // Let every task run for a measured window (~1.5 s of LAPIC
    // ticks). The bootstrap task is preempted while waiting here.
    let window_start = LAPIC_TICKS.load(Ordering::Relaxed);
    while LAPIC_TICKS
        .load(Ordering::Relaxed)
        .wrapping_sub(window_start)
        < 150
    {
        unsafe {
            asm!("hlt", options(nomem, nostack, preserves_flags));
        }
    }
    for (id, task) in TASKS.iter().take(BSP_TASK_COUNT).enumerate() {
        let _ = writeln!(
            serial,
            "M04: task {} ticks={} switches_in={} work={}",
            id,
            task.ticks.load(Ordering::Relaxed),
            task.switches_in.load(Ordering::Relaxed),
            task.work.load(Ordering::Relaxed)
        );
    }
    let mut ap_progress = true;
    for id in 1..MAX_CPUS {
        if AP_ONLINE[id].load(Ordering::Relaxed) {
            let counter = AP_WORK_COUNTERS[id].load(Ordering::Relaxed);
            let _ = writeln!(serial, "M04: AP {} pinned worker counter={}", id, counter);
            if counter == 0 {
                ap_progress = false;
            }
        }
    }
    let _ = writeln!(
        serial,
        "M04: scheduler verified (BSP preemption + AP pinned workers progress={})",
        ap_progress
    );

    // ---- M09: verify process isolation ----
    // Alpha/beta proved their private data pages by leaving
    // their preset magic in both dwords (checked here through
    // the supervisor alias, against the exact preset values —
    // a shared-page bug overwrites the peer's preset and fails
    // these comparisons even if the programs' self-checks pass).
    // The attacker must have reported its rejected bad-pointer
    // syscall over IPC and then been terminated by its
    // supervisor-memory write fault, recorded per-task.
    let _ = writeln!(
        serial,
        "M09: verifying isolation (alpha/beta data pages, attacker IPC + fault)..."
    );
    let mut evil = [0u8; MAILBOX_CAPACITY];
    let mut evil_len: u64 = u64::MAX;
    let evil_start = LAPIC_TICKS.load(Ordering::Relaxed);
    while LAPIC_TICKS.load(Ordering::Relaxed).wrapping_sub(evil_start) < 300 {
        evil_len = mailbox_recv(0, evil.as_mut_ptr(), MAILBOX_CAPACITY as u64);
        if evil_len != u64::MAX {
            break;
        }
        scheduler_yield();
    }
    let alpha_done = TASKS[ALPHA_TASK_ID].state.load(Ordering::Relaxed) == TASK_FINISHED;
    let beta_done = TASKS[BETA_TASK_ID].state.load(Ordering::Relaxed) == TASK_FINISHED;
    let alpha_magic_ok = user_data_word(0, 0) == ALPHA_MAGIC && user_data_word(0, 1) == ALPHA_MAGIC;
    let beta_magic_ok = user_data_word(1, 0) == BETA_MAGIC && user_data_word(1, 1) == BETA_MAGIC;
    let _ = writeln!(
        serial,
        "M09: user tasks alpha/finished={} magic_ok={} beta/finished={} magic_ok={}",
        alpha_done, alpha_magic_ok, beta_done, beta_magic_ok
    );
    let evil_ok = evil_len == 8 && &evil[0..4] == b"EVIL" && evil[4] == b'R';
    let _ = writeln!(
        serial,
        "M09: attacker bad-pointer syscall rejected ok={} (ipc payload len={})",
        evil_ok, evil_len
    );
    let fault_va = TASKS[ATTACKER_TASK_ID].fault_va.load(Ordering::Relaxed);
    let fault_err = TASKS[ATTACKER_TASK_ID].fault_err.load(Ordering::Relaxed);
    let fault_rip = TASKS[ATTACKER_TASK_ID].fault_rip.load(Ordering::Relaxed);
    let fault_ok = TASKS[ATTACKER_TASK_ID].state.load(Ordering::Relaxed) == TASK_FAULTED
        && fault_va == 0x10_0000
        && fault_was_user_access(fault_err)
        && fault_was_write(fault_err)
        && fault_err & 0b111 == 0b111 // present supervisor page, user write
        && (USER_CODE_VADDR..USER_VADDR_LIMIT).contains(&fault_rip);
    let _ = writeln!(
        serial,
        "M09: attacker supervisor-write fault terminated task ok={} va={:#x} err={:#x} rip={:#x}",
        fault_ok, fault_va, fault_err, fault_rip
    );
    let isolation_ok =
        alpha_done && beta_done && alpha_magic_ok && beta_magic_ok && evil_ok && fault_ok;
    let _ = writeln!(
        serial,
        "M09: isolation verified ok={} (per-task CR3, fault kills user task, syscall pointers validated)",
        isolation_ok
    );

    if heap_ok {
        let heap_stats = KERNEL_ALLOCATOR.stats();
        let _ = writeln!(
            serial,
            "M06: heap retained '{}' ({} bytes, live_allocations={} after scheduler/syscall phases)",
            retained_heap_string.as_str(),
            retained_heap_string.len(),
            heap_stats.live_allocations
        );
    }

    let _ = writeln!(
        serial,
        "M07: devices initialized={}/{} ps2_decoder_ok={}",
        device_registry_initialized_count(),
        device_registry_count(),
        ps2_decoder_ok
    );

    let _ = writeln!(
        serial,
        "M08: storage+vfs ready={} (ATA PIO disk, FAT32 ESP mounted via VFS)",
        storage_ready
    );

    let _ = writeln!(
        serial,
        "M09: processes ready={} (3 ring-3 tasks under per-task CR3 isolation)",
        isolation_ok
    );

    let _ = writeln!(
        serial,
        "M03: LAPIC timer fired {} ticks on vector 64 during the IRQ0 window",
        LAPIC_TICKS.load(Ordering::Relaxed)
    );

    let _ = writeln!(serial, "{}", BOOT_OK_MARKER);
    debug_exit(0x10);
    hang_forever()
}

// ---------------------------------------------------------------------
// Panic path (report over serial, then stop the CPU)
// ---------------------------------------------------------------------

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    SerialPort::init();
    let mut serial = SerialPort;
    let _ = write!(serial, "\r\nSUPEROS PANIC: {}", info.message());
    if let Some(location) = info.location() {
        let _ = write!(
            serial,
            " at {}:{}:{}",
            location.file(),
            location.line(),
            location.column()
        );
    }
    let _ = writeln!(serial);
    debug_exit(0xEE);
    hang_forever()
}
