//! SuperOS kernel binary — UEFI application entry point (M02).
//!
//! Boot flow:
//! 1. Bring up COM1 serial logging; print firmware info + hello line.
//! 2. Fetch and summarise the UEFI memory map; draw the GOP test pattern.
//! 3. Install our own GDT (lgdt + segment reloads) and IDT (lidt) with
//!    assembly stubs for vectors 0-47.
//! 4. Remap the legacy PICs (IRQ0-7 -> vectors 32-39), mask all IRQs,
//!    and program the PIT channel 0 at ~100 Hz.
//! 5. Enable paging with our own page tables (identity map, 0-4 GiB
//!    via 1 GiB pages) — addresses the firmware left us with stay valid.
//! 6. `ExitBootServices`.
//! 7. Self-tests: `int3` proves the IDT exception path (handler resumes);
//!    unmasking IRQ0 + `sti` + `hlt` proves the timer interrupt path.
//! 8. Emit the boot-success marker on serial and halt.

#![no_std]
#![no_main]
// UEFI struct layouts must mirror the firmware ABI exactly, including
// fields these milestones do not read yet.
#![allow(dead_code)]

use core::arch::asm;
use core::ffi::c_void;
use core::fmt::{self, Write as _};
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicU64, Ordering};
use superos_kernel::{
    huge_1gib_entry, make_idt_entry, memory_map_summary, pack_pixel, TablePointer, BOOT_OK_MARKER,
    IDT_GATE_INTERRUPT, KERNEL_CODE_SELECTOR, KERNEL_DATA_SELECTOR, KERNEL_GDT, PAGE_PRESENT,
    PAGE_WRITABLE, PIXEL_FORMAT_BGR, PIXEL_FORMAT_RGB,
};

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
fn draw_pattern(serial: &mut SerialPort, bs: &BootServices) {
    let mut iface: *mut c_void = core::ptr::null_mut();
    let status = unsafe { (bs.locate_protocol)(&GOP_GUID, core::ptr::null(), &mut iface) };
    if status != EFI_SUCCESS || iface.is_null() {
        let _ = writeln!(serial, "gop: not available (status {:#x})", status);
        return;
    }
    let gop = unsafe { &*(iface as *const GraphicsOutput) };
    if gop.mode.is_null() {
        let _ = writeln!(serial, "gop: null mode pointer");
        return;
    }
    let mode = unsafe { &*gop.mode };
    if mode.info.is_null() {
        let _ = writeln!(serial, "gop: null mode info pointer");
        return;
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
        return;
    }
    if format != PIXEL_FORMAT_BGR && format != PIXEL_FORMAT_RGB {
        let _ = writeln!(serial, "gop: unsupported pixel format, skipping pattern");
        return;
    }
    if mode.frame_buffer_base == 0 || mode.frame_buffer_size == 0 {
        let _ = writeln!(serial, "gop: no linear framebuffer (BltOnly mode?)");
        return;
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
}

// ---------------------------------------------------------------------
// CPU foundations (M02): GDT, IDT, PIC/PIT, paging
// ---------------------------------------------------------------------

static KERNEL_GDT_TABLE: [u64; 5] = KERNEL_GDT;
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

unsafe fn lgdt(pointer: *const TablePointer) {
    asm!("lgdt [{ptr}]", ptr = in(reg) pointer, options(nostack, preserves_flags));
}

unsafe fn lidt(pointer: *const TablePointer) {
    asm!("lidt [{ptr}]", ptr = in(reg) pointer, options(nostack, preserves_flags));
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
    let base = core::ptr::addr_of!(KERNEL_GDT_TABLE).addr() as u64;
    let pointer = TablePointer::gdt(base, KERNEL_GDT_TABLE.len());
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
    let pointer = TablePointer::idt(idt.addr() as u64);
    // SAFETY: `pointer` describes the static IDT_ENTRIES table, which
    // outlives the call and is never moved afterwards.
    unsafe { lidt(&pointer) };
    let _ = writeln!(serial, "M02: IDT loaded (vectors 0-47 installed)");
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
        for i in 0..4u64 {
            (*tables).pdpt[i as usize] = huge_1gib_entry(i << 30);
        }
        (*tables).pml4[0] = pdpt_base | PAGE_PRESENT | PAGE_WRITABLE;

        asm!("mov cr3, {addr}", addr = in(reg) base, options(nomem, nostack, preserves_flags));

        let mut cr4: u64;
        asm!("mov {dst}, cr4", dst = out(reg) cr4, options(nomem, nostack, preserves_flags));
        cr4 |= 1 << 5; // PAE
        asm!("mov cr4, {src}", src = in(reg) cr4, options(nomem, nostack, preserves_flags));

        let mut cr0: u64;
        asm!("mov {dst}, cr0", dst = out(reg) cr0, options(nomem, nostack, preserves_flags));
        cr0 |= (1 << 31) | (1 << 16); // PG | WP (PE stays set)
        asm!("mov cr0, {src}", src = in(reg) cr0, options(nomem, nostack, preserves_flags));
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

/// Rust side of the interrupt common stub. Vector 32 (timer IRQ) ticks
/// and EOIs; vector 3 (#BP) logs and returns so execution resumes;
/// every other exception is fatal in M02 and halts the machine.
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
            unsafe { outb(0x20, 0x20) }; // EOI to master PIC
        }
        33..=47 => {
            // Vectors 39 (IRQ7) and 47 (IRQ15) also signal spurious
            // interrupts, which must not be EOI'd.
            if frame.vector != 39 && frame.vector != 47 {
                unsafe {
                    if frame.vector >= 40 {
                        outb(0xA0, 0x20); // EOI to slave PIC first
                    }
                    outb(0x20, 0x20); // then to master PIC
                }
            }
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
        "SuperOS 0.2.0 (M02 CPU Foundations) starting on x86_64"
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
    match unsafe { fetch_memory_map(bs, map_ptr, MEMORY_MAP_CAPACITY) } {
        Some((size, _key, desc_size)) => {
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

    draw_pattern(&mut serial, bs);

    // M02 CPU foundations: our GDT, IDT, PIC/PIT, and page tables.
    // All of this is compatible with the firmware continuing to run
    // (flat segments, identity-mapped addresses) until ExitBootServices.
    // IDT first: if a later step faults (e.g. segment reload), our own
    // handler reports it instead of a silent firmware triple-fault reset.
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

    // Hand the machine over: leave firmware boot services for good.
    // The map key can go stale if firmware allocates in between, so
    // re-fetch the map and retry a few times.
    let mut exited = false;
    for _ in 0..8 {
        if let Some((_size, key, _desc)) =
            unsafe { fetch_memory_map(bs, map_ptr, MEMORY_MAP_CAPACITY) }
        {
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

    // M02 self-test 1: the IDT/politics exception path. Our #BP handler
    // logs and returns, so execution resumes at the next instruction.
    let _ = writeln!(serial, "M02: triggering int3 self-test");
    unsafe {
        asm!("int3", options(nomem, nostack, preserves_flags));
    }
    let _ = writeln!(serial, "M02: int3 returned - exception path verified");

    // M02 self-test 2: the timer interrupt path. Unmask IRQ0, enable
    // interrupts, and idle in hlt until the handler has ticked 20 times.
    unsafe { outb(0x21, 0xFE) }; // master PIC: unmask IRQ0 only
    enable_interrupts();
    let _ = writeln!(serial, "M02: waiting for timer ticks (IRQ0)...");
    while TICKS.load(Ordering::Relaxed) < 20 {
        unsafe {
            asm!("hlt", options(nomem, nostack, preserves_flags));
        }
    }
    disable_interrupts();
    unsafe { outb(0x21, 0xFF) }; // mask IRQ0 again
    let _ = writeln!(
        serial,
        "M02: timer IRQ0 fired {} ticks at ~100 Hz - IDT/PIC verified",
        TICKS.load(Ordering::Relaxed)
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
