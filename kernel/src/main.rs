//! SuperOS kernel binary — UEFI application entry point (M01).
//!
//! Boot flow implemented here:
//! 1. Bring up COM1 serial logging (works in QEMU and on real hardware
//!    with a serial port; harmless where absent).
//! 2. Print a hello line through the firmware console (`ConOut`).
//! 3. Fetch and summarise the UEFI memory map.
//! 4. Locate the Graphics Output Protocol and draw a test pattern
//!    directly into the linear framebuffer.
//! 5. `ExitBootServices`, emit the boot-success marker on serial, and
//!    halt. Later milestones (M02+) replace the halt with a full
//!    kernel initialisation sequence (GDT/IDT, paging, scheduler).

#![no_std]
#![no_main]
// UEFI struct layouts must mirror the firmware ABI exactly, including
// fields this milestone does not read yet.
#![allow(dead_code)]

use core::arch::asm;
use core::ffi::c_void;
use core::fmt::{self, Write as _};
use core::panic::PanicInfo;
use superos_kernel::{
    memory_map_summary, pack_pixel, BOOT_OK_MARKER, PIXEL_FORMAT_BGR, PIXEL_FORMAT_RGB,
};

type Status = usize;
type Handle = *mut c_void;

const EFI_SUCCESS: Status = 0;
const SERIAL_BASE: u16 = 0x3F8; // COM1
const DEBUG_EXIT_PORT: u16 = 0xF4; // QEMU isa-debug-exit (harmless elsewhere)

const MEMORY_MAP_CAPACITY: usize = 32 * 1024;

// ---------------------------------------------------------------------
// Raw port I/O (x86_64)
// ---------------------------------------------------------------------

unsafe fn outb(port: u16, value: u8) {
    asm!("out dx, al", in("dx") port, in("al") value, options(nomem, nostack, preserves_flags));
}

unsafe fn inb(port: u16) -> u8 {
    let value: u8;
    asm!("in al, dx", in("dx") port, out("al") value, options(nomem, nostack, preserves_flags));
    value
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
            outb(SERIAL_BASE + 2, 0xC7); // enable FIFO, clear RX/TX fifos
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
    unsafe {
        asm!("cli", options(nomem, nostack));
    }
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
    SerialPort::init();
    let mut serial = SerialPort;

    let _ = writeln!(
        serial,
        "SuperOS 0.1.0 (M01 Kernel Foundation) starting on x86_64"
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

    if exited {
        let _ = writeln!(serial, "boot services exited; kernel in control");
        let _ = writeln!(serial, "{}", BOOT_OK_MARKER);
        debug_exit(0x10);
    } else {
        let _ = writeln!(serial, "ERROR: ExitBootServices failed");
    }
    hang_forever()
}

// ---------------------------------------------------------------------
// Panic path (M01: report over serial, then stop the CPU)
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
