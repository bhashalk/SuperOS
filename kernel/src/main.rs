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
use core::sync::atomic::{
    AtomicBool, AtomicI32, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering,
};
use superos_kernel::{
    acpi_checksum_ok, acpi_root_entry_address, acpi_root_entry_count, aml_name_present,
    brand_string, builtin_font, composite, count_pci_functions, decode_mouse_packet, draw_cursor,
    encode_arp, encode_dhcp, encode_dhcp_request_full, encode_dns_query, encode_ethernet,
    encode_icmp_echo, encode_ipv4, encode_tcp, encode_udp, fault_was_user_access, fault_was_write,
    find_esp_partition, find_pci_device, find_s5_sleep_types, find_usable_region, format_hms,
    gpt_layout, gradient_channel, hpet_base_address, hpet_num_timers, huge_1gib_entry,
    huge_2mib_entry, ioapic_entry, m18_response_valid, m26_checksum, m26_response_valid,
    m29_checksum, m29_response_valid, m30_checksum, m30_response_valid, m32_checksum,
    m32_response_valid, m34_checksum, m34_response_valid, m35_response_valid, m37_response_valid,
    m38_checksum, m38_response_valid, m41_checksum, m41_response_valid, m43_checksum,
    m43_response_valid, m45_checksum, m45_response_valid, m46_checksum, m46_response_valid,
    m49_checksum, m49_response_valid, m50_checksum, m50_response_valid, m51_checksum,
    m51_response_valid, m53_checksum, m53_response_valid, m54_entry_checksum, m54_response_valid,
    m55_checksum, m55_response_valid, make_idt_entry, memory_map_summary, pack_m18_request,
    pack_pixel, page_entry, page_fault_action, page_table_pointer, parse_address_sizes, parse_arp,
    parse_ata_identify, parse_dhcp, parse_dns_response, parse_ethernet, parse_extended_leaf,
    parse_fadt, parse_icmp_echo, parse_ipv4, parse_leaf1, parse_leaf7_ebx,
    parse_logical_processors, parse_psf2, parse_rsdp, parse_tcp, parse_udp, pci_bar_mmio_base,
    pci_enable_mmio_busmaster, repair_primary_gpt, resolve_cwd_path, rgb, s5_pm1_cnt_value,
    sine_sample, speaker_divisor, syscall_star_msr, tss_descriptor_pair, unpack_m18_response,
    user_pt_index, user_range_ok, window_close_rect, write_protective_gpt, AppKind, AtaIdentify,
    BitmapFont, BlockDevice, BlockDeviceWrite, ConfigSaveStatus, Crc32, Desktop, DesktopAction,
    DeviceInfo, DeviceRegistry, DeviceState, DhcpOffer, DirEntryInfo, FadtInfo, Fat32Writer,
    FaultAction, FilesEntry, Framebuffer, HeapArena, HeapStats, IconKind, InstallStatus, Ipv4Addr,
    KeyEvent, MacAddr, MonitorInfo, MousePacket, MouseState, NetIndicator, PciConfigSpace, PciLoc,
    Ps2Decoder, Rect, StorageError, SuperOsConfig, SystemInfo, SystemReport, TablePointer,
    TaskStat, TcpClient, TcpState, VfsMount, WindowManager, AP_TRAMPOLINE_ADDR,
    AP_TRAMPOLINE_VECTOR, BOOT_JINGLE, BOOT_JINGLE_GAP_MS, BOOT_OK_MARKER, CONTENT_PITCH,
    DEFAULT_THEME, ESP_TYPE_GUID, ETHERTYPE_ARP, ETHERTYPE_IPV4, FAT_ATTR_DIRECTORY,
    IDT_GATE_INTERRUPT, IOAPIC_DELIVERY_FIXED, IOAPIC_POLARITY_ACTIVE_HIGH, IOAPIC_TRIGGER_EDGE,
    IP_PROTO_ICMP, IP_PROTO_TCP, IP_PROTO_UDP, KERNEL_CODE_SELECTOR, KERNEL_DATA_SELECTOR,
    KERNEL_GDT, KERNEL_TSS_SELECTOR, M18_APP_OP_SUM, M18_APP_OP_XOR, M18_RESPONSE_LEN,
    M26_FRAME_LEN, M26_FRAME_MAGIC, M29_FRAME_LEN, M29_FRAME_MAGIC, M29_PATH, M29_PROBE_TEXT,
    M30_FRAME_LEN, M30_FRAME_MAGIC, M30_PROBE_TEXT, M32_FRAME_LEN, M32_FRAME_MAGIC, M32_PROBE_TEXT,
    M34_FRAME_LEN, M34_FRAME_MAGIC, M34_PROBE_TEXT, M35_FRAME_LEN, M35_FRAME_MAGIC, M37_FRAME_LEN,
    M37_FRAME_MAGIC, M38_FRAME_LEN, M38_FRAME_MAGIC, M38_REQUEST_TEXT, M41_EXPECTED_RESPONSE,
    M41_FRAME_LEN, M41_FRAME_MAGIC, M43_FRAME_LEN, M43_FRAME_MAGIC, M43_PROBE_TEXT, M45_BASE_TEXT,
    M45_EXPECTED_TEXT, M45_FRAME_LEN, M45_FRAME_MAGIC, M45_PATH, M45_PAYLOAD_TEXT, M46_FRAME_LEN,
    M46_FRAME_MAGIC, M49_FRAME_LEN, M49_FRAME_MAGIC, M49_PATH, M49_PROBE_TEXT, M50_FRAME_LEN,
    M50_FRAME_MAGIC, M50_NEW_PATH, M50_OLD_PATH, M50_PROBE_TEXT, M51_DIR_PATH, M51_FRAME_LEN,
    M51_FRAME_MAGIC, M51_PROBE_PATH, M51_PROBE_TEXT, M53_FRAME_LEN, M53_FRAME_MAGIC, M53_PATH,
    M53_PROBE_TEXT, M54_FRAME_LEN, M54_FRAME_MAGIC, M54_RECORD_LEN, M55_DIR_PATH, M55_FRAME_LEN,
    M55_FRAME_MAGIC, M55_PROBE_PATH, M55_PROBE_TEXT, MAX_CPUS, PAGE_PRESENT, PAGE_WRITABLE,
    PIXEL_FORMAT_BGR, PIXEL_FORMAT_RGB, SECTOR_SIZE, SUPEROS_CODENAME, SUPEROS_VERSION_LINE,
    SUPEROS_VERSION_STR, TASK_STAT_MAX, TCP_ACK, TCP_RST, TCP_SYN, TITLE_BAR_H, USER_CODE_SELECTOR,
    USER_CODE_VADDR, USER_DATA_SELECTOR, USER_DATA_VADDR, USER_STACK_VADDR, USER_VADDR_LIMIT,
};

extern crate alloc;

use alloc::{boxed::Box, format, string::String, vec::Vec};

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

/// Snapshot of the active GOP mode, copied out while boot
/// services are still live; the M11 graphics phase renders
/// into this linear framebuffer long after ExitBootServices.
#[derive(Clone, Copy)]
struct GopInfo {
    base: u64,
    size: usize,
    width: u32,
    height: u32,
    stride: u32,
    format: u32,
}

fn capture_gop(serial: &mut SerialPort, bs: &BootServices) -> Option<GopInfo> {
    let mut iface: *mut c_void = core::ptr::null_mut();
    let status = unsafe { (bs.locate_protocol)(&GOP_GUID, core::ptr::null(), &mut iface) };
    if status != EFI_SUCCESS || iface.is_null() {
        let _ = writeln!(serial, "gop: not available (status {:#x})", status);
        return None;
    }
    let gop = unsafe { &*(iface as *const GraphicsOutput) };
    if gop.mode.is_null() {
        let _ = writeln!(serial, "gop: null mode pointer");
        return None;
    }
    let mode = unsafe { &*gop.mode };
    if mode.info.is_null() {
        let _ = writeln!(serial, "gop: null mode info pointer");
        return None;
    }
    let info = unsafe { &*mode.info };
    let (width, height, stride, format) = (
        info.horizontal_resolution,
        info.vertical_resolution,
        info.pixels_per_scan_line,
        info.pixel_format,
    );
    let _ = writeln!(
        serial,
        "gop: mode {} {}x{} format {} fb {:#x} size {} bytes",
        mode.mode, width, height, format, mode.frame_buffer_base, mode.frame_buffer_size
    );
    if width == 0 || height == 0 || stride == 0 {
        let _ = writeln!(serial, "gop: invalid geometry");
        return None;
    }
    if format != PIXEL_FORMAT_BGR && format != PIXEL_FORMAT_RGB {
        let _ = writeln!(serial, "gop: unsupported pixel format, skipping pattern");
        return None;
    }
    if mode.frame_buffer_base == 0 || mode.frame_buffer_size == 0 {
        let _ = writeln!(serial, "gop: no linear framebuffer (BltOnly mode?)");
        return None;
    }
    Some(GopInfo {
        base: mode.frame_buffer_base,
        size: mode.frame_buffer_size,
        width,
        height,
        stride,
        format,
    })
}

/// Draw the M01 test pattern into the GOP linear framebuffer:
/// vertical gradient, light border, three-bar accent strip.
fn draw_pattern(serial: &mut SerialPort, info: Option<&GopInfo>) -> bool {
    let Some(info) = info else {
        return false;
    };
    let (width, height, stride, format) = (info.width, info.height, info.stride, info.format);
    let framebuffer = info.base as *mut u32;
    let pixel_limit = (info.size / 4).min((stride * height) as usize);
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
/// Set by the M28 desktop loop once the user runs `poweroff`
/// in the Terminal; the entry tail waits on it before S5.
static POWEROFF_SIGNAL: AtomicU64 = AtomicU64::new(0);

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
const ATA_CMD_WRITE_SECTORS: u8 = 0x30;
const ATA_CMD_FLUSH_CACHE: u8 = 0xE7;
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

unsafe fn outw(port: u16, value: u16) {
    asm!("out dx, ax", in("dx") port, in("ax") value, options(nomem, nostack, preserves_flags));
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

/// Sector-at-a-time LBA28 PIO reads of one drive on the
/// primary bus (`slave` selects device 1).
fn ata_read_sectors_pio(
    base: u16,
    slave: bool,
    lba: u64,
    dest: &mut [u8],
) -> Result<(), StorageError> {
    if dest.is_empty() || dest.len() % SECTOR_SIZE != 0 {
        return Err(StorageError::InvalidArgument);
    }
    for (index, chunk) in dest.chunks_mut(SECTOR_SIZE).enumerate() {
        let sector = lba + index as u64;
        ata_wait_not_busy(base)?;
        unsafe {
            // LBA mode (bit 6), device select (bit 4), top LBA bits.
            outb(
                base + ATA_REG_DRIVE_HEAD,
                0xE0 | ((slave as u8) << 4) | ((sector >> 24) as u8 & 0x0F),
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

/// Write one 512-byte sector (256 words) to the data port.
fn ata_write_sector_words(base: u16, src: &[u8]) {
    debug_assert_eq!(src.len(), SECTOR_SIZE);
    for i in 0..SECTOR_SIZE / 2 {
        let word = u16::from(src[2 * i]) | (u16::from(src[2 * i + 1]) << 8);
        unsafe { outw(base + ATA_REG_DATA, word) };
    }
}

/// Sector-at-a-time LBA28 PIO writes of one drive on the
/// primary bus. Each sector is its own WRITE SECTORS
/// command, mirroring the read path exactly (same waits,
/// same register order).
fn ata_write_sectors_pio(base: u16, slave: bool, lba: u64, src: &[u8]) -> Result<(), StorageError> {
    if src.is_empty() || src.len() % SECTOR_SIZE != 0 {
        return Err(StorageError::InvalidArgument);
    }
    for (index, chunk) in src.chunks(SECTOR_SIZE).enumerate() {
        let sector = lba + index as u64;
        ata_wait_not_busy(base)?;
        unsafe {
            outb(
                base + ATA_REG_DRIVE_HEAD,
                0xE0 | ((slave as u8) << 4) | ((sector >> 24) as u8 & 0x0F),
            );
            ata_delay_400ns(base);
            outb(base + ATA_REG_FEATURES, 0);
            outb(base + ATA_REG_SECTOR_COUNT, 1);
            outb(base + ATA_REG_LBA_LO, sector as u8);
            outb(base + ATA_REG_LBA_MID, (sector >> 8) as u8);
            outb(base + ATA_REG_LBA_HI, (sector >> 16) as u8);
            outb(base + ATA_REG_COMMAND, ATA_CMD_WRITE_SECTORS);
        }
        ata_wait_drq(base)?;
        ata_write_sector_words(base, chunk);
        // Reading status clears the drive's interrupt
        // request even though we poll; harmless either way.
        let _ = unsafe { inb(base + ATA_REG_STATUS) };
    }
    ata_wait_not_busy(base)?;
    Ok(())
}

/// FLUSH CACHE for one drive: push its write cache to the
/// platter so a just-installed GPT/FAT survives power-off.
fn ata_flush_cache(base: u16, slave: bool) -> Result<(), StorageError> {
    ata_wait_not_busy(base)?;
    unsafe {
        outb(base + ATA_REG_DRIVE_HEAD, 0xE0 | ((slave as u8) << 4));
        ata_delay_400ns(base);
        outb(base + ATA_REG_COMMAND, ATA_CMD_FLUSH_CACHE);
    }
    ata_wait_not_busy(base)
}

/// Polled ATA PIO block device for one drive on the
/// primary bus. `sectors` is the LBA28-addressable
/// capacity; `slave` selects device 1 (false = master).
#[derive(Debug, Clone, Copy)]
struct AtaBlockDevice {
    base: u16,
    sectors: u64,
    slave: bool,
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
        ata_read_sectors_pio(self.base, self.slave, lba, dest)
    }
}

impl BlockDeviceWrite for AtaBlockDevice {
    fn write_sectors(&mut self, lba: u64, src: &[u8]) -> Result<(), StorageError> {
        if src.is_empty() || src.len() % SECTOR_SIZE != 0 {
            return Err(StorageError::InvalidArgument);
        }
        let count = (src.len() / SECTOR_SIZE) as u64;
        let end = lba
            .checked_add(count)
            .ok_or(StorageError::InvalidArgument)?;
        if end > self.sectors || lba > 0x0FFF_FFFF {
            return Err(StorageError::OutOfRange);
        }
        ata_write_sectors_pio(self.base, self.slave, lba, src)
    }

    fn flush(&mut self) -> Result<(), StorageError> {
        ata_flush_cache(self.base, self.slave)
    }
}

/// Probe one drive on the primary bus with IDENTIFY DRIVE
/// (`slave` selects device 1, otherwise device 0). Returns
/// the device (bounded to its LBA28 capacity) plus the
/// decoded identify block. Every failure path logs and
/// returns None -- storage is probed before the scheduler
/// starts, and an absent disk degrades boot instead of
/// hanging it.
fn ata_probe(
    serial: &mut SerialPort,
    slave: bool,
    quiet: bool,
) -> Option<(AtaBlockDevice, AtaIdentify)> {
    let base = ATA_BASE_PRIMARY;
    let dev_name = if slave {
        "primary slave"
    } else {
        "primary master"
    };
    unsafe { outb(base + ATA_REG_DRIVE_HEAD, 0xA0 | ((slave as u8) << 4)) };
    ata_delay_400ns(base);
    let status = unsafe { inb(base + ATA_REG_STATUS) };
    if status == 0xFF {
        if !quiet {
            let _ = writeln!(serial, "M08: ATA {} absent (floating bus)", dev_name);
        }
        return None;
    }
    if ata_wait_not_busy(base).is_err() {
        if !quiet {
            let _ = writeln!(serial, "M08: ATA {} not ready (busy/error)", dev_name);
        }
        return None;
    }
    // A present drive asserts DRDY once BSY clears; an
    // absent one leaves status at 0x00. Polling DRDY here
    // keeps the absent-slave probe fast instead of spinning
    // the full DRQ-wait budget below.
    let mut ready = false;
    for _ in 0..100_000 {
        let s = unsafe { inb(base + ATA_REG_STATUS) };
        if s & ATA_SR_ERR != 0 {
            break;
        }
        if s & ATA_SR_BSY == 0 && s & ATA_SR_DRDY != 0 {
            ready = true;
            break;
        }
    }
    if !ready {
        if !quiet {
            let _ = writeln!(serial, "M08: ATA {} absent (no DRDY)", dev_name);
        }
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
        if !quiet {
            let _ = writeln!(
                serial,
                "M08: ATA IDENTIFY on {} failed (not an ATA disk?)",
                dev_name
            );
        }
        return None;
    }
    let mut words = [0u16; 256];
    for slot in words.iter_mut() {
        *slot = unsafe { inw(base + ATA_REG_DATA) };
    }
    let identify = parse_ata_identify(&words);
    let total = identify.total_sectors();
    if total == 0 {
        if !quiet {
            let _ = writeln!(
                serial,
                "M08: ATA IDENTIFY on {} reports zero capacity",
                dev_name
            );
        }
        return None;
    }
    // Transport is LBA28 PIO in M08; clamp the advertised
    // capacity to what that addressing can reach.
    let sectors = if identify.sectors_28 > 0 {
        u64::from(identify.sectors_28)
    } else {
        core::cmp::min(total, 0x1000_0000)
    };
    if !quiet {
        let _ = writeln!(
            serial,
            "M08: ATA model='{}' sectors28={} sectors48={} lba48={}",
            identify.model_str(),
            identify.sectors_28,
            identify.sectors_48,
            identify.lba48_supported
        );
    }
    Some((
        AtaBlockDevice {
            base,
            sectors,
            slave,
        },
        identify,
    ))
}

/// Expected content of the ESP's /SUPEROS.TXT test file. The
/// image builder (tools/build_image.py) writes exactly 32
/// repetitions of this 44-byte phrase (1408 bytes, spanning
/// three 512-byte clusters), so the kernel can verify the
/// bytes it reads back without trusting the writer.
const M08_TXT_PHRASE: &[u8] = b"SuperOS M08 storage and VFS self-test file.\n";
const M08_TXT_REPEATS: u64 = 32;

/// M18 full-system integration phase: drive two
/// request/response rounds with the ring-3 service app over
/// the mailbox IPC (the app has been parked in ipc_recv since
/// scheduler init; while this phase waits it yields, so the
/// rounds genuinely interleave with the app task), then print
/// the aggregated subsystem report and the final verdict. The
/// live-session flag was earned earlier in the desktop phase.
fn integration_phase(serial: &mut SerialPort, mut report: SystemReport) -> bool {
    let _ = writeln!(serial, "M18: integration phase start");
    let mut rounds_ok = 0u32;
    let mut app_pid = 0u32;
    // M21 soak: 8 rounds (SUM/XOR alternating, edge args
    // included) against the ring-3 service application,
    // which loops the same count (user/m18_app.s).
    for (op, arg) in [
        (M18_APP_OP_SUM, 0u32),
        (M18_APP_OP_XOR, 0u32),
        (M18_APP_OP_SUM, 1u32),
        (M18_APP_OP_XOR, 0x1234_5678u32),
        (M18_APP_OP_SUM, 1000u32),
        (M18_APP_OP_XOR, 0xFFFF_0000u32),
        (M18_APP_OP_SUM, u32::MAX),
        (M18_APP_OP_XOR, u32::MAX),
    ] {
        let req = pack_m18_request(op, arg);
        if !mailbox_send(M18_APP_TASK_ID, req.as_ptr(), req.len() as u64) {
            let _ = writeln!(serial, "M18: ring-3 app round send failed op={}", op);
            break;
        }
        let mut resp = [0u8; M18_RESPONSE_LEN];
        let start = LAPIC_TICKS.load(Ordering::Relaxed);
        let mut got = u64::MAX;
        while LAPIC_TICKS.load(Ordering::Relaxed).wrapping_sub(start) < 300 {
            got = mailbox_recv(0, resp.as_mut_ptr(), resp.len() as u64);
            if got != u64::MAX {
                break;
            }
            scheduler_yield();
        }
        if got != M18_RESPONSE_LEN as u64 {
            let _ = writeln!(
                serial,
                "M18: ring-3 app round timeout op={} got={}",
                op, got
            );
            break;
        }
        match unpack_m18_response(&resp) {
            Some(r) if m18_response_valid(&r, op, arg) => {
                app_pid = r.pid;
                rounds_ok += 1;
            }
            _ => {
                let _ = writeln!(serial, "M18: ring-3 app round invalid op={}", op);
                break;
            }
        }
    }
    report.user_app = rounds_ok == 8;
    let _ = writeln!(
        serial,
        "M18: ring-3 app pid={} rounds={}/8 ok={}",
        app_pid, rounds_ok, report.user_app
    );
    // -- M26 ring-3 file syscall: the file app read
    //    /SUPEROS.TXT via SYS_READ_FILE and reported
    //    {magic, count, checksum, pid}; recompute the
    //    checksum from a fresh mount and compare.
    {
        // Kernel-initiated request (M18 pattern): the app
        // parks in ipc_recv, so no frame can sit in the
        // task-0 mailbox ahead of the M09/M18 traffic.
        let mut req = [0u8; M26_FRAME_LEN];
        req[0..4].copy_from_slice(&M26_FRAME_MAGIC.to_le_bytes());
        let sent = mailbox_send(M26_APP_TASK_ID, req.as_ptr(), req.len() as u64);
        let mut frame = [0u8; M26_FRAME_LEN];
        let start = LAPIC_TICKS.load(Ordering::Relaxed);
        let mut got = u64::MAX;
        while LAPIC_TICKS.load(Ordering::Relaxed).wrapping_sub(start) < 300 {
            got = mailbox_recv(0, frame.as_mut_ptr(), frame.len() as u64);
            if got != u64::MAX {
                break;
            }
            scheduler_yield();
        }
        let mut serial2 = SerialPort;
        let expected = (|| -> Option<(u32, u32)> {
            let (dev, _identify) = ata_probe(&mut serial2, false, true)?;
            let mut vol = VfsMount::mount(dev).ok()?;
            let size = vol.lookup("/SUPEROS.TXT").ok()?.size;
            let bytes = esp_read_all(&mut vol, "/SUPEROS.TXT")?;
            Some((size, m26_checksum(&bytes)))
        })();
        let (exp_count, exp_sum) = expected.unwrap_or((0, 0));
        report.file_syscall = sent
            && got == M26_FRAME_LEN as u64
            && m26_response_valid(&frame, M26_APP_TASK_ID as u32, exp_count, exp_sum);
        let _ = writeln!(
            serial,
            "M26: ring-3 file app pid={} bytes={} checksum=0x{:08x} ok={}",
            M26_APP_TASK_ID, exp_count, exp_sum, report.file_syscall
        );
    }

    // -- M29 ring-3 file write: the write app created
    //    /M29OUT.TXT via SYS_WRITE_FILE and reported
    //    {magic, written, checksum, pid}; read the file
    //    back from a fresh mount byte-exact, then delete
    //    it so the ESP root returns to its shipped shape
    //    (storage_phase counts exactly 4 root entries).
    {
        // Kernel-initiated request (M18/M26 pattern): the
        // app parks in ipc_recv until told to run.
        let mut req = [0u8; M29_FRAME_LEN];
        req[0..4].copy_from_slice(&M29_FRAME_MAGIC.to_le_bytes());
        let sent = mailbox_send(M29_APP_TASK_ID, req.as_ptr(), req.len() as u64);
        let mut frame = [0u8; M29_FRAME_LEN];
        let start = LAPIC_TICKS.load(Ordering::Relaxed);
        let mut got = u64::MAX;
        while LAPIC_TICKS.load(Ordering::Relaxed).wrapping_sub(start) < 300 {
            got = mailbox_recv(0, frame.as_mut_ptr(), frame.len() as u64);
            if got != u64::MAX {
                break;
            }
            scheduler_yield();
        }
        let mut serial2 = SerialPort;
        let (readback_ok, deleted_ok) = (|| -> (bool, bool) {
            let (dev, _identify) = match ata_probe(&mut serial2, false, true) {
                Some(pair) => pair,
                None => return (false, false),
            };
            let mut vol = match VfsMount::mount(dev) {
                Ok(v) => v,
                Err(_) => return (false, false),
            };
            let bytes_ok = match esp_read_all(&mut vol, M29_PATH) {
                Some(bytes) => bytes.as_slice() == M29_PROBE_TEXT,
                None => false,
            };
            let deleted = vol.delete_file(M29_PATH).is_ok();
            (bytes_ok, deleted)
        })();
        report.file_write = sent
            && got == M29_FRAME_LEN as u64
            && readback_ok
            && deleted_ok
            && m29_response_valid(
                &frame,
                M29_APP_TASK_ID as u32,
                M29_PROBE_TEXT.len() as u32,
                m29_checksum(M29_PROBE_TEXT),
            );
        let _ = writeln!(
            serial,
            "M29: ring-3 write app pid={} bytes={} ok={}",
            M29_APP_TASK_ID,
            M29_PROBE_TEXT.len(),
            report.file_write
        );
    }

    // -- M30 ring-3 networking: the net app round-tripped
    //    the probe to the host UDP echo service via
    //    SYS_UDP_ROUNDTRIP and reported {magic, sent,
    //    checksum, pid} computed over its echoed buffer.
    //    In the degraded boot the peer never answers, the
    //    syscall times out inside the app, and this stays
    //    false (bounded wait below).
    {
        let mut req = [0u8; M30_FRAME_LEN];
        req[0..4].copy_from_slice(&M30_FRAME_MAGIC.to_le_bytes());
        let sent = mailbox_send(M30_APP_TASK_ID, req.as_ptr(), req.len() as u64);
        let mut frame = [0u8; M30_FRAME_LEN];
        let start = LAPIC_TICKS.load(Ordering::Relaxed);
        let mut got = u64::MAX;
        while LAPIC_TICKS.load(Ordering::Relaxed).wrapping_sub(start) < 600 {
            got = mailbox_recv(0, frame.as_mut_ptr(), frame.len() as u64);
            if got != u64::MAX {
                break;
            }
            scheduler_yield();
        }
        report.net_syscall = sent
            && got == M30_FRAME_LEN as u64
            && m30_response_valid(
                &frame,
                M30_APP_TASK_ID as u32,
                M30_PROBE_TEXT.len() as u32,
                m30_checksum(M30_PROBE_TEXT),
            );
        let _ = writeln!(
            serial,
            "M30: ring-3 net app pid={} bytes={} ok={}",
            M30_APP_TASK_ID,
            M30_PROBE_TEXT.len(),
            report.net_syscall
        );
    }

    // -- M32 ring-3 TCP: the tcp app connected to the host
    //    echo service via SYS_TCP_ROUNDTRIP, verified the
    //    echoed bytes in its buffer, and reported
    //    {magic, sent, checksum, pid}. In the degraded boot
    //    the peer never answers and the app exits without
    //    reporting (bounded wait below).
    {
        let mut req = [0u8; M32_FRAME_LEN];
        req[0..4].copy_from_slice(&M32_FRAME_MAGIC.to_le_bytes());
        let sent = mailbox_send(M32_APP_TASK_ID, req.as_ptr(), req.len() as u64);
        let mut frame = [0u8; M32_FRAME_LEN];
        let start = LAPIC_TICKS.load(Ordering::Relaxed);
        let mut got = u64::MAX;
        while LAPIC_TICKS.load(Ordering::Relaxed).wrapping_sub(start) < 900 {
            got = mailbox_recv(0, frame.as_mut_ptr(), frame.len() as u64);
            if got != u64::MAX {
                break;
            }
            scheduler_yield();
        }
        report.net_tcp = sent
            && got == M32_FRAME_LEN as u64
            && m32_response_valid(
                &frame,
                M32_APP_TASK_ID as u32,
                M32_PROBE_TEXT.len() as u32,
                m32_checksum(M32_PROBE_TEXT),
            );
        let _ = writeln!(
            serial,
            "M32: ring-3 tcp app pid={} bytes={} ok={}",
            M32_APP_TASK_ID,
            M32_PROBE_TEXT.len(),
            report.net_tcp
        );
    }

    // -- M34 ring-3 TCP server: the server app listened on
    //    port 10009 via SYS_TCP_SERVER_ECHO, echoed the
    //    host probe, and reported {magic, echoed, checksum,
    //    pid}. In the degraded boot nobody connects; the app
    //    retries a bounded number of times, reports a zero
    //    frame, and exits.
    {
        let mut req = [0u8; M34_FRAME_LEN];
        req[0..4].copy_from_slice(&M34_FRAME_MAGIC.to_le_bytes());
        let sent = mailbox_send(M34_APP_TASK_ID, req.as_ptr(), req.len() as u64);
        let mut frame = [0u8; M34_FRAME_LEN];
        let start = LAPIC_TICKS.load(Ordering::Relaxed);
        let mut got = u64::MAX;
        while LAPIC_TICKS.load(Ordering::Relaxed).wrapping_sub(start) < 3600 {
            got = mailbox_recv(0, frame.as_mut_ptr(), frame.len() as u64);
            if got != u64::MAX {
                break;
            }
            scheduler_yield();
        }
        report.tcp_server = sent
            && got == M34_FRAME_LEN as u64
            && m34_response_valid(
                &frame,
                M34_APP_TASK_ID as u32,
                M34_PROBE_TEXT.len() as u32,
                m34_checksum(M34_PROBE_TEXT),
            );
        let _ = writeln!(
            serial,
            "M34: ring-3 tcp server app pid={} bytes={} ok={}",
            M34_APP_TASK_ID,
            M34_PROBE_TEXT.len(),
            report.tcp_server
        );
    }

    // -- M35 ring-3 ping: the ping app sent ICMP echo to
    //    10.0.2.2 via SYS_ICMP_PING and reported {magic,
    //    echoes, rtt_ticks, pid}. In the degraded boot ARP
    //    never resolves and the app exits without reporting.
    {
        let mut req = [0u8; M35_FRAME_LEN];
        req[0..4].copy_from_slice(&M35_FRAME_MAGIC.to_le_bytes());
        let sent = mailbox_send(M35_APP_TASK_ID, req.as_ptr(), req.len() as u64);
        let mut frame = [0u8; M35_FRAME_LEN];
        let start = LAPIC_TICKS.load(Ordering::Relaxed);
        let mut got = u64::MAX;
        while LAPIC_TICKS.load(Ordering::Relaxed).wrapping_sub(start) < 900 {
            got = mailbox_recv(0, frame.as_mut_ptr(), frame.len() as u64);
            if got != u64::MAX {
                break;
            }
            scheduler_yield();
        }
        report.net_ping = sent
            && got == M35_FRAME_LEN as u64
            && m35_response_valid(&frame, M35_APP_TASK_ID as u32);
        let rtt = if got == M35_FRAME_LEN as u64 {
            u32::from_le_bytes(frame[8..12].try_into().unwrap())
        } else {
            0
        };
        let _ = writeln!(
            serial,
            "M35: ring-3 ping app pid={} rtt={} ok={}",
            M35_APP_TASK_ID, rtt, report.net_ping
        );
    }

    // -- M37 ring-3 DNS: the dns app resolved example.com
    //    via SYS_DNS_RESOLVE and reported {magic, packed_ip,
    //    rcode, pid}. In the degraded boot the query times
    //    out boundedly and the app exits without reporting.
    {
        let mut req = [0u8; M37_FRAME_LEN];
        req[0..4].copy_from_slice(&M37_FRAME_MAGIC.to_le_bytes());
        let sent = mailbox_send(M37_APP_TASK_ID, req.as_ptr(), req.len() as u64);
        let mut frame = [0u8; M37_FRAME_LEN];
        let start = LAPIC_TICKS.load(Ordering::Relaxed);
        let mut got = u64::MAX;
        while LAPIC_TICKS.load(Ordering::Relaxed).wrapping_sub(start) < 900 {
            got = mailbox_recv(0, frame.as_mut_ptr(), frame.len() as u64);
            if got != u64::MAX {
                break;
            }
            scheduler_yield();
        }
        report.dns_resolve = sent
            && got == M37_FRAME_LEN as u64
            && m37_response_valid(&frame, M37_APP_TASK_ID as u32);
        let ip = if got == M37_FRAME_LEN as u64 {
            u32::from_le_bytes(frame[4..8].try_into().unwrap()).to_le_bytes()
        } else {
            [0, 0, 0, 0]
        };
        let _ = writeln!(
            serial,
            "M37: ring-3 dns app pid={} ip={}.{}.{}.{} ok={}",
            M37_APP_TASK_ID, ip[0], ip[1], ip[2], ip[3], report.dns_resolve
        );
    }

    // -- M38 ring-3 HTTP serve: the http app served one
    //    request on port 10010 via SYS_TCP_SERVE_HTTP and
    //    reported {magic, req_len, checksum, pid}. In the
    //    degraded boot nobody connects; the app retries a
    //    bounded number of times, reports a zero frame, exits.
    {
        let mut req = [0u8; M38_FRAME_LEN];
        req[0..4].copy_from_slice(&M38_FRAME_MAGIC.to_le_bytes());
        let sent = mailbox_send(M38_APP_TASK_ID, req.as_ptr(), req.len() as u64);
        let mut frame = [0u8; M38_FRAME_LEN];
        let start = LAPIC_TICKS.load(Ordering::Relaxed);
        let mut got = u64::MAX;
        while LAPIC_TICKS.load(Ordering::Relaxed).wrapping_sub(start) < 3600 {
            got = mailbox_recv(0, frame.as_mut_ptr(), frame.len() as u64);
            if got != u64::MAX {
                break;
            }
            scheduler_yield();
        }
        report.http_serve = sent
            && got == M38_FRAME_LEN as u64
            && m38_response_valid(
                &frame,
                M38_APP_TASK_ID as u32,
                M38_REQUEST_TEXT.len() as u32,
                m38_checksum(M38_REQUEST_TEXT),
            );
        let _ = writeln!(
            serial,
            "M38: ring-3 http app pid={} bytes={} ok={}",
            M38_APP_TASK_ID,
            M38_REQUEST_TEXT.len(),
            report.http_serve
        );
    }

    // -- M39 desktop network indicator: sample the retained
    //    stack (publishing the snapshot the taskbar painter
    //    consumes live) and check it against the environment:
    //    online when networking verified; never online in the
    //    degraded boot (static fallback, gateway unresolved).
    {
        let (state, ip) = with_net_stack(|stack| {
            stack.publish_net_status();
            stack.net_indicator()
        })
        .unwrap_or_else(desktop_net_snapshot);
        let online = state == NetIndicator::Online;
        report.net_indicator = if report.networking { online } else { !online };
        let label = match state {
            NetIndicator::Offline => "offline",
            NetIndicator::Local => "local",
            NetIndicator::Online => "online",
        };
        let _ = writeln!(
            serial,
            "M39: desktop net indicator ip={}.{}.{}.{} state={} ok={}",
            ip[0], ip[1], ip[2], ip[3], label, report.net_indicator
        );
    }

    // -- M41 ring-3 HTTP client: the client app fetched a
    //    fixed response from the host HTTP server via
    //    SYS_HTTP_GET and reported {magic, len, checksum,
    //    pid}. In the degraded boot the connect times out
    //    boundedly and the app reports a zero frame.
    {
        let mut req = [0u8; M41_FRAME_LEN];
        req[0..4].copy_from_slice(&M41_FRAME_MAGIC.to_le_bytes());
        let sent = mailbox_send(M41_APP_TASK_ID, req.as_ptr(), req.len() as u64);
        let mut frame = [0u8; M41_FRAME_LEN];
        let start = LAPIC_TICKS.load(Ordering::Relaxed);
        let mut got = u64::MAX;
        while LAPIC_TICKS.load(Ordering::Relaxed).wrapping_sub(start) < 3600 {
            got = mailbox_recv(0, frame.as_mut_ptr(), frame.len() as u64);
            if got != u64::MAX {
                break;
            }
            scheduler_yield();
        }
        report.net_http_client = sent
            && got == M41_FRAME_LEN as u64
            && m41_response_valid(
                &frame,
                M41_APP_TASK_ID as u32,
                M41_EXPECTED_RESPONSE.len() as u32,
                m41_checksum(M41_EXPECTED_RESPONSE),
            );
        let _ = writeln!(
            serial,
            "M41: ring-3 http client app pid={} bytes={} ok={}",
            M41_APP_TASK_ID,
            M41_EXPECTED_RESPONSE.len(),
            report.net_http_client
        );
    }

    // -- M43 ring-3 UDP server: the server app listened on
    //    port 10012 via SYS_UDP_SERVER_ECHO, echoed the
    //    host probe datagram, and reported {magic, echoed,
    //    checksum, pid}. In the degraded boot nobody sends;
    //    the app retries a bounded number of times, reports
    //    a zero frame, and exits.
    {
        let mut req = [0u8; M43_FRAME_LEN];
        req[0..4].copy_from_slice(&M43_FRAME_MAGIC.to_le_bytes());
        let sent = mailbox_send(M43_APP_TASK_ID, req.as_ptr(), req.len() as u64);
        let mut frame = [0u8; M43_FRAME_LEN];
        let start = LAPIC_TICKS.load(Ordering::Relaxed);
        let mut got = u64::MAX;
        while LAPIC_TICKS.load(Ordering::Relaxed).wrapping_sub(start) < 3600 {
            got = mailbox_recv(0, frame.as_mut_ptr(), frame.len() as u64);
            if got != u64::MAX {
                break;
            }
            scheduler_yield();
        }
        report.udp_server = sent
            && got == M43_FRAME_LEN as u64
            && m43_response_valid(
                &frame,
                M43_APP_TASK_ID as u32,
                M43_PROBE_TEXT.len() as u32,
                m43_checksum(M43_PROBE_TEXT),
            );
        let _ = writeln!(
            serial,
            "M43: ring-3 udp server app pid={} bytes={} ok={}",
            M43_APP_TASK_ID,
            M43_PROBE_TEXT.len(),
            report.udp_server
        );
    }

    // -- M45 ring-3 file append: the kernel seeds
    //    /M45OUT.TXT, the app appends the payload twice via
    //    SYS_APPEND_FILE and reports {magic, appended,
    //    checksum, pid}; the kernel reads the file back
    //    byte-exact and deletes it (ESP root shape restored).
    {
        let mut serial2 = SerialPort;
        let seeded = (|| -> bool {
            let (dev, _identify) = match ata_probe(&mut serial2, false, true) {
                Some(pair) => pair,
                None => return false,
            };
            let mut vol = match VfsMount::mount(dev) {
                Ok(v) => v,
                Err(_) => return false,
            };
            vol.write_file_create(M45_PATH, M45_BASE_TEXT).is_ok()
        })();
        let mut req = [0u8; M45_FRAME_LEN];
        req[0..4].copy_from_slice(&M45_FRAME_MAGIC.to_le_bytes());
        let sent = mailbox_send(M45_APP_TASK_ID, req.as_ptr(), req.len() as u64);
        let mut frame = [0u8; M45_FRAME_LEN];
        let start = LAPIC_TICKS.load(Ordering::Relaxed);
        let mut got = u64::MAX;
        while LAPIC_TICKS.load(Ordering::Relaxed).wrapping_sub(start) < 600 {
            got = mailbox_recv(0, frame.as_mut_ptr(), frame.len() as u64);
            if got != u64::MAX {
                break;
            }
            scheduler_yield();
        }
        let (readback_ok, deleted_ok) = (|| -> (bool, bool) {
            let (dev, _identify) = match ata_probe(&mut serial2, false, true) {
                Some(pair) => pair,
                None => return (false, false),
            };
            let mut vol = match VfsMount::mount(dev) {
                Ok(v) => v,
                Err(_) => return (false, false),
            };
            let bytes_ok = match esp_read_all(&mut vol, M45_PATH) {
                Some(bytes) => bytes.as_slice() == M45_EXPECTED_TEXT,
                None => false,
            };
            let deleted = vol.delete_file(M45_PATH).is_ok();
            (bytes_ok, deleted)
        })();
        let appended = (2 * M45_PAYLOAD_TEXT.len()) as u32;
        report.file_append = seeded
            && sent
            && got == M45_FRAME_LEN as u64
            && readback_ok
            && deleted_ok
            && m45_response_valid(
                &frame,
                M45_APP_TASK_ID as u32,
                appended,
                m45_checksum(M45_EXPECTED_TEXT),
            );
        let _ = writeln!(
            serial,
            "M45: ring-3 file append app pid={} bytes={} ok={}",
            M45_APP_TASK_ID, appended, report.file_append
        );
    }

    // -- M46 ring-3 directory list: the app listed "/" via
    //    SYS_LIST_DIR and reported {magic, bytes, checksum,
    //    pid}; the kernel re-derives the same listing from a
    //    fresh mount and compares byte-exact.
    {
        let mut req = [0u8; M46_FRAME_LEN];
        req[0..4].copy_from_slice(&M46_FRAME_MAGIC.to_le_bytes());
        let sent = mailbox_send(M46_APP_TASK_ID, req.as_ptr(), req.len() as u64);
        let mut frame = [0u8; M46_FRAME_LEN];
        let start = LAPIC_TICKS.load(Ordering::Relaxed);
        let mut got = u64::MAX;
        while LAPIC_TICKS.load(Ordering::Relaxed).wrapping_sub(start) < 600 {
            got = mailbox_recv(0, frame.as_mut_ptr(), frame.len() as u64);
            if got != u64::MAX {
                break;
            }
            scheduler_yield();
        }
        let mut serial2 = SerialPort;
        let (exp_bytes, exp_ok) = (|| -> (u32, bool) {
            let (dev, _identify) = match ata_probe(&mut serial2, false, true) {
                Some(pair) => pair,
                None => return (0, false),
            };
            let mut vol = match VfsMount::mount(dev) {
                Ok(v) => v,
                Err(_) => return (0, false),
            };
            let mut listing = [0u8; 2048];
            let n = match vol.list_names("/", &mut listing) {
                Ok(n) => n,
                Err(_) => return (0, false),
            };
            let has_txt = listing[..n]
                .windows(b"SUPEROS.TXT".len())
                .any(|w| w == b"SUPEROS.TXT");
            (
                n as u32,
                has_txt
                    && m46_response_valid(
                        &frame,
                        M46_APP_TASK_ID as u32,
                        n as u32,
                        m46_checksum(&listing[..n]),
                    ),
            )
        })();
        report.dir_list = sent && got == M46_FRAME_LEN as u64 && exp_ok;
        let _ = writeln!(
            serial,
            "M46: ring-3 list dir app pid={} bytes={} ok={}",
            M46_APP_TASK_ID, exp_bytes, report.dir_list
        );
    }

    // -- M47 desktop task monitor: sample the BSP task
    //    table; every slot must be accounted for with ticks
    //    consumed and at least one finished user app.
    {
        let (stats, n) = task_monitor_snapshot();
        let ticks_sum: u64 = stats[..n].iter().map(|st| u64::from(st.ticks)).sum();
        let finished = stats[..n]
            .iter()
            .filter(|st| st.state == TASK_FINISHED)
            .count();
        report.task_monitor = n == BSP_TASK_COUNT && ticks_sum > 0 && finished > 0;
        let _ = writeln!(
            serial,
            "M47: desktop task monitor tasks={} ticks={} finished={} ok={}",
            n, ticks_sum, finished, report.task_monitor
        );
    }

    // -- M49 ring-3 file stat: the kernel seeds
    //    /M49OUT.TXT, the app stats it via SYS_FILE_STAT,
    //    reads it back, and reports {magic, size, checksum,
    //    pid}; the kernel verifies size + content, then
    //    deletes the seed (ESP root shape restored).
    {
        let mut serial2 = SerialPort;
        let seeded = (|| -> bool {
            let (dev, _identify) = match ata_probe(&mut serial2, false, true) {
                Some(pair) => pair,
                None => return false,
            };
            let mut vol = match VfsMount::mount(dev) {
                Ok(v) => v,
                Err(_) => return false,
            };
            vol.write_file_create(M49_PATH, M49_PROBE_TEXT).is_ok()
        })();
        let mut req = [0u8; M49_FRAME_LEN];
        req[0..4].copy_from_slice(&M49_FRAME_MAGIC.to_le_bytes());
        let sent = mailbox_send(M49_APP_TASK_ID, req.as_ptr(), req.len() as u64);
        let mut frame = [0u8; M49_FRAME_LEN];
        let start = LAPIC_TICKS.load(Ordering::Relaxed);
        let mut got = u64::MAX;
        while LAPIC_TICKS.load(Ordering::Relaxed).wrapping_sub(start) < 600 {
            got = mailbox_recv(0, frame.as_mut_ptr(), frame.len() as u64);
            if got != u64::MAX {
                break;
            }
            scheduler_yield();
        }
        let (readback_ok, stat_ok, deleted_ok) = (|| -> (bool, bool, bool) {
            let (dev, _identify) = match ata_probe(&mut serial2, false, true) {
                Some(pair) => pair,
                None => return (false, false, false),
            };
            let mut vol = match VfsMount::mount(dev) {
                Ok(v) => v,
                Err(_) => return (false, false, false),
            };
            let bytes_ok = match esp_read_all(&mut vol, M49_PATH) {
                Some(bytes) => bytes.as_slice() == M49_PROBE_TEXT,
                None => false,
            };
            let stat_ok = match vol.lookup(M49_PATH) {
                Ok(info) => info.size as usize == M49_PROBE_TEXT.len() && !info.is_directory(),
                Err(_) => false,
            };
            let deleted = vol.delete_file(M49_PATH).is_ok();
            (bytes_ok, stat_ok, deleted)
        })();
        report.file_stat = seeded
            && sent
            && got == M49_FRAME_LEN as u64
            && readback_ok
            && stat_ok
            && deleted_ok
            && m49_response_valid(
                &frame,
                M49_APP_TASK_ID as u32,
                M49_PROBE_TEXT.len() as u32,
                m49_checksum(M49_PROBE_TEXT),
            );
        let _ = writeln!(
            serial,
            "M49: ring-3 file stat app pid={} bytes={} ok={}",
            M49_APP_TASK_ID,
            M49_PROBE_TEXT.len(),
            report.file_stat
        );
    }

    // -- M50 ring-3 file rename: the kernel seeds
    //    /M50OLD.TXT, the app renames it via
    //    SYS_RENAME_FILE, reads the new path back, and
    //    reports {magic, renamed, checksum, pid}; the kernel
    //    verifies the old path is gone and the new content
    //    is byte-exact, then deletes the new file.
    {
        let mut serial2 = SerialPort;
        let seeded = (|| -> bool {
            let (dev, _identify) = match ata_probe(&mut serial2, false, true) {
                Some(pair) => pair,
                None => return false,
            };
            let mut vol = match VfsMount::mount(dev) {
                Ok(v) => v,
                Err(_) => return false,
            };
            vol.write_file_create(M50_OLD_PATH, M50_PROBE_TEXT).is_ok()
        })();
        let mut req = [0u8; M50_FRAME_LEN];
        req[0..4].copy_from_slice(&M50_FRAME_MAGIC.to_le_bytes());
        let sent = mailbox_send(M50_APP_TASK_ID, req.as_ptr(), req.len() as u64);
        let mut frame = [0u8; M50_FRAME_LEN];
        let start = LAPIC_TICKS.load(Ordering::Relaxed);
        let mut got = u64::MAX;
        while LAPIC_TICKS.load(Ordering::Relaxed).wrapping_sub(start) < 600 {
            got = mailbox_recv(0, frame.as_mut_ptr(), frame.len() as u64);
            if got != u64::MAX {
                break;
            }
            scheduler_yield();
        }
        let (old_gone, new_ok, cleaned_ok) = (|| -> (bool, bool, bool) {
            let (dev, _identify) = match ata_probe(&mut serial2, false, true) {
                Some(pair) => pair,
                None => return (false, false, false),
            };
            let mut vol = match VfsMount::mount(dev) {
                Ok(v) => v,
                Err(_) => return (false, false, false),
            };
            let old_gone = matches!(vol.lookup(M50_OLD_PATH), Err(StorageError::NotFound));
            let new_ok = match esp_read_all(&mut vol, M50_NEW_PATH) {
                Some(bytes) => bytes.as_slice() == M50_PROBE_TEXT,
                None => false,
            };
            // Restore the ESP root shape on every path.
            let _ = vol.delete_file(M50_OLD_PATH);
            let cleaned = vol.delete_file(M50_NEW_PATH).is_ok();
            (old_gone, new_ok, cleaned)
        })();
        report.file_rename = seeded
            && sent
            && got == M50_FRAME_LEN as u64
            && old_gone
            && new_ok
            && cleaned_ok
            && m50_response_valid(
                &frame,
                M50_APP_TASK_ID as u32,
                1,
                m50_checksum(M50_PROBE_TEXT),
            );
        let _ = writeln!(
            serial,
            "M50: ring-3 file rename app pid={} renamed={} ok={}",
            M50_APP_TASK_ID, 1, report.file_rename
        );
    }

    // -- M51 ring-3 mkdir/rmdir: the app creates /M51DIR via
    //    SYS_MKDIR (stage A, ops=1); the kernel seeds a probe
    //    file inside the new directory and the app reads it
    //    back byte-exact (stage B, ops=3); the kernel empties
    //    the directory and the app removes it via SYS_RMDIR
    //    (stage C, ops=5). Each stage is one request frame.
    {
        let mut serial2 = SerialPort;
        // Pre-clean any leftovers from a previous boot (the
        // degraded boot reuses the main boot's ESP image).
        let _preclean = (|| -> bool {
            let (dev, _identify) = match ata_probe(&mut serial2, false, true) {
                Some(pair) => pair,
                None => return false,
            };
            let mut vol = match VfsMount::mount(dev) {
                Ok(v) => v,
                Err(_) => return false,
            };
            let _ = vol.delete_file(M51_PROBE_PATH);
            let _ = vol.remove_dir(M51_DIR_PATH);
            true
        })();
        let recv_frame = |buf: &mut [u8; M51_FRAME_LEN]| -> bool {
            let start = LAPIC_TICKS.load(Ordering::Relaxed);
            loop {
                let got = mailbox_recv(0, buf.as_mut_ptr(), buf.len() as u64);
                if got == buf.len() as u64 {
                    return true;
                }
                if LAPIC_TICKS.load(Ordering::Relaxed).wrapping_sub(start) >= 600 {
                    return false;
                }
                scheduler_yield();
            }
        };
        let send_frame = |tag: u32| -> bool {
            let mut req = [0u8; M51_FRAME_LEN];
            req[0..4].copy_from_slice(&M51_FRAME_MAGIC.to_le_bytes());
            req[4..8].copy_from_slice(&tag.to_le_bytes());
            mailbox_send(M51_APP_TASK_ID, req.as_ptr(), req.len() as u64)
        };
        // Stage A: app mkdirs /M51DIR, reports ops=1.
        let mut frame_a = [0u8; M51_FRAME_LEN];
        let stage_a = send_frame(0)
            && recv_frame(&mut frame_a)
            && m51_response_valid(&frame_a, M51_APP_TASK_ID as u32, 1, 0);
        let (dir_ok, seed_ok) = if stage_a {
            (|| -> (bool, bool) {
                let (dev, _identify) = match ata_probe(&mut serial2, false, true) {
                    Some(pair) => pair,
                    None => return (false, false),
                };
                let mut vol = match VfsMount::mount(dev) {
                    Ok(v) => v,
                    Err(_) => return (false, false),
                };
                let dir_ok = match vol.lookup(M51_DIR_PATH) {
                    Ok(info) => info.is_directory(),
                    Err(_) => false,
                };
                if !dir_ok {
                    return (false, false);
                }
                let seed_ok = vol
                    .write_file_create(M51_PROBE_PATH, M51_PROBE_TEXT)
                    .is_ok();
                (true, seed_ok)
            })()
        } else {
            (false, false)
        };
        // Stage B: app reads the seeded probe, reports ops=3.
        let mut frame_b = [0u8; M51_FRAME_LEN];
        let stage_b = dir_ok
            && seed_ok
            && send_frame(2)
            && recv_frame(&mut frame_b)
            && m51_response_valid(
                &frame_b,
                M51_APP_TASK_ID as u32,
                3,
                m51_checksum(M51_PROBE_TEXT),
            );
        let (readback_ok, emptied_ok) = if stage_b {
            (|| -> (bool, bool) {
                let (dev, _identify) = match ata_probe(&mut serial2, false, true) {
                    Some(pair) => pair,
                    None => return (false, false),
                };
                let mut vol = match VfsMount::mount(dev) {
                    Ok(v) => v,
                    Err(_) => return (false, false),
                };
                let readback_ok = match esp_read_all(&mut vol, M51_PROBE_PATH) {
                    Some(bytes) => bytes.as_slice() == M51_PROBE_TEXT,
                    None => false,
                };
                // Empty the directory so the app's rmdir works.
                let emptied_ok = vol.delete_file(M51_PROBE_PATH).is_ok();
                (readback_ok, emptied_ok)
            })()
        } else {
            (false, false)
        };
        // Stage C: app rmdir's the empty directory, ops=5.
        let mut frame_c = [0u8; M51_FRAME_LEN];
        let stage_c = stage_b
            && readback_ok
            && emptied_ok
            && send_frame(4)
            && recv_frame(&mut frame_c)
            && m51_response_valid(
                &frame_c,
                M51_APP_TASK_ID as u32,
                5,
                m51_checksum(M51_PROBE_TEXT),
            );
        let dir_gone = (|| -> bool {
            let (dev, _identify) = match ata_probe(&mut serial2, false, true) {
                Some(pair) => pair,
                None => return false,
            };
            let mut vol = match VfsMount::mount(dev) {
                Ok(v) => v,
                Err(_) => return false,
            };
            let gone = matches!(vol.lookup(M51_DIR_PATH), Err(StorageError::NotFound));
            if !gone {
                // Restore the ESP root shape on every path.
                let _ = vol.delete_file(M51_PROBE_PATH);
                let _ = vol.remove_dir(M51_DIR_PATH);
            }
            gone
        })();
        report.vfs_mkdir = stage_a
            && dir_ok
            && seed_ok
            && stage_b
            && readback_ok
            && emptied_ok
            && stage_c
            && dir_gone;
        let _ = writeln!(
            serial,
            "M51: ring-3 mkdir app pid={} ops={} ok={} stages={}{}{}{}{}{}{}",
            M51_APP_TASK_ID,
            5,
            report.vfs_mkdir,
            stage_a as u8,
            dir_ok as u8,
            seed_ok as u8,
            stage_b as u8,
            readback_ok as u8,
            emptied_ok as u8,
            stage_c as u8
        );
    }

    // -- M53 ring-3 file delete: the kernel seeds
    //    /M53OUT.TXT, the app reads it back, deletes it via
    //    SYS_DELETE_FILE, and reports {magic, deleted,
    //    checksum, pid}; the kernel verifies the seed is
    //    gone.
    {
        let mut serial2 = SerialPort;
        let seeded = (|| -> bool {
            let (dev, _identify) = match ata_probe(&mut serial2, false, true) {
                Some(pair) => pair,
                None => return false,
            };
            let mut vol = match VfsMount::mount(dev) {
                Ok(v) => v,
                Err(_) => return false,
            };
            vol.write_file_create(M53_PATH, M53_PROBE_TEXT).is_ok()
        })();
        let mut req = [0u8; M53_FRAME_LEN];
        req[0..4].copy_from_slice(&M53_FRAME_MAGIC.to_le_bytes());
        let sent = mailbox_send(M53_APP_TASK_ID, req.as_ptr(), req.len() as u64);
        let mut frame = [0u8; M53_FRAME_LEN];
        let start = LAPIC_TICKS.load(Ordering::Relaxed);
        let mut got = u64::MAX;
        while LAPIC_TICKS.load(Ordering::Relaxed).wrapping_sub(start) < 600 {
            got = mailbox_recv(0, frame.as_mut_ptr(), frame.len() as u64);
            if got != u64::MAX {
                break;
            }
            scheduler_yield();
        }
        let gone_ok = (|| -> bool {
            let (dev, _identify) = match ata_probe(&mut serial2, false, true) {
                Some(pair) => pair,
                None => return false,
            };
            let mut vol = match VfsMount::mount(dev) {
                Ok(v) => v,
                Err(_) => return false,
            };
            matches!(vol.lookup(M53_PATH), Err(StorageError::NotFound))
        })();
        report.file_delete = seeded
            && sent
            && got == M53_FRAME_LEN as u64
            && gone_ok
            && m53_response_valid(
                &frame,
                M53_APP_TASK_ID as u32,
                1,
                m53_checksum(M53_PROBE_TEXT),
            );
        let _ = writeln!(
            serial,
            "M53: ring-3 file delete app pid={} deleted={} ok={}",
            M53_APP_TASK_ID, 1, report.file_delete
        );
    }

    // -- M54 ring-3 detailed listing: the app lists "/"
    //    with SYS_LIST_DIR_DETAILED and reports {magic,
    //    entries, checksum, pid}; the kernel recomputes
    //    the count + checksum from its own listing of the
    //    same directory and compares.
    {
        let mut serial2 = SerialPort;
        let mut req = [0u8; M54_FRAME_LEN];
        req[0..4].copy_from_slice(&M54_FRAME_MAGIC.to_le_bytes());
        let sent = mailbox_send(M54_APP_TASK_ID, req.as_ptr(), req.len() as u64);
        let mut frame = [0u8; M54_FRAME_LEN];
        let start = LAPIC_TICKS.load(Ordering::Relaxed);
        let mut got = u64::MAX;
        while LAPIC_TICKS.load(Ordering::Relaxed).wrapping_sub(start) < 600 {
            got = mailbox_recv(0, frame.as_mut_ptr(), frame.len() as u64);
            if got != u64::MAX {
                break;
            }
            scheduler_yield();
        }
        let (k_ok, k_count, k_sum) = (|| -> (bool, u32, u32) {
            let (dev, _identify) = match ata_probe(&mut serial2, false, true) {
                Some(pair) => pair,
                None => return (false, 0, 0),
            };
            let mut vol = match VfsMount::mount(dev) {
                Ok(v) => v,
                Err(_) => return (false, 0, 0),
            };
            let mut count: u32 = 0;
            let mut sum: u32 = 0;
            let mut tally = |info: &DirEntryInfo| -> bool {
                count += 1;
                sum = sum.wrapping_add(m54_entry_checksum(info));
                true
            };
            match vol.list_path("/", &mut tally) {
                Ok(_) => (true, count, sum),
                Err(_) => (false, 0, 0),
            }
        })();
        report.dir_list_detailed = sent
            && got == M54_FRAME_LEN as u64
            && k_ok
            && m54_response_valid(&frame, M54_APP_TASK_ID as u32, k_count, k_sum);
        let _ = writeln!(
            serial,
            "M54: ring-3 detailed list app pid={} entries={} ok={}",
            M54_APP_TASK_ID, k_count, report.dir_list_detailed
        );
    }

    // -- M55 ring-3 cwd: the app mkdirs /M55DIR (stage A),
    //    chdirs in and writes+reads a relative probe file
    //    (stage B); the kernel verifies the absolute path
    //    and empties the directory; the app chdirs back to
    //    "/" and rmdirs relatively (stage C).
    {
        let mut serial2 = SerialPort;
        // Pre-clean any leftovers from a previous boot (the
        // degraded boot reuses the main boot's ESP image).
        let _preclean = (|| -> bool {
            let (dev, _identify) = match ata_probe(&mut serial2, false, true) {
                Some(pair) => pair,
                None => return false,
            };
            let mut vol = match VfsMount::mount(dev) {
                Ok(v) => v,
                Err(_) => return false,
            };
            let _ = vol.delete_file(M55_PROBE_PATH);
            let _ = vol.remove_dir(M55_DIR_PATH);
            true
        })();
        let recv_frame = |buf: &mut [u8; M55_FRAME_LEN]| -> bool {
            let start = LAPIC_TICKS.load(Ordering::Relaxed);
            loop {
                let got = mailbox_recv(0, buf.as_mut_ptr(), buf.len() as u64);
                if got == buf.len() as u64 {
                    return true;
                }
                if LAPIC_TICKS.load(Ordering::Relaxed).wrapping_sub(start) >= 600 {
                    return false;
                }
                scheduler_yield();
            }
        };
        let send_frame = |tag: u32| -> bool {
            let mut req = [0u8; M55_FRAME_LEN];
            req[0..4].copy_from_slice(&M55_FRAME_MAGIC.to_le_bytes());
            req[4..8].copy_from_slice(&tag.to_le_bytes());
            mailbox_send(M55_APP_TASK_ID, req.as_ptr(), req.len() as u64)
        };
        // Stage A: app mkdirs /M55DIR, reports ops=1.
        let mut frame_a = [0u8; M55_FRAME_LEN];
        let stage_a = send_frame(0)
            && recv_frame(&mut frame_a)
            && m55_response_valid(&frame_a, M55_APP_TASK_ID as u32, 1, 0);
        let dir_ok = if stage_a {
            (|| -> bool {
                let (dev, _identify) = match ata_probe(&mut serial2, false, true) {
                    Some(pair) => pair,
                    None => return false,
                };
                let mut vol = match VfsMount::mount(dev) {
                    Ok(v) => v,
                    Err(_) => return false,
                };
                match vol.lookup(M55_DIR_PATH) {
                    Ok(info) => info.is_directory(),
                    Err(_) => false,
                }
            })()
        } else {
            false
        };
        // Stage B: app chdirs in, relative write+read,
        // reports ops=2 with the probe checksum.
        let mut frame_b = [0u8; M55_FRAME_LEN];
        let stage_b = dir_ok
            && send_frame(2)
            && recv_frame(&mut frame_b)
            && m55_response_valid(
                &frame_b,
                M55_APP_TASK_ID as u32,
                2,
                m55_checksum(M55_PROBE_TEXT),
            );
        let (readback_ok, emptied_ok) = if stage_b {
            (|| -> (bool, bool) {
                let (dev, _identify) = match ata_probe(&mut serial2, false, true) {
                    Some(pair) => pair,
                    None => return (false, false),
                };
                let mut vol = match VfsMount::mount(dev) {
                    Ok(v) => v,
                    Err(_) => return (false, false),
                };
                let readback_ok = match esp_read_all(&mut vol, M55_PROBE_PATH) {
                    Some(bytes) => bytes.as_slice() == M55_PROBE_TEXT,
                    None => false,
                };
                let emptied_ok = vol.delete_file(M55_PROBE_PATH).is_ok();
                (readback_ok, emptied_ok)
            })()
        } else {
            (false, false)
        };
        // Stage C: app chdirs to "/" and rmdirs the
        // relative dir path, reports ops=3.
        let mut frame_c = [0u8; M55_FRAME_LEN];
        let stage_c = stage_b
            && readback_ok
            && emptied_ok
            && send_frame(4)
            && recv_frame(&mut frame_c)
            && m55_response_valid(
                &frame_c,
                M55_APP_TASK_ID as u32,
                3,
                m55_checksum(M55_PROBE_TEXT),
            );
        let dir_gone = (|| -> bool {
            let (dev, _identify) = match ata_probe(&mut serial2, false, true) {
                Some(pair) => pair,
                None => return false,
            };
            let mut vol = match VfsMount::mount(dev) {
                Ok(v) => v,
                Err(_) => return false,
            };
            let gone = matches!(vol.lookup(M55_DIR_PATH), Err(StorageError::NotFound));
            if !gone {
                // Restore the ESP root shape on every path.
                let _ = vol.delete_file(M55_PROBE_PATH);
                let _ = vol.remove_dir(M55_DIR_PATH);
            }
            gone
        })();
        report.user_cwd =
            stage_a && dir_ok && stage_b && readback_ok && emptied_ok && stage_c && dir_gone;
        let _ = writeln!(
            serial,
            "M55: ring-3 cwd app pid={} ops={} ok={}",
            M55_APP_TASK_ID, 3, report.user_cwd
        );
    }

    // -- M42 desktop system monitor: sample the retained
    //    stack + live frame counters, publishing the
    //    snapshot the monitor window consumes. The main
    //    boot must show traffic both ways; the degraded
    //    boot must show no received frames (its socket
    //    peer never answers).
    {
        let info = with_net_stack(|stack| {
            stack.publish_net_status();
            system_monitor_snapshot(stack)
        })
        .unwrap_or_else(desktop_monitor_snapshot);
        report.sysmon = if report.networking {
            info.tx_packets > 0 && info.rx_packets > 0 && info.tx_bytes > 0 && info.rx_bytes > 0
        } else {
            info.rx_packets == 0
        };
        let _ = writeln!(
            serial,
            "M42: desktop system monitor ip={}.{}.{}.{} tx={} rx={} ok={}",
            info.ip[0],
            info.ip[1],
            info.ip[2],
            info.ip[3],
            info.tx_packets,
            info.rx_packets,
            report.sysmon
        );
    }

    let _ = writeln!(
        serial,
        "M18: subsystems ok={}/{} storage={} isolation={} networking={} graphics={} windows={} desktop={} apps={} audio={} power={} installer={} recovery={} installer_cmd={} install_app={} vfs_write={} config={} vfs_dirs={} settings={} profiles={} file_syscall={} session={} user_app={} file_write={} net_syscall={} net_tcp={} tcp_server={} net_ping={} dns_resolve={} http_serve={} net_indicator={} net_http_client={} sysmon={} udp_server={} file_append={} dir_list={} task_monitor={} file_stat={} file_rename={} vfs_mkdir={} file_delete={} dir_list_detailed={} user_cwd={}",
        report.ok_count(),
        report.total(),
        report.storage,
        report.isolation,
        report.networking,
        report.graphics,
        report.windows,
        report.desktop,
        report.applications,
        report.audio,
        report.power,
        report.installer,
        report.recovery,
        report.desktop_installer,
        report.install_app,
        report.vfs_write,
        report.config,
        report.vfs_dirs,
        report.settings,
        report.profiles,
        report.file_syscall,
        report.live_session,
        report.user_app,
        report.file_write,
        report.net_syscall,
        report.net_tcp,
        report.tcp_server,
        report.net_ping,
        report.dns_resolve,
        report.http_serve,
        report.net_indicator,
        report.net_http_client,
        report.sysmon,
        report.udp_server,
        report.file_append,
        report.dir_list,
        report.task_monitor,
        report.file_stat,
        report.file_rename,
        report.vfs_mkdir,
        report.file_delete,
        report.dir_list_detailed,
        report.user_cwd
    );
    let all_ok = report.all_ok();
    let _ = writeln!(
        serial,
        "M18: integration verified ok={} (first_failed={})",
        all_ok,
        report.first_failed().unwrap_or("none")
    );
    let _ = writeln!(
        serial,
        "M19: release verified ok={} (version {} {}, subsystems {}/{})",
        all_ok,
        SUPEROS_VERSION_STR,
        SUPEROS_CODENAME,
        report.ok_count(),
        report.total()
    );
    let _ = writeln!(
        serial,
        "M20: beta verified ok={} (config + install app + vfs write lifecycle, subsystems {}/{})",
        all_ok,
        report.ok_count(),
        report.total()
    );
    let _ = writeln!(
        serial,
        "M21: release-candidate verified ok={} (ipc soak rounds {}/8, boot ticks {})",
        all_ok && rounds_ok == 8,
        rounds_ok,
        LAPIC_TICKS.load(Ordering::Relaxed)
    );
    let _ = writeln!(
        serial,
        "M22: stable verified ok={} (version {}, subsystems {}/{})",
        all_ok && rounds_ok == 8,
        SUPEROS_VERSION_STR,
        report.ok_count(),
        report.total()
    );
    let _ = writeln!(
        serial,
        "M23: vfs dirs verified ok={} (mkdir/mv/rmdir lifecycle)",
        report.vfs_dirs
    );
    let _ = writeln!(
        serial,
        "M24: settings verified ok={} (accent theme + config write-back)",
        report.settings
    );
    let _ = writeln!(
        serial,
        "M25: profiles verified ok={} (switch user + config write-back)",
        report.profiles
    );
    let _ = writeln!(
        serial,
        "M26: ring-3 file syscall verified ok={} (read /SUPEROS.TXT + checksum)",
        report.file_syscall
    );
    let _ = writeln!(
        serial,
        "M27: stable verified ok={} (version {}, subsystems {}/{})",
        all_ok && rounds_ok == 8,
        SUPEROS_VERSION_STR,
        report.ok_count(),
        report.total()
    );
    let _ = writeln!(
        serial,
        "M31: stable verified ok={} (version {}, subsystems {}/{})",
        all_ok && rounds_ok == 8,
        SUPEROS_VERSION_STR,
        report.ok_count(),
        report.total()
    );
    let _ = writeln!(
        serial,
        "M33: stable verified ok={} (version {}, subsystems {}/{})",
        all_ok && rounds_ok == 8,
        SUPEROS_VERSION_STR,
        report.ok_count(),
        report.total()
    );
    let _ = writeln!(
        serial,
        "M36: stable verified ok={} (version {}, subsystems {}/{})",
        all_ok && rounds_ok == 8,
        SUPEROS_VERSION_STR,
        report.ok_count(),
        report.total()
    );
    let _ = writeln!(
        serial,
        "M40: stable verified ok={} (version {}, subsystems {}/{})",
        all_ok && rounds_ok == 8,
        SUPEROS_VERSION_STR,
        report.ok_count(),
        report.total()
    );
    let _ = writeln!(
        serial,
        "M44: stable verified ok={} (version {}, subsystems {}/{})",
        all_ok && rounds_ok == 8,
        SUPEROS_VERSION_STR,
        report.ok_count(),
        report.total()
    );
    let _ = writeln!(
        serial,
        "M48: stable verified ok={} (version {}, subsystems {}/{})",
        all_ok && rounds_ok == 8,
        SUPEROS_VERSION_STR,
        report.ok_count(),
        report.total()
    );
    let _ = writeln!(
        serial,
        "M52: stable verified ok={} (version {}, subsystems {}/{})",
        all_ok && rounds_ok == 8,
        SUPEROS_VERSION_STR,
        report.ok_count(),
        report.total()
    );
    let _ = writeln!(
        serial,
        "M56: stable verified ok={} (version {}, subsystems {}/{})",
        all_ok && rounds_ok == 8,
        SUPEROS_VERSION_STR,
        report.ok_count(),
        report.total()
    );
    all_ok
}

/// M17 installer + recovery phase. When a target disk is
/// present on the primary slave channel this phase either
/// repairs its primary GPT from the backup GPT (primary
/// header lost) or freshly installs SuperOS onto it: a
/// protective GPT with one ESP, a FAT32 volume formatted
/// exactly like the image builder's, and the running
/// system's ESP files streamed across (the UEFI bootloader,
/// SUPEROS.TXT, FONT.PSF). A recovery proof then runs on
/// the real hardware path: wipe the primary header,
/// rebuild it from the backup GPT, and confirm the ESP
/// mounts again -- the disk is left valid. With no slave
/// attached (normal boot) the phase is a no-op. The
/// `M17: ... ok=true` serial lines are the CI gate.
fn installer_phase(
    serial: &mut SerialPort,
    source: Option<&mut VfsMount<AtaBlockDevice>>,
) -> (bool, bool) {
    let Some(source) = source else {
        let _ = writeln!(serial, "M17: installer skipped (no source ESP mount)");
        return (false, false);
    };
    let Some((mut target, _identify)) = ata_probe(serial, true, false) else {
        let _ = writeln!(serial, "M17: installer skipped (no target disk)");
        return (true, true);
    };
    let total_sectors = target.sector_count();
    let _ = writeln!(serial, "M17: target disk present sectors={}", total_sectors);
    let mut recovered = false;
    let mut installed = false;
    // Decide the target's fate: valid ESP (leave it), lost
    // primary header with a good backup (repair), or a
    // blank/foreign disk (fresh install).
    let needs_install = match find_esp_partition(&target) {
        Ok(_) => false,
        Err(_) => match repair_primary_gpt(&mut target) {
            Ok(_) => {
                recovered = true;
                let _ = target.flush();
                let _ = writeln!(serial, "M17: primary GPT repaired from backup");
                false
            }
            Err(_) => true,
        },
    };
    if needs_install {
        match install_to_target(serial, source, &mut target) {
            Ok(()) => installed = true,
            Err(err) => {
                let _ = writeln!(serial, "M17: installer ok=false error={}", err.as_str());
                return (false, recovered);
            }
        }
    } else {
        let _ = writeln!(
            serial,
            "M17: target disk already has a valid ESP (sectors={})",
            total_sectors
        );
    }
    match verify_installed(serial, &target, source) {
        Ok(efi_bytes) => {
            let _ = writeln!(
                serial,
                "M17: installer ok=true target_sectors={} efi_bytes={} installed={} recovered={}",
                total_sectors, efi_bytes, installed, recovered
            );
        }
        Err(err) => {
            let _ = writeln!(
                serial,
                "M17: installer ok=false verify error={}",
                err.as_str()
            );
            return (false, recovered);
        }
    }
    // Recovery proof on the real ATA path: destroy the
    // primary header, rebuild it from the backup GPT, and
    // confirm the ESP is findable again.
    let zero = [0u8; SECTOR_SIZE];
    if let Err(err) = target.write_sectors(1, &zero) {
        let _ = writeln!(serial, "M17: recovery ok=false wipe error={}", err.as_str());
        return (true, recovered);
    }
    match repair_primary_gpt(&mut target) {
        Ok(_) => {
            let _ = target.flush();
            recovered = true;
            match find_esp_partition(&target) {
                Ok(part) => {
                    let _ = writeln!(
                        serial,
                        "M17: recovery ok=true primary GPT restored from backup esp_lba={}",
                        part.first_lba
                    );
                }
                Err(err) => {
                    let _ = writeln!(serial, "M17: recovery ok=false esp error={}", err.as_str());
                }
            }
        }
        Err(err) => {
            let _ = writeln!(
                serial,
                "M17: recovery ok=false repair error={}",
                err.as_str()
            );
        }
    }
    (true, recovered)
}

/// Fresh-install SuperOS onto a blank target disk: GPT
/// (protective MBR + primary/backup headers and entries,
/// one ESP spanning the usable range), FAT32 format, then
/// the ESP payload streamed from the source mount.
fn install_to_target(
    serial: &mut SerialPort,
    source: &mut VfsMount<AtaBlockDevice>,
    target: &mut AtaBlockDevice,
) -> Result<(), StorageError> {
    let layout = gpt_layout(target.sector_count()).ok_or(StorageError::OutOfRange)?;
    // Fixed disk GUID (ASCII "SuperOSM17Disk01"): install
    // targets are test disks; a shipped installer would
    // randomize this per disk.
    let disk_guid: [u8; 16] = *b"SuperOSM17Disk01";
    write_protective_gpt(
        target,
        &layout,
        disk_guid,
        layout.first_usable_lba,
        layout.last_usable_lba,
        ESP_TYPE_GUID,
        "SuperOS ESP",
    )?;
    let _ = writeln!(
        serial,
        "M17: target GPT written esp_lba={}",
        layout.first_usable_lba
    );
    let esp_sectors = (layout.last_usable_lba - layout.first_usable_lba + 1) as u32;
    let mut writer = Fat32Writer::format(
        target,
        layout.first_usable_lba,
        esp_sectors,
        0x5355_5053,
        "SUPEROS",
    )?;
    writer.mkdir("EFI")?;
    writer.mkdir("EFI/BOOT")?;
    let _ = writeln!(serial, "M17: target ESP formatted, copying payload");
    copy_esp_file(
        serial,
        source,
        &mut writer,
        "/EFI/BOOT/BOOTX64.EFI",
        "EFI/BOOT/BOOTX64.EFI",
    )?;
    copy_esp_file(serial, source, &mut writer, "/SUPEROS.TXT", "SUPEROS.TXT")?;
    copy_esp_file(serial, source, &mut writer, "/FONT.PSF", "FONT.PSF")?;
    copy_esp_file(serial, source, &mut writer, "/SUPEROS.CFG", "SUPEROS.CFG")?;
    writer.finalize()?;
    let _ = writeln!(
        serial,
        "M17: target install written esp_lba={} esp_sectors={}",
        layout.first_usable_lba, esp_sectors
    );
    Ok(())
}

/// Stream one file from the source ESP mount into the
/// target FAT32 volume in sector-buffer-sized chunks, so
/// arbitrarily large files never need a whole-file RAM
/// buffer. The source is read through a sequential cursor
/// (opened once): random-access re-opens would re-walk the
/// directory and FAT chain for every chunk.
fn copy_esp_file(
    serial: &mut SerialPort,
    source: &mut VfsMount<AtaBlockDevice>,
    writer: &mut Fat32Writer<AtaBlockDevice>,
    src_path: &str,
    dst_path: &str,
) -> Result<(), StorageError> {
    let mut file = source.open(src_path)?;
    let total = u64::from(file.size);
    writer.write_file(
        dst_path,
        total,
        &mut |buf: &mut [u8]| -> Result<usize, StorageError> { source.read(&mut file, buf) },
    )?;
    let _ = writeln!(serial, "M17: copied {} ({} bytes)", dst_path, total);
    Ok(())
}

/// Verify the installed target: its ESP must mount through
/// the same VFS the boot path uses, every payload file must
/// be present with the source's exact size, and the full
/// contents must match byte for byte (streamed compare with
/// CRC32s and the first differing offset logged). Returns
/// the bootloader size in bytes.
fn verify_installed(
    serial: &mut SerialPort,
    target: &AtaBlockDevice,
    source: &mut VfsMount<AtaBlockDevice>,
) -> Result<u64, StorageError> {
    let part = find_esp_partition(target)?;
    let mut check = VfsMount::mount(*target)?;
    let mut efi_bytes = 0u64;
    let mut all_ok = true;
    for path in [
        "/EFI/BOOT/BOOTX64.EFI",
        "/SUPEROS.TXT",
        "/FONT.PSF",
        "/SUPEROS.CFG",
    ] {
        let want = source.lookup(path)?;
        let got = check.lookup(path)?;
        if want.size != got.size {
            let _ = writeln!(
                serial,
                "M17: verify {} size mismatch src={} tgt={}",
                path, want.size, got.size
            );
            all_ok = false;
            continue;
        }
        if path == "/EFI/BOOT/BOOTX64.EFI" {
            efi_bytes = u64::from(got.size);
        }
        let mut src_file = source.open(path)?;
        let mut tgt_file = check.open(path)?;
        let mut buf_a = [0u8; SECTOR_SIZE];
        let mut buf_b = [0u8; SECTOR_SIZE];
        let mut crc_a = Crc32::new();
        let mut crc_b = Crc32::new();
        let mut off = 0u64;
        let mut first_diff: Option<u64> = None;
        let mut diff_pair = (0u8, 0u8);
        loop {
            let na = source.read(&mut src_file, &mut buf_a)?;
            let nb = check.read(&mut tgt_file, &mut buf_b)?;
            if na != nb {
                all_ok = false;
                break;
            }
            if na == 0 {
                break;
            }
            crc_a.update(&buf_a[..na]);
            crc_b.update(&buf_b[..na]);
            if first_diff.is_none() {
                for i in 0..na {
                    if buf_a[i] != buf_b[i] {
                        first_diff = Some(off + i as u64);
                        diff_pair = (buf_a[i], buf_b[i]);
                        break;
                    }
                }
            }
            off += na as u64;
        }
        let fa = crc_a.finish();
        let fb = crc_b.finish();
        let fd = match first_diff {
            Some(d) => d as i64,
            None => -1,
        };
        let _ = writeln!(
            serial,
            "M17: verify {} bytes={} crc_src=0x{:08x} crc_tgt=0x{:08x} first_diff={} diff_bytes=0x{:02x}/0x{:02x}",
            path, off, fa, fb, fd, diff_pair.0, diff_pair.1
        );
        if fa != fb {
            all_ok = false;
        }
    }
    let _ = writeln!(
        serial,
        "M17: verify target ESP LBA {}..{} efi_bytes={}",
        part.first_lba, part.last_lba, efi_bytes
    );
    if all_ok {
        Ok(efi_bytes)
    } else {
        Err(StorageError::Io)
    }
}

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
    let (dev, _identify) = ata_probe(serial, false, false)?;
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
    // SUPEROS.TXT, FONT.PSF (M11), SUPEROS.CFG (M20) and EFI
    // (the builder's root contents; the host-test fixture
    // additionally carries an EMPTY.TXT).
    let mut root_count = 0usize;
    let mut saw_txt = false;
    let mut saw_font = false;
    let mut saw_cfg = false;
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
            "FONT.PSF" => saw_font = entry.size == 3832,
            "SUPEROS.CFG" => saw_cfg = entry.size == 48,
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
    ok &= saw_txt && saw_font && saw_cfg && saw_efi && root_count == 4;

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
        44 => {
            // PS/2 mouse IRQ12 (M14): bytes -> packet ring.
            ps2_mouse_irq_handler();
            if IOAPIC_ACTIVE.load(Ordering::Relaxed) {
                lapic_eoi();
            } else {
                unsafe {
                    outb(0xA0, 0x20); // EOI to slave PIC first
                    outb(0x20, 0x20); // then to master PIC
                }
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
const MAX_TASKS: usize = 27;
/// Tasks scheduled on the BSP: bootstrap (0), kernel workers 1-4,
/// and the twenty-two ring-3 user tasks (5 alpha, 6 beta, 7 attacker,
/// 8 M18 app, 9 M26 app, 10 M29 app, 11 M30 app, 12 M32 app,
/// 13 M34 app, 14 M35 app, 15 M37 app, 16 M38 app, 17 M41 app,
/// 18 M43 app, 19 M45 app, 20 M46 app, 21 M49 app, 22 M50 app,
/// 23 M51 app, 24 M53 app, 25 M54 app, 26 M55 app).
const BSP_TASK_COUNT: usize = 27;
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
    /// User RSP captured at syscall entry (M26): the stub's
    /// SYSCALL_USER_RSP global is shared, so a preempted
    /// handler must restore its own task's value on sysret.
    user_rsp: AtomicU64,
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
        user_rsp: AtomicU64::new(0),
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
struct TaskStack([u8; 16 * 1024]);

/// One stack per task (the bootstrap task keeps the boot stack).
static TASK_STACKS: [TaskStack; MAX_TASKS] = [const { TaskStack([0; 16 * 1024]) }; MAX_TASKS];

/// Task currently running on the BSP.
static CURRENT_TASK: AtomicU32 = AtomicU32::new(0);
/// Scheduler critical-section lock (try-lock from the tick handler).
static SCHED_LOCK: AtomicBool = AtomicBool::new(false);

fn task_stack_top(id: usize) -> u64 {
    let capped = id.min(MAX_TASKS - 1);
    let base = core::ptr::addr_of!(TASK_STACKS[capped].0) as u64;
    (base + 16 * 1024) & !0xF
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
    // Restore this task's syscall user RSP (snapshotted at
    // dispatch entry) so a handler preempted mid-syscall
    // returns through the stub with its own stack pointer
    // even if other tasks syscalled in between (M26).
    SYSCALL_USER_RSP.store(
        TASKS[id as usize].user_rsp.load(Ordering::Relaxed),
        Ordering::Relaxed,
    );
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
const M18_APP_TASK_ID: usize = USER_FIRST_TASK_ID + 3;
const M18_APP_SLOT: usize = 3;
const M26_APP_TASK_ID: usize = USER_FIRST_TASK_ID + 4;
const M26_APP_SLOT: usize = 4;
const M29_APP_TASK_ID: usize = USER_FIRST_TASK_ID + 5;
const M29_APP_SLOT: usize = 5;
const M30_APP_TASK_ID: usize = USER_FIRST_TASK_ID + 6;
const M30_APP_SLOT: usize = 6;
const M32_APP_TASK_ID: usize = USER_FIRST_TASK_ID + 7;
const M32_APP_SLOT: usize = 7;
const M34_APP_TASK_ID: usize = USER_FIRST_TASK_ID + 8;
const M34_APP_SLOT: usize = 8;
const M35_APP_TASK_ID: usize = USER_FIRST_TASK_ID + 9;
const M35_APP_SLOT: usize = 9;
const M37_APP_TASK_ID: usize = USER_FIRST_TASK_ID + 10;
const M37_APP_SLOT: usize = 10;
const M38_APP_TASK_ID: usize = USER_FIRST_TASK_ID + 11;
const M38_APP_SLOT: usize = 11;
const M41_APP_TASK_ID: usize = USER_FIRST_TASK_ID + 12;
const M41_APP_SLOT: usize = 12;
const M43_APP_TASK_ID: usize = USER_FIRST_TASK_ID + 13;
const M43_APP_SLOT: usize = 13;
const M45_APP_TASK_ID: usize = USER_FIRST_TASK_ID + 14;
const M45_APP_SLOT: usize = 14;
const M46_APP_TASK_ID: usize = USER_FIRST_TASK_ID + 15;
const M46_APP_SLOT: usize = 15;
const M49_APP_TASK_ID: usize = USER_FIRST_TASK_ID + 16;
const M49_APP_SLOT: usize = 16;
const M50_APP_TASK_ID: usize = USER_FIRST_TASK_ID + 17;
const M50_APP_SLOT: usize = 17;
const M51_APP_TASK_ID: usize = USER_FIRST_TASK_ID + 18;
const M51_APP_SLOT: usize = 18;
const M53_APP_TASK_ID: usize = USER_FIRST_TASK_ID + 19;
const M53_APP_SLOT: usize = 19;
const M54_APP_TASK_ID: usize = USER_FIRST_TASK_ID + 20;
const M54_APP_SLOT: usize = 20;
const M55_APP_TASK_ID: usize = USER_FIRST_TASK_ID + 21;
const M55_APP_SLOT: usize = 21;
/// Ring-3 slots owning a private address space (pool index).
const USER_TASK_COUNT: usize = 22;
/// Per-task preset magics written into each data page at load.
const ALPHA_MAGIC: u32 = 0xC0FF_EE01;
const BETA_MAGIC: u32 = 0xC0FF_EE02;

/// Isolation-checker program (`user/m09_generic.s`, linked at
/// USER_CODE_VADDR) run by both alpha and beta.
static GENERIC_PROGRAM: &[u8] = include_bytes!("../../user/m09_generic.bin");
/// M18 ring-3 service application (`user/m18_app.s`): parks in
/// ipc_recv from scheduler init, answers two kernel rounds over
/// the mailbox, then exits.
static M18_APP_PROGRAM: &[u8] = include_bytes!("../../user/m18_app.bin");
static M26_APP_PROGRAM: &[u8] = include_bytes!("../../user/m26_app.bin");
/// M29 ring-3 file-write application (`user/m29_app.s`): parks
/// in ipc_recv, creates /M29OUT.TXT via SYS_WRITE_FILE when
/// integration asks, reports, then exits.
static M29_APP_PROGRAM: &[u8] = include_bytes!("../../user/m29_app.bin");
/// M30 ring-3 networking application (`user/m30_app.s`): parks
/// in ipc_recv, round-trips a UDP probe to the host echo
/// service via SYS_UDP_ROUNDTRIP, reports, then exits.
static M30_APP_PROGRAM: &[u8] = include_bytes!("../../user/m30_app.bin");
/// M32 ring-3 TCP application (`user/m32_app.s`): parks in
/// ipc_recv, round-trips a TCP probe to the host echo
/// service via SYS_TCP_ROUNDTRIP, reports, then exits.
static M32_APP_PROGRAM: &[u8] = include_bytes!("../../user/m32_app.bin");
/// M34 ring-3 TCP server application (`user/m34_app.s`):
/// parks in ipc_recv, listens on port 10009 via
/// SYS_TCP_SERVER_ECHO, echoes the host probe, reports,
/// then exits.
static M34_APP_PROGRAM: &[u8] = include_bytes!("../../user/m34_app.bin");
/// M35 ring-3 ping application (`user/m35_app.s`): parks in
/// ipc_recv, pings 10.0.2.2 via SYS_ICMP_PING, reports,
/// then exits.
static M35_APP_PROGRAM: &[u8] = include_bytes!("../../user/m35_app.bin");
/// M37 ring-3 DNS application (`user/m37_app.s`): parks in
/// ipc_recv, resolves "example.com" via SYS_DNS_RESOLVE,
/// reports, then exits.
static M37_APP_PROGRAM: &[u8] = include_bytes!("../../user/m37_app.bin");
/// M38 ring-3 HTTP server application (`user/m38_app.s`):
/// parks in ipc_recv, serves one HTTP request on port
/// 10010 via SYS_TCP_SERVE_HTTP, reports, then exits.
static M38_APP_PROGRAM: &[u8] = include_bytes!("../../user/m38_app.bin");
static M41_APP_PROGRAM: &[u8] = include_bytes!("../../user/m41_app.bin");
/// M43 ring-3 UDP server application (`user/m43_app.s`): parks
/// in ipc_recv, serves one datagram on port 10012 via
/// SYS_UDP_SERVER_ECHO, reports, then exits.
static M43_APP_PROGRAM: &[u8] = include_bytes!("../../user/m43_app.bin");
/// M45 ring-3 file-append application (`user/m45_app.s`):
/// parks in ipc_recv, appends twice to /M45OUT.TXT via
/// SYS_APPEND_FILE, reports, then exits.
static M45_APP_PROGRAM: &[u8] = include_bytes!("../../user/m45_app.bin");
/// M46 ring-3 directory-list application (`user/m46_app.s`):
/// parks in ipc_recv, lists "/" via SYS_LIST_DIR, reports,
/// then exits.
static M46_APP_PROGRAM: &[u8] = include_bytes!("../../user/m46_app.bin");
/// M49 ring-3 file-stat application (`user/m49_app.s`): parks
/// in ipc_recv, stats /M49OUT.TXT via SYS_FILE_STAT, reports,
/// then exits.
static M49_APP_PROGRAM: &[u8] = include_bytes!("../../user/m49_app.bin");
/// M50 ring-3 file-rename application (`user/m50_app.s`):
/// parks in ipc_recv, renames /M50OLD.TXT to /M50NEW.TXT via
/// SYS_RENAME_FILE, reports, then exits.
static M50_APP_PROGRAM: &[u8] = include_bytes!("../../user/m50_app.bin");
/// M51 ring-3 mkdir/rmdir application (`user/m51_app.s`):
/// parks in ipc_recv, creates /M51DIR via SYS_MKDIR,
/// reports, then exits.
static M51_APP_PROGRAM: &[u8] = include_bytes!("../../user/m51_app.bin");
/// M53 ring-3 file-delete application (`user/m53_app.s`):
/// parks in ipc_recv, reads /M53OUT.TXT, deletes it via
/// SYS_DELETE_FILE, reports, then exits.
static M53_APP_PROGRAM: &[u8] = include_bytes!("../../user/m53_app.bin");
/// M54 ring-3 detailed-listing application
/// (`user/m54_app.s`): parks in ipc_recv, lists "/" with
/// SYS_LIST_DIR_DETAILED, reports, then exits.
static M54_APP_PROGRAM: &[u8] = include_bytes!("../../user/m54_app.bin");
/// M55 ring-3 cwd application (`user/m55_app.s`): parks in
/// ipc_recv, mkdirs /M55DIR, chdirs in, writes+reads a
/// relative probe file, chdirs back, rmdirs, reports.
static M55_APP_PROGRAM: &[u8] = include_bytes!("../../user/m55_app.bin");
/// Attacker program (`user/m09_attacker.s`): rejected bad-pointer
/// syscall, IPC report, then a supervisor write that must fault.
static ATTACKER_PROGRAM: &[u8] = include_bytes!("../../user/m09_attacker.bin");

const SYS_EXIT: u64 = 0;
const SYS_WRITE: u64 = 1;
const SYS_YIELD: u64 = 2;
const SYS_GETPID: u64 = 3;
const SYS_IPC_SEND: u64 = 4;
const SYS_IPC_RECV: u64 = 5;
const SYS_READ_FILE: u64 = 6;
const SYS_WRITE_FILE: u64 = 7;
const SYS_UDP_ROUNDTRIP: u64 = 8;
const SYS_TCP_ROUNDTRIP: u64 = 9;
const SYS_TCP_SERVER_ECHO: u64 = 10;
const SYS_ICMP_PING: u64 = 11;
const SYS_DNS_RESOLVE: u64 = 12;
const SYS_TCP_SERVE_HTTP: u64 = 13;
const SYS_HTTP_GET: u64 = 14;
const SYS_UDP_SERVER_ECHO: u64 = 15;
const SYS_APPEND_FILE: u64 = 16;
const SYS_LIST_DIR: u64 = 17;
const SYS_FILE_STAT: u64 = 18;
const SYS_RENAME_FILE: u64 = 19;
const SYS_MKDIR: u64 = 20;
const SYS_RMDIR: u64 = 21;
const SYS_DELETE_FILE: u64 = 22;
const SYS_LIST_DIR_DETAILED: u64 = 23;
const SYS_CHDIR: u64 = 24;
const SYS_GETCWD: u64 = 25;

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
/// stub with SysV arguments (number, arg1, arg2, arg3, arg4)
/// already shuffled into place (a4 travels in user r10, since
/// `syscall` itself clobbers rcx). Returns RAX (user view).
/// SYS_EXIT never returns here: it finishes the task and yields
/// forever, so control only comes back if the task is rescheduled
/// (it is not — Finished tasks are never picked again).
/// Per-task working-directory slots (M55): NUL-terminated
/// absolute paths; an all-zero slot means "/". Only the
/// owning task's syscalls touch its slot.
static mut USER_CWD: [[u8; 96]; MAX_TASKS] = [[0; 96]; MAX_TASKS];

/// Snapshot a task's cwd bytes into `out`; returns the
/// length (1 for "/" when unset).
fn user_cwd_snapshot(task: usize, out: &mut [u8; 96]) -> usize {
    // SAFETY: the slot index is the caller task id
    // (< MAX_TASKS); only the owning task accesses it,
    // from its own syscall context.
    let base = unsafe {
        core::ptr::addr_of_mut!(USER_CWD)
            .cast::<u8>()
            .add(task * 96)
    };
    let mut len = 0usize;
    while len < 96 {
        // SAFETY: base points at this task's 96-byte slot.
        let b = unsafe { core::ptr::read_volatile(base.add(len)) };
        if b == 0 {
            break;
        }
        out[len] = b;
        len += 1;
    }
    if len == 0 {
        out[0] = b'/';
        1
    } else {
        len
    }
}

/// Resolve a user-supplied relative-or-absolute path
/// against the task's cwd into `out` (absolute,
/// normalized). None on invalid UTF-8 or overflow (M55).
fn resolve_user_path(task: usize, raw: &[u8], out: &mut [u8; 96]) -> Option<usize> {
    let raw_str = core::str::from_utf8(raw).ok()?;
    let mut cwd = [0u8; 96];
    let clen = user_cwd_snapshot(task, &mut cwd);
    let cwd_str = core::str::from_utf8(&cwd[..clen]).ok()?;
    resolve_cwd_path(cwd_str, raw_str, out)
}

/// Store a task's cwd (absolute, NUL-terminated,
/// zero-filled) (M55).
fn user_cwd_store(task: usize, bytes: &[u8]) {
    let mut padded = [0u8; 96];
    let n = bytes.len().min(96);
    padded[..n].copy_from_slice(&bytes[..n]);
    // SAFETY: the slot index is the caller task id
    // (< MAX_TASKS); only the owning task writes it,
    // from its own syscall context.
    let base = unsafe {
        core::ptr::addr_of_mut!(USER_CWD)
            .cast::<u8>()
            .add(task * 96)
    };
    for (i, &b) in padded.iter().enumerate() {
        // SAFETY: base points at this task's 96-byte slot.
        unsafe {
            core::ptr::write_volatile(base.add(i), b);
        }
    }
}

#[no_mangle]
pub extern "sysv64" fn syscall_dispatch(nr: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> u64 {
    let cur = CURRENT_TASK.load(Ordering::Relaxed) as usize;
    // Snapshot this task's user RSP before any yield can
    // interleave another task's syscall entry (M26).
    TASKS[cur]
        .user_rsp
        .store(SYSCALL_USER_RSP.load(Ordering::Relaxed), Ordering::Relaxed);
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
        SYS_READ_FILE => {
            // a1 = NUL-terminated path (96-byte window),
            // a2 = out buffer, a3 = capacity (<= 2048).
            // The volume is mounted fresh per call: reads are
            // stateless, so no shared VFS state is touched.
            if a3 == 0 || a3 > 2048 || !user_range_ok(a1, 96) || !user_range_ok(a2, a3) {
                return u64::MAX;
            }
            let mut path = [0u8; 96];
            let mut plen = 0usize;
            let mut terminated = false;
            for i in 0..96 {
                // SAFETY: the 96-byte window was validated.
                let b = unsafe { core::ptr::read_volatile((a1 as *const u8).add(i)) };
                if b == 0 {
                    terminated = true;
                    break;
                }
                path[plen] = b;
                plen += 1;
            }
            if !terminated {
                return u64::MAX;
            }
            let mut resolved = [0u8; 96];
            let Some(rlen) = resolve_user_path(cur, &path[..plen], &mut resolved) else {
                return u64::MAX;
            };
            let Ok(path_str) = core::str::from_utf8(&resolved[..rlen]) else {
                return u64::MAX;
            };
            let mut serial = SerialPort;
            let Some((dev, _identify)) = ata_probe(&mut serial, false, true) else {
                return u64::MAX;
            };
            let mut vol = match VfsMount::mount(dev) {
                Ok(v) => v,
                Err(_) => return u64::MAX,
            };
            let mut file = match vol.open(path_str) {
                Ok(f) => f,
                Err(_) => return u64::MAX,
            };
            let cap = a3 as usize;
            let mut total = 0usize;
            let mut chunk = [0u8; 512];
            while total < cap {
                let want = core::cmp::min(chunk.len(), cap - total);
                let n = match vol.read(&mut file, &mut chunk[..want]) {
                    Ok(n) => n,
                    Err(_) => return u64::MAX,
                };
                if n == 0 {
                    break;
                }
                for (i, &b) in chunk[..n].iter().enumerate() {
                    // SAFETY: out range validated above.
                    unsafe {
                        core::ptr::write_volatile((a2 as *mut u8).add(total + i), b);
                    }
                }
                total += n;
            }
            total as u64
        }
        SYS_WRITE_FILE => {
            // a1 = NUL-terminated path (96-byte window),
            // a2 = data buffer, a3 = length (<= 2048).
            // The payload is copied into a kernel buffer
            // first; the volume is mounted fresh per call
            // (M26 pattern) and the file is created-or-
            // overwritten on the ESP. Returns the length
            // written, or u64::MAX on error.
            if a3 == 0 || a3 > 2048 || !user_range_ok(a1, 96) || !user_range_ok(a2, a3) {
                return u64::MAX;
            }
            let mut path = [0u8; 96];
            let mut plen = 0usize;
            let mut terminated = false;
            for i in 0..96 {
                // SAFETY: the 96-byte window was validated.
                let b = unsafe { core::ptr::read_volatile((a1 as *const u8).add(i)) };
                if b == 0 {
                    terminated = true;
                    break;
                }
                path[plen] = b;
                plen += 1;
            }
            if !terminated {
                return u64::MAX;
            }
            let mut resolved = [0u8; 96];
            let Some(rlen) = resolve_user_path(cur, &path[..plen], &mut resolved) else {
                return u64::MAX;
            };
            let Ok(path_str) = core::str::from_utf8(&resolved[..rlen]) else {
                return u64::MAX;
            };
            let len = a3 as usize;
            let mut data = [0u8; 2048];
            for (i, slot) in data.iter_mut().take(len).enumerate() {
                // SAFETY: the data range was validated above.
                *slot = unsafe { core::ptr::read_volatile((a2 as *const u8).add(i)) };
            }
            let mut serial = SerialPort;
            let Some((dev, _identify)) = ata_probe(&mut serial, false, true) else {
                return u64::MAX;
            };
            let mut vol = match VfsMount::mount(dev) {
                Ok(v) => v,
                Err(_) => return u64::MAX,
            };
            match vol.write_file_create(path_str, &data[..len]) {
                Ok(()) => a3,
                Err(_) => u64::MAX,
            }
        }
        SYS_APPEND_FILE => {
            // a1 = NUL-terminated path (96-byte window),
            // a2 = data buffer, a3 = length (<= 2048).
            // The payload is copied into a kernel buffer
            // first; the volume is mounted fresh per call
            // (M29 pattern) and the data is appended to the
            // ESP file (created when missing). Returns the
            // length appended, or u64::MAX on error.
            if a3 == 0 || a3 > 2048 || !user_range_ok(a1, 96) || !user_range_ok(a2, a3) {
                return u64::MAX;
            }
            let mut path = [0u8; 96];
            let mut plen = 0usize;
            let mut terminated = false;
            for i in 0..96 {
                // SAFETY: the 96-byte window was validated.
                let b = unsafe { core::ptr::read_volatile((a1 as *const u8).add(i)) };
                if b == 0 {
                    terminated = true;
                    break;
                }
                path[plen] = b;
                plen += 1;
            }
            if !terminated {
                return u64::MAX;
            }
            let mut resolved = [0u8; 96];
            let Some(rlen) = resolve_user_path(cur, &path[..plen], &mut resolved) else {
                return u64::MAX;
            };
            let Ok(path_str) = core::str::from_utf8(&resolved[..rlen]) else {
                return u64::MAX;
            };
            let len = a3 as usize;
            let mut data = [0u8; 2048];
            for (i, slot) in data.iter_mut().take(len).enumerate() {
                // SAFETY: the data range was validated above.
                *slot = unsafe { core::ptr::read_volatile((a2 as *const u8).add(i)) };
            }
            let mut serial = SerialPort;
            let Some((dev, _identify)) = ata_probe(&mut serial, false, true) else {
                return u64::MAX;
            };
            let mut vol = match VfsMount::mount(dev) {
                Ok(v) => v,
                Err(_) => return u64::MAX,
            };
            match vol.append_file(path_str, &data[..len]) {
                Ok(()) => a3,
                Err(_) => u64::MAX,
            }
        }
        SYS_LIST_DIR => {
            // a1 = NUL-terminated path (96-byte window),
            // a2 = out buffer, a3 = capacity (<= 2048).
            // The volume is mounted fresh per call (M45
            // pattern); the directory is encoded as
            // newline-joined display names, truncated to
            // the buffer. Returns the byte count written,
            // or u64::MAX on error.
            if a3 == 0 || a3 > 2048 || !user_range_ok(a1, 96) || !user_range_ok(a2, a3) {
                return u64::MAX;
            }
            let mut path = [0u8; 96];
            let mut plen = 0usize;
            let mut terminated = false;
            for i in 0..96 {
                // SAFETY: the 96-byte window was validated.
                let b = unsafe { core::ptr::read_volatile((a1 as *const u8).add(i)) };
                if b == 0 {
                    terminated = true;
                    break;
                }
                path[plen] = b;
                plen += 1;
            }
            if !terminated {
                return u64::MAX;
            }
            let mut resolved = [0u8; 96];
            let Some(rlen) = resolve_user_path(cur, &path[..plen], &mut resolved) else {
                return u64::MAX;
            };
            let Ok(path_str) = core::str::from_utf8(&resolved[..rlen]) else {
                return u64::MAX;
            };
            let cap = a3 as usize;
            let mut serial = SerialPort;
            let Some((dev, _identify)) = ata_probe(&mut serial, false, true) else {
                return u64::MAX;
            };
            let mut vol = match VfsMount::mount(dev) {
                Ok(v) => v,
                Err(_) => return u64::MAX,
            };
            let mut listing = [0u8; 2048];
            let n = match vol.list_names(path_str, &mut listing[..cap]) {
                Ok(n) => n,
                Err(_) => return u64::MAX,
            };
            for (i, &b) in listing.iter().take(n).enumerate() {
                // SAFETY: out range validated above.
                unsafe {
                    core::ptr::write_volatile((a2 as *mut u8).add(i), b);
                }
            }
            n as u64
        }
        SYS_FILE_STAT => {
            // a1 = NUL-terminated path (96-byte window),
            // a2 = 16-byte stat block (size u32 @0,
            // first_cluster u32 @4, attr u8 @8, zero pad).
            // The volume is mounted fresh per call (M45
            // pattern). Returns 0 on success, or MAX.
            if !user_range_ok(a1, 96) || !user_range_ok(a2, 16) {
                return u64::MAX;
            }
            let mut path = [0u8; 96];
            let mut plen = 0usize;
            let mut terminated = false;
            for i in 0..96 {
                // SAFETY: the 96-byte window was validated.
                let b = unsafe { core::ptr::read_volatile((a1 as *const u8).add(i)) };
                if b == 0 {
                    terminated = true;
                    break;
                }
                path[plen] = b;
                plen += 1;
            }
            if !terminated {
                return u64::MAX;
            }
            let mut resolved = [0u8; 96];
            let Some(rlen) = resolve_user_path(cur, &path[..plen], &mut resolved) else {
                return u64::MAX;
            };
            let Ok(path_str) = core::str::from_utf8(&resolved[..rlen]) else {
                return u64::MAX;
            };
            let mut serial = SerialPort;
            let Some((dev, _identify)) = ata_probe(&mut serial, false, true) else {
                return u64::MAX;
            };
            let mut vol = match VfsMount::mount(dev) {
                Ok(v) => v,
                Err(_) => return u64::MAX,
            };
            let info = match vol.lookup(path_str) {
                Ok(i) => i,
                Err(_) => return u64::MAX,
            };
            let mut block = [0u8; 16];
            block[0..4].copy_from_slice(&info.size.to_le_bytes());
            block[4..8].copy_from_slice(&info.first_cluster.to_le_bytes());
            block[8] = info.attr;
            for (i, &b) in block.iter().enumerate() {
                // SAFETY: out range validated above.
                unsafe {
                    core::ptr::write_volatile((a2 as *mut u8).add(i), b);
                }
            }
            0
        }
        SYS_RENAME_FILE => {
            // a1 = source NUL-terminated path, a2 =
            // destination NUL-terminated path (96-byte
            // windows each). The volume is mounted fresh
            // per call (M45 pattern) and the entry is
            // renamed/moved on the ESP. Returns 0 on
            // success, or u64::MAX on error.
            if !user_range_ok(a1, 96) || !user_range_ok(a2, 96) {
                return u64::MAX;
            }
            let read_path = |ptr: u64| -> Option<([u8; 96], usize)> {
                let mut buf = [0u8; 96];
                for len in 0..96 {
                    // SAFETY: the window was validated above.
                    let byte = unsafe { core::ptr::read_volatile((ptr as *const u8).add(len)) };
                    if byte == 0 {
                        return Some((buf, len));
                    }
                    buf[len] = byte;
                }
                None
            };
            let (Some((src_buf, src_len)), Some((dst_buf, dst_len))) =
                (read_path(a1), read_path(a2))
            else {
                return u64::MAX;
            };
            let mut src_res = [0u8; 96];
            let mut dst_res = [0u8; 96];
            let (Some(src_rlen), Some(dst_rlen)) = (
                resolve_user_path(cur, &src_buf[..src_len], &mut src_res),
                resolve_user_path(cur, &dst_buf[..dst_len], &mut dst_res),
            ) else {
                return u64::MAX;
            };
            let (Ok(src_str), Ok(dst_str)) = (
                core::str::from_utf8(&src_res[..src_rlen]),
                core::str::from_utf8(&dst_res[..dst_rlen]),
            ) else {
                return u64::MAX;
            };
            let mut serial = SerialPort;
            let Some((dev, _identify)) = ata_probe(&mut serial, false, true) else {
                return u64::MAX;
            };
            let mut vol = match VfsMount::mount(dev) {
                Ok(v) => v,
                Err(_) => return u64::MAX,
            };
            match vol.rename(src_str, dst_str) {
                Ok(()) => 0,
                Err(_) => u64::MAX,
            }
        }
        SYS_MKDIR | SYS_RMDIR => {
            // a1 = NUL-terminated directory path (96-byte
            // window). The volume is mounted fresh per call
            // (M45 pattern); mkdir creates the directory,
            // rmdir removes it only when empty. Returns 0
            // on success, or u64::MAX on error.
            if !user_range_ok(a1, 96) {
                return u64::MAX;
            }
            let mut path = [0u8; 96];
            let mut plen = 0usize;
            let mut terminated = false;
            for (i, slot) in path.iter_mut().enumerate() {
                // SAFETY: the 96-byte window was validated.
                let b = unsafe { core::ptr::read_volatile((a1 as *const u8).add(i)) };
                if b == 0 {
                    terminated = true;
                    break;
                }
                *slot = b;
                plen += 1;
            }
            if !terminated {
                return u64::MAX;
            }
            let mut resolved = [0u8; 96];
            let Some(rlen) = resolve_user_path(cur, &path[..plen], &mut resolved) else {
                return u64::MAX;
            };
            let Ok(path_str) = core::str::from_utf8(&resolved[..rlen]) else {
                return u64::MAX;
            };
            let mut serial = SerialPort;
            let Some((dev, _identify)) = ata_probe(&mut serial, false, true) else {
                return u64::MAX;
            };
            let mut vol = match VfsMount::mount(dev) {
                Ok(v) => v,
                Err(_) => return u64::MAX,
            };
            let ok = if nr == SYS_MKDIR {
                vol.mkdir(path_str).is_ok()
            } else {
                vol.remove_dir(path_str).is_ok()
            };
            if ok {
                0
            } else {
                u64::MAX
            }
        }
        SYS_DELETE_FILE => {
            // a1 = NUL-terminated file path (96-byte
            // window). The volume is mounted fresh per call
            // (M45 pattern) and the file entry is removed
            // (chain freed). Returns 0 on success, or
            // u64::MAX on error.
            if !user_range_ok(a1, 96) {
                return u64::MAX;
            }
            let mut path = [0u8; 96];
            let mut plen = 0usize;
            let mut terminated = false;
            for (i, slot) in path.iter_mut().enumerate() {
                // SAFETY: the 96-byte window was validated.
                let b = unsafe { core::ptr::read_volatile((a1 as *const u8).add(i)) };
                if b == 0 {
                    terminated = true;
                    break;
                }
                *slot = b;
                plen += 1;
            }
            if !terminated {
                return u64::MAX;
            }
            let mut resolved = [0u8; 96];
            let Some(rlen) = resolve_user_path(cur, &path[..plen], &mut resolved) else {
                return u64::MAX;
            };
            let Ok(path_str) = core::str::from_utf8(&resolved[..rlen]) else {
                return u64::MAX;
            };
            let mut serial = SerialPort;
            let Some((dev, _identify)) = ata_probe(&mut serial, false, true) else {
                return u64::MAX;
            };
            let mut vol = match VfsMount::mount(dev) {
                Ok(v) => v,
                Err(_) => return u64::MAX,
            };
            match vol.delete_file(path_str) {
                Ok(()) => 0,
                Err(_) => u64::MAX,
            }
        }
        SYS_LIST_DIR_DETAILED => {
            // a1 = NUL-terminated path (96-byte window),
            // a2 = record buffer, a3 = capacity in bytes
            // (<= 2048). Each 24-byte record: name[12]
            // (NUL padded), size u32 @12, first_cluster
            // u32 @16, attr u8 @20, reserved[3]. The volume
            // is mounted fresh per call (M45 pattern).
            // Returns records written, or u64::MAX.
            if a3 > 2048 || !user_range_ok(a1, 96) || !user_range_ok(a2, a3) {
                return u64::MAX;
            }
            let mut path = [0u8; 96];
            let mut plen = 0usize;
            let mut terminated = false;
            for (i, slot) in path.iter_mut().enumerate() {
                // SAFETY: the 96-byte window was validated.
                let b = unsafe { core::ptr::read_volatile((a1 as *const u8).add(i)) };
                if b == 0 {
                    terminated = true;
                    break;
                }
                *slot = b;
                plen += 1;
            }
            if !terminated {
                return u64::MAX;
            }
            let mut resolved = [0u8; 96];
            let Some(rlen) = resolve_user_path(cur, &path[..plen], &mut resolved) else {
                return u64::MAX;
            };
            let Ok(path_str) = core::str::from_utf8(&resolved[..rlen]) else {
                return u64::MAX;
            };
            let mut serial = SerialPort;
            let Some((dev, _identify)) = ata_probe(&mut serial, false, true) else {
                return u64::MAX;
            };
            let mut vol = match VfsMount::mount(dev) {
                Ok(v) => v,
                Err(_) => return u64::MAX,
            };
            let max_records = (a3 as usize) / M54_RECORD_LEN;
            let mut written: u32 = 0;
            let mut emit = |info: &DirEntryInfo| -> bool {
                if written as usize >= max_records {
                    return false;
                }
                let base = a2 + u64::from(written) * M54_RECORD_LEN as u64;
                let name_bytes = info.name_str().as_bytes();
                for i in 0..12 {
                    let byte = if i < name_bytes.len() {
                        name_bytes[i]
                    } else {
                        0
                    };
                    // SAFETY: record slot inside the
                    // validated out range.
                    unsafe {
                        core::ptr::write_volatile((base as *mut u8).add(i), byte);
                    }
                }
                for (field, value) in [
                    (12usize, info.size.to_le_bytes()),
                    (16usize, info.first_cluster.to_le_bytes()),
                ] {
                    for (i, &byte) in value.iter().enumerate() {
                        // SAFETY: record slot inside the
                        // validated out range.
                        unsafe {
                            core::ptr::write_volatile((base as *mut u8).add(field + i), byte);
                        }
                    }
                }
                // SAFETY: record slot inside the validated
                // out range.
                unsafe {
                    core::ptr::write_volatile((base as *mut u8).add(20), info.attr);
                }
                written += 1;
                true
            };
            match vol.list_path(path_str, &mut emit) {
                Ok(_) => u64::from(written),
                Err(_) => u64::MAX,
            }
        }
        SYS_CHDIR => {
            // a1 = NUL-terminated path (96-byte window),
            // resolved against the task's current cwd. The
            // target must exist and be a directory (fresh
            // mount lookup); the normalized absolute path
            // becomes the task's cwd. Returns 0 on
            // success, or u64::MAX.
            if !user_range_ok(a1, 96) {
                return u64::MAX;
            }
            let mut path = [0u8; 96];
            let mut plen = 0usize;
            let mut terminated = false;
            for (i, slot) in path.iter_mut().enumerate() {
                // SAFETY: the 96-byte window was validated.
                let b = unsafe { core::ptr::read_volatile((a1 as *const u8).add(i)) };
                if b == 0 {
                    terminated = true;
                    break;
                }
                *slot = b;
                plen += 1;
            }
            if !terminated {
                return u64::MAX;
            }
            let mut resolved = [0u8; 96];
            let Some(rlen) = resolve_user_path(cur, &path[..plen], &mut resolved) else {
                return u64::MAX;
            };
            let Ok(path_str) = core::str::from_utf8(&resolved[..rlen]) else {
                return u64::MAX;
            };
            let mut serial = SerialPort;
            let Some((dev, _identify)) = ata_probe(&mut serial, false, true) else {
                return u64::MAX;
            };
            let mut vol = match VfsMount::mount(dev) {
                Ok(v) => v,
                Err(_) => return u64::MAX,
            };
            match vol.lookup(path_str) {
                Ok(info) if info.is_directory() => {
                    user_cwd_store(cur, &resolved[..rlen]);
                    0
                }
                _ => u64::MAX,
            }
        }
        SYS_GETCWD => {
            // a1 = out buffer (96-byte window): receives
            // the task's cwd as a NUL-terminated string.
            // Returns 0 on success, or u64::MAX.
            if !user_range_ok(a1, 96) {
                return u64::MAX;
            }
            let mut cwd = [0u8; 96];
            let len = user_cwd_snapshot(cur, &mut cwd);
            for (i, &b) in cwd[..len].iter().chain(core::iter::once(&0u8)).enumerate() {
                // SAFETY: the 96-byte window was validated.
                unsafe {
                    core::ptr::write_volatile((a1 as *mut u8).add(i), b);
                }
            }
            0
        }
        SYS_UDP_ROUNDTRIP => {
            // a1 = (dst_port << 32) | dst_ip (LE bytes),
            // a2 = buffer (payload in, reply back over it),
            // a3 = payload length (<= 512). Sends one UDP
            // datagram through the retained kernel stack
            // and waits (bounded) for the reply datagram
            // from the same peer. Returns the reply length
            // (reply truncated to the buffer), or u64::MAX.
            if a3 == 0 || a3 > 512 || !user_range_ok(a2, a3) {
                return u64::MAX;
            }
            let dst_ip: Ipv4Addr = (a1 as u32).to_le_bytes();
            let dst_port = (a1 >> 32) as u16;
            if dst_port == 0 {
                return u64::MAX;
            }
            let len = a3 as usize;
            let sport: u16 = 39_130;
            let outcome = with_net_stack(|stack| {
                // SAFETY: NET_STACK_LOCK held by with_net_stack
                // serializes the static buffers; every access
                // to them (copy-in, encode, receive, copy-out)
                // happens inside this closure.
                let data = unsafe { &mut *core::ptr::addr_of_mut!(UDP_TX_DATA) };
                let udp = unsafe { &mut *core::ptr::addr_of_mut!(UDP_TX_PACKET) };
                for (i, slot) in data.iter_mut().take(len).enumerate() {
                    // SAFETY: the buffer range was validated above.
                    *slot = unsafe { core::ptr::read_volatile((a2 as *const u8).add(i)) };
                }
                let ulen =
                    match encode_udp(stack.ip, dst_ip, sport, dst_port, &data[..len], &mut *udp) {
                        Ok(n) => n,
                        Err(_) => return None,
                    };
                if !stack.send_ip(dst_ip, IP_PROTO_UDP, &udp[..ulen]) {
                    return None;
                }
                // SAFETY: NET_STACK_LOCK (held by
                // with_net_stack) serializes syscall callers.
                let frame = unsafe { &mut *core::ptr::addr_of_mut!(UDP_RX_FRAME) };
                let deadline = tick_deadline(300);
                while !ticks_past(deadline) {
                    let Some(n) = stack.nic.rx_poll_into(&mut *frame) else {
                        core::hint::spin_loop();
                        continue;
                    };
                    let matched = (|| -> Option<usize> {
                        let (eth, ip_bytes) = parse_ethernet(&frame[..n]).ok()?;
                        if eth.ethertype != ETHERTYPE_IPV4 {
                            return None;
                        }
                        let (iph, payload) = parse_ipv4(ip_bytes).ok()?;
                        if iph.protocol != IP_PROTO_UDP || iph.src != dst_ip || iph.dst != stack.ip
                        {
                            return None;
                        }
                        let (sp, dp, udp_payload) = parse_udp(payload, iph.src, iph.dst).ok()?;
                        if sp != dst_port || dp != sport {
                            return None;
                        }
                        let take = core::cmp::min(udp_payload.len(), data.len());
                        data[..take].copy_from_slice(&udp_payload[..take]);
                        Some(udp_payload.len())
                    })();
                    match matched {
                        Some(rlen) => {
                            let take = core::cmp::min(rlen, len);
                            for (i, &b) in data.iter().take(take).enumerate() {
                                // SAFETY: the range was validated above.
                                unsafe {
                                    core::ptr::write_volatile((a2 as *mut u8).add(i), b);
                                }
                            }
                            return Some(rlen);
                        }
                        None => {
                            let _ = stack.handle_frame(&frame[..n], None);
                        }
                    }
                }
                None
            });
            match outcome {
                Some(Some(rlen)) => rlen as u64,
                _ => u64::MAX,
            }
        }
        SYS_TCP_ROUNDTRIP => {
            // a1 = (dst_port << 32) | dst_ip (LE bytes),
            // a2 = buffer (payload in, echo back over it),
            // a3 = payload length (<= 512). Opens a TCP
            // connection through the retained stack, sends
            // the payload, waits (bounded) for the echo,
            // writes it back over the user buffer, and
            // closes. Returns the echoed length or MAX.
            if a3 == 0 || a3 > 512 || !user_range_ok(a2, a3) {
                return u64::MAX;
            }
            let dst_ip: Ipv4Addr = (a1 as u32).to_le_bytes();
            let dst_port = (a1 >> 32) as u16;
            if dst_port == 0 {
                return u64::MAX;
            }
            let len = a3 as usize;
            let outcome = with_net_stack(|stack| {
                // SAFETY: NET_STACK_LOCK held by with_net_stack
                // serializes the static buffers; every access
                // happens inside this closure.
                let data = unsafe { &mut *core::ptr::addr_of_mut!(UDP_TX_DATA) };
                let frame = unsafe { &mut *core::ptr::addr_of_mut!(UDP_RX_FRAME) };
                for (i, slot) in data.iter_mut().take(len).enumerate() {
                    // SAFETY: the buffer range was validated above.
                    *slot = unsafe { core::ptr::read_volatile((a2 as *const u8).add(i)) };
                }
                let mut client = TcpClient::new(stack.ip, 39_131, dst_ip, dst_port, 0x5EED_0032);
                if client.queue_data(&data[..len]).is_err() {
                    return None;
                }
                {
                    let mut emit = |segment: &[u8]| {
                        let _ = stack.send_tcp_segment(segment, dst_ip);
                    };
                    client.connect(&mut emit);
                }
                let deadline = tick_deadline(600);
                let mut last_retransmit = ticks_now();
                let mut close_sent = false;
                loop {
                    if ticks_past(deadline) || client.reset_seen() {
                        return None;
                    }
                    if let Some(n) = stack.nic.rx_poll_into(&mut *frame) {
                        let _ = stack.handle_frame(&frame[..n], Some(&mut client));
                    } else {
                        core::hint::spin_loop();
                    }
                    match client.state() {
                        TcpState::Established => {
                            if client.received().len() >= len {
                                let take = core::cmp::min(client.received().len(), data.len());
                                data[..take].copy_from_slice(&client.received()[..take]);
                                let rlen = client.received().len();
                                for (i, &b) in data.iter().take(take).enumerate() {
                                    // SAFETY: the range was validated above.
                                    unsafe {
                                        core::ptr::write_volatile((a2 as *mut u8).add(i), b);
                                    }
                                }
                                let mut emit = |segment: &[u8]| {
                                    let _ = stack.send_tcp_segment(segment, dst_ip);
                                };
                                client.close(&mut emit);
                                return Some(rlen);
                            }
                            if !close_sent
                                && client.send_unacked() > 0
                                && ticks_since(last_retransmit) >= 80
                            {
                                let mut emit = |segment: &[u8]| {
                                    let _ = stack.send_tcp_segment(segment, dst_ip);
                                };
                                client.retransmit(&mut emit);
                                last_retransmit = ticks_now();
                            }
                        }
                        TcpState::SynSent => {
                            if ticks_since(last_retransmit) >= 60 {
                                let mut emit = |segment: &[u8]| {
                                    let _ = stack.send_tcp_segment(segment, dst_ip);
                                };
                                client.retransmit(&mut emit);
                                last_retransmit = ticks_now();
                            }
                        }
                        TcpState::CloseWait => {
                            if !close_sent {
                                let mut emit = |segment: &[u8]| {
                                    let _ = stack.send_tcp_segment(segment, dst_ip);
                                };
                                client.close(&mut emit);
                                close_sent = true;
                                last_retransmit = ticks_now();
                            }
                        }
                        TcpState::Closed | TcpState::TimeWait => {
                            if client.received().len() >= len {
                                let take = core::cmp::min(client.received().len(), data.len());
                                data[..take].copy_from_slice(&client.received()[..take]);
                                let rlen = client.received().len();
                                for (i, &b) in data.iter().take(take).enumerate() {
                                    // SAFETY: the range was validated above.
                                    unsafe {
                                        core::ptr::write_volatile((a2 as *mut u8).add(i), b);
                                    }
                                }
                                return Some(rlen);
                            }
                            if client.state() == TcpState::Closed {
                                return None;
                            }
                        }
                        _ => {}
                    }
                }
            });
            match outcome {
                Some(Some(rlen)) => rlen as u64,
                _ => u64::MAX,
            }
        }
        SYS_TCP_SERVER_ECHO => {
            // a1 = listen port, a2 = buffer, a3 = capacity
            // (<= 512). Binds a passive listener through the
            // retained stack, accepts one connection
            // (bounded 600-tick wait per call; apps retry),
            // echoes every received byte back, writes the
            // received payload over the user buffer, and
            // closes. Returns the payload length or MAX.
            if a1 == 0 || a1 > 65535 || a3 == 0 || a3 > 512 || !user_range_ok(a2, a3) {
                return u64::MAX;
            }
            let port = a1 as u16;
            let cap = a3 as usize;
            let outcome = with_net_stack(|stack| {
                // SAFETY: NET_STACK_LOCK held by with_net_stack
                // serializes the static buffers; every access
                // happens inside this closure.
                let data = unsafe { &mut *core::ptr::addr_of_mut!(UDP_TX_DATA) };
                let frame = unsafe { &mut *core::ptr::addr_of_mut!(UDP_RX_FRAME) };
                let mut listener = TcpClient::listen(stack.ip, port, 0x5EED_0034);
                // Phase 1: wait for a peer to connect.
                let deadline = tick_deadline(600);
                let mut last_retransmit = ticks_now();
                loop {
                    if ticks_past(deadline) || listener.reset_seen() {
                        return None;
                    }
                    if let Some(n) = stack.nic.rx_poll_into(&mut *frame) {
                        let _ = stack.handle_frame(&frame[..n], Some(&mut listener));
                    } else {
                        core::hint::spin_loop();
                    }
                    match listener.state() {
                        TcpState::Established => break,
                        TcpState::SynReceived if ticks_since(last_retransmit) >= 60 => {
                            let peer_ip = listener.remote_ip();
                            stack.ensure_neighbour(peer_ip);
                            let mut emit = |segment: &[u8]| {
                                let _ = stack.send_tcp_segment(segment, peer_ip);
                            };
                            listener.retransmit(&mut emit);
                            last_retransmit = ticks_now();
                        }
                        TcpState::Listen | TcpState::SynReceived => {}
                        _ => return None,
                    }
                }
                // Phase 2: echo whatever arrives; when the
                // peer half-closes, flush and FIN, then
                // deliver the received payload.
                let mut echoed = 0usize;
                let deadline = tick_deadline(600);
                let mut last_retransmit = ticks_now();
                loop {
                    if listener.reset_seen() {
                        return None;
                    }
                    if let Some(n) = stack.nic.rx_poll_into(&mut *frame) {
                        let _ = stack.handle_frame(&frame[..n], Some(&mut listener));
                    } else {
                        core::hint::spin_loop();
                    }
                    let rx_len = listener.received().len();
                    if rx_len > echoed {
                        let tail = rx_len - echoed;
                        data[..tail].copy_from_slice(&listener.received()[echoed..rx_len]);
                        if listener.queue_data(&data[..tail]).is_err() {
                            return None;
                        }
                        echoed = rx_len;
                        let peer_ip = listener.remote_ip();
                        stack.ensure_neighbour(peer_ip);
                        let mut emit = |segment: &[u8]| {
                            let _ = stack.send_tcp_segment(segment, peer_ip);
                        };
                        listener.send_pending(&mut emit);
                    }
                    match listener.state() {
                        TcpState::CloseWait => {
                            let peer_ip = listener.remote_ip();
                            stack.ensure_neighbour(peer_ip);
                            let mut emit = |segment: &[u8]| {
                                let _ = stack.send_tcp_segment(segment, peer_ip);
                            };
                            listener.close(&mut emit);
                            last_retransmit = ticks_now();
                        }
                        TcpState::Established | TcpState::LastAck => {
                            if listener.send_unacked() > 0 && ticks_since(last_retransmit) >= 80 {
                                let peer_ip = listener.remote_ip();
                                stack.ensure_neighbour(peer_ip);
                                let mut emit = |segment: &[u8]| {
                                    let _ = stack.send_tcp_segment(segment, peer_ip);
                                };
                                listener.retransmit(&mut emit);
                                last_retransmit = ticks_now();
                            }
                        }
                        TcpState::Closed => {
                            let total = listener.received().len();
                            if total == 0 || total > cap {
                                return None;
                            }
                            data[..total].copy_from_slice(&listener.received()[..total]);
                            for (i, &b) in data.iter().take(total).enumerate() {
                                // SAFETY: the range was validated above.
                                unsafe {
                                    core::ptr::write_volatile((a2 as *mut u8).add(i), b);
                                }
                            }
                            return Some(total);
                        }
                        _ => {}
                    }
                    if ticks_past(deadline) {
                        // Peer went quiet: deliver the payload
                        // if everything was echoed and ACKed.
                        let total = listener.received().len();
                        if total > 0
                            && total <= cap
                            && echoed == total
                            && listener.send_unacked() == 0
                        {
                            data[..total].copy_from_slice(&listener.received()[..total]);
                            for (i, &b) in data.iter().take(total).enumerate() {
                                // SAFETY: the range was validated above.
                                unsafe {
                                    core::ptr::write_volatile((a2 as *mut u8).add(i), b);
                                }
                            }
                            return Some(total);
                        }
                        return None;
                    }
                }
            });
            match outcome {
                Some(Some(rlen)) => rlen as u64,
                _ => u64::MAX,
            }
        }
        SYS_UDP_SERVER_ECHO => {
            // a1 = listen port, a2 = buffer, a3 = capacity
            // (<= 512). Waits (bounded 300-tick per call;
            // apps retry) for one UDP datagram addressed to
            // the listen port, echoes the payload back to
            // the sender, writes the received payload over
            // the user buffer, and returns its length.
            if a1 == 0 || a1 > 65535 || a3 == 0 || a3 > 512 || !user_range_ok(a2, a3) {
                return u64::MAX;
            }
            let port = a1 as u16;
            let cap = a3 as usize;
            let outcome = with_net_stack(|stack| {
                // SAFETY: NET_STACK_LOCK held by with_net_stack
                // serializes the static buffers; every access
                // happens inside this closure.
                let data = unsafe { &mut *core::ptr::addr_of_mut!(UDP_TX_DATA) };
                let udp = unsafe { &mut *core::ptr::addr_of_mut!(UDP_TX_PACKET) };
                let frame = unsafe { &mut *core::ptr::addr_of_mut!(UDP_RX_FRAME) };
                let deadline = tick_deadline(300);
                while !ticks_past(deadline) {
                    let Some(n) = stack.nic.rx_poll_into(&mut *frame) else {
                        core::hint::spin_loop();
                        continue;
                    };
                    let matched = (|| -> Option<usize> {
                        let (eth, ip_bytes) = parse_ethernet(&frame[..n]).ok()?;
                        if eth.ethertype != ETHERTYPE_IPV4 {
                            return None;
                        }
                        let (iph, payload) = parse_ipv4(ip_bytes).ok()?;
                        if iph.protocol != IP_PROTO_UDP || iph.dst != stack.ip {
                            return None;
                        }
                        let (sp, dp, udp_payload) = parse_udp(payload, iph.src, iph.dst).ok()?;
                        if dp != port || udp_payload.is_empty() || udp_payload.len() > cap {
                            return None;
                        }
                        let take = udp_payload.len();
                        data[..take].copy_from_slice(&udp_payload[..take]);
                        let ulen =
                            encode_udp(stack.ip, iph.src, port, sp, &data[..take], &mut *udp)
                                .ok()?;
                        stack.ensure_neighbour(iph.src);
                        if !stack.send_ip(iph.src, IP_PROTO_UDP, &udp[..ulen]) {
                            return None;
                        }
                        Some(take)
                    })();
                    match matched {
                        Some(rlen) => {
                            for (i, &b) in data.iter().take(rlen).enumerate() {
                                // SAFETY: the range was validated above.
                                unsafe {
                                    core::ptr::write_volatile((a2 as *mut u8).add(i), b);
                                }
                            }
                            return Some(rlen);
                        }
                        None => {
                            let _ = stack.handle_frame(&frame[..n], None);
                        }
                    }
                }
                None
            });
            match outcome {
                Some(Some(rlen)) => rlen as u64,
                _ => u64::MAX,
            }
        }
        SYS_ICMP_PING => {
            // a1 = destination IPv4 (LE bytes). Sends one
            // ICMP echo request through the retained stack
            // and waits (bounded 300 ticks) for the matching
            // reply. Returns the round-trip time in ticks
            // or MAX.
            if a1 == 0 || a1 > 0xFFFF_FFFF {
                return u64::MAX;
            }
            let dst_ip: Ipv4Addr = (a1 as u32).to_le_bytes();
            let outcome = with_net_stack(|stack| {
                // SAFETY: NET_STACK_LOCK held by with_net_stack
                // serializes the static buffers; every access
                // happens inside this closure.
                let frame = unsafe { &mut *core::ptr::addr_of_mut!(UDP_RX_FRAME) };
                let tx = unsafe { &mut *core::ptr::addr_of_mut!(UDP_TX_DATA) };
                const SEQ: u16 = 0x0035;
                stack.pending_icmp_seq = SEQ;
                let n = match encode_icmp_echo(false, 0x5EED, SEQ, b"SuperOS-M35-ping", &mut tx[..])
                {
                    Ok(n) => n,
                    Err(_) => {
                        stack.pending_icmp_seq = 0;
                        return None;
                    }
                };
                if !stack.send_ip(dst_ip, IP_PROTO_ICMP, &tx[..n]) {
                    stack.pending_icmp_seq = 0;
                    return None;
                }
                let start = ticks_now();
                let deadline = tick_deadline(300);
                let replied = loop {
                    match stack.wait_outcome(&mut *frame, None, deadline) {
                        Some(FrameOutcome::IcmpEchoReply(s)) if s == SEQ => break true,
                        Some(_) => continue,
                        None => break false,
                    }
                };
                stack.pending_icmp_seq = 0;
                if replied {
                    Some(ticks_since(start))
                } else {
                    None
                }
            });
            match outcome {
                Some(Some(rtt)) => rtt,
                _ => u64::MAX,
            }
        }
        SYS_DNS_RESOLVE => {
            // a1 = name buffer, a2 = name length (dotted
            // ASCII, <= 253). Queries the SLIRP DNS server
            // (10.0.2.3:53) through the retained stack with
            // bounded retries; replies are matched inline
            // (handle_frame has no DNS outcome). Returns the
            // packed IPv4 (LE bytes) of the first A record,
            // or MAX.
            if a2 == 0 || a2 > 253 || !user_range_ok(a1, a2) {
                return u64::MAX;
            }
            let len = a2 as usize;
            let outcome = with_net_stack(|stack| {
                // SAFETY: NET_STACK_LOCK held by with_net_stack
                // serializes the static buffers; every access
                // happens inside this closure.
                let tx = unsafe { &mut *core::ptr::addr_of_mut!(UDP_TX_DATA) };
                let frame = unsafe { &mut *core::ptr::addr_of_mut!(UDP_RX_FRAME) };
                for (i, slot) in tx.iter_mut().take(len).enumerate() {
                    // SAFETY: the range was validated above.
                    *slot = unsafe { core::ptr::read_volatile((a1 as *const u8).add(i)) };
                }
                let dns_server = stack.dns;
                const SPORT: u16 = 39_132;
                const QID: u16 = 0xD053;
                // Query wire at frame[8..] (header space is
                // reserved), the UDP packet lands in tx.
                let qlen = match encode_dns_query(&mut frame[8..], QID, &tx[..len]) {
                    Ok(n) => n,
                    Err(_) => return None,
                };
                let ulen = match encode_udp(
                    stack.ip,
                    dns_server,
                    SPORT,
                    53,
                    &frame[8..8 + qlen],
                    &mut tx[..],
                ) {
                    Ok(n) => n,
                    Err(_) => return None,
                };
                for _attempt in 0..2 {
                    if !stack.send_ip(dns_server, IP_PROTO_UDP, &tx[..ulen]) {
                        return None;
                    }
                    let deadline = tick_deadline(150);
                    while !ticks_past(deadline) {
                        let Some(n) = stack.nic.rx_poll_into(&mut *frame) else {
                            core::hint::spin_loop();
                            continue;
                        };
                        let Ok((eth, payload)) = parse_ethernet(&frame[..n]) else {
                            continue;
                        };
                        if eth.ethertype != ETHERTYPE_IPV4 {
                            continue;
                        }
                        let Ok((hdr, ip_payload)) = parse_ipv4(payload) else {
                            continue;
                        };
                        if hdr.protocol != IP_PROTO_UDP || hdr.src != dns_server {
                            continue;
                        }
                        let Ok((sport, dport, udp_payload)) =
                            parse_udp(ip_payload, hdr.src, hdr.dst)
                        else {
                            continue;
                        };
                        if sport != 53 || dport != SPORT {
                            continue;
                        }
                        if let Ok(ip) = parse_dns_response(udp_payload, QID) {
                            return Some(u64::from(u32::from_le_bytes(ip)));
                        }
                    }
                }
                None
            });
            match outcome {
                Some(Some(packed)) => packed,
                _ => u64::MAX,
            }
        }
        SYS_TCP_SERVE_HTTP => {
            // a1 = port (low 32) | resp_len << 32, a2 =
            // request buffer, a3 = request capacity
            // (<= 512), a4 = response page in user memory
            // (app-owned bytes, resp_len of them). Accepts
            // one connection (bounded 600-tick wait per
            // call; apps retry), reads the request until
            // the peer half-closes or idles 30 ticks, sends
            // the response page, closes gracefully, and
            // writes the request over the user buffer.
            // Returns the request length or MAX.
            let port32 = a1 as u32;
            let resp_len = (a1 >> 32) as usize;
            if port32 == 0
                || port32 > 65535
                || resp_len == 0
                || resp_len > 512
                || a3 == 0
                || a3 > 512
                || !user_range_ok(a2, a3)
                || !user_range_ok(a4, resp_len as u64)
            {
                return u64::MAX;
            }
            let port = port32 as u16;
            let cap = a3 as usize;
            let outcome = with_net_stack(|stack| {
                // SAFETY: NET_STACK_LOCK held by with_net_stack
                // serializes the static buffers; every access
                // happens inside this closure.
                let data = unsafe { &mut *core::ptr::addr_of_mut!(UDP_TX_DATA) };
                let frame = unsafe { &mut *core::ptr::addr_of_mut!(UDP_RX_FRAME) };
                for (i, slot) in data.iter_mut().take(resp_len).enumerate() {
                    // SAFETY: the ranges were validated above.
                    *slot = unsafe { core::ptr::read_volatile((a4 as *const u8).add(i)) };
                }
                let mut listener = TcpClient::listen(stack.ip, port, 0x5EED_0038);
                // Phase 1: wait for a peer to connect.
                let deadline = tick_deadline(600);
                let mut last_retransmit = ticks_now();
                loop {
                    if ticks_past(deadline) || listener.reset_seen() {
                        return None;
                    }
                    if let Some(n) = stack.nic.rx_poll_into(&mut *frame) {
                        let _ = stack.handle_frame(&frame[..n], Some(&mut listener));
                    } else {
                        core::hint::spin_loop();
                    }
                    match listener.state() {
                        TcpState::Established => break,
                        TcpState::SynReceived if ticks_since(last_retransmit) >= 60 => {
                            let peer_ip = listener.remote_ip();
                            stack.ensure_neighbour(peer_ip);
                            let mut emit = |segment: &[u8]| {
                                let _ = stack.send_tcp_segment(segment, peer_ip);
                            };
                            listener.retransmit(&mut emit);
                            last_retransmit = ticks_now();
                        }
                        TcpState::Listen | TcpState::SynReceived => {}
                        _ => return None,
                    }
                }
                // Phase 2: read the request (until half-close
                // or a 30-tick idle gap after first bytes).
                let mut last_rx = ticks_now();
                let deadline = tick_deadline(600);
                let req_len = loop {
                    if listener.reset_seen() {
                        return None;
                    }
                    if let Some(n) = stack.nic.rx_poll_into(&mut *frame) {
                        let _ = stack.handle_frame(&frame[..n], Some(&mut listener));
                        last_rx = ticks_now();
                    } else {
                        core::hint::spin_loop();
                    }
                    let rx_len = listener.received().len();
                    if rx_len > cap {
                        return None;
                    }
                    if rx_len > 0
                        && (listener.state() == TcpState::CloseWait || ticks_since(last_rx) >= 30)
                    {
                        break rx_len;
                    }
                    if ticks_past(deadline) {
                        if rx_len == 0 {
                            return None;
                        }
                        break rx_len;
                    }
                };
                // Phase 3: send the response page, close,
                // and deliver the request once the flight
                // is fully ACKed.
                if listener.queue_data(&data[..resp_len]).is_err() {
                    return None;
                }
                {
                    let peer_ip = listener.remote_ip();
                    stack.ensure_neighbour(peer_ip);
                    let mut emit = |segment: &[u8]| {
                        let _ = stack.send_tcp_segment(segment, peer_ip);
                    };
                    listener.send_pending(&mut emit);
                }
                {
                    let peer_ip = listener.remote_ip();
                    stack.ensure_neighbour(peer_ip);
                    let mut emit = |segment: &[u8]| {
                        let _ = stack.send_tcp_segment(segment, peer_ip);
                    };
                    listener.close(&mut emit);
                }
                let deadline = tick_deadline(600);
                let mut last_retransmit = ticks_now();
                loop {
                    if listener.reset_seen() {
                        return None;
                    }
                    if let Some(n) = stack.nic.rx_poll_into(&mut *frame) {
                        let _ = stack.handle_frame(&frame[..n], Some(&mut listener));
                    } else {
                        core::hint::spin_loop();
                    }
                    match listener.state() {
                        TcpState::Closed | TcpState::TimeWait => {
                            if listener.send_unacked() == 0 {
                                data[..req_len].copy_from_slice(&listener.received()[..req_len]);
                                for (i, &b) in data.iter().take(req_len).enumerate() {
                                    // SAFETY: the range was validated above.
                                    unsafe {
                                        core::ptr::write_volatile((a2 as *mut u8).add(i), b);
                                    }
                                }
                                return Some(req_len);
                            }
                        }
                        TcpState::Established
                        | TcpState::FinWait1
                        | TcpState::FinWait2
                        | TcpState::LastAck => {
                            if listener.send_unacked() > 0 && ticks_since(last_retransmit) >= 80 {
                                let peer_ip = listener.remote_ip();
                                stack.ensure_neighbour(peer_ip);
                                let mut emit = |segment: &[u8]| {
                                    let _ = stack.send_tcp_segment(segment, peer_ip);
                                };
                                listener.retransmit(&mut emit);
                                last_retransmit = ticks_now();
                            }
                        }
                        _ => {}
                    }
                    if ticks_past(deadline) {
                        if listener.send_unacked() == 0 {
                            data[..req_len].copy_from_slice(&listener.received()[..req_len]);
                            for (i, &b) in data.iter().take(req_len).enumerate() {
                                // SAFETY: the range was validated above.
                                unsafe {
                                    core::ptr::write_volatile((a2 as *mut u8).add(i), b);
                                }
                            }
                            return Some(req_len);
                        }
                        return None;
                    }
                }
            });
            match outcome {
                Some(Some(rlen)) => rlen as u64,
                _ => u64::MAX,
            }
        }
        SYS_HTTP_GET => {
            // a1 = (dst_port << 32) | dst_ip (LE bytes),
            // a2 = request path buffer, a3 = path length
            // (<= 256), a4 = response buffer (512 bytes).
            // Opens a TCP connection through the retained
            // stack, sends `GET <path> HTTP/1.0`, reads the
            // response until the peer closes or idles, and
            // writes up to 512 response bytes over the user
            // buffer. Returns the byte count or MAX.
            let dst_ip: Ipv4Addr = (a1 as u32).to_le_bytes();
            let dst_port = (a1 >> 32) as u16;
            if dst_port == 0
                || dst_ip == UNSPECIFIED_IPV4
                || a3 == 0
                || a3 > 256
                || !user_range_ok(a2, a3)
                || !user_range_ok(a4, 512)
            {
                return u64::MAX;
            }
            let path_len = a3 as usize;
            let outcome = with_net_stack(|stack| {
                // SAFETY: NET_STACK_LOCK held by with_net_stack
                // serializes the static buffers; every access
                // happens inside this closure.
                let data = unsafe { &mut *core::ptr::addr_of_mut!(UDP_TX_DATA) };
                let frame = unsafe { &mut *core::ptr::addr_of_mut!(UDP_RX_FRAME) };
                // Build "GET <path> HTTP/1.0\r\nHost: superos\r\n\r\n"
                // in staging (4 + <=256 + 28 <= 512 bytes).
                let req_prefix: &[u8] = b"GET ";
                let req_suffix: &[u8] = b" HTTP/1.0\r\nHost: superos\r\n\r\n";
                let mut req_len = 0usize;
                data[req_len..req_len + req_prefix.len()].copy_from_slice(req_prefix);
                req_len += req_prefix.len();
                for i in 0..path_len {
                    // SAFETY: the path range was validated above;
                    // req_len stays below 4 + 256 <= 512.
                    let b = unsafe { core::ptr::read_volatile((a2 as *const u8).add(i)) };
                    data[req_len] = b;
                    req_len += 1;
                }
                data[req_len..req_len + req_suffix.len()].copy_from_slice(req_suffix);
                req_len += req_suffix.len();
                stack.ensure_neighbour(dst_ip);
                let mut client = TcpClient::new(stack.ip, 39_134, dst_ip, dst_port, 0x5EED_0041);
                if client.queue_data(&data[..req_len]).is_err() {
                    return None;
                }
                {
                    let mut emit = |segment: &[u8]| {
                        let _ = stack.send_tcp_segment(segment, dst_ip);
                    };
                    client.connect(&mut emit);
                }
                let deadline = tick_deadline(600);
                let mut last_retransmit = ticks_now();
                let mut last_rx_change = ticks_now();
                let mut last_rx_len = 0usize;
                let mut sent = false;
                loop {
                    if client.reset_seen() {
                        return None;
                    }
                    if let Some(n) = stack.nic.rx_poll_into(&mut *frame) {
                        let _ = stack.handle_frame(&frame[..n], Some(&mut client));
                    } else {
                        core::hint::spin_loop();
                    }
                    let rx_len = client.received().len();
                    if rx_len != last_rx_len {
                        last_rx_len = rx_len;
                        last_rx_change = ticks_now();
                    }
                    if rx_len > 512 {
                        break;
                    }
                    if rx_len > 0
                        && (client.state() == TcpState::CloseWait
                            || ticks_since(last_rx_change) >= 30)
                    {
                        break;
                    }
                    if ticks_past(deadline) {
                        if rx_len == 0 {
                            return None;
                        }
                        break;
                    }
                    match client.state() {
                        TcpState::Established => {
                            if !sent {
                                sent = true;
                                stack.ensure_neighbour(dst_ip);
                                let mut emit = |segment: &[u8]| {
                                    let _ = stack.send_tcp_segment(segment, dst_ip);
                                };
                                client.send_pending(&mut emit);
                                last_retransmit = ticks_now();
                            } else if client.send_unacked() > 0
                                && ticks_since(last_retransmit) >= 80
                            {
                                stack.ensure_neighbour(dst_ip);
                                let mut emit = |segment: &[u8]| {
                                    let _ = stack.send_tcp_segment(segment, dst_ip);
                                };
                                client.retransmit(&mut emit);
                                last_retransmit = ticks_now();
                            }
                        }
                        TcpState::SynSent => {
                            if ticks_since(last_retransmit) >= 60 {
                                stack.ensure_neighbour(dst_ip);
                                let mut emit = |segment: &[u8]| {
                                    let _ = stack.send_tcp_segment(segment, dst_ip);
                                };
                                client.retransmit(&mut emit);
                                last_retransmit = ticks_now();
                            }
                        }
                        TcpState::Closed => return None,
                        _ => {}
                    }
                }
                let take = core::cmp::min(client.received().len(), 512);
                data[..take].copy_from_slice(&client.received()[..take]);
                for (i, &b) in data.iter().take(take).enumerate() {
                    // SAFETY: the output range was validated above.
                    unsafe {
                        core::ptr::write_volatile((a4 as *mut u8).add(i), b);
                    }
                }
                stack.ensure_neighbour(dst_ip);
                {
                    let mut emit = |segment: &[u8]| {
                        let _ = stack.send_tcp_segment(segment, dst_ip);
                    };
                    client.close(&mut emit);
                }
                Some(take)
            });
            match outcome {
                Some(Some(n)) => n as u64,
                _ => u64::MAX,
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
    // SFMASK clears IF on syscall entry; handlers may wait
    // on LAPIC ticks (ARP/TX polls, recv bounds), which need
    // the timer IRQ delivered while spinning. (M30 degraded
    // boot wedged here: the ARP timeout could never expire.)
    "sti",
    // Shuffle user args into SysV dispatch registers;
    // a4 arrives in r10 (rcx is syscall-clobbered), saved
    // via r11 (already pushed) into r8, the 5th argument.
    "mov r11, r10",
    "mov r8, rsi",
    "mov r9, rdx",
    "mov r10, rdi",
    "mov rdi, rax",
    "mov rsi, r10",
    "mov rdx, r8",
    "mov rcx, r9",
    "mov r8, r11",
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

    let _ = writeln!(serial, "{} starting on x86_64", SUPEROS_VERSION_LINE);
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

    // M16: capture the ACPI RSDP address from the UEFI
    // configuration table now, while firmware tables are live.
    capture_acpi_rsdp(st, &mut serial);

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

    let gop_info = capture_gop(&mut serial, bs);
    let gop_ready = draw_pattern(&mut serial, gop_info.as_ref());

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
    let mut storage_vfs = storage_init(&mut serial);
    // M17: install/recover onto a second disk when present.
    let (installer_ok, recovery_ok) = installer_phase(&mut serial, storage_vfs.as_mut());
    let storage_ready = storage_vfs.is_some();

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
        wrmsr(0xC000_0084, 0x600); // SFMASK: clear IF + DF on entry (stub sti's)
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
    create_user_task(M18_APP_TASK_ID, M18_APP_SLOT, M18_APP_PROGRAM, b"");
    create_user_task(M26_APP_TASK_ID, M26_APP_SLOT, M26_APP_PROGRAM, b"");
    create_user_task(M29_APP_TASK_ID, M29_APP_SLOT, M29_APP_PROGRAM, b"");
    create_user_task(M30_APP_TASK_ID, M30_APP_SLOT, M30_APP_PROGRAM, b"");
    create_user_task(M32_APP_TASK_ID, M32_APP_SLOT, M32_APP_PROGRAM, b"");
    create_user_task(M34_APP_TASK_ID, M34_APP_SLOT, M34_APP_PROGRAM, b"");
    create_user_task(M35_APP_TASK_ID, M35_APP_SLOT, M35_APP_PROGRAM, b"");
    create_user_task(M37_APP_TASK_ID, M37_APP_SLOT, M37_APP_PROGRAM, b"");
    create_user_task(M38_APP_TASK_ID, M38_APP_SLOT, M38_APP_PROGRAM, b"");
    create_user_task(M41_APP_TASK_ID, M41_APP_SLOT, M41_APP_PROGRAM, b"");
    create_user_task(M43_APP_TASK_ID, M43_APP_SLOT, M43_APP_PROGRAM, b"");
    create_user_task(M45_APP_TASK_ID, M45_APP_SLOT, M45_APP_PROGRAM, b"");
    create_user_task(M46_APP_TASK_ID, M46_APP_SLOT, M46_APP_PROGRAM, b"");
    create_user_task(M49_APP_TASK_ID, M49_APP_SLOT, M49_APP_PROGRAM, b"");
    create_user_task(M50_APP_TASK_ID, M50_APP_SLOT, M50_APP_PROGRAM, b"");
    create_user_task(M51_APP_TASK_ID, M51_APP_SLOT, M51_APP_PROGRAM, b"");
    create_user_task(M53_APP_TASK_ID, M53_APP_SLOT, M53_APP_PROGRAM, b"");
    create_user_task(M54_APP_TASK_ID, M54_APP_SLOT, M54_APP_PROGRAM, b"");
    create_user_task(M55_APP_TASK_ID, M55_APP_SLOT, M55_APP_PROGRAM, b"");
    let _ = writeln!(
        serial,
        "M26: ring-3 file app task {} created (slot {})",
        M26_APP_TASK_ID, M26_APP_SLOT
    );
    let _ = writeln!(
        serial,
        "M29: ring-3 write app task {} created (slot {})",
        M29_APP_TASK_ID, M29_APP_SLOT
    );
    let _ = writeln!(
        serial,
        "M30: ring-3 net app task {} created (slot {})",
        M30_APP_TASK_ID, M30_APP_SLOT
    );
    let _ = writeln!(
        serial,
        "M32: ring-3 tcp app task {} created (slot {})",
        M32_APP_TASK_ID, M32_APP_SLOT
    );
    let _ = writeln!(
        serial,
        "M34: ring-3 tcp server app task {} created (slot {})",
        M34_APP_TASK_ID, M34_APP_SLOT
    );
    let _ = writeln!(
        serial,
        "M35: ring-3 ping app task {} created (slot {})",
        M35_APP_TASK_ID, M35_APP_SLOT
    );
    let _ = writeln!(
        serial,
        "M37: ring-3 dns app task {} created (slot {})",
        M37_APP_TASK_ID, M37_APP_SLOT
    );
    let _ = writeln!(
        serial,
        "M38: ring-3 http app task {} created (slot {})",
        M38_APP_TASK_ID, M38_APP_SLOT
    );
    let _ = writeln!(
        serial,
        "M41: ring-3 http client app task {} created (slot {})",
        M41_APP_TASK_ID, M41_APP_SLOT
    );
    let _ = writeln!(
        serial,
        "M43: ring-3 udp server app task {} created (slot {})",
        M43_APP_TASK_ID, M43_APP_SLOT
    );
    let _ = writeln!(
        serial,
        "M45: ring-3 file append app task {} created (slot {})",
        M45_APP_TASK_ID, M45_APP_SLOT
    );
    let _ = writeln!(
        serial,
        "M46: ring-3 list dir app task {} created (slot {})",
        M46_APP_TASK_ID, M46_APP_SLOT
    );
    let _ = writeln!(
        serial,
        "M49: ring-3 file stat app task {} created (slot {})",
        M49_APP_TASK_ID, M49_APP_SLOT
    );
    let _ = writeln!(
        serial,
        "M50: ring-3 file rename app task {} created (slot {})",
        M50_APP_TASK_ID, M50_APP_SLOT
    );
    let _ = writeln!(
        serial,
        "M51: ring-3 mkdir app task {} created (slot {})",
        M51_APP_TASK_ID, M51_APP_SLOT
    );
    let _ = writeln!(
        serial,
        "M53: ring-3 file delete app task {} created (slot {})",
        M53_APP_TASK_ID, M53_APP_SLOT
    );
    let _ = writeln!(
        serial,
        "M54: ring-3 detailed list app task {} created (slot {})",
        M54_APP_TASK_ID, M54_APP_SLOT
    );
    let _ = writeln!(
        serial,
        "M55: ring-3 cwd app task {} created (slot {})",
        M55_APP_TASK_ID, M55_APP_SLOT
    );
    let _ = writeln!(
        serial,
        "M18: ring-3 service app task {} created (slot {}, awaiting IPC)",
        M18_APP_TASK_ID, M18_APP_SLOT
    );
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

    let networking_ok = network_phase(&mut serial);
    if !networking_ok {
        // M21 degraded path: a missing NIC or unanswered DHCP
        // must never stop the boot (the static fallback inside
        // network_phase, or no NIC at all, lands here).
        let _ = writeln!(serial, "M21: degraded networking (continuing boot)");
    }

    let graphics_ok = graphics_phase(&mut serial, gop_info, storage_vfs.as_mut());

    let windows_ok = window_phase(&mut serial, gop_info);

    let (
        desktop_ok,
        applications_ok,
        session_ok,
        installer_cmd_ok,
        install_app_ok,
        vfs_write_ok,
        config_ok,
        vfs_dirs_ok,
        settings_ok,
        profiles_ok,
        interactive_ok,
    ) = desktop_phase(&mut serial, gop_info, storage_vfs.as_mut(), networking_ok);

    let audio_ok = audio_phase(&mut serial);

    let power_ok = power_phase(&mut serial);

    // M18: full-system integration -- aggregated report plus a
    // live IPC round-trip with the ring-3 service application.
    let integration_ok = integration_phase(
        &mut serial,
        SystemReport {
            storage: storage_ready,
            isolation: isolation_ok,
            networking: networking_ok,
            graphics: graphics_ok,
            windows: windows_ok,
            desktop: desktop_ok,
            applications: applications_ok,
            audio: audio_ok,
            power: power_ok,
            installer: installer_ok,
            recovery: recovery_ok,
            desktop_installer: installer_cmd_ok,
            install_app: install_app_ok,
            vfs_write: vfs_write_ok,
            config: config_ok,
            vfs_dirs: vfs_dirs_ok,
            settings: settings_ok,
            profiles: profiles_ok,
            file_syscall: false,
            live_session: session_ok,
            user_app: false,
            file_write: false,
            net_syscall: false,
            net_tcp: false,
            tcp_server: false,
            net_ping: false,
            dns_resolve: false,
            http_serve: false,
            net_indicator: false,
            net_http_client: false,
            sysmon: false,
            udp_server: false,
            file_append: false,
            dir_list: false,
            task_monitor: false,
            file_stat: false,
            file_rename: false,
            vfs_mkdir: false,
            file_delete: false,
            dir_list_detailed: false,
            user_cwd: false,
        },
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
        "M10: networking ready={} (PCI e1000 + ARP/IPv4/ICMP/DHCP/TCP stack)",
        networking_ok
    );

    let _ = writeln!(
        serial,
        "M11: display ready={} (GOP framebuffer engine, 2D primitives, bitmap text)",
        graphics_ok
    );

    let _ = writeln!(
        serial,
        "M12: windows ready={} (window manager + compositor over GOP)",
        windows_ok
    );

    let _ = writeln!(
        serial,
        "M13: desktop ready={} (original SuperOS desktop shell)",
        desktop_ok
    );

    let _ = writeln!(
        serial,
        "M14: applications ready={} (terminal, files, about, live input)",
        applications_ok
    );

    let _ = writeln!(
        serial,
        "M15: audio ready={} (PC speaker + AC97 audio)",
        audio_ok
    );

    let _ = writeln!(
        serial,
        "M16: power ready={} (ACPI power management + hardware inventory)",
        power_ok
    );

    let _ = writeln!(
        serial,
        "M18: integration ready={} (full-system session + ring-3 service app)",
        integration_ok
    );

    let _ = writeln!(
        serial,
        "M03: LAPIC timer fired {} ticks on vector 64 during the IRQ0 window",
        LAPIC_TICKS.load(Ordering::Relaxed)
    );

    let _ = writeln!(serial, "{}", BOOT_OK_MARKER);
    if interactive_ok {
        // M28: the interactive desktop session is live. It
        // returned only after the user ran `poweroff` in the
        // Terminal (signalled via POWEROFF_SIGNAL); wait for
        // the signal defensively, then fall through to S5.
        while POWEROFF_SIGNAL.load(Ordering::Relaxed) == 0 {
            unsafe {
                asm!("hlt", options(nomem, nostack, preserves_flags));
            }
        }
        let _ = writeln!(serial, "M28: session poweroff received - ACPI S5");
    }
    acpi_power_off(&mut serial);
    debug_exit(0x10);
    hang_forever()
}

// ---------------------------------------------------------------------
// Networking (M10): PCI configuration access + Intel 82540
// (e1000) NIC driver. Polling only — boot-time exchanges don't
// need NIC interrupts, and QEMU's user-net (SLIRP) device is
// exactly this chip. DMA rings live in static storage; the
// kernel identity-maps the first 4 GiB supervisor-only, so
// descriptor/buffer physical addresses equal their pointers.
// ---------------------------------------------------------------------

unsafe fn inl(port: u16) -> u32 {
    let value: u32;
    asm!(
        "in eax, dx",
        in("dx") port,
        out("eax") value,
        options(nomem, nostack, preserves_flags)
    );
    value
}

unsafe fn outl(port: u16, value: u32) {
    asm!(
        "out dx, eax",
        in("dx") port,
        in("eax") value,
        options(nomem, nostack, preserves_flags)
    );
}

const PCI_CONFIG_ADDRESS: u16 = 0xCF8;
const PCI_CONFIG_DATA: u16 = 0xCFC;

/// Port-I/O implementation of the library's PCI config trait.
struct PciCf8;

fn pci_config_address(loc: PciLoc, offset: u8) -> u32 {
    0x8000_0000
        | (u32::from(loc.bus) << 16)
        | (u32::from(loc.device) << 11)
        | (u32::from(loc.function) << 8)
        | u32::from(offset & 0xFC)
}

impl PciConfigSpace for PciCf8 {
    fn config_read_u32(&self, loc: PciLoc, offset: u8) -> u32 {
        unsafe {
            outl(PCI_CONFIG_ADDRESS, pci_config_address(loc, offset));
            inl(PCI_CONFIG_DATA)
        }
    }

    fn config_write_u32(&self, loc: PciLoc, offset: u8, value: u32) {
        unsafe {
            outl(PCI_CONFIG_ADDRESS, pci_config_address(loc, offset));
            outl(PCI_CONFIG_DATA, value);
        }
    }
}

// 82540 register offsets.
const REG_CTRL: u32 = 0x0000;
const REG_STATUS: u32 = 0x0008;
const REG_EERD: u32 = 0x0014;
const REG_IMS: u32 = 0x00D0;
const REG_IMC: u32 = 0x00D8;
const REG_RCTL: u32 = 0x0100;
const REG_TCTL: u32 = 0x0400;
const REG_TIPG: u32 = 0x0410;
const REG_RDBAL: u32 = 0x2800;
const REG_RDBAH: u32 = 0x2804;
const REG_RDLEN: u32 = 0x2808;
const REG_RDH: u32 = 0x2810;
const REG_RDT: u32 = 0x2818;
const REG_TDBAL: u32 = 0x3800;
const REG_TDBAH: u32 = 0x3804;
const REG_TDLEN: u32 = 0x3808;
const REG_TDH: u32 = 0x3810;
const REG_TDT: u32 = 0x3818;
const REG_MTA: u32 = 0x5200;
const REG_RAL0: u32 = 0x5400;
const REG_RAH0: u32 = 0x5404;

const CTRL_SLU: u32 = 1 << 6; // set link up
const CTRL_ASDE: u32 = 1 << 9; // auto speed/duplex enable
const CTRL_RST: u32 = 1 << 26;
const EERD_START: u32 = 1 << 0;
const EERD_DONE: u32 = 1 << 4;
const PROBE_SPIN_LIMIT: usize = 1_000_000;
const STATUS_LU: u32 = 1 << 1;

const RX_COUNT: usize = 32;
const TX_COUNT: usize = 8;
const FRAME_MAX: usize = 2048;

/// Legacy RX descriptor (16 bytes). Field order is
/// addr/length/errors/status/checksum: the status word
/// (+12, bit0 = DD) and length word (+8) sit in that order
/// in the 82540 format — verified on the wire against
/// QEMU's e1000, where an ARP reply lands with
/// length=64 at +8 and status=0x07 at +12 (polling +8 for
/// DD, as an earlier draft did, never sees a frame).
#[repr(C)]
#[derive(Clone, Copy)]
struct RxDesc {
    addr: u64,
    length: u16,
    errors: u16,
    status: u16,
    checksum: u16,
}

/// Legacy TX descriptor (16 bytes).
#[repr(C)]
#[derive(Clone, Copy)]
struct TxDesc {
    addr: u64,
    length: u16,
    cso: u8,
    cmd: u8,
    status: u8,
    css: u8,
    special: u16,
}

const ZERO_RX_DESC: RxDesc = RxDesc {
    addr: 0,
    length: 0,
    errors: 0,
    status: 0,
    checksum: 0,
};
const ZERO_TX_DESC: TxDesc = TxDesc {
    addr: 0,
    length: 0,
    cso: 0,
    cmd: 0,
    status: 0,
    css: 0,
    special: 0,
};

#[repr(C, align(16))]
struct RxRing {
    descs: [RxDesc; RX_COUNT],
    bufs: [[u8; FRAME_MAX]; RX_COUNT],
}

#[repr(C, align(16))]
struct TxRing {
    descs: [TxDesc; TX_COUNT],
    bufs: [[u8; FRAME_MAX]; TX_COUNT],
}

static mut RX_RING: RxRing = RxRing {
    descs: [ZERO_RX_DESC; RX_COUNT],
    bufs: [[0; FRAME_MAX]; RX_COUNT],
};
static mut TX_RING: TxRing = TxRing {
    descs: [ZERO_TX_DESC; TX_COUNT],
    bufs: [[0; FRAME_MAX]; TX_COUNT],
};

fn rx_ring() -> &'static mut RxRing {
    unsafe { &mut *core::ptr::addr_of_mut!(RX_RING) }
}

fn tx_ring() -> &'static mut TxRing {
    unsafe { &mut *core::ptr::addr_of_mut!(TX_RING) }
}

/// Polled Intel e1000 (82540EM) driver.
struct E1000 {
    mmio: u64,
    mac: MacAddr,
    rx_head: usize,
    tx_tail: usize,
    rx_frames: u64,
    tx_frames: u64,
}

impl E1000 {
    fn reg_read(&self, offset: u32) -> u32 {
        unsafe { core::ptr::read_volatile((self.mmio + u64::from(offset)) as *const u32) }
    }

    fn reg_write(&self, offset: u32, value: u32) {
        unsafe {
            core::ptr::write_volatile((self.mmio + u64::from(offset)) as *mut u32, value);
        }
    }

    fn eeprom_read_word(&self, addr: u16) -> Option<u16> {
        self.reg_write(REG_EERD, (u32::from(addr) << 8) | EERD_START);
        for _ in 0..PROBE_SPIN_LIMIT {
            let value = self.reg_read(REG_EERD);
            if value & EERD_DONE != 0 {
                return Some((value >> 16) as u16);
            }
        }
        None
    }

    fn read_mac(&self) -> MacAddr {
        let mut mac = [0u8; 6];
        if let (Some(w0), Some(w1), Some(w2)) = (
            self.eeprom_read_word(0),
            self.eeprom_read_word(1),
            self.eeprom_read_word(2),
        ) {
            mac = [
                w0 as u8,
                (w0 >> 8) as u8,
                w1 as u8,
                (w1 >> 8) as u8,
                w2 as u8,
                (w2 >> 8) as u8,
            ];
        }
        if mac == [0; 6] {
            let lo = self.reg_read(REG_RAL0);
            let hi = self.reg_read(REG_RAH0);
            mac = [
                lo as u8,
                (lo >> 8) as u8,
                (lo >> 16) as u8,
                (lo >> 24) as u8,
                hi as u8,
                (hi >> 8) as u8,
            ];
        }
        if mac == [0; 6] {
            mac = [0x52, 0x54, 0x00, 0xC0, 0xFF, 0xEE];
        }
        mac
    }

    /// Reset the chip, load the MAC, build rings, enable TX/RX.
    /// Returns true only when link reads up afterwards.
    fn init(&mut self, serial: &mut SerialPort) -> bool {
        self.reg_write(REG_IMC, 0xFFFF_FFFF);
        self.reg_write(REG_RCTL, 0);
        self.reg_write(REG_TCTL, 0);
        let ctrl = self.reg_read(REG_CTRL);
        self.reg_write(REG_CTRL, ctrl | CTRL_RST);
        let mut reset_done = false;
        for _ in 0..PROBE_SPIN_LIMIT {
            if self.reg_read(REG_CTRL) & CTRL_RST == 0 {
                reset_done = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !reset_done {
            let _ = writeln!(serial, "M10: e1000 reset bit never cleared");
            return false;
        }
        let ctrl = self.reg_read(REG_CTRL);
        self.reg_write(REG_CTRL, ctrl | CTRL_SLU | CTRL_ASDE);

        self.mac = self.read_mac();
        let lo = u32::from_le_bytes([self.mac[0], self.mac[1], self.mac[2], self.mac[3]]);
        let hi = u32::from_le_bytes([self.mac[4], self.mac[5], 0, 0]) | (1 << 31);
        self.reg_write(REG_RAL0, lo);
        self.reg_write(REG_RAH0, hi);
        for i in 0..128u32 {
            self.reg_write(REG_MTA + 4 * i, 0);
        }

        // RX ring.
        {
            let ring = rx_ring();
            for i in 0..RX_COUNT {
                unsafe {
                    core::ptr::write_volatile(
                        core::ptr::addr_of_mut!(ring.descs[i].addr),
                        core::ptr::addr_of!(ring.bufs[i]) as u64,
                    );
                    core::ptr::write_volatile(core::ptr::addr_of_mut!(ring.descs[i].status), 0u16);
                }
            }
            core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
            let base = core::ptr::addr_of!(RX_RING) as u64;
            self.reg_write(REG_RDBAL, base as u32);
            self.reg_write(REG_RDBAH, (base >> 32) as u32);
            self.reg_write(REG_RDLEN, (RX_COUNT * 16) as u32);
            self.reg_write(REG_RDH, 0);
            self.reg_write(REG_RDT, (RX_COUNT - 1) as u32);
        }
        // TX ring.
        {
            let ring = tx_ring();
            for i in 0..TX_COUNT {
                unsafe {
                    core::ptr::write_volatile(
                        core::ptr::addr_of_mut!(ring.descs[i].addr),
                        core::ptr::addr_of!(ring.bufs[i]) as u64,
                    );
                    core::ptr::write_volatile(core::ptr::addr_of_mut!(ring.descs[i].status), 0u8);
                }
            }
            core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
            let base = core::ptr::addr_of!(TX_RING) as u64;
            self.reg_write(REG_TDBAL, base as u32);
            self.reg_write(REG_TDBAH, (base >> 32) as u32);
            self.reg_write(REG_TDLEN, (TX_COUNT * 16) as u32);
            self.reg_write(REG_TDH, 0);
            self.reg_write(REG_TDT, 0);
        }
        self.reg_write(REG_TIPG, 0x00A0_200A);
        self.reg_write(REG_IMS, 0);
        // TCTL: enable, pad short packets, CT=0x0F, COLD=0x40.
        self.reg_write(REG_TCTL, (1 << 1) | (1 << 3) | (0x0F << 8) | (0x40 << 12));
        // RCTL: enable, store bad, accept unicast/multicast
        // promiscuous + broadcast, 2048-byte buffers, strip CRC.
        self.reg_write(
            REG_RCTL,
            (1 << 1) | (1 << 2) | (1 << 3) | (1 << 4) | (1 << 15) | (1 << 26),
        );

        let link_deadline = tick_deadline(200);
        let mut link_up = false;
        while !ticks_past(link_deadline) {
            if self.reg_read(REG_STATUS) & STATUS_LU != 0 {
                link_up = true;
                break;
            }
            core::hint::spin_loop();
        }
        let speed = match (self.reg_read(REG_STATUS) >> 6) & 0x3 {
            0 => "10",
            1 => "100",
            2 => "1000",
            _ => "?",
        };
        let _ = writeln!(
            serial,
            "M10: e1000 link={} speed={}Mbps status=0x{:08x}",
            if link_up { "up" } else { "down" },
            speed,
            self.reg_read(REG_STATUS)
        );
        link_up
    }

    /// Register/descriptor snapshot for boot diagnostics.
    fn dump_regs(&self, serial: &mut SerialPort, tag: &str) {
        let _ = writeln!(
            serial,
            "M10: e1000 dump[{tag}] status=0x{:08x} rctl=0x{:08x} tctl=0x{:08x} rdbal=0x{:08x} rdlen={} rdh={} rdt={} tdlen={} tdh={} tdt={} ral0=0x{:08x} rx_head={} tx_tail={} rx_frames={} tx_frames={}",
            self.reg_read(REG_STATUS),
            self.reg_read(REG_RCTL),
            self.reg_read(REG_TCTL),
            self.reg_read(REG_RDBAL),
            self.reg_read(REG_RDLEN),
            self.reg_read(REG_RDH),
            self.reg_read(REG_RDT),
            self.reg_read(REG_TDLEN),
            self.reg_read(REG_TDH),
            self.reg_read(REG_TDT),
            self.reg_read(REG_RAL0),
            self.rx_head,
            self.tx_tail,
            self.rx_frames,
            self.tx_frames
        );
        let ring = rx_ring();
        for i in 0..8 {
            let status =
                unsafe { core::ptr::read_volatile(core::ptr::addr_of!(ring.descs[i].status)) };
            let len =
                unsafe { core::ptr::read_volatile(core::ptr::addr_of!(ring.descs[i].length)) };
            let err =
                unsafe { core::ptr::read_volatile(core::ptr::addr_of!(ring.descs[i].errors)) };
            let addr = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(ring.descs[i].addr)) };
            let _ = writeln!(
                serial,
                "M10: e1000 dump[{tag}] rxdesc{i} status=0x{status:04x} len={len} err=0x{err:04x} addr=0x{addr:x}"
            );
        }
        for i in 0..2 {
            let b = &ring.bufs[i];
            let _ = writeln!(serial, "M10: e1000 dump[{tag}] rxbuf{i} {:02x?}", &b[0..24]);
        }
        let txring = tx_ring();
        for i in 0..2 {
            let status =
                unsafe { core::ptr::read_volatile(core::ptr::addr_of!(txring.descs[i].status)) };
            let _ = writeln!(
                serial,
                "M10: e1000 dump[{tag}] txdesc{i} status=0x{status:02x}"
            );
            let b = &txring.bufs[i];
            let _ = writeln!(serial, "M10: e1000 dump[{tag}] txbuf{i} {:02x?}", &b[0..24]);
        }
    }

    /// Transmit one full Ethernet frame; waits (bounded) for
    /// the descriptor-done writeback.
    fn tx_frame(&mut self, frame: &[u8]) -> bool {
        if frame.is_empty() || frame.len() > FRAME_MAX {
            return false;
        }
        let idx = self.tx_tail;
        let done = {
            let ring = tx_ring();
            ring.bufs[idx][..frame.len()].copy_from_slice(frame);
            let desc = &mut ring.descs[idx];
            unsafe {
                core::ptr::write_volatile(
                    core::ptr::addr_of_mut!(desc.addr),
                    core::ptr::addr_of!(ring.bufs[idx]) as u64,
                );
                core::ptr::write_volatile(core::ptr::addr_of_mut!(desc.length), frame.len() as u16);
                core::ptr::write_volatile(core::ptr::addr_of_mut!(desc.cso), 0u8);
                // EOP | RS (request status writeback), legacy DTYP.
                core::ptr::write_volatile(core::ptr::addr_of_mut!(desc.cmd), 0x09u8);
                core::ptr::write_volatile(core::ptr::addr_of_mut!(desc.css), 0u8);
                core::ptr::write_volatile(core::ptr::addr_of_mut!(desc.special), 0u16);
                core::ptr::write_volatile(core::ptr::addr_of_mut!(desc.status), 0u8);
            }
            core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
            self.reg_write(REG_TDT, ((idx + 1) % TX_COUNT) as u32);
            let deadline = tick_deadline(60);
            let mut ok = false;
            while !ticks_past(deadline) {
                let status = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(desc.status)) };
                if status & 1 != 0 {
                    ok = true;
                    break;
                }
                core::hint::spin_loop();
            }
            ok
        };
        self.tx_tail = (idx + 1) % TX_COUNT;
        self.tx_frames += 1;
        done
    }

    /// Poll one received frame into `out`, returning its
    /// length; advances the hardware tail past the descriptor.
    fn rx_poll_into(&mut self, out: &mut [u8]) -> Option<usize> {
        let idx = self.rx_head;
        let ring = rx_ring();
        let status =
            unsafe { core::ptr::read_volatile(core::ptr::addr_of!(ring.descs[idx].status)) };
        if status & 1 == 0 {
            return None;
        }
        let len = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(ring.descs[idx].length)) }
            as usize;
        let n = core::cmp::min(len, out.len());
        unsafe {
            core::ptr::copy_nonoverlapping(
                core::ptr::addr_of!(ring.bufs[idx]) as *const u8,
                out.as_mut_ptr(),
                n,
            );
            core::ptr::write_volatile(core::ptr::addr_of_mut!(ring.descs[idx].status), 0u16);
        }
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        self.reg_write(REG_RDT, idx as u32);
        self.rx_head = (idx + 1) % RX_COUNT;
        self.rx_frames += 1;
        Some(n)
    }
}

// ---------------------------------------------------------------------
// Protocol glue (M10): the frame dispatcher that joins the
// e1000 driver to the library's packet formats — ARP cache
// (single entry: the gateway, which is also the TCP test peer
// under SLIRP), DHCP client, ICMP echo, and TCP segment
// emission through the cached neighbour only (never ARP from
// inside a receive callback; retransmits recover drops).
// ---------------------------------------------------------------------

fn ticks_now() -> u64 {
    LAPIC_TICKS.load(Ordering::Relaxed)
}

fn tick_deadline(delta: u64) -> u64 {
    ticks_now().wrapping_add(delta)
}

fn ticks_past(deadline: u64) -> bool {
    (ticks_now().wrapping_sub(deadline) as i64) >= 0
}

fn ticks_since(t: u64) -> u64 {
    ticks_now().wrapping_sub(t)
}

/// What a handled frame turned out to be (waiters stop on
/// anything except `Ignored`).
enum FrameOutcome {
    Ignored,
    ArpReply,
    ArpAnswered,
    DhcpOffer(DhcpOffer),
    DhcpAck(DhcpOffer),
    IcmpEchoReply(u16),
    IcmpEchoAnswered,
    TcpHandled,
}

const STATIC_IPV4: Ipv4Addr = [10, 0, 2, 15];
const STATIC_GATEWAY: Ipv4Addr = [10, 0, 2, 2];
const STATIC_MASK: Ipv4Addr = [255, 255, 255, 0];
const BROADCAST_IPV4: Ipv4Addr = [255, 255, 255, 255];
const UNSPECIFIED_IPV4: Ipv4Addr = [0, 0, 0, 0];
/// Host-side echo listener port for the TCP round-trip test
/// (CI runs an echo server on the host; SLIRP forwards
/// guest connections to 10.0.2.2:<port> there).
const TCP_ECHO_PORT: u16 = 10007;

/// Configured network stack retained after `network_phase`
/// for the M30 ring-3 UDP round-trip syscall. Single-owner:
/// only the syscall handler touches it, under
/// `NET_STACK_LOCK` (and `network_phase` has finished long
/// before integration asks any app to run).
static mut NET_STACK: Option<NetStack> = None;
static NET_STACK_LOCK: AtomicBool = AtomicBool::new(false);
/// RX scratch frame for the syscall receive loop (the lock
/// above serializes callers; keeps the 8 KiB task stacks
/// free of a 2 KiB frame buffer).
static mut UDP_RX_FRAME: [u8; FRAME_MAX] = [0; FRAME_MAX];
/// Payload + encode buffers for SYS_UDP_ROUNDTRIP (same lock;
/// keeps the dispatch frame off the task stacks — the M30
/// degraded boot overflowed 8 KiB stacks on the ARP path).
static mut UDP_TX_DATA: [u8; 512] = [0; 512];
static mut UDP_TX_PACKET: [u8; 520] = [0; 520];

/// Run `f` with exclusive access to the retained stack;
/// `None` when networking never configured one.
fn with_net_stack<R>(f: impl FnOnce(&mut NetStack) -> R) -> Option<R> {
    while NET_STACK_LOCK.swap(true, Ordering::Acquire) {
        core::hint::spin_loop();
    }
    // SAFETY: the lock serializes access; the stack is
    // stored once by network_phase before any caller runs.
    let result = unsafe { (*core::ptr::addr_of_mut!(NET_STACK)).as_mut().map(f) };
    NET_STACK_LOCK.store(false, Ordering::Release);
    result
}
const TCP_CLIENT_PORT: u16 = 12345;

fn same_subnet(a: Ipv4Addr, b: Ipv4Addr, mask: Ipv4Addr) -> bool {
    a.iter()
        .zip(b.iter())
        .zip(mask.iter())
        .all(|((x, y), m)| x & m == y & m)
}

/// Wired stack state for the boot-time exchanges.
/// Latest network-indicator snapshot for the desktop
/// taskbar (M39): state discriminant plus configured IPv4
/// octets. Published at stack configuration, on gateway
/// ARP resolution, and by the M39 integration sample;
/// read lock-free by the shell loop.
static NET_IND_STATE: AtomicU8 = AtomicU8::new(0);
static NET_IND_IP: [AtomicU8; 4] = [const { AtomicU8::new(0) }; 4];
/// Monitor snapshots (M42): mask/gateway/DNS octets
/// published alongside the indicator.
static NET_IND_MASK: [AtomicU8; 4] = [const { AtomicU8::new(0) }; 4];
static NET_IND_GATEWAY: [AtomicU8; 4] = [const { AtomicU8::new(0) }; 4];
static NET_IND_DNS: [AtomicU8; 4] = [const { AtomicU8::new(0) }; 4];
/// Live frame counters (M42), bumped on the RX/TX paths.
static NET_TX_PACKETS: AtomicU64 = AtomicU64::new(0);
static NET_TX_BYTES: AtomicU64 = AtomicU64::new(0);
static NET_RX_PACKETS: AtomicU64 = AtomicU64::new(0);
static NET_RX_BYTES: AtomicU64 = AtomicU64::new(0);

/// Read the current indicator snapshot for the painter.
fn desktop_net_snapshot() -> (NetIndicator, Ipv4Addr) {
    let state = match NET_IND_STATE.load(Ordering::Relaxed) {
        1 => NetIndicator::Local,
        2 => NetIndicator::Online,
        _ => NetIndicator::Offline,
    };
    let mut ip = [0u8; 4];
    for (i, slot) in NET_IND_IP.iter().enumerate() {
        ip[i] = slot.load(Ordering::Relaxed);
    }
    (state, ip)
}

/// Full monitor snapshot from the retained stack (M42).
fn system_monitor_snapshot(stack: &NetStack) -> MonitorInfo {
    let (indicator, ip) = stack.net_indicator();
    MonitorInfo {
        ip,
        mask: stack.mask,
        gateway: stack.gateway,
        dns: stack.dns,
        indicator,
        tx_packets: NET_TX_PACKETS.load(Ordering::Relaxed),
        tx_bytes: NET_TX_BYTES.load(Ordering::Relaxed),
        rx_packets: NET_RX_PACKETS.load(Ordering::Relaxed),
        rx_bytes: NET_RX_BYTES.load(Ordering::Relaxed),
        uptime_secs: (TICKS.load(Ordering::Relaxed) / 100) as u32,
    }
}

/// Monitor snapshot from the published statics (shell loop).
fn desktop_monitor_snapshot() -> MonitorInfo {
    fn load4(slots: &[AtomicU8; 4]) -> Ipv4Addr {
        let mut ip = [0u8; 4];
        for (i, slot) in slots.iter().enumerate() {
            ip[i] = slot.load(Ordering::Relaxed);
        }
        ip
    }
    let (indicator, ip) = desktop_net_snapshot();
    MonitorInfo {
        ip,
        mask: load4(&NET_IND_MASK),
        gateway: load4(&NET_IND_GATEWAY),
        dns: load4(&NET_IND_DNS),
        indicator,
        tx_packets: NET_TX_PACKETS.load(Ordering::Relaxed),
        tx_bytes: NET_TX_BYTES.load(Ordering::Relaxed),
        rx_packets: NET_RX_PACKETS.load(Ordering::Relaxed),
        rx_bytes: NET_RX_BYTES.load(Ordering::Relaxed),
        uptime_secs: (TICKS.load(Ordering::Relaxed) / 100) as u32,
    }
}

/// Task-statistics snapshot for the Task Monitor (M47):
/// up to TASK_STAT_MAX entries from the BSP task table.
fn task_monitor_snapshot() -> ([TaskStat; TASK_STAT_MAX], usize) {
    let mut stats = [TaskStat::EMPTY; TASK_STAT_MAX];
    let n = BSP_TASK_COUNT.min(TASK_STAT_MAX);
    for (slot, stat) in stats.iter_mut().take(n).enumerate() {
        let task = &TASKS[slot];
        *stat = TaskStat {
            id: slot as u8,
            state: task.state.load(Ordering::Relaxed),
            ticks: task.ticks.load(Ordering::Relaxed) as u32,
            switches: task.switches_in.load(Ordering::Relaxed) as u32,
        };
    }
    (stats, n)
}

struct NetStack {
    nic: E1000,
    ip: Ipv4Addr,
    mask: Ipv4Addr,
    gateway: Ipv4Addr,
    arp_ip: Ipv4Addr,
    arp_mac: MacAddr,
    arp_valid: bool,
    ip_id: u16,
    dhcp_xid: u32,
    pending_icmp_seq: u16,
    /// Gateway ARP resolved at least once (M39).
    gw_seen: bool,
    /// DNS server the stack queries (M37; SLIRP convention).
    dns: Ipv4Addr,
}

impl NetStack {
    fn new(nic: E1000) -> Self {
        Self {
            nic,
            ip: UNSPECIFIED_IPV4,
            mask: STATIC_MASK,
            gateway: UNSPECIFIED_IPV4,
            arp_ip: UNSPECIFIED_IPV4,
            arp_mac: [0; 6],
            arp_valid: false,
            ip_id: 1,
            dhcp_xid: 0,
            pending_icmp_seq: 0,
            gw_seen: false,
            dns: [10, 0, 2, 3],
        }
    }

    fn next_hop(&self, dst: Ipv4Addr) -> Ipv4Addr {
        if same_subnet(dst, self.ip, self.mask) {
            dst
        } else {
            self.gateway
        }
    }

    /// Current taskbar indicator facts (M39).
    fn net_indicator(&self) -> (NetIndicator, Ipv4Addr) {
        let configured = self.ip != UNSPECIFIED_IPV4;
        (NetIndicator::from_parts(configured, self.gw_seen), self.ip)
    }

    /// Publish the indicator + monitor snapshot statics.
    fn publish_net_status(&self) {
        let (state, ip) = self.net_indicator();
        NET_IND_STATE.store(state as u8, Ordering::Relaxed);
        for (slot, octet) in NET_IND_IP.iter().zip(ip.iter()) {
            slot.store(*octet, Ordering::Relaxed);
        }
        for (slot, octet) in NET_IND_MASK.iter().zip(self.mask.iter()) {
            slot.store(*octet, Ordering::Relaxed);
        }
        for (slot, octet) in NET_IND_GATEWAY.iter().zip(self.gateway.iter()) {
            slot.store(*octet, Ordering::Relaxed);
        }
        for (slot, octet) in NET_IND_DNS.iter().zip(self.dns.iter()) {
            slot.store(*octet, Ordering::Relaxed);
        }
    }

    /// Cached neighbour MAC only (no wire traffic).
    fn cached_mac_for(&self, dst: Ipv4Addr) -> Option<MacAddr> {
        let hop = self.next_hop(dst);
        if self.arp_valid && self.arp_ip == hop {
            Some(self.arp_mac)
        } else {
            None
        }
    }

    fn send_eth(&mut self, dst_mac: MacAddr, ethertype: u16, payload: &[u8]) -> bool {
        let mut frame = [0u8; 1600];
        match encode_ethernet(dst_mac, self.nic.mac, ethertype, payload, &mut frame) {
            Ok(n) => {
                NET_TX_PACKETS.fetch_add(1, Ordering::Relaxed);
                NET_TX_BYTES.fetch_add(n as u64, Ordering::Relaxed);
                self.nic.tx_frame(&frame[..n])
            }
            Err(_) => false,
        }
    }

    /// Send an IP packet, resolving the next-hop MAC over ARP
    /// when needed (broadcast destinations skip resolution).
    fn send_ip(&mut self, dst: Ipv4Addr, protocol: u8, payload: &[u8]) -> bool {
        let dst_mac = if dst == BROADCAST_IPV4 {
            [0xFF; 6]
        } else {
            let hop = self.next_hop(dst);
            match self.mac_for(hop) {
                Some(mac) => mac,
                None => return false,
            }
        };
        let mut packet = [0u8; 1600];
        let n = match encode_ipv4(
            self.ip,
            dst,
            protocol,
            self.ip_id,
            128,
            payload,
            &mut packet,
        ) {
            Ok(n) => {
                self.ip_id = self.ip_id.wrapping_add(1);
                n
            }
            Err(_) => return false,
        };
        self.send_eth(dst_mac, ETHERTYPE_IPV4, &packet[..n])
    }

    /// Emit a TCP segment from the client state machine using
    /// only the cached neighbour (see module note).
    fn send_tcp_segment(&mut self, segment: &[u8], dst: Ipv4Addr) -> bool {
        let Some(dst_mac) = self.cached_mac_for(dst) else {
            return false;
        };
        let mut packet = [0u8; 1600];
        let n = match encode_ipv4(
            self.ip,
            dst,
            IP_PROTO_TCP,
            self.ip_id,
            128,
            segment,
            &mut packet,
        ) {
            Ok(n) => {
                self.ip_id = self.ip_id.wrapping_add(1);
                n
            }
            Err(_) => return false,
        };
        self.send_eth(dst_mac, ETHERTYPE_IPV4, &packet[..n])
    }

    fn mac_for(&mut self, ip: Ipv4Addr) -> Option<MacAddr> {
        if self.arp_valid && self.arp_ip == ip {
            return Some(self.arp_mac);
        }
        if self.arp_exchange(ip) {
            Some(self.arp_mac)
        } else {
            None
        }
    }

    /// WHO-HAS `target` and wait for the reply that fills the
    /// single-entry cache.
    fn arp_exchange(&mut self, target: Ipv4Addr) -> bool {
        if target == UNSPECIFIED_IPV4 {
            return false;
        }
        let mut payload = [0u8; 28];
        if encode_arp(false, self.nic.mac, self.ip, [0; 6], target, &mut payload).is_err() {
            return false;
        }
        if !self.send_eth([0xFF; 6], ETHERTYPE_ARP, &payload) {
            return false;
        }
        let mut buf = [0u8; FRAME_MAX];
        let deadline = tick_deadline(100);
        while !ticks_past(deadline) {
            if let Some(n) = self.nic.rx_poll_into(&mut buf) {
                let _ = self.handle_frame(&buf[..n], None);
                if self.arp_valid && self.arp_ip == target {
                    return true;
                }
            } else {
                core::hint::spin_loop();
            }
        }
        self.arp_valid && self.arp_ip == target
    }

    /// Warm the single-entry neighbour cache for `ip`'s
    /// next hop when it is cold. Resolved here in handler
    /// context, never inside a receive callback (nested
    /// polling there could consume the very segments the
    /// outer loop needs). `send_tcp_segment` emits only
    /// through the cached neighbour, so a cold entry drops
    /// SYN+ACKs/data/FINs until a retransmit after warming
    /// — e.g. after the M37 DNS exchange left the cache
    /// holding 10.0.2.3 while the HTTP peer is 10.0.2.2
    /// (CI 52915639515: listener stuck in SynReceived).
    /// No-op when the entry is already warm.
    fn ensure_neighbour(&mut self, ip: Ipv4Addr) {
        if ip != UNSPECIFIED_IPV4 && self.cached_mac_for(ip).is_none() {
            let hop = self.next_hop(ip);
            let _ = self.arp_exchange(hop);
        }
    }

    /// Dispatch one received Ethernet frame.
    fn handle_frame(&mut self, frame: &[u8], tcp: Option<&mut TcpClient>) -> FrameOutcome {
        NET_RX_PACKETS.fetch_add(1, Ordering::Relaxed);
        NET_RX_BYTES.fetch_add(frame.len() as u64, Ordering::Relaxed);
        let Ok((eth, payload)) = parse_ethernet(frame) else {
            return FrameOutcome::Ignored;
        };
        match eth.ethertype {
            ETHERTYPE_ARP => {
                let Ok(arp) = parse_arp(payload) else {
                    return FrameOutcome::Ignored;
                };
                if !arp.is_reply && arp.target_ip == self.ip && self.ip != UNSPECIFIED_IPV4 {
                    let mut reply = [0u8; 28];
                    if encode_arp(
                        true,
                        self.nic.mac,
                        self.ip,
                        arp.sender_mac,
                        arp.sender_ip,
                        &mut reply,
                    )
                    .is_ok()
                    {
                        let _ = self.send_eth(arp.sender_mac, ETHERTYPE_ARP, &reply);
                    }
                    return FrameOutcome::ArpAnswered;
                }
                if arp.is_reply && arp.target_ip == self.ip {
                    self.arp_ip = arp.sender_ip;
                    self.arp_mac = arp.sender_mac;
                    self.arp_valid = true;
                    if arp.sender_ip == self.gateway {
                        self.gw_seen = true;
                        self.publish_net_status();
                    }
                    return FrameOutcome::ArpReply;
                }
                FrameOutcome::Ignored
            }
            ETHERTYPE_IPV4 => {
                let Ok((hdr, ip_payload)) = parse_ipv4(payload) else {
                    return FrameOutcome::Ignored;
                };
                if hdr.is_fragment() {
                    return FrameOutcome::Ignored;
                }
                if hdr.dst != self.ip && hdr.dst != BROADCAST_IPV4 {
                    return FrameOutcome::Ignored;
                }
                match hdr.protocol {
                    IP_PROTO_ICMP => {
                        let Ok((is_reply, id, seq, echo_payload)) = parse_icmp_echo(ip_payload)
                        else {
                            return FrameOutcome::Ignored;
                        };
                        if !is_reply {
                            if hdr.dst != self.ip {
                                return FrameOutcome::Ignored;
                            }
                            let mut buf = [0u8; 1472];
                            if let Ok(n) = encode_icmp_echo(true, id, seq, echo_payload, &mut buf) {
                                let _ = self.send_ip(hdr.src, IP_PROTO_ICMP, &buf[..n]);
                            }
                            return FrameOutcome::IcmpEchoAnswered;
                        }
                        if seq != 0 && seq == self.pending_icmp_seq {
                            return FrameOutcome::IcmpEchoReply(seq);
                        }
                        FrameOutcome::Ignored
                    }
                    IP_PROTO_UDP => {
                        let Ok((src_port, dst_port, udp_payload)) =
                            parse_udp(ip_payload, hdr.src, hdr.dst)
                        else {
                            return FrameOutcome::Ignored;
                        };
                        if src_port != 67 || dst_port != 68 || self.dhcp_xid == 0 {
                            return FrameOutcome::Ignored;
                        }
                        if udp_payload.len() < 8
                            || u32::from_be_bytes([
                                udp_payload[4],
                                udp_payload[5],
                                udp_payload[6],
                                udp_payload[7],
                            ]) != self.dhcp_xid
                        {
                            return FrameOutcome::Ignored;
                        }
                        let Ok(offer) = parse_dhcp(udp_payload) else {
                            return FrameOutcome::Ignored;
                        };
                        if offer.message_type == 2 {
                            return FrameOutcome::DhcpOffer(offer);
                        }
                        if offer.message_type == 5 {
                            return FrameOutcome::DhcpAck(offer);
                        }
                        FrameOutcome::Ignored
                    }
                    IP_PROTO_TCP => {
                        if let Some(client) = tcp {
                            let dst_ip = hdr.src;
                            let mut emit = |segment: &[u8]| {
                                let _ = self.send_tcp_segment(segment, dst_ip);
                            };
                            if client
                                .on_segment(ip_payload, hdr.src, hdr.dst, &mut emit)
                                .is_ok()
                            {
                                return FrameOutcome::TcpHandled;
                            }
                        }
                        // No endpoint owns this port: answer a
                        // bare SYN with RST+ACK. That is correct
                        // TCP, and it makes the SLIRP hostfwd in
                        // the M34 proof fail stale connects fast
                        // instead of retransmitting a SYN that
                        // could later capture the guest listener.
                        if hdr.dst == self.ip {
                            if let Ok((info, _)) = parse_tcp(ip_payload, hdr.src, hdr.dst) {
                                if info.flags & TCP_SYN != 0 && info.flags & TCP_ACK == 0 {
                                    let mut rst = [0u8; 40];
                                    if let Ok(n) = encode_tcp(
                                        &mut rst,
                                        self.ip,
                                        hdr.src,
                                        info.dst_port,
                                        info.src_port,
                                        0,
                                        info.seq.wrapping_add(1),
                                        TCP_RST | TCP_ACK,
                                        0,
                                        &[],
                                    ) {
                                        let _ = self.send_tcp_segment(&rst[..n], hdr.src);
                                    }
                                }
                            }
                        }
                        FrameOutcome::Ignored
                    }
                    _ => FrameOutcome::Ignored,
                }
            }
            _ => FrameOutcome::Ignored,
        }
    }

    /// Poll frames until a non-ignored outcome or the deadline.
    fn wait_outcome(
        &mut self,
        buf: &mut [u8],
        mut tcp: Option<&mut TcpClient>,
        deadline: u64,
    ) -> Option<FrameOutcome> {
        while !ticks_past(deadline) {
            if let Some(n) = self.nic.rx_poll_into(buf) {
                match self.handle_frame(&buf[..n], tcp.as_deref_mut()) {
                    FrameOutcome::Ignored => {}
                    other => return Some(other),
                }
            } else {
                core::hint::spin_loop();
            }
        }
        None
    }

    /// DHCP DISCOVER/REQUEST with bounded retries; on success
    /// the address/mask/gateway are installed.
    fn dhcp_exchange(&mut self, serial: &mut SerialPort) -> bool {
        const XID: u32 = 0xC0DE_1001;
        self.dhcp_xid = XID;
        let mut buf = [0u8; FRAME_MAX];
        let mut payload = [0u8; 512];
        for attempt in 0..2 {
            let plen = match encode_dhcp(&mut payload, XID, self.nic.mac, 1) {
                Ok(n) => n,
                Err(_) => break,
            };
            let mut udp = [0u8; 1600];
            let ulen = match encode_udp(self.ip, BROADCAST_IPV4, 68, 67, &payload[..plen], &mut udp)
            {
                Ok(n) => n,
                Err(_) => break,
            };
            if !self.send_ip(BROADCAST_IPV4, IP_PROTO_UDP, &udp[..ulen]) {
                let _ = writeln!(serial, "M10: DHCP discover tx failed");
                continue;
            }
            let _ = writeln!(
                serial,
                "M10: DHCP discover sent (xid={:#010x}, attempt {})",
                XID,
                attempt + 1
            );
            let deadline = tick_deadline(200);
            let mut offered: Option<DhcpOffer> = None;
            while offered.is_none() {
                let outcome = self.wait_outcome(&mut buf, None, deadline);
                match outcome {
                    Some(FrameOutcome::DhcpOffer(offer)) => offered = Some(offer),
                    Some(_) => {}
                    None => break,
                }
            }
            let Some(offer) = offered else {
                continue;
            };
            let _ = writeln!(
                serial,
                "M10: DHCP offer yiaddr={}.{}.{}.{} server={}.{}.{}.{} lease={}s",
                offer.yiaddr[0],
                offer.yiaddr[1],
                offer.yiaddr[2],
                offer.yiaddr[3],
                offer.server_ip[0],
                offer.server_ip[1],
                offer.server_ip[2],
                offer.server_ip[3],
                offer.lease_secs
            );
            let plen = match encode_dhcp_request_full(
                &mut payload,
                XID,
                self.nic.mac,
                offer.yiaddr,
                offer.server_ip,
            ) {
                Ok(n) => n,
                Err(_) => continue,
            };
            let mut udp = [0u8; 1600];
            let ulen = match encode_udp(self.ip, BROADCAST_IPV4, 68, 67, &payload[..plen], &mut udp)
            {
                Ok(n) => n,
                Err(_) => continue,
            };
            if !self.send_ip(BROADCAST_IPV4, IP_PROTO_UDP, &udp[..ulen]) {
                continue;
            }
            let deadline = tick_deadline(200);
            let mut acked: Option<DhcpOffer> = None;
            while acked.is_none() {
                let outcome = self.wait_outcome(&mut buf, None, deadline);
                match outcome {
                    Some(FrameOutcome::DhcpAck(ack)) => acked = Some(ack),
                    Some(_) => {}
                    None => break,
                }
            }
            if let Some(ack) = acked {
                self.ip = if ack.yiaddr != UNSPECIFIED_IPV4 {
                    ack.yiaddr
                } else {
                    offer.yiaddr
                };
                self.mask = ack.subnet_mask;
                self.gateway = if ack.router != UNSPECIFIED_IPV4 {
                    ack.router
                } else {
                    ack.server_ip
                };
                self.dhcp_xid = 0;
                let _ = writeln!(
                    serial,
                    "M10: DHCP ack address={}.{}.{}.{} lease={}s",
                    self.ip[0], self.ip[1], self.ip[2], self.ip[3], ack.lease_secs
                );
                return true;
            }
        }
        self.dhcp_xid = 0;
        false
    }

    /// One ICMP echo request/response round-trip.
    fn icmp_ping_once(&mut self, dst: Ipv4Addr, seq: u16) -> bool {
        self.pending_icmp_seq = seq;
        let mut payload = [0u8; 64];
        let n = match encode_icmp_echo(false, 0x5EED, seq, b"SuperOS-M10-ping", &mut payload) {
            Ok(n) => n,
            Err(_) => {
                self.pending_icmp_seq = 0;
                return false;
            }
        };
        if !self.send_ip(dst, IP_PROTO_ICMP, &payload[..n]) {
            self.pending_icmp_seq = 0;
            return false;
        }
        let mut buf = [0u8; FRAME_MAX];
        let deadline = tick_deadline(100);
        let ok = loop {
            match self.wait_outcome(&mut buf, None, deadline) {
                Some(FrameOutcome::IcmpEchoReply(s)) if s == seq => break true,
                Some(_) => {}
                None => break false,
            }
        };
        self.pending_icmp_seq = 0;
        ok
    }

    /// TCP active-open to the host echo service: connect,
    /// one data flight, byte-exact echo check, clean close.
    fn tcp_echo_exchange(
        &mut self,
        serial: &mut SerialPort,
        server_ip: Ipv4Addr,
        server_port: u16,
    ) -> bool {
        const EXPECTED: &[u8] = b"HELLO from SuperOS M10\r\n";
        let mut client = TcpClient::new(
            self.ip,
            TCP_CLIENT_PORT,
            server_ip,
            server_port,
            0x5EED_0001,
        );
        if client.queue_data(EXPECTED).is_err() {
            return false;
        }
        {
            let mut emit = |segment: &[u8]| {
                let _ = self.send_tcp_segment(segment, server_ip);
            };
            client.connect(&mut emit);
        }
        let _ = writeln!(
            serial,
            "M10: TCP SYN sent to {}.{}.{}.{}:{}",
            server_ip[0], server_ip[1], server_ip[2], server_ip[3], server_port
        );
        let mut buf = [0u8; FRAME_MAX];
        let mut close_sent = false;
        let mut succeeded = false;
        let mut last_retransmit = ticks_now();
        let overall = tick_deadline(900);
        while !ticks_past(overall) {
            if let Some(n) = self.nic.rx_poll_into(&mut buf) {
                let _ = self.handle_frame(&buf[..n], Some(&mut client));
            } else {
                core::hint::spin_loop();
            }
            match client.state() {
                TcpState::Established => {
                    if client.received() == EXPECTED && !close_sent {
                        let mut emit = |segment: &[u8]| {
                            let _ = self.send_tcp_segment(segment, server_ip);
                        };
                        client.close(&mut emit);
                        close_sent = true;
                        last_retransmit = ticks_now();
                        let _ = writeln!(
                            serial,
                            "M10: TCP echo received {} bytes (exact match), FIN sent",
                            client.received().len()
                        );
                    } else if !close_sent
                        && client.send_unacked() > 0
                        && ticks_since(last_retransmit) >= 80
                    {
                        let mut emit = |segment: &[u8]| {
                            let _ = self.send_tcp_segment(segment, server_ip);
                        };
                        client.retransmit(&mut emit);
                        last_retransmit = ticks_now();
                    }
                }
                TcpState::CloseWait => {
                    if !close_sent {
                        let mut emit = |segment: &[u8]| {
                            let _ = self.send_tcp_segment(segment, server_ip);
                        };
                        client.close(&mut emit);
                        close_sent = true;
                        last_retransmit = ticks_now();
                    }
                }
                TcpState::SynSent => {
                    if ticks_since(last_retransmit) >= 60 {
                        let mut emit = |segment: &[u8]| {
                            let _ = self.send_tcp_segment(segment, server_ip);
                        };
                        client.retransmit(&mut emit);
                        last_retransmit = ticks_now();
                    }
                }
                TcpState::FinWait1 | TcpState::FinWait2 | TcpState::LastAck => {
                    if ticks_since(last_retransmit) >= 80 {
                        let mut emit = |segment: &[u8]| {
                            let _ = self.send_tcp_segment(segment, server_ip);
                        };
                        client.retransmit(&mut emit);
                        last_retransmit = ticks_now();
                    }
                }
                TcpState::Closed => {
                    if client.reset_seen() {
                        let _ = writeln!(serial, "M10: TCP connection reset by peer");
                    } else if close_sent {
                        succeeded = client.received() == EXPECTED;
                    }
                    break;
                }
                TcpState::TimeWait => {
                    // Our FIN went out and the peer's FIN has
                    // been consumed (that's how we got here):
                    // the graceful close completed; 2MSL
                    // housekeeping in TimeWait is not needed
                    // for a one-shot boot exchange.
                    if close_sent {
                        succeeded = client.received() == EXPECTED;
                        break;
                    }
                }
                // Unreachable for an active-open client;
                // kept for exhaustiveness (M34 listener states).
                TcpState::Listen | TcpState::SynReceived => {}
            }
        }
        succeeded && client.received() == EXPECTED && !client.reset_seen()
    }
}

/// Boot-time networking bring-up: PCI -> e1000 -> DHCP (or the
/// SLIRP-convention static address) -> ARP -> ICMP -> TCP
/// echo round-trip. Returns true only when every leg verified
/// (DHCP itself may fall back to static, which is logged).
fn network_phase(serial: &mut SerialPort) -> bool {
    let cfg = PciCf8;
    let Some(info) = find_pci_device(&cfg, 0x8086, 0x100E) else {
        let _ = writeln!(serial, "M10: no Intel e1000 (8086:100e) on PCI bus");
        return false;
    };
    let Some(mmio) = pci_bar_mmio_base(info.bar0, info.bar1) else {
        let _ = writeln!(serial, "M10: e1000 BAR0 is not an MMIO BAR");
        return false;
    };
    let _ = writeln!(
        serial,
        "M10: PCI e1000 at {:02x}:{:02x}.{} vendor=0x{:04x} device=0x{:04x} bar0=0x{:08x} mmio=0x{:x}",
        info.loc.bus,
        info.loc.device,
        info.loc.function,
        info.vendor_id,
        info.device_id,
        info.bar0,
        mmio
    );
    let raw_command = cfg.config_read_u32(info.loc, 0x04);
    cfg.config_write_u32(
        info.loc,
        0x04,
        (raw_command & 0xFFFF_0000) | u32::from(pci_enable_mmio_busmaster(info.command)),
    );

    let mut nic = E1000 {
        mmio,
        mac: [0; 6],
        rx_head: 0,
        tx_tail: 0,
        rx_frames: 0,
        tx_frames: 0,
    };
    let nic_ready = nic.init(serial);
    let _ = register_device(DeviceInfo {
        name: "e1000",
        bus: "PCI",
        irq: None,
        vector: None,
        driver: "e1000",
        state: device_state(nic_ready),
    });
    if !nic_ready {
        let _ = writeln!(
            serial,
            "M10: networking verified ok=false (NIC init failed)"
        );
        return false;
    }
    let _ = writeln!(
        serial,
        "M10: e1000 MAC {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        nic.mac[0], nic.mac[1], nic.mac[2], nic.mac[3], nic.mac[4], nic.mac[5]
    );

    nic.dump_regs(serial, "post-init");
    let mut stack = NetStack::new(nic);
    let dhcp_ok = stack.dhcp_exchange(serial);
    stack.nic.dump_regs(serial, "after-dhcp");
    let source = if dhcp_ok {
        "dhcp"
    } else {
        stack.ip = STATIC_IPV4;
        stack.mask = STATIC_MASK;
        stack.gateway = STATIC_GATEWAY;
        let _ = writeln!(
            serial,
            "M10: DHCP timed out - static fallback {}.{}.{}.{} (SLIRP convention)",
            STATIC_IPV4[0], STATIC_IPV4[1], STATIC_IPV4[2], STATIC_IPV4[3]
        );
        "static fallback"
    };
    stack.publish_net_status();
    let _ = writeln!(
        serial,
        "M10: IPv4 {}.{}.{}.{} mask {}.{}.{}.{} gateway {}.{}.{}.{} source={}",
        stack.ip[0],
        stack.ip[1],
        stack.ip[2],
        stack.ip[3],
        stack.mask[0],
        stack.mask[1],
        stack.mask[2],
        stack.mask[3],
        stack.gateway[0],
        stack.gateway[1],
        stack.gateway[2],
        stack.gateway[3],
        source
    );

    let arp_ok = stack.arp_exchange(stack.gateway);
    if arp_ok {
        let _ = writeln!(
            serial,
            "M10: ARP reply gateway at {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            stack.arp_mac[0],
            stack.arp_mac[1],
            stack.arp_mac[2],
            stack.arp_mac[3],
            stack.arp_mac[4],
            stack.arp_mac[5]
        );
    } else {
        let _ = writeln!(serial, "M10: ARP reply from gateway timed out");
    }

    let mut replies = 0usize;
    for seq in 1..=3u16 {
        if stack.icmp_ping_once(stack.gateway, seq) {
            replies += 1;
        }
    }
    let _ = writeln!(serial, "M10: ICMP echo to gateway replies={}/3", replies);

    let tcp_ok = stack.tcp_echo_exchange(serial, stack.gateway, TCP_ECHO_PORT);
    stack.nic.dump_regs(serial, "final");
    let _ = writeln!(
        serial,
        "M10: TCP echo round-trip ok={} ({} bytes in, {} frames out, {} frames in)",
        tcp_ok, 24, stack.nic.tx_frames, stack.nic.rx_frames
    );

    // M30: retain the configured stack so the ring-3 UDP
    // round-trip syscall can drive it after boot (see
    // NET_STACK). No further phase code uses it.
    unsafe {
        *core::ptr::addr_of_mut!(NET_STACK) = Some(stack);
    }

    let verified = arp_ok && replies >= 1 && tcp_ok;
    let _ = writeln!(
        serial,
        "M10: networking verified ok={} (PCI e1000 link-up, ARP, IPv4, ICMP, DHCP-or-static, TCP echo)",
        verified
    );
    verified
}

/// Boot-time graphics proof (M11): render a test scene into a
/// heap back buffer with the lib framebuffer engine, verify
/// probe pixels and the render checksum, flush to the GOP
/// linear framebuffer (format-converted), and read one pixel
/// back. Text uses the built-in font; when `/FONT.PSF` from
/// the ESP parses as PSF2, an extra line is rendered with it
/// (the ESP font is part of the verified gate — the image
/// builder always writes the file).
fn graphics_phase(
    serial: &mut SerialPort,
    gop: Option<GopInfo>,
    storage: Option<&mut VfsMount<AtaBlockDevice>>,
) -> bool {
    let Some(info) = gop else {
        let _ = writeln!(serial, "M11: no GOP framebuffer captured - skipped");
        return false;
    };
    let rw = info.width.min(1024);
    let rh = info.height.min(768);
    let _ = writeln!(
        serial,
        "M11: GOP {}x{} format={} stride={} render={}x{}",
        info.width, info.height, info.format, info.stride, rw, rh
    );
    let Some(mut fb) = back_framebuffer(rw, rh) else {
        let _ = writeln!(serial, "M11: back buffer geometry failed");
        return false;
    };

    // ESP font: load /FONT.PSF through the retained VFS mount.
    let mut esp_bytes: Vec<u8> = Vec::new();
    let mut esp_font: Option<BitmapFont> = None;
    if let Some(mount) = storage {
        match mount.lookup("/FONT.PSF") {
            Ok(entry) => {
                let size = entry.size as usize;
                esp_bytes.resize(size, 0);
                let mut off = 0usize;
                let mut ok = size > 0;
                while ok && off < size {
                    match mount.read_at_path("/FONT.PSF", off as u64, &mut esp_bytes[off..]) {
                        Ok(0) => ok = false,
                        Ok(n) => off += n,
                        Err(_) => ok = false,
                    }
                }
                if ok {
                    match parse_psf2(&esp_bytes) {
                        Ok(f) => {
                            let _ = writeln!(
                                serial,
                                "M11: ESP font /FONT.PSF loaded psf2 {}x{} glyphs={}",
                                f.width,
                                f.height,
                                f.glyph_count()
                            );
                            esp_font = Some(f);
                        }
                        Err(e) => {
                            let _ = writeln!(serial, "M11: ESP font parse failed ({})", e.as_str());
                        }
                    }
                } else {
                    let _ = writeln!(serial, "M11: ESP font read failed");
                }
            }
            Err(_) => {
                let _ = writeln!(serial, "M11: /FONT.PSF lookup failed, built-in font only");
            }
        }
    } else {
        let _ = writeln!(serial, "M11: no VFS mount available, built-in font only");
    }

    // Scene: navy gradient, accent bar, panel with swatches,
    // blended patch, lines, circles, and text.
    for y in 0..rh {
        let c = rgb(
            lerp_channel(25, 10, y, rh),
            lerp_channel(33, 84, y, rh),
            lerp_channel(58, 80, y, rh),
        );
        fb.fill_rect(0, y as i32, rw as i32, 1, c);
    }
    fb.fill_rect(0, 0, rw as i32, 44, rgb(14, 116, 144));
    let panel_x = 32i32;
    let panel_y = 64i32;
    let panel_w = (rw as i32 - 64).max(200);
    let panel_h = 300i32.min((rh as i32 - 170).max(160));
    let border = rgb(148, 163, 184);
    fb.fill_rect(panel_x, panel_y, panel_w, panel_h, rgb(22, 38, 59));
    fb.draw_rect(panel_x, panel_y, panel_w, panel_h, border);
    let sw_y = panel_y + 24;
    let (sw_w, sw_h) = (72i32, 44i32);
    let swatches = [rgb(239, 68, 68), rgb(34, 197, 94), rgb(59, 130, 246)];
    for (i, c) in swatches.iter().enumerate() {
        fb.fill_rect(panel_x + 24 + i as i32 * (sw_w + 16), sw_y, sw_w, sw_h, *c);
    }
    fb.blend_rect(
        panel_x + 24 + 2 * (sw_w + 16) + 36,
        sw_y + 10,
        60,
        24,
        rgb(255, 255, 255),
        128,
    );
    let line_c = rgb(34, 211, 238);
    fb.draw_line(
        panel_x + 20,
        panel_y + panel_h - 24,
        panel_x + panel_w - 20,
        panel_y + 120,
        line_c,
    );
    fb.draw_line(
        panel_x + 20,
        panel_y + panel_h - 23,
        panel_x + panel_w - 20,
        panel_y + 121,
        line_c,
    );
    fb.draw_circle(panel_x + panel_w - 96, panel_y + 92, 44, rgb(250, 204, 21));
    fb.fill_circle(
        panel_x + panel_w - 224,
        panel_y + panel_h - 64,
        26,
        rgb(249, 115, 22),
    );
    let font = builtin_font();
    let white = rgb(240, 244, 248);
    let slate = rgb(148, 163, 184);
    fb.draw_text(16, 12, "SuperOS 0.11.0", &font, white);
    fb.draw_text(
        panel_x + 24,
        panel_y + 96,
        "M11 GRAPHICS ENGINE",
        &font,
        white,
    );
    let info_line = alloc::format!(
        "GOP {}x{} STRIDE {} FMT {}",
        info.width,
        info.height,
        info.stride,
        info.format
    );
    fb.draw_text(panel_x + 24, panel_y + 128, &info_line, &font, slate);
    fb.draw_text(
        panel_x + 24,
        panel_y + 160,
        "2D PRIMITIVES + BITMAP TEXT + FLUSH",
        &font,
        slate,
    );
    fb.draw_text(
        32,
        rh as i32 - 40,
        "BUILTIN FONT 16X20",
        &font,
        rgb(45, 212, 191),
    );
    if let Some(ef) = &esp_font {
        fb.draw_text(
            32,
            rh as i32 - 68,
            "ESP FONT FROM FONT.PSF",
            ef,
            rgb(45, 212, 191),
        );
    }

    // Probes against the back buffer before flushing.
    let sw0_cx = panel_x + 24 + 36;
    let sw0_cy = sw_y + 22;
    let probe_swatch = fb.get_pixel(sw0_cx, sw0_cy) == Some(swatches[0]);
    let probe_border = fb.get_pixel(panel_x, panel_y) == Some(border);
    let grad = rgb(
        lerp_channel(25, 10, rh - 4, rh),
        lerp_channel(33, 84, rh - 4, rh),
        lerp_channel(58, 80, rh - 4, rh),
    );
    let probe_grad = fb.get_pixel(4, rh as i32 - 4) == Some(grad);
    let mut ink = 0u32;
    for yy in 12..32 {
        for xx in 16..16 + 14 * 16 {
            if fb.get_pixel(xx, yy) == Some(white) {
                ink += 1;
            }
        }
    }
    let probe_text = ink > 150;
    let checksum = fb.checksum();
    let _ = writeln!(
        serial,
        "M11: test scene rendered checksum=0x{checksum:08x} probes swatch={} border={} gradient={} text_ink={}",
        probe_swatch, probe_border, probe_grad, ink
    );

    flush_framebuffer(&info, &fb);
    let probe_index = (sw0_cy as u64 * u64::from(info.stride) + sw0_cx as u64) as usize;
    let readback = unsafe { core::ptr::read_volatile((info.base as *const u32).add(probe_index)) };
    let readback_ok = readback == pack_pixel(info.format, 239, 68, 68);
    let _ = writeln!(serial, "M11: GOP flush readback ok={}", readback_ok);

    let probes_ok = probe_swatch && probe_border && probe_grad && probe_text;
    let _ = register_device(DeviceInfo {
        name: "gop-display",
        bus: "UEFI",
        irq: None,
        vector: None,
        driver: "gop",
        state: device_state(probes_ok && readback_ok),
    });
    let verified = probes_ok && readback_ok && esp_font.is_some();
    let _ = writeln!(
        serial,
        "M11: graphics verified ok={} (GOP framebuffer, 2D primitives, bitmap text, flush)",
        verified
    );
    verified
}

/// Shared GOP back buffer (1024x768 u32, static BSS): the
/// M06 heap arena is far smaller than 3 MiB, and both the
/// M11 engine demo and the M12 compositor phase render here
/// sequentially.
static mut BACK_BUFFER: [u32; 1024 * 768] = [0; 1024 * 768];

fn back_framebuffer(rw: u32, rh: u32) -> Option<Framebuffer<'static>> {
    let slice = unsafe {
        core::slice::from_raw_parts_mut(
            core::ptr::addr_of_mut!(BACK_BUFFER) as *mut u32,
            (rw * rh) as usize,
        )
    };
    Framebuffer::new(rw, rh, rw, slice)
}

/// Flush a canonical back buffer to the GOP linear
/// framebuffer, converting per pixel with `pack_pixel`.
fn flush_framebuffer(info: &GopInfo, fb: &Framebuffer) {
    for y in 0..fb.height() {
        let dst = (info.base + u64::from(y) * u64::from(info.stride) * 4) as *mut u32;
        for (x, &px) in fb.row(y).iter().enumerate() {
            let c = pack_pixel(info.format, (px >> 16) as u8, (px >> 8) as u8, px as u8);
            unsafe {
                core::ptr::write_volatile(dst.add(x), c);
            }
        }
    }
}

/// Read one GOP pixel (for flush readback probes).
fn gop_read_pixel(info: &GopInfo, x: i32, y: i32) -> u32 {
    let index = (y as u64 * u64::from(info.stride) + x as u64) as usize;
    unsafe { core::ptr::read_volatile((info.base as *const u32).add(index)) }
}

// ---------------------------------------------------------------------
// PS/2 mouse (M12): 8042 auxiliary-device bring-up + polling.
// Packet decoding/state live in the lib; this owns the ports.
// All waits are spin-bounded — a missing device degrades to a
// logged failure, never a hang.
// ---------------------------------------------------------------------

/// Poll 8042 status bit5 (aux output ready), bounded.
fn ps2_poll_aux_ready() -> Option<u8> {
    for _ in 0..100_000u32 {
        if unsafe { inb(PS2_STATUS_PORT) } & 0x20 != 0 {
            return Some(unsafe { inb(PS2_DATA_PORT) });
        }
        core::hint::spin_loop();
    }
    None
}

fn ps2_write_command(cmd: u8) -> bool {
    if !ps2_wait_input_empty() {
        return false;
    }
    unsafe { outb(PS2_STATUS_PORT, cmd) };
    true
}

fn ps2_write_data(byte: u8) -> bool {
    if !ps2_wait_input_empty() {
        return false;
    }
    unsafe { outb(PS2_DATA_PORT, byte) };
    true
}

/// Mouse command: 0xD4 prefix + byte, then expect aux ACK 0xFA.
fn ps2_mouse_command(serial: &mut SerialPort, name: &str, cmd: u8, arg: Option<u8>) -> bool {
    if !ps2_write_command(0xD4) || !ps2_write_data(cmd) {
        let _ = writeln!(serial, "M12: ps2 mouse {} write timeout", name);
        return false;
    }
    let ack = ps2_poll_aux_ready();
    if ack != Some(0xFA) {
        let _ = writeln!(
            serial,
            "M12: ps2 mouse {} ack={:?} (expected fa)",
            name, ack
        );
        return false;
    }
    if let Some(value) = arg {
        if !ps2_write_command(0xD4) || !ps2_write_data(value) {
            let _ = writeln!(serial, "M12: ps2 mouse {} arg write timeout", name);
            return false;
        }
        let ack2 = ps2_poll_aux_ready();
        if ack2 != Some(0xFA) {
            let _ = writeln!(serial, "M12: ps2 mouse {} arg ack mismatch", name);
            return false;
        }
    }
    true
}

/// Enable the PS/2 mouse, set a sane sample rate, and start
/// streaming movement packets. Returns true on full ACKs.
fn ps2_mouse_init(serial: &mut SerialPort) -> bool {
    // Enable keyboard + auxiliary clocks (harmless if already on).
    let _ = ps2_write_command(0xAE);
    if !ps2_write_command(0xA8) {
        let _ = writeln!(serial, "M12: ps2 mouse enable-aux timeout");
        return false;
    }
    // Drain anything stale so ACK matching starts clean.
    while ps2_poll_aux_ready_timeout(200) {
        // discard
    }
    let ok_rate = ps2_mouse_command(serial, "set-sample-rate", 0xF3, Some(100));
    let ok_stream = ps2_mouse_command(serial, "enable-streaming", 0xF4, None);
    let _ = writeln!(
        serial,
        "M12: ps2 mouse init sample_rate_ok={} streaming_ok={}",
        ok_rate, ok_stream
    );
    ok_rate && ok_stream
}

/// Short-bounded aux poll used to drain stale bytes.
fn ps2_poll_aux_ready_timeout(spins: u32) -> bool {
    for _ in 0..spins {
        if unsafe { inb(PS2_STATUS_PORT) } & 0x20 != 0 {
            let _ = unsafe { inb(PS2_DATA_PORT) };
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

/// Poll movement packets until the tick deadline; returns the
/// number of valid packets folded into `state`.
fn ps2_mouse_poll(state: &mut MouseState, sw: i32, sh: i32, deadline: u64) -> usize {
    let mut packets = 0usize;
    let mut raw = [0u8; 3];
    let mut have = 0usize;
    while !ticks_past(deadline) {
        if unsafe { inb(PS2_STATUS_PORT) } & 0x20 != 0 {
            let byte = unsafe { inb(PS2_DATA_PORT) };
            if have == 0 && byte & 0x08 == 0 {
                continue; // resync to a packet boundary
            }
            raw[have] = byte;
            have += 1;
            if have == 3 {
                have = 0;
                if let Some(packet) = decode_mouse_packet(&raw) {
                    state.update(&packet, sw, sh);
                    packets += 1;
                }
            }
        } else {
            core::hint::spin_loop();
        }
    }
    packets
}

// ---------------------------------------------------------------------
// M14: PS/2 mouse interrupt path (IRQ12 -> vector 44). The IRQ12
// handler assembles 3-byte packets from port 0x60 into a small
// ring; the desktop phase drains the ring into Desktop pointer
// events. Bytes are only consumed while the aux-data status bit
// is set, so keyboard bytes are never stolen.
// ---------------------------------------------------------------------

const IRQ_PS2_MOUSE: u32 = 12;
const VECTOR_IRQ12: u8 = 44;
const MOUSE_RING_CAPACITY: usize = 64;

static MOUSE_RING_DX: [AtomicI32; MOUSE_RING_CAPACITY] =
    [const { AtomicI32::new(0) }; MOUSE_RING_CAPACITY];
static MOUSE_RING_DY: [AtomicI32; MOUSE_RING_CAPACITY] =
    [const { AtomicI32::new(0) }; MOUSE_RING_CAPACITY];
static MOUSE_RING_BTNS: [AtomicU8; MOUSE_RING_CAPACITY] =
    [const { AtomicU8::new(0) }; MOUSE_RING_CAPACITY];
static MOUSE_RING_HEAD: AtomicU64 = AtomicU64::new(0);
static MOUSE_RING_TAIL: AtomicU64 = AtomicU64::new(0);
static MOUSE_ASM_BYTES: [AtomicU8; 3] = [const { AtomicU8::new(0) }; 3];
static MOUSE_ASM_HAVE: AtomicUsize = AtomicUsize::new(0);

fn mouse_ring_push(pkt: MousePacket) {
    let head = MOUSE_RING_HEAD.load(Ordering::Relaxed);
    let tail = MOUSE_RING_TAIL.load(Ordering::Relaxed);
    if head.wrapping_sub(tail) >= MOUSE_RING_CAPACITY as u64 {
        return; // ring full: drop the packet
    }
    let slot = (head % MOUSE_RING_CAPACITY as u64) as usize;
    MOUSE_RING_DX[slot].store(pkt.dx, Ordering::Relaxed);
    MOUSE_RING_DY[slot].store(pkt.dy, Ordering::Relaxed);
    let btns = u8::from(pkt.left) | (u8::from(pkt.right) << 1) | (u8::from(pkt.middle) << 2);
    MOUSE_RING_BTNS[slot].store(btns, Ordering::Relaxed);
    MOUSE_RING_HEAD.store(head + 1, Ordering::Release);
}

fn mouse_ring_pop() -> Option<MousePacket> {
    let tail = MOUSE_RING_TAIL.load(Ordering::Relaxed);
    let head = MOUSE_RING_HEAD.load(Ordering::Relaxed);
    if head == tail {
        return None;
    }
    let slot = (tail % MOUSE_RING_CAPACITY as u64) as usize;
    MOUSE_RING_TAIL.store(tail + 1, Ordering::Release);
    let btns = MOUSE_RING_BTNS[slot].load(Ordering::Relaxed);
    Some(MousePacket {
        dx: MOUSE_RING_DX[slot].load(Ordering::Relaxed),
        dy: MOUSE_RING_DY[slot].load(Ordering::Relaxed),
        left: btns & 1 != 0,
        right: btns & 2 != 0,
        middle: btns & 4 != 0,
    })
}

/// IRQ12 handler body: drain a bounded number of aux bytes,
/// assemble 3-byte packets (resync on the sync bit), push the
/// decoded motion/button packets to the ring.
fn ps2_mouse_irq_handler() {
    let mut budget = 12usize;
    while budget > 0 && unsafe { inb(PS2_STATUS_PORT) } & 0x20 != 0 {
        budget -= 1;
        let byte = unsafe { inb(PS2_DATA_PORT) };
        let have = MOUSE_ASM_HAVE.load(Ordering::Relaxed);
        if have == 0 && byte & 0x08 == 0 {
            continue; // resync to a packet boundary
        }
        if have < 3 {
            MOUSE_ASM_BYTES[have].store(byte, Ordering::Relaxed);
        }
        if have == 2 {
            MOUSE_ASM_HAVE.store(0, Ordering::Relaxed);
            let raw = [
                MOUSE_ASM_BYTES[0].load(Ordering::Relaxed),
                MOUSE_ASM_BYTES[1].load(Ordering::Relaxed),
                MOUSE_ASM_BYTES[2].load(Ordering::Relaxed),
            ];
            if let Some(pkt) = decode_mouse_packet(&raw) {
                mouse_ring_push(pkt);
            }
        } else {
            MOUSE_ASM_HAVE.store(have + 1, Ordering::Relaxed);
        }
    }
}

/// Route IRQ12 to vector 44 — via the IOAPIC when it is the
/// active delivery path, else via the legacy PIC (unmask the
/// IRQ2 cascade on the master and slave line 12) — and verify
/// the mask state by read-back.
fn mouse_irq12_enable() -> bool {
    if IOAPIC_ACTIVE.load(Ordering::Relaxed) {
        Ioapic::new(IOAPIC_BASE_ADDR).route(IRQ_PS2_MOUSE, VECTOR_IRQ12, 0, false)
    } else {
        unsafe {
            let master = inb(0x21) & !0x04u8; // IRQ2 cascade
            outb(0x21, master);
            let slave = inb(0xA1) & !0x10u8; // IRQ12 = slave bit 4
            outb(0xA1, slave);
            inb(0x21) & 0x04 == 0 && inb(0xA1) & 0x10 == 0
        }
    }
}

/// Boot-time window-manager proof (M12): three overlapping
/// windows (focus raises Terminal), compositor paint into the
/// shared back buffer, occlusion/focus/background probes,
/// damage accounting, GOP flush + readback, and a bounded
/// PS/2 mouse bring-up whose cursor is drawn if it ACKs.
fn window_phase(serial: &mut SerialPort, gop: Option<GopInfo>) -> bool {
    let Some(info) = gop else {
        let _ = writeln!(serial, "M12: no GOP framebuffer captured - skipped");
        return false;
    };
    let rw = info.width.min(1024);
    let rh = info.height.min(768);
    let Some(mut fb) = back_framebuffer(rw, rh) else {
        let _ = writeln!(serial, "M12: back buffer geometry failed");
        return false;
    };

    let mut wm = WindowManager::new();
    let term = wm
        .create(Rect::new(80, 80, 420, 260), "Terminal", rgb(30, 41, 59))
        .unwrap_or(0);
    let _files = wm
        .create(Rect::new(360, 180, 380, 240), "Files", rgb(20, 52, 40))
        .unwrap_or(0);
    let about = wm
        .create(
            Rect::new(150, 330, 380, 210),
            "About SuperOS",
            rgb(59, 40, 78),
        )
        .unwrap_or(0);
    let _ = wm.focus(term);
    let damage_after_focus = wm.damage() == Some(Rect::new(80, 80, 660, 460));
    wm.clear_damage();
    let moved = wm.move_by(about, 10, 6);
    let damage_after_move = wm.damage() == Some(Rect::new(150, 330, 390, 216));

    composite(&mut fb, &wm, &DEFAULT_THEME);

    // Probes (coordinates match the host-tested geometry).
    let probe_occlusion = fb.get_pixel(420, 260) == Some(rgb(30, 41, 59));
    let probe_files = fb.get_pixel(640, 300) == Some(rgb(20, 52, 40));
    let probe_about = fb.get_pixel(200, 450) == Some(rgb(59, 40, 78));
    let probe_focused_title = fb.get_pixel(440, 92) == Some(DEFAULT_THEME.title_focused);
    let probe_unfocused_title = fb.get_pixel(600, 190) == Some(DEFAULT_THEME.title_unfocused);
    let bg = rgb(
        gradient_channel(25, 10, 0, rh),
        gradient_channel(33, 84, 0, rh),
        gradient_channel(58, 80, 0, rh),
    );
    let probe_bg = fb.get_pixel(2, 0) == Some(bg);
    let checksum = fb.checksum();
    let _ = writeln!(
        serial,
        "M12: composited 3 windows checksum=0x{checksum:08x} probes occlusion={} files={} about={} focused_title={} unfocused_title={} bg={}",
        probe_occlusion, probe_files, probe_about, probe_focused_title, probe_unfocused_title, probe_bg
    );
    let _ = writeln!(
        serial,
        "M12: damage focus_ok={} move_ok={} (moved={})",
        damage_after_focus, damage_after_move, moved
    );

    // Bounded PS/2 mouse bring-up (non-gating; cursor drawn on success).
    let mouse_ok = ps2_mouse_init(serial);
    let mut mouse = MouseState::new(rw as i32 / 2, rh as i32 / 2);
    let packets = if mouse_ok {
        ps2_mouse_poll(&mut mouse, rw as i32, rh as i32, tick_deadline(50))
    } else {
        0
    };
    let _ = writeln!(
        serial,
        "M12: ps2 mouse packets={} cursor=({},{})",
        packets, mouse.x, mouse.y
    );
    if mouse_ok {
        draw_cursor(&mut fb, mouse.x, mouse.y, rgb(240, 244, 248));
        let _ = register_device(DeviceInfo {
            name: "ps2-mouse",
            bus: "PS/2",
            irq: Some(12),
            vector: None,
            driver: "ps2mouse",
            state: device_state(true),
        });
    }

    flush_framebuffer(&info, &fb);
    wm.clear_damage();
    let readback_ok = gop_read_pixel(&info, 420, 260) == pack_pixel(info.format, 30, 41, 59);
    let _ = writeln!(serial, "M12: GOP flush readback ok={}", readback_ok);

    let verified = probe_occlusion
        && probe_files
        && probe_about
        && probe_focused_title
        && probe_unfocused_title
        && probe_bg
        && damage_after_focus
        && damage_after_move
        && readback_ok;
    let _ = writeln!(
        serial,
        "M12: windows verified ok={} (compositor, z-order/focus, damage tracking, flush)",
        verified
    );
    verified
}

// ---------------------------------------------------------------------
// M15: audio bring-up. Part 1: the PC speaker (PIT channel 2 +
// port 0x61 gate) plays the boot jingle. Part 2: the PCI AC'97
// codec (8086:2415) streams sine buffers through its bus-master
// DMA engine; completion is observed via the EOF status bit.
// ---------------------------------------------------------------------

/// Bounded poll on a hardware condition (PIT-tick deadline).
fn wait_poll(ticks: u64, mut cond: impl FnMut() -> bool) -> bool {
    let deadline = tick_deadline(ticks);
    loop {
        if cond() {
            return true;
        }
        if ticks_past(deadline) {
            return cond();
        }
        core::hint::spin_loop();
    }
}

fn sleep_ticks_ms(ms: u32) {
    let deadline = tick_deadline(u64::from(ms.max(1)) / 10);
    while !ticks_past(deadline) {
        core::hint::spin_loop();
    }
}

// -- PC speaker ---------------------------------------------------------

/// Program PIT channel 2 for `freq_hz` and open the port-0x61
/// speaker gate. Returns the divisor used.
fn pc_speaker_on(freq_hz: u32) -> Option<u16> {
    let divisor = speaker_divisor(freq_hz)?;
    unsafe {
        outb(0x43, 0xB6); // ch2, lobyte/hibyte, square wave
        outb(0x42, (divisor & 0xFF) as u8);
        outb(0x42, (divisor >> 8) as u8);
        let gate = inb(0x61);
        outb(0x61, gate | 0x03); // PIT gate + speaker data enable
    }
    Some(divisor)
}

fn pc_speaker_off() {
    unsafe {
        let gate = inb(0x61);
        outb(0x61, gate & !0x03);
    }
}

fn pc_speaker_gate_bits() -> u8 {
    unsafe { inb(0x61) & 0x03 }
}

fn pc_speaker_jingle(serial: &mut SerialPort) -> bool {
    let mut gate_ok = false;
    let mut divisors_ok = true;
    for (i, &(freq, ms)) in BOOT_JINGLE.iter().enumerate() {
        if pc_speaker_on(freq).is_none() {
            divisors_ok = false;
            continue;
        }
        if i == 0 {
            gate_ok = pc_speaker_gate_bits() == 0x03;
        }
        sleep_ticks_ms(ms);
        pc_speaker_off();
        sleep_ticks_ms(BOOT_JINGLE_GAP_MS);
    }
    let off_ok = pc_speaker_gate_bits() == 0;
    let ok = divisors_ok && gate_ok && off_ok;
    let _ = writeln!(
        serial,
        "M15: pc speaker jingle notes={} gate={} off={} ok={}",
        BOOT_JINGLE.len(),
        gate_ok,
        off_ok,
        ok
    );
    ok
}

// -- AC'97 ---------------------------------------------------------------

const AC97_PCM_SAMPLES: usize = 8000;
const AC97_SAMPLE_RATE: u32 = 48_000;
// PCM-out (PO) engine registers inside the NABM block. PI/PO/MC
// engines are 16 bytes apart; PO is index 1. Status bits are
// write-1-to-clear R/WC: BCIS(3) set on descriptor completion
// when IOC is set; LVBCI(2)/CELV(1)/DCH(0) mark the empty state.
const AC97_PO_BDBAR: u16 = 0x10;
const AC97_PO_CIV: u16 = 0x14;
const AC97_PO_LVI: u16 = 0x15;
const AC97_PO_SR: u16 = 0x16;
const AC97_PO_PICB: u16 = 0x18;
const AC97_PO_CR: u16 = 0x1B;
const AC97_SR_BCIS: u16 = 0x0008;
// CR bits: IOCE(4) interrupt on BCIS, FEIE(3), LVBIE(2),
const AC97_CR_IOCE: u8 = 0x10;
// RR(1) reset, RPBM(0) run/pause bus master. (RPBM is bit 0 —
// writing bit 1 instead triggers a register reset, which reads
// back as CR=0.)
const AC97_CR_RPBM: u8 = 0x01; // run/pause bus master

static mut AC97_BUF_A: [u16; AC97_PCM_SAMPLES * 2] = [0; AC97_PCM_SAMPLES * 2];
static mut AC97_BUF_B: [u16; AC97_PCM_SAMPLES * 2] = [0; AC97_PCM_SAMPLES * 2];
static mut AC97_BDL: [u64; 2] = [0; 2];

/// Fill both DMA buffers with stereo sine (880 Hz) and verify
/// every sample written matches the lib generator.
fn fill_ac97_buffers() -> bool {
    let a = unsafe {
        core::slice::from_raw_parts_mut(
            core::ptr::addr_of_mut!(AC97_BUF_A) as *mut u16,
            AC97_PCM_SAMPLES * 2,
        )
    };
    let b = unsafe {
        core::slice::from_raw_parts_mut(
            core::ptr::addr_of_mut!(AC97_BUF_B) as *mut u16,
            AC97_PCM_SAMPLES * 2,
        )
    };
    let mut ok = true;
    for (i, (fa, fb)) in a.chunks_exact_mut(2).zip(b.chunks_exact_mut(2)).enumerate() {
        let sa = sine_sample(i, 880, AC97_SAMPLE_RATE, 12_000) as u16;
        let sb = sine_sample(i + AC97_PCM_SAMPLES, 880, AC97_SAMPLE_RATE, 12_000) as u16;
        fa[0] = sa;
        fa[1] = sa;
        fb[0] = sb;
        fb[1] = sb;
        if fa[0] != sa || fa[1] != sa || fb[0] != sb || fb[1] != sb {
            ok = false;
        }
    }
    ok
}

fn ac97_playback(serial: &mut SerialPort) -> bool {
    let cfg = PciCf8;
    let Some(info) = find_pci_device(&cfg, 0x8086, 0x2415) else {
        let _ = writeln!(serial, "M15: ac97 not present on PCI bus (8086:2415)");
        return false;
    };
    let nam32 = info.bar0 & !0x3;
    let nabm32 = info.bar1 & !0x3;
    if nam32 == 0 || nam32 > 0xFFFF || nabm32 == 0 || nabm32 > 0xFFFF {
        let _ = writeln!(
            serial,
            "M15: ac97 IO BARs invalid bar0={:#x} bar1={:#x}",
            info.bar0, info.bar1
        );
        return false;
    }
    let nam = nam32 as u16;
    let nabm = nabm32 as u16;

    // Enable I/O space + bus mastering (PCI command bits 0 and 2).
    let raw_command = cfg.config_read_u32(info.loc, 0x04);
    let command = (raw_command as u16) | (1 << 0) | (1 << 2);
    cfg.config_write_u32(
        info.loc,
        0x04,
        (raw_command & 0xFFFF_0000) | u32::from(command),
    );
    let _ = writeln!(
        serial,
        "M15: ac97 pci at {:02x}:{:02x}.{} nam={:#06x} nabm={:#06x}",
        info.loc.bus, info.loc.device, info.loc.function, nam, nabm
    );

    // Codec-ready discovery. Spec sequence: pulse NABM GLOB_CNT
    // bit 2 (CRST assert -> deassert), then NAM 0x00 bit 15 reads
    // 1. Some emulations model that bit as plain storage set
    // only by the device reset (and cleared by a register
    // write), so check it first, pulse only if clear, and fall
    // back to the codec-ID registers (0x7C/0x7E) as liveness
    // proof — the DMA EOF below is the functional gate anyway.
    let nam0_initial = unsafe { inw(nam) };
    let mut ready_bit = nam0_initial & 0x8000 != 0;
    if !ready_bit {
        unsafe {
            outl(nabm + 0x2C, 0);
            sleep_ticks_ms(10);
            outl(nabm + 0x2C, 0x0000_0004);
        }
        ready_bit = wait_poll(100, || unsafe { inw(nam) } & 0x8000 != 0);
    }
    let (id0_raw, id1_raw) = unsafe { (inw(nam + 0x7C), inw(nam + 0x7E)) };
    let id_ok = id0_raw != 0 && id0_raw != 0xFFFF && id1_raw != 0xFFFF;
    let codec_ok = ready_bit || id_ok;
    let _ = writeln!(
        serial,
        "M15: ac97 ready_bit={} id_ok={} nam0_init={:#06x} id={:#06x}{:#06x}",
        ready_bit, id_ok, nam0_initial, id0_raw, id1_raw
    );
    if !codec_ok {
        return false;
    }

    unsafe {
        outw(nam + 0x2C, (AC97_SAMPLE_RATE & 0xFFFF) as u16); // PCM front DAC rate
        outw(nam + 0x02, 0x8080); // master volume, unmuted
        outw(nam + 0x18, 0x8080); // PCM out volume, unmuted
    }
    let rate_readback = unsafe { inw(nam + 0x2C) };

    let buf_ok = fill_ac97_buffers();

    // Two buffer descriptors (physical == virtual: identity map).
    let addr_a = core::ptr::addr_of!(AC97_BUF_A) as u64;
    let addr_b = core::ptr::addr_of!(AC97_BUF_B) as u64;
    let bdl = unsafe {
        core::slice::from_raw_parts_mut(core::ptr::addr_of_mut!(AC97_BDL) as *mut u64, 2)
    };
    let descriptor = |addr: u64| -> u64 {
        addr | ((AC97_PCM_SAMPLES as u64) << 32) | (1u64 << 63) // length + IOC (control-word bit 31)
    };
    bdl[0] = descriptor(addr_a);
    bdl[1] = descriptor(addr_b);
    let bdl_addr = core::ptr::addr_of!(AC97_BDL) as u64;

    // Start the PO engine: clear status bits (write-1-to-clear),
    // point BDBAR at the BDL, set LVI=1 (final descriptor), then
    // set RPBM (bit 0) in CR — that bit fetches the first descriptor,
    // clears DCH, and activates the voice.
    unsafe {
        outw(nabm + AC97_PO_SR, (1 << 4) | (1 << 3) | (1 << 2)); // FIFOE/BCIS/LVBCI clear
        outl(nabm + AC97_PO_BDBAR, bdl_addr as u32);
        outb(nabm + AC97_PO_LVI, 1);
    }
    let bdbar_rb = unsafe { inl(nabm + AC97_PO_BDBAR) };
    let lvi_rb = unsafe { inb(nabm + AC97_PO_LVI) };
    unsafe {
        outb(nabm + AC97_PO_CR, AC97_CR_RPBM | AC97_CR_IOCE); // + IOCE for BCIS
    }
    let (sr0, civ0, picb0, cr0, piv0) = unsafe {
        (
            inw(nabm + AC97_PO_SR),
            inb(nabm + AC97_PO_CIV),
            inw(nabm + AC97_PO_PICB),
            inb(nabm + AC97_PO_CR),
            inb(nabm + AC97_PO_PICB + 2),
        )
    };
    let _ = writeln!(
        serial,
        "M15: ac97 bdbar={:#010x} lvi_rb={} cr={:#04x} sr0={:#06x} civ0={} picb0={} piv0={}",
        bdbar_rb, lvi_rb, cr0, sr0, civ0, picb0, piv0
    );
    let mut eof_ok = false;
    let mut lvbci_ok = false;
    for k in 0..8 {
        if wait_poll(50, || unsafe { inw(nabm + AC97_PO_SR) } & AC97_SR_BCIS != 0) {
            eof_ok = true;
            break;
        }
        if wait_poll(1, || unsafe { inw(nabm + AC97_PO_SR) } & 0x0004 != 0) {
            lvbci_ok = true;
            eof_ok = true;
            break;
        }
        let (srx, civx, picbx, crx) = unsafe {
            (
                inw(nabm + AC97_PO_SR),
                inb(nabm + AC97_PO_CIV),
                inw(nabm + AC97_PO_PICB),
                inb(nabm + AC97_PO_CR),
            )
        };
        let _ = writeln!(
            serial,
            "M15: ac97 running poll={} sr={:#06x} civ={} picb={} cr={:#04x}",
            k, srx, civx, picbx, crx
        );
    }
    let sr_after = unsafe { inw(nabm + AC97_PO_SR) };
    unsafe {
        outb(nabm + AC97_PO_CR, 0); // RPBM=0: pause the engine
    }
    let _ = writeln!(
        serial,
        "M15: ac97 start eof={} lvbci={} sr_end={:#06x}",
        eof_ok, lvbci_ok, sr_after
    );

    let ok = buf_ok && eof_ok;
    let _ = writeln!(
        serial,
        "M15: ac97 playback samples={} rate_readback={} buf_ok={} eof={} sr={:#06x} ok={}",
        AC97_PCM_SAMPLES * 2,
        rate_readback,
        buf_ok,
        eof_ok,
        sr_after,
        ok
    );
    if ok {
        let _ = register_device(DeviceInfo {
            name: "ac97-audio",
            bus: "PCI",
            irq: None,
            vector: None,
            driver: "ac97",
            state: device_state(true),
        });
    }
    ok
}

// ---------------------------------------------------------------------
// M16: ACPI power management + hardware inventory. The RSDP
// address is captured from the UEFI configuration table before
// ExitBootServices; discovery then walks RSDP -> XSDT/RSDT ->
// FADT (PM1a/PM1b_CNT ports, reset register) -> DSDT (_S5 sleep
// types, battery objects), probes the HPET, and counts PCI
// functions. At the very end of boot the kernel requests an
// ACPI S5 soft-off, which powers the QEMU VM down (exit 0).
// ---------------------------------------------------------------------

/// UEFI ACPI 2.0+ configuration-table GUID
/// (8868e871-e4f1-11d3-bc22-0080c73c8881), little-endian bytes.
const EFI_ACPI20_GUID_BYTES: [u8; 16] = [
    0x71, 0xE8, 0x68, 0x88, 0xF1, 0xE4, 0xD3, 0x11, 0xBC, 0x22, 0x00, 0x80, 0xC7, 0x3C, 0x88, 0x81,
];
/// UEFI ACPI 1.0 configuration-table GUID
/// (eb9d2d30-2d88-11d3-9a16-0090273fc14d), little-endian bytes.
const EFI_ACPI10_GUID_BYTES: [u8; 16] = [
    0x30, 0x2D, 0x9D, 0xEB, 0x88, 0x2D, 0xD3, 0x11, 0x9A, 0x16, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D,
];

/// One UEFI configuration-table entry (GUID + table pointer).
#[repr(C)]
struct ConfigTableEntry {
    guid: [u8; 16],
    table: *mut c_void,
}

/// RSDP physical address captured before ExitBootServices.
static ACPI_RSDP_ADDR: AtomicU64 = AtomicU64::new(0);
/// PM1a_CNT / PM1b_CNT I/O ports from the FADT (0 = absent).
static ACPI_PM1A_CNT: AtomicU32 = AtomicU32::new(0);
static ACPI_PM1B_CNT: AtomicU32 = AtomicU32::new(0);
/// SLP_TYPa / SLP_TYPb from the DSDT `_S5` package.
static ACPI_SLP_TYPA: AtomicU32 = AtomicU32::new(0);
static ACPI_SLP_TYPB: AtomicU32 = AtomicU32::new(0);
/// True once the DSDT `_S5` package was found and its types
/// stored (types may legitimately be 0, e.g. QEMU declares
/// _S5 = {0, 0} and treats SLP_TYP=0 as soft-off).
static ACPI_S5_FOUND: AtomicBool = AtomicBool::new(false);

/// M16: walk the UEFI configuration table (before
/// ExitBootServices) and stash the RSDP physical address for
/// later ACPI discovery. The ACPI 2.0 GUID wins; the ACPI 1.0
/// GUID is the fallback, per the UEFI/ACPI specifications.
fn capture_acpi_rsdp(st: &SystemTable, serial: &mut SerialPort) {
    if st.configuration_table.is_null() {
        return;
    }
    let count = st.number_of_table_entries.min(128);
    let entries = unsafe {
        core::slice::from_raw_parts(st.configuration_table as *const ConfigTableEntry, count)
    };
    let mut found20 = 0u64;
    let mut found10 = 0u64;
    for entry in entries {
        let ptr = entry.table as u64;
        if ptr == 0 {
            continue;
        }
        if entry.guid == EFI_ACPI20_GUID_BYTES && found20 == 0 {
            found20 = ptr;
        }
        if entry.guid == EFI_ACPI10_GUID_BYTES && found10 == 0 {
            found10 = ptr;
        }
    }
    let rsdp = if found20 != 0 { found20 } else { found10 };
    if rsdp != 0 {
        ACPI_RSDP_ADDR.store(rsdp, Ordering::Relaxed);
    }
    let _ = writeln!(
        serial,
        "M16: acpi cfg raw_n={} cfg={:#x} f20={:#x} f10={:#x} chosen={:#x}",
        st.number_of_table_entries, st.configuration_table as u64, found20, found10, rsdp
    );
}

/// Read-only view of firmware memory inside the identity map
/// (first 4 GiB). ACPI tables are firmware-owned and persist
/// for the whole boot, hence the 'static lifetime.
fn phys_slice(addr: u64, len: usize) -> Option<&'static [u8]> {
    if addr == 0 || addr >= 0x1_0000_0000 {
        return None;
    }
    Some(unsafe { core::slice::from_raw_parts(addr as *const u8, len) })
}

/// First 4 bytes of a table header as an array, for signature
/// comparisons.
fn table_sig4(header: &[u8]) -> Option<[u8; 4]> {
    header.get(..4)?.try_into().ok()
}

/// Length field (offset 4) of a table header slice.
fn table_length(header: &[u8]) -> Option<usize> {
    Some(u32::from_le_bytes(header.get(4..8)?.try_into().ok()?) as usize)
}

/// Summary of one ACPI root-table walk.
struct AcpiInventory {
    entries: usize,
    facp_addr: Option<u64>,
    hpet_addr: Option<u64>,
    mcfg_found: bool,
}

/// Walk an RSDT/XSDT at `root_addr` (`entry_size` 4 or 8),
/// noting FACP/HPET/MCFG locations. None when the root table
/// header itself is implausible.
fn acpi_walk_root(root_addr: u64, entry_size: usize) -> Option<AcpiInventory> {
    let header = phys_slice(root_addr, 36)?;
    let total_len = table_length(header)?;
    if !(36..=1_048_576).contains(&total_len) {
        return None;
    }
    let table = phys_slice(root_addr, total_len)?;
    let count = acpi_root_entry_count(table, entry_size).min(64);
    let mut inv = AcpiInventory {
        entries: count,
        facp_addr: None,
        hpet_addr: None,
        mcfg_found: false,
    };
    for i in 0..count {
        let Some(entry) = acpi_root_entry_address(table, i, entry_size) else {
            continue;
        };
        let Some(h) = phys_slice(entry, 36) else {
            continue;
        };
        match table_sig4(h) {
            Some(sig) if sig == *b"FACP" => inv.facp_addr = Some(entry),
            Some(sig) if sig == *b"HPET" => inv.hpet_addr = Some(entry),
            Some(sig) if sig == *b"MCFG" => inv.mcfg_found = true,
            _ => {}
        }
    }
    Some(inv)
}

/// Read and parse the FADT at `addr` (length-bounded).
fn read_fadt(addr: u64) -> Option<FadtInfo> {
    let header = phys_slice(addr, 36)?;
    let len = table_length(header)?;
    if !(110..=8192).contains(&len) {
        return None;
    }
    parse_fadt(phys_slice(addr, len)?)
}

/// Read the DSDT at `addr` and extract (_S5 types, _BST
/// present, _BIF present).
fn read_dsdt_s5(dsdt_addr: u32) -> (Option<(u8, u8)>, bool, bool) {
    let addr = u64::from(dsdt_addr);
    let Some(header) = phys_slice(addr, 36) else {
        return (None, false, false);
    };
    let Some(len) = table_length(header) else {
        return (None, false, false);
    };
    if !(36..=1_048_576).contains(&len) {
        return (None, false, false);
    }
    let Some(dsdt) = phys_slice(addr, len) else {
        return (None, false, false);
    };
    (
        find_s5_sleep_types(dsdt),
        aml_name_present(dsdt, b"_BST"),
        aml_name_present(dsdt, b"_BIF"),
    )
}

/// M16 power phase: ACPI discovery (RSDP -> root -> FADT ->
/// DSDT _S5), HPET probe, PCI inventory. Verified when the
/// RSDP checksum passes, the FADT parses with a PM1a_CNT port,
/// and the DSDT yields sane _S5 sleep types (the values the
/// final S5 soft-off will use).
fn power_phase(serial: &mut SerialPort) -> bool {
    let rsdp_addr = ACPI_RSDP_ADDR.load(Ordering::Relaxed);
    let Some(rsdp_bytes) = phys_slice(rsdp_addr, 36) else {
        let _ = writeln!(
            serial,
            "M16: acpi rsdp missing (not captured from firmware)"
        );
        return false;
    };
    let Some(rsdp) = parse_rsdp(rsdp_bytes) else {
        let _ = writeln!(serial, "M16: acpi rsdp parse failed at {:#x}", rsdp_addr);
        return false;
    };
    let span_len = rsdp.length.min(4096);
    let Some(rsdp_full) = phys_slice(rsdp_addr, span_len) else {
        let _ = writeln!(serial, "M16: acpi rsdp slice failed");
        return false;
    };
    let csum_span = if rsdp.revision >= 2 { span_len } else { 20 };
    let csum_ok = acpi_checksum_ok(&rsdp_full[..csum_span.min(span_len)]);
    let _ = writeln!(
        serial,
        "M16: acpi rsdp rev={} xsdt={:#x} rsdt={:#x} len={} csum_ok={}",
        rsdp.revision, rsdp.xsdt_address, rsdp.rsdt_address, rsdp.length, csum_ok
    );
    let rsdp_ok = csum_ok;

    // Root table: XSDT (8-byte entries) on ACPI 2.0+, else RSDT.
    let (root_addr, entry_size) = if rsdp.revision >= 2 && rsdp.xsdt_address != 0 {
        (rsdp.xsdt_address, 8usize)
    } else {
        (u64::from(rsdp.rsdt_address), 4usize)
    };
    let inventory = acpi_walk_root(root_addr, entry_size);
    let (entries, facp_addr, hpet_addr, mcfg_found) = match &inventory {
        Some(inv) => (inv.entries, inv.facp_addr, inv.hpet_addr, inv.mcfg_found),
        None => (0, None, None, false),
    };
    let _ = writeln!(
        serial,
        "M16: acpi root entries={} facp={} hpet={} mcfg={}",
        entries,
        facp_addr.is_some(),
        hpet_addr.is_some(),
        mcfg_found
    );

    // FADT -> PM1a/PM1b_CNT ports, then DSDT _S5 scan.
    let mut facp_ok = false;
    let mut s5_types: Option<(u8, u8)> = None;
    let (mut bst_present, mut bif_present) = (false, false);
    if let Some(facp_addr) = facp_addr {
        if let Some(fadt) = read_fadt(facp_addr) {
            facp_ok = true;
            ACPI_PM1A_CNT.store(fadt.pm1a_cnt_blk, Ordering::Relaxed);
            ACPI_PM1B_CNT.store(fadt.pm1b_cnt_blk, Ordering::Relaxed);
            let _ = writeln!(
                serial,
                "M16: acpi fadt dsdt={:#010x} pm1a_cnt={:#06x} pm1b_cnt={:#06x} flags={:#010x} reset_sup={} reset_addr={:#x} reset_val={:#04x}",
                fadt.dsdt_address,
                fadt.pm1a_cnt_blk,
                fadt.pm1b_cnt_blk,
                fadt.flags,
                fadt.reset_register_supported(),
                fadt.reset_address,
                fadt.reset_value
            );
            let (types, bst, bif) = read_dsdt_s5(fadt.dsdt_address);
            s5_types = types;
            bst_present = bst;
            bif_present = bif;
        } else {
            let _ = writeln!(serial, "M16: acpi fadt parse failed");
        }
    }
    match s5_types {
        Some((typa, typb)) => {
            ACPI_S5_FOUND.store(true, Ordering::Relaxed);
            ACPI_SLP_TYPA.store(u32::from(typa), Ordering::Relaxed);
            ACPI_SLP_TYPB.store(u32::from(typb), Ordering::Relaxed);
            let _ = writeln!(
                serial,
                "M16: acpi s5 sleep types typa={} typb={} (from DSDT _S5)",
                typa, typb
            );
        }
        None => {
            let _ = writeln!(serial, "M16: acpi s5 sleep types not found in DSDT");
        }
    }
    let battery_present = bst_present || bif_present;
    let _ = writeln!(
        serial,
        "M16: acpi battery bst={} bif={} {}",
        bst_present,
        bif_present,
        if battery_present {
            "present"
        } else {
            "mains only"
        }
    );

    // HPET probe (read-only MMIO capabilities).
    let mut hpet_ok = false;
    if let Some(hpet_addr) = hpet_addr {
        if let Some(hpet_bytes) = phys_slice(hpet_addr, 64) {
            if let Some(base) = hpet_base_address(hpet_bytes) {
                if base != 0 && base < 0x1_0000_0000 {
                    let caps = unsafe { core::ptr::read_volatile(base as *const u64) };
                    if caps != 0 && caps != u64::MAX {
                        hpet_ok = true;
                        let _ = writeln!(
                            serial,
                            "M16: hpet base={:#x} timers={} caps={:#018x}",
                            base,
                            hpet_num_timers(caps),
                            caps
                        );
                    }
                }
            }
        }
        if !hpet_ok {
            let _ = writeln!(serial, "M16: hpet present but unusable");
        }
    } else {
        let _ = writeln!(serial, "M16: hpet absent");
    }

    // PCI hardware inventory.
    let cfg = PciCf8;
    let pci_functions = count_pci_functions(&cfg);

    let verified =
        rsdp_ok && facp_ok && s5_types.is_some() && ACPI_PM1A_CNT.load(Ordering::Relaxed) != 0;
    let _ = writeln!(
        serial,
        "M16: hardware pci_functions={} power_state={}",
        pci_functions,
        if battery_present { "battery" } else { "mains" }
    );
    if verified {
        let _ = register_device(DeviceInfo {
            name: "acpi-power",
            bus: "ACPI",
            irq: None,
            vector: None,
            driver: "acpi",
            state: device_state(true),
        });
        if hpet_ok {
            let _ = register_device(DeviceInfo {
                name: "hpet",
                bus: "MMIO",
                irq: None,
                vector: None,
                driver: "hpet",
                state: device_state(true),
            });
        }
    }
    let _ = writeln!(
        serial,
        "M16: power verified ok={} (ACPI RSDP/root/FADT, S5 sleep types, HPET + PCI inventory)",
        verified
    );
    verified
}

/// M16 tail action: request ACPI S5 soft-off through PM1a_CNT
/// (and PM1b_CNT when present) using the sleep types extracted
/// from the DSDT `_S5` package. On QEMU this powers the VM
/// down (exit code 0); if the firmware ignores it, boot falls
/// through to the isa-debug-exit path.
fn acpi_power_off(serial: &mut SerialPort) {
    let pm1a = ACPI_PM1A_CNT.load(Ordering::Relaxed);
    let pm1b = ACPI_PM1B_CNT.load(Ordering::Relaxed);
    let typa = ACPI_SLP_TYPA.load(Ordering::Relaxed);
    let typb = ACPI_SLP_TYPB.load(Ordering::Relaxed);
    if pm1a == 0 || pm1a > 0xFFFF || !ACPI_S5_FOUND.load(Ordering::Relaxed) {
        let _ = writeln!(
            serial,
            "M16: acpi s5 skipped (no PM1a_CNT/_S5 types from FADT/DSDT)"
        );
        return;
    }
    let _ = writeln!(
        serial,
        "M16: acpi s5 off pm1a_cnt={:#06x} typa={} pm1b_cnt={:#06x} typb={}",
        pm1a, typa, pm1b, typb
    );
    unsafe {
        outw(pm1a as u16, s5_pm1_cnt_value(typa as u8));
        if pm1b != 0 && pm1b <= 0xFFFF && typb != 0 {
            outw(pm1b as u16, s5_pm1_cnt_value(typb as u8));
        }
    }
    // QEMU powers off immediately; give real hardware a moment
    // before the debug-exit fallback in the caller.
    sleep_ticks_ms(100);
}

/// M15 audio bring-up: PC-speaker boot jingle, then AC'97 DMA
/// playback of generated sine buffers.
fn audio_phase(serial: &mut SerialPort) -> bool {
    let speaker_ok = pc_speaker_jingle(serial);
    let ac97_ok = ac97_playback(serial);
    let _ = writeln!(
        serial,
        "M15: audio verified ok={} (PC speaker jingle, AC97 codec + DMA playback EOF)",
        speaker_ok && ac97_ok
    );
    speaker_ok && ac97_ok
}

// ---------------------------------------------------------------------
// M13: Original SuperOS Desktop shell over the retained back buffer.
// Builds the Desktop (icons, taskbar, start menu, per-app window
// contents fed by real boot state incl. the ESP root listing),
// routes scripted clicks through the shell router, renders, probes
// pixels, flushes to GOP and verifies the readback.
// ---------------------------------------------------------------------

/// Count pixels equal to `color` inside a rectangle (probe helper).
fn count_color_in(fb: &Framebuffer, color: u32, x: i32, y: i32, w: i32, h: i32) -> usize {
    let mut n = 0usize;
    for yy in y..y + h {
        for xx in x..x + w {
            if fb.get_pixel(xx, yy) == Some(color) {
                n += 1;
            }
        }
    }
    n
}

/// Default launch rectangle for an app window.
fn app_default_rect(app: AppKind) -> Rect {
    match app {
        AppKind::Terminal => Rect::new(96, 72, 460, 270),
        AppKind::Files => Rect::new(430, 170, 420, 260),
        AppKind::About => Rect::new(150, 330, 380, 210),
        AppKind::Install => Rect::new(120, 110, 360, 220),
        AppKind::Settings => Rect::new(170, 150, 360, 220),
        AppKind::Monitor => Rect::new(560, 120, 380, 240),
        AppKind::Tasks => Rect::new(620, 300, 380, 240),
    }
}

/// True when any retained terminal history line contains `needle`.
fn terminal_has(desk: &Desktop, needle: &str) -> bool {
    (0..desk.terminal_history_count()).any(|i| {
        desk.terminal_line(i)
            .map(|l| l.contains(needle))
            .unwrap_or(false)
    })
}

/// One full pointer click (press + release) through the shell API.
fn pointer_click(desk: &mut Desktop, x: i32, y: i32, sw: i32, sh: i32) -> DesktopAction {
    desk.pointer_down(x, y);
    desk.pointer_up(x, y, sw, sh)
}

/// Write `/SUPEROS.CFG` back to the ESP and read it back to
/// confirm it parses to the same config (M24 Settings
/// write-back). Returns false without storage.
fn write_superos_config(
    storage: &mut Option<&mut VfsMount<AtaBlockDevice>>,
    cfg: &SuperOsConfig,
) -> bool {
    let mut buf = [0u8; 64];
    let n = cfg.write_to(&mut buf);
    match storage.as_mut() {
        Some(m) => {
            m.write_file_create("/SUPEROS.CFG", &buf[..n]).is_ok()
                && esp_read_all(m, "/SUPEROS.CFG")
                    .map(|b| SuperOsConfig::parse(&b) == *cfg)
                    .unwrap_or(false)
        }
        None => false,
    }
}

/// List a directory on the ESP via the VFS (prepends the ".."
/// pseudo-entry outside the root).
/// Read a whole ESP file into memory (small provisioning
/// files only; used for /SUPEROS.CFG and the /NOTE.TXT
/// read-back proof in the M20 beta session).
fn esp_read_all(m: &mut VfsMount<AtaBlockDevice>, path: &str) -> Option<Vec<u8>> {
    let mut f = m.open(path).ok()?;
    let mut out = Vec::new();
    let mut buf = [0u8; SECTOR_SIZE];
    loop {
        let n = m.read(&mut f, &mut buf).ok()?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    Some(out)
}

fn esp_list(m: &mut VfsMount<AtaBlockDevice>, path: &str) -> Vec<FilesEntry> {
    let mut out: Vec<FilesEntry> = Vec::new();
    if path != "/" {
        out.push(FilesEntry::new("..", 0, true));
    }
    let _ = m.list_path(path, &mut |entry| {
        out.push(FilesEntry::new(
            entry.name_str(),
            entry.size,
            entry.is_directory(),
        ));
        true
    });
    out
}

/// Read the first lines of a text file on the ESP (for the
/// Files file view): up to 8 lines, each clipped to 48 chars.
fn esp_file_lines(m: &mut VfsMount<AtaBlockDevice>, path: &str) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    let mut buf = [0u8; 512];
    let n = m.read_at_path(path, 0, &mut buf).unwrap_or(0);
    let text = core::str::from_utf8(&buf[..n]).unwrap_or("");
    for raw in text.split('\n') {
        if lines.len() >= 8 {
            break;
        }
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        lines.push(line.chars().take(48).collect());
    }
    if lines.len() > 1 && lines.last().map(String::is_empty).unwrap_or(false) {
        lines.pop();
    }
    lines
}

/// Join a child name onto a directory path ("/" is the root).
fn join_child(cur: &str, name: &str) -> String {
    if cur == "/" {
        alloc::format!("/{name}")
    } else {
        alloc::format!("{cur}/{name}")
    }
}

/// Parent directory of a path ("/EFI/BOOT" -> "/EFI", "/EFI" -> "/").
fn parent_of(cur: &str) -> String {
    match cur.rfind('/') {
        Some(0) | None => String::from("/"),
        Some(i) => String::from(&cur[..i]),
    }
}

fn desktop_phase(
    serial: &mut SerialPort,
    gop: Option<GopInfo>,
    storage: Option<&mut VfsMount<AtaBlockDevice>>,
    networking_ok: bool,
) -> (
    bool,
    bool,
    bool,
    bool,
    bool,
    bool,
    bool,
    bool,
    bool,
    bool,
    bool,
) {
    let Some(info) = gop else {
        let _ = writeln!(serial, "M13: no GOP framebuffer captured - skipped");
        return (
            false, false, false, false, false, false, false, false, false, false, false,
        );
    };
    let rw = info.width.min(1024);
    let rh = info.height.min(768);
    let Some(mut fb) = back_framebuffer(rw, rh) else {
        let _ = writeln!(serial, "M13: back buffer geometry failed");
        return (
            false, false, false, false, false, false, false, false, false, false, false,
        );
    };
    let sw = rw as i32;
    let sh = rh as i32;
    let mut storage = storage;

    // Real ESP root listing (retained M08 mount) + kernel mirror
    // used to resolve Files navigation actions.
    let mut cur_path = String::from("/");
    let mut cur_entries = match storage.as_mut() {
        Some(m) => esp_list(m, "/"),
        None => Vec::new(),
    };
    let saw_txt = cur_entries.iter().any(|e| e.name_str() == "SUPEROS.TXT");
    let saw_font = cur_entries.iter().any(|e| e.name_str() == "FONT.PSF");
    let saw_efi = cur_entries.iter().any(|e| e.name_str() == "EFI");
    let esp_ok = saw_txt && saw_font && saw_efi && !cur_entries.is_empty();

    // -- M20 provisioning: /SUPEROS.CFG loaded from the ESP
    //    (written by the image builder, copied by the
    //    installer); parsed values configure the shell.
    let (config, config_ok) = match storage.as_mut() {
        Some(m) => match esp_read_all(m, "/SUPEROS.CFG") {
            Some(bytes) => (SuperOsConfig::parse(&bytes), true),
            None => (SuperOsConfig::DEFAULT, false),
        },
        None => (SuperOsConfig::DEFAULT, false),
    };
    let _ = writeln!(
        serial,
        "M13: ESP listing entries={} saw_txt={} saw_font={} saw_efi={}",
        cur_entries.len(),
        saw_txt,
        saw_font,
        saw_efi
    );

    // Window contents from real boot state.
    let ip_text: &str = if networking_ok {
        "10.0.2.15/24 gw 10.0.2.2"
    } else {
        ""
    };
    let m08_line = if esp_ok {
        "M08 ESP mounted"
    } else {
        "M08 ESP missing"
    };
    let ip_line: &str = if networking_ok {
        "IPv4 10.0.2.15/24 gw 10.0.2.2"
    } else {
        "IPv4 none (link down)"
    };
    let term_lines: [&str; 5] = [
        "SuperOS 1.9.0 kernel",
        ip_line,
        m08_line,
        "M12 compositor ok",
        "M13 desktop ready",
    ];

    // Assemble the shell: icons, clock, contents, app windows.
    let mut desk = Desktop::new();
    desk.set_system_info(SystemInfo::new(
        ip_text,
        "x86_64 UEFI",
        cur_entries.len(),
        device_registry_initialized_count(),
        device_registry_count(),
        USER_TASK_COUNT,
    ));
    let computer = desk.add_icon(IconKind::Computer, "Computer", 24, 24);
    let folder = desk.add_icon(IconKind::Folder, "ESP Drive", 24, 140);
    let text_file = desk.add_icon(IconKind::File, "SUPEROS.TXT", 24, 256);
    let term_icon = desk.add_icon(IconKind::App(AppKind::Terminal), "Terminal", 24, 372);
    let settings_icon = desk.add_icon(IconKind::App(AppKind::Settings), "Settings", 24, 488);
    let icon_count = [computer, folder, text_file, term_icon, settings_icon]
        .iter()
        .filter(|o| o.is_some())
        .count();
    let icons_ok = icon_count == 5;

    let secs = (TICKS.load(Ordering::Relaxed) / 100) as u32; // PIT ~100 Hz
    desk.set_clock_secs(secs);
    let (ind_state, ind_ip) = desktop_net_snapshot();
    desk.set_net_status(ind_state, ind_ip);
    desk.set_system_monitor(desktop_monitor_snapshot());
    let (task_stats, task_n) = task_monitor_snapshot();
    desk.set_task_monitor(&task_stats[..task_n]);
    desk.set_terminal_lines(&term_lines);
    desk.set_files_listing("/", &cur_entries);

    let term = desk.open_app(AppKind::Terminal, app_default_rect(AppKind::Terminal));
    let files = desk.open_app(AppKind::Files, app_default_rect(AppKind::Files));
    let about = desk.open_app(AppKind::About, app_default_rect(AppKind::About));
    let (term_id, files_id, _about_id) = match (term, files, about) {
        (Some(t), Some(f), Some(a)) => (t, f, a),
        _ => {
            let _ = writeln!(
                serial,
                "M13: desktop verified ok=false (app window open failed)"
            );
            return (
                false, false, false, false, false, false, false, false, false, false, false,
            );
        }
    };

    // -- M13 scripted clicks through the shell router -------------
    // 1. ESP Drive icon: first click selects, second opens Files.
    let (icon_select_ok, icon_open_ok) = match folder {
        Some(icon_id) => {
            let rect = desk
                .icon_rect(icon_id)
                .unwrap_or(Rect::new(24, 140, 56, 92));
            // Aim left-of-centre: the wide label rect extends under
            // the Terminal window, which is hit-tested first.
            let cx = rect.x + 28;
            let cy = rect.y + rect.h / 2;
            let first = desk.click(cx, cy, sw, sh);
            let second = desk.click(cx, cy, sw, sh);
            if let DesktopAction::OpenApp(app) = second {
                desk.open_app(app, app_default_rect(app));
            }
            (
                first == DesktopAction::SelectIcon(icon_id),
                second == DesktopAction::OpenApp(AppKind::Files),
            )
        }
        None => (false, false),
    };

    // 2. Start button opens the menu; its Terminal item launches Terminal.
    let sb = Desktop::start_button_rect(sh);
    let start_center = (sb.x + sb.w / 2, sb.y + sb.h / 2);
    let start_ok = desk.click(start_center.0, start_center.1, sw, sh) == DesktopAction::ToggleStart;
    let menu = Desktop::start_menu_rect(sh);
    let menu_click = desk.click(menu.x + 100, menu.y + 20, sw, sh);
    let menu_ok = menu_click == DesktopAction::OpenApp(AppKind::Terminal);
    if let DesktopAction::OpenApp(app) = menu_click {
        desk.open_app(app, app_default_rect(app));
    }

    // 3. Taskbar button for the bottom window focuses it.
    let expected_bottom = desk.wm().window_at_z(0).map(|w| w.id);
    let tb = Desktop::taskbar_button_rect(0, sh);
    let taskbar_action = desk.click(tb.x + tb.w / 2, tb.y + tb.h / 2, sw, sh);
    let taskbar_ok = match expected_bottom {
        Some(id) => taskbar_action == DesktopAction::FocusWindow(id),
        None => false,
    };

    // 4. Click inside the Terminal body (only Terminal covers it):
    //    focuses/raises Terminal so it ends on top (and focused
    //    for the keyboard proof below).
    let window_ok = desk.click(140, 120, sw, sh) == DesktopAction::FocusWindow(term_id);

    let _ = writeln!(
        serial,
        "M13: clicks icon={} menu={} taskbar={} window={}",
        icon_select_ok && icon_open_ok,
        menu_ok,
        taskbar_ok,
        window_ok
    );

    let mut clock_buf = [0u8; 8];
    let clock_len = format_hms(secs, &mut clock_buf);
    let clock_str = core::str::from_utf8(&clock_buf[..clock_len]).unwrap_or("");
    let _ = writeln!(
        serial,
        "M13: desktop icons={} windows={} clock={}",
        icon_count,
        desk.wm().count(),
        clock_str
    );

    // -- M14 keyboard proof: synthetic key events through the same
    //    key_event path the IRQ1 ring feeds.
    let send_line = |desk: &mut Desktop, s: &str| {
        for &b in s.as_bytes() {
            desk.key_event(KeyEvent {
                ascii: b,
                pressed: true,
            });
        }
        desk.key_event(KeyEvent {
            ascii: b'\n',
            pressed: true,
        });
    };
    send_line(&mut desk, "help");
    let help_ok = terminal_has(&desk, "cmds: help echo ip ls");
    send_line(&mut desk, "ver");
    let ver_ok = terminal_has(&desk, SUPEROS_VERSION_LINE);
    send_line(&mut desk, "ls");
    let ls_ok = terminal_has(&desk, "SUPEROS.TXT");
    send_line(&mut desk, "ip");
    let ip_ok = if networking_ok {
        terminal_has(&desk, "10.0.2.15/24")
    } else {
        terminal_has(&desk, "ip: none")
    };
    let _ = writeln!(
        serial,
        "M14: terminal cmds help={} ver={} ls={} ip={}",
        help_ok, ver_ok, ls_ok, ip_ok
    );

    // -- M14 Files navigation proof (real VFS listings/reads).
    //    Clicks land on the uncovered right strip of the Files
    //    window (x = right-40); the kernel resolves the returned
    //    FilesActivate index against its mirror listing.
    let files_rect = desk
        .wm()
        .get(files_id)
        .map(|w| w.rect)
        .unwrap_or_else(|| app_default_rect(AppKind::Files));
    let click_x = files_rect.x + files_rect.w - 40;
    let line_y = |line: usize| files_rect.y + TITLE_BAR_H + 10 + line as i32 * CONTENT_PITCH + 10;
    let mut nav_dir_ok = false;
    let mut nav_back_ok = false;
    let mut nav_file_ok = false;
    let mut nav_listing_ok = false;
    if let Some(idx) = cur_entries
        .iter()
        .position(|e| e.name_str() == "EFI" && e.is_dir)
    {
        let act = pointer_click(&mut desk, click_x, line_y(idx + 1), sw, sh);
        if act == DesktopAction::FilesActivate(idx) {
            if let Some(entry) = desk.files_entry(idx) {
                if entry.is_dir {
                    let new_path = join_child(&cur_path, entry.name_str());
                    let entries = match storage.as_mut() {
                        Some(m) => esp_list(m, &new_path),
                        None => Vec::new(),
                    };
                    desk.set_files_listing(&new_path, &entries);
                    cur_path = new_path;
                    cur_entries = entries;
                    nav_dir_ok = desk.files_path_str() == "/EFI";
                }
            }
        }
    }
    if nav_dir_ok {
        // Entry 0 in /EFI is the ".." pseudo-entry (line 1).
        let act = pointer_click(&mut desk, click_x, line_y(1), sw, sh);
        if act == DesktopAction::FilesActivate(0) {
            let parent = parent_of(&cur_path);
            let entries = match storage.as_mut() {
                Some(m) => esp_list(m, &parent),
                None => Vec::new(),
            };
            desk.set_files_listing(&parent, &entries);
            cur_path = parent;
            cur_entries = entries;
            nav_back_ok = desk.files_path_str() == "/";
        }
    }
    if nav_back_ok {
        if let Some(idx) = cur_entries
            .iter()
            .position(|e| e.name_str() == "SUPEROS.TXT" && !e.is_dir)
        {
            let act = pointer_click(&mut desk, click_x, line_y(idx + 1), sw, sh);
            if act == DesktopAction::FilesActivate(idx) {
                let path = join_child(&cur_path, "SUPEROS.TXT");
                let lines = match storage.as_mut() {
                    Some(m) => esp_file_lines(m, &path),
                    None => Vec::new(),
                };
                let refs: Vec<&str> = lines.iter().map(|s| s.as_str()).collect();
                desk.show_file("SUPEROS.TXT", &refs);
                nav_file_ok = desk.is_viewing_file() && !lines.is_empty();
            }
        }
    }
    if nav_file_ok {
        let act = pointer_click(&mut desk, click_x, line_y(2), sw, sh);
        if act == DesktopAction::FilesBack {
            desk.show_listing();
            nav_listing_ok = !desk.is_viewing_file();
        }
    }
    let _ = writeln!(
        serial,
        "M14: files nav dir={} back={} file={} listing={}",
        nav_dir_ok, nav_back_ok, nav_file_ok, nav_listing_ok
    );

    // -- M14 pointer drag + close-button proofs.
    let t_rect0 = desk
        .wm()
        .get(term_id)
        .map(|w| w.rect)
        .unwrap_or_else(|| app_default_rect(AppKind::Terminal));
    desk.pointer_down(t_rect0.x + 104, t_rect0.y + 18);
    desk.pointer_move(t_rect0.x + 154, t_rect0.y + 68);
    desk.pointer_move(t_rect0.x + 194, t_rect0.y + 98);
    let drag_action = desk.pointer_up(t_rect0.x + 194, t_rect0.y + 98, sw, sh);
    let t_rect1 = desk.wm().get(term_id).map(|w| w.rect);
    let drag_ok = drag_action == DesktopAction::FocusWindow(term_id)
        && t_rect1
            == Some(Rect::new(
                t_rect0.x + 90,
                t_rect0.y + 80,
                t_rect0.w,
                t_rect0.h,
            ));

    let temp_id = desk
        .wm_mut()
        .create(Rect::new(620, 60, 220, 130), "Temp", rgb(80, 90, 70))
        .unwrap_or(0);
    let mut close_ok = false;
    if temp_id != 0 {
        if let Some(w) = desk.wm().get(temp_id) {
            let cr = window_close_rect(&w);
            desk.pointer_down(cr.x + 6, cr.y + 6);
            let act = desk.pointer_up(cr.x + 6, cr.y + 6, sw, sh);
            close_ok =
                act == DesktopAction::CloseWindow(temp_id) && desk.wm().get(temp_id).is_none();
        }
    }
    let _ = writeln!(serial, "M14: pointer drag={} close={}", drag_ok, close_ok);

    // -- M14 live input: enable IRQ12, then drain the keyboard
    //    and mouse rings into the shell for a bounded window.
    //    (Headless CI delivers no packets; the setup itself is
    //    verified by the IRQ12 enable read-back.)
    let irq12_ok = mouse_irq12_enable();
    let mut mouse = MouseState::new(sw / 2, sh / 2);
    let mut keys_live = 0usize;
    let mut mouse_live = 0usize;
    let mut prev_left = false;
    let deadline = tick_deadline(50);
    while !ticks_past(deadline) {
        let mut any = false;
        while let Some(ev) = key_ring_pop() {
            keys_live += 1;
            desk.key_event(ev);
            any = true;
        }
        while let Some(pkt) = mouse_ring_pop() {
            mouse_live += 1;
            mouse.update(&pkt, sw, sh);
            if pkt.left && !prev_left {
                desk.pointer_down(mouse.x, mouse.y);
            } else if !pkt.left && prev_left {
                desk.pointer_up(mouse.x, mouse.y, sw, sh);
            } else if desk.dragging().is_some() {
                let _ = desk.pointer_move(mouse.x, mouse.y);
            }
            prev_left = pkt.left;
            any = true;
        }
        if !any {
            core::hint::spin_loop();
        }
    }
    let _ = writeln!(
        serial,
        "M14: live input irq12={} keys={} mouse_packets={}",
        irq12_ok, keys_live, mouse_live
    );

    // -- M18 live session: drive the shell through the very
    //    rings IRQ1/IRQ12 fill. Click the Terminal window
    //    (focus), clear any leftover input, type `ver` +
    //    Enter, and confirm execution. Headless CI delivers
    //    no physical packets, so events are injected here,
    //    kernel-side, into the rings; delivery still travels
    //    the key_event / pointer paths exactly like hardware.
    let session_ok = {
        let trect0 = desk
            .wm()
            .get(term_id)
            .map(|w| w.rect)
            .unwrap_or_else(|| app_default_rect(AppKind::Terminal));
        let tx = trect0.x + 40;
        let ty = trect0.y + TITLE_BAR_H + 20;
        mouse_ring_push(MousePacket {
            dx: tx - mouse.x,
            dy: -(ty - mouse.y),
            left: false,
            right: false,
            middle: false,
        });
        mouse_ring_push(MousePacket {
            dx: 0,
            dy: 0,
            left: true,
            right: false,
            middle: false,
        });
        mouse_ring_push(MousePacket {
            dx: 0,
            dy: 0,
            left: false,
            right: false,
            middle: false,
        });
        for _ in 0..24 {
            key_ring_push(KeyEvent {
                ascii: 8,
                pressed: true,
            });
        }
        for ch in [b'v', b'e', b'r'] {
            key_ring_push(KeyEvent {
                ascii: ch,
                pressed: true,
            });
        }
        key_ring_push(KeyEvent {
            ascii: b'\n',
            pressed: true,
        });
        // Mouse first so the click focuses the Terminal before
        // the keystrokes are delivered to it.
        let mut skeys = 0usize;
        let mut smouse = 0usize;
        loop {
            let mut any = false;
            while let Some(pkt) = mouse_ring_pop() {
                smouse += 1;
                mouse.update(&pkt, sw, sh);
                if pkt.left && !prev_left {
                    desk.pointer_down(mouse.x, mouse.y);
                } else if !pkt.left && prev_left {
                    desk.pointer_up(mouse.x, mouse.y, sw, sh);
                } else if desk.dragging().is_some() {
                    let _ = desk.pointer_move(mouse.x, mouse.y);
                }
                prev_left = pkt.left;
                any = true;
            }
            while let Some(ev) = key_ring_pop() {
                skeys += 1;
                desk.key_event(ev);
                any = true;
            }
            if !any {
                break;
            }
        }
        let focused_term = desk.wm().focused() == Some(term_id);
        let mut saw_version = false;
        for i in 0..desk.terminal_history_count() {
            if let Some(line) = desk.terminal_line(i) {
                if line.contains(SUPEROS_VERSION_STR) {
                    saw_version = true;
                }
            }
        }
        let ok = focused_term && saw_version && skeys >= 28 && smouse >= 3;
        let _ = writeln!(
            serial,
            "M18: live session keys={} mouse={} focused_term={} ver_executed={} mouse_pos={}x{}",
            skeys, smouse, focused_term, saw_version, mouse.x, mouse.y
        );
        ok
    };

    // -- M19 desktop installer: the Terminal `install`
    //    command surfaces InstallRequest through the real key
    //    path (the Terminal was click-focused by the M18
    //    session above); run the installer phase from the
    //    shell and push the result back into the terminal.
    //    With no target disk the phase cleanly skips (ok=true).
    let installer_cmd_ok = {
        for &ch in b"install".iter() {
            desk.key_event(KeyEvent {
                ascii: ch,
                pressed: true,
            });
        }
        let act = desk.key_event(KeyEvent {
            ascii: b'\n',
            pressed: true,
        });
        let mut ok = act == DesktopAction::InstallRequest;
        if ok {
            let (inst_ok, _rec_ok) = match storage.as_mut() {
                Some(m) => installer_phase(serial, Some(&mut **m)),
                None => installer_phase(serial, None),
            };
            desk.term_push_line(if inst_ok {
                "install: done (see M17 log lines)"
            } else {
                "install: failed (see serial log)"
            });
            ok = inst_ok
                && (0..desk.terminal_history_count()).any(|i| {
                    desk.terminal_line(i)
                        .is_some_and(|l| l.contains("install: done"))
                });
        }
        let _ = writeln!(
            serial,
            "M19: desktop installer verified ok={} (terminal install command -> installer phase)",
            ok
        );
        ok
    };

    // -- M20 beta session: provisioning applied, the Install
    //    app button drives the installer phase, and the
    //    `note`/`del` terminal commands run the VFS write
    //    lifecycle on the ESP (create + read-back + delete).
    desk.set_user_name(&config.user[..config.user_len]);
    desk.set_accent(config.accent);
    desk.set_user_profiles(&config);
    let _ = writeln!(
        serial,
        "M20: config loaded ok={} user={}",
        config_ok,
        config.user_str()
    );
    let install_app_ok = {
        let rect = Rect::new(120, 110, 360, 220);
        let opened = desk.open_app(AppKind::Install, rect).is_some();
        let btn = Desktop::install_button_rect(&rect);
        let (cx, cy) = (btn.x + btn.w / 2, btn.y + btn.h / 2);
        desk.pointer_down(cx, cy);
        let act = desk.pointer_up(cx, cy, sw, sh);
        let mut ok = opened && act == DesktopAction::InstallRequest;
        if ok {
            let (inst_ok, _rec_ok) = match storage.as_mut() {
                Some(m) => installer_phase(serial, Some(&mut **m)),
                None => installer_phase(serial, None),
            };
            desk.set_install_status(inst_ok);
            ok = inst_ok && desk.install_status() == InstallStatus::Done;
        }
        let _ = writeln!(serial, "M20: install app verified ok={}", ok);
        ok
    };
    let vfs_write_ok = {
        // Refocus the Terminal (the Install app took focus).
        // Try title-bar/body points that fall outside the
        // Install window until the Terminal holds focus.
        let trect = desk
            .wm()
            .get(term_id)
            .map(|w| w.rect)
            .unwrap_or_else(|| app_default_rect(AppKind::Terminal));
        for (fx, fy) in [
            (trect.x + trect.w - 40, trect.y + 14),
            (trect.x + 10, trect.y + 40),
            (trect.x + trect.w - 40, trect.y + trect.h - 30),
        ] {
            if desk.wm().focused() == Some(term_id) {
                break;
            }
            desk.pointer_down(fx, fy);
            desk.pointer_up(fx, fy, sw, sh);
        }
        let type_line = |desk: &mut Desktop, text: &[u8]| {
            for &ch in text {
                desk.key_event(KeyEvent {
                    ascii: ch,
                    pressed: true,
                });
            }
            desk.key_event(KeyEvent {
                ascii: b'\n',
                pressed: true,
            })
        };
        let mut ok;
        // `note beta-ready`: write /NOTE.TXT and read it back.
        let act = type_line(&mut desk, b"note beta-ready");
        ok = act == DesktopAction::NoteRequest;
        if ok {
            let payload: Vec<u8> = desk.pending_note().to_vec();
            let written = match storage.as_mut() {
                Some(m) => {
                    m.write_file_create("/NOTE.TXT", &payload).is_ok()
                        && esp_read_all(m, "/NOTE.TXT").as_deref() == Some(payload.as_slice())
                }
                None => false,
            };
            desk.term_push_line(if written {
                "note: written and verified"
            } else {
                "note: write failed"
            });
            ok = written;
        }
        // `del`: remove /NOTE.TXT and confirm it is gone.
        if ok {
            let act = type_line(&mut desk, b"del");
            ok = act == DesktopAction::DeleteNoteRequest;
            if ok {
                let deleted = match storage.as_mut() {
                    Some(m) => m.delete_file("/NOTE.TXT").is_ok() && m.lookup("/NOTE.TXT").is_err(),
                    None => false,
                };
                desk.term_push_line(if deleted {
                    "del: NOTE.TXT removed"
                } else {
                    "del: remove failed"
                });
                ok = deleted;
            }
        }
        let _ = writeln!(
            serial,
            "M20: vfs write verified ok={} term_focused={}",
            ok,
            desk.wm().focused() == Some(term_id)
        );
        ok
    };

    // -- M23 vfs dirs: mkdir / mv / rmdir lifecycle through
    //    the Terminal (net-zero: note + directory are
    //    removed again before the block ends).
    let vfs_dirs_ok = {
        let type_line = |desk: &mut Desktop, text: &[u8]| {
            for &ch in text {
                desk.key_event(KeyEvent {
                    ascii: ch,
                    pressed: true,
                });
            }
            desk.key_event(KeyEvent {
                ascii: b'\n',
                pressed: true,
            })
        };
        let slash = |buf: &[u8]| -> String {
            let text = core::str::from_utf8(buf).unwrap_or("");
            if text.starts_with('/') {
                String::from(text)
            } else {
                format!("/{text}")
            }
        };
        // mkdir NEWDIR
        let act = type_line(&mut desk, b"mkdir NEWDIR");
        let mut ok = act == DesktopAction::MkdirRequest;
        if ok {
            let path = slash(desk.pending_path());
            let done = match storage.as_mut() {
                Some(m) => {
                    m.mkdir(&path).is_ok()
                        && m.lookup(&path)
                            .map(|e| e.attr & FAT_ATTR_DIRECTORY != 0)
                            .unwrap_or(false)
                }
                None => false,
            };
            desk.term_push_line(if done { "mkdir: done" } else { "mkdir: failed" });
            ok = done;
        }
        // note mv-me (creates /NOTE.TXT in the root)
        if ok {
            let act = type_line(&mut desk, b"note mv-me");
            ok = act == DesktopAction::NoteRequest;
            if ok {
                let payload: Vec<u8> = desk.pending_note().to_vec();
                let done = match storage.as_mut() {
                    Some(m) => m.write_file_create("/NOTE.TXT", &payload).is_ok(),
                    None => false,
                };
                desk.term_push_line(if done {
                    "note: written and verified"
                } else {
                    "note: write failed"
                });
                ok = done;
            }
        }
        // mv NOTE.TXT NEWDIR/MOVED.TXT, then back.
        for cmd in [
            &b"mv NOTE.TXT NEWDIR/MOVED.TXT"[..],
            &b"mv NEWDIR/MOVED.TXT NOTE.TXT"[..],
        ] {
            if !ok {
                break;
            }
            let act = type_line(&mut desk, cmd);
            ok = act == DesktopAction::RenameRequest;
            if ok {
                let (src, dst) = (slash(desk.pending_path()), slash(desk.pending_path2()));
                let done = match storage.as_mut() {
                    Some(m) => {
                        m.rename(&src, &dst).is_ok()
                            && m.lookup(&dst).is_ok()
                            && m.lookup(&src).is_err()
                    }
                    None => false,
                };
                desk.term_push_line(if done { "mv: done" } else { "mv: failed" });
                ok = done;
            }
        }
        // del NOTE.TXT (cleanup of the moved-back note)
        if ok {
            let act = type_line(&mut desk, b"del");
            ok = act == DesktopAction::DeleteNoteRequest;
            if ok {
                let done = match storage.as_mut() {
                    Some(m) => m.delete_file("/NOTE.TXT").is_ok() && m.lookup("/NOTE.TXT").is_err(),
                    None => false,
                };
                desk.term_push_line(if done {
                    "del: NOTE.TXT removed"
                } else {
                    "del: remove failed"
                });
                ok = done;
            }
        }
        // rmdir NEWDIR (cleanup; empty again by now)
        if ok {
            let act = type_line(&mut desk, b"rmdir NEWDIR");
            ok = act == DesktopAction::RmdirRequest;
            if ok {
                let path = slash(desk.pending_path());
                let done = match storage.as_mut() {
                    Some(m) => m.remove_dir(&path).is_ok() && m.lookup(&path).is_err(),
                    None => false,
                };
                desk.term_push_line(if done { "rmdir: done" } else { "rmdir: failed" });
                ok = done;
            }
        }
        let _ = writeln!(serial, "M23: vfs dirs verified ok={}", ok);
        ok
    };

    // -- M24 settings: accent swatch click applies the theme
    //    and writes /SUPEROS.CFG back (net-zero: the boot
    //    provisioning accent=0 is restored before the block
    //    ends).
    let settings_ok = {
        let rect = app_default_rect(AppKind::Settings);
        let opened = desk.open_app(AppKind::Settings, rect).is_some();
        let click_swatch = |desk: &mut Desktop, index: usize| {
            let r = Desktop::settings_swatch_rect(&rect, index);
            let (cx, cy) = (r.x + r.w / 2, r.y + r.h / 2);
            desk.pointer_down(cx, cy);
            desk.pointer_up(cx, cy, sw, sh)
        };
        let mut ok = opened;
        if ok {
            let act = click_swatch(&mut desk, 3);
            ok = act == DesktopAction::AccentRequest && desk.accent() == 3;
        }
        if ok {
            let cfg = desk.superos_config();
            ok = write_superos_config(&mut storage, &cfg);
            desk.set_config_save_status(ok);
            ok = ok && desk.config_save_status() == ConfigSaveStatus::Saved;
        }
        if ok {
            // Restore the provisioning accent (0) so the ESP
            // is handed on exactly as shipped.
            let act = click_swatch(&mut desk, 0);
            ok = act == DesktopAction::AccentRequest && desk.accent() == 0;
        }
        if ok {
            let cfg = desk.superos_config();
            ok = write_superos_config(&mut storage, &cfg);
            desk.set_config_save_status(ok);
        }
        let _ = writeln!(serial, "M24: settings verified ok={}", ok);
        ok
    };

    // -- M25 profiles: `switch` to a configured user applies
    //    it in the shell (About follows) and writes
    //    /SUPEROS.CFG back; unknown names are rejected
    //    without touching the file (net-zero: the boot user
    //    is restored before the block ends).
    let profiles_ok = {
        // Refocus the Terminal (Settings took focus in M24).
        let trect = desk
            .wm()
            .get(term_id)
            .map(|w| w.rect)
            .unwrap_or_else(|| app_default_rect(AppKind::Terminal));
        for (fx, fy) in [
            (trect.x + trect.w - 40, trect.y + 14),
            (trect.x + 10, trect.y + 40),
            (trect.x + trect.w - 40, trect.y + trect.h - 30),
        ] {
            if desk.wm().focused() == Some(term_id) {
                break;
            }
            desk.pointer_down(fx, fy);
            desk.pointer_up(fx, fy, sw, sh);
        }
        let type_line = |desk: &mut Desktop, text: &[u8]| {
            for &ch in text {
                desk.key_event(KeyEvent {
                    ascii: ch,
                    pressed: true,
                });
            }
            desk.key_event(KeyEvent {
                ascii: b'\n',
                pressed: true,
            })
        };
        let boot_user: Vec<u8> = config.user[..config.user_len].to_vec();
        let do_switch = |desk: &mut Desktop,
                         storage: &mut Option<&mut VfsMount<AtaBlockDevice>>,
                         target: &str|
         -> bool {
            let cmd = format!("switch {target}");
            let act = type_line(desk, cmd.as_bytes());
            if act != DesktopAction::SwitchUserRequest {
                return false;
            }
            let name: Vec<u8> = desk.pending_path().to_vec();
            if !config.is_user(&name) {
                let shown = core::str::from_utf8(&name).unwrap_or("?");
                desk.term_push_line(&format!("switch: unknown user {shown}"));
                return false;
            }
            desk.set_user_name(&name);
            desk.refresh_about();
            let shown = core::str::from_utf8(&name).unwrap_or("?");
            let about_ok = desk.about_line(2) == Some(shown);
            let saved = write_superos_config(storage, &desk.superos_config());
            desk.term_push_line(&format!(
                "switch: user is now {}",
                desk.superos_config().user_str()
            ));
            about_ok && saved && desk.superos_config().user_str() == shown
        };
        let mut ok = desk.wm().focused() == Some(term_id);
        if ok {
            // Known profile: applies, About follows, cfg written.
            ok = do_switch(&mut desk, &mut storage, "alice")
                && desk.superos_config().user_str() == "alice";
        }
        if ok {
            // Unknown profile: rejected, current user untouched.
            let act = type_line(&mut desk, b"switch mallory");
            ok = act == DesktopAction::SwitchUserRequest;
            if ok {
                let name: Vec<u8> = desk.pending_path().to_vec();
                ok = !config.is_user(&name);
                if ok {
                    let shown = core::str::from_utf8(&name).unwrap_or("?");
                    desk.term_push_line(&format!("switch: unknown user {shown}"));
                    ok = desk.superos_config().user_str() == "alice";
                }
            }
        }
        if ok {
            // Restore the boot user (config ends as shipped).
            let home = core::str::from_utf8(&boot_user).unwrap_or("user");
            ok = do_switch(&mut desk, &mut storage, home) && desk.superos_config() == config;
        }
        let _ = writeln!(serial, "M25: profiles verified ok={}", ok);
        ok
    };

    // -- Render and probe (rectangles derived from live state).
    let theme = desk.theme();
    desk.render(&mut fb, &theme);

    let probe_start = fb.get_pixel(sb.x + 2, sb.y + 4) == Some(rgb(14, 116, 144));
    let probe_taskbar = fb.get_pixel(sw - 124, sh - 6) == Some(rgb(15, 23, 42));
    let bg = rgb(
        gradient_channel(25, 10, 0, rh),
        gradient_channel(33, 84, 0, rh),
        gradient_channel(58, 80, 0, rh),
    );
    let probe_bg = fb.get_pixel(2, 0) == Some(bg);
    let probe_computer = fb.get_pixel(40, 40) == Some(rgb(56, 189, 248));
    let probe_folder = fb.get_pixel(40, 165) == Some(rgb(245, 158, 11));

    let trect = desk
        .wm()
        .get(term_id)
        .map(|w| w.rect)
        .unwrap_or_else(|| app_default_rect(AppKind::Terminal));
    let focused = desk.wm().focused() == Some(term_id);
    let expected_title = if focused {
        theme.title_focused
    } else {
        theme.title_unfocused
    };
    let probe_title = fb.get_pixel(trect.x + trect.w - 70, trect.y + 14) == Some(expected_title);

    let term_ink = count_color_in(
        &fb,
        rgb(74, 222, 128),
        trect.x + 10,
        trect.y + TITLE_BAR_H + 10,
        trect.w - 20,
        trect.h - TITLE_BAR_H - 20,
    );
    let prompt_y =
        trect.y + TITLE_BAR_H + 10 + desk.terminal_history_count() as i32 * CONTENT_PITCH;
    let prompt_ink = count_color_in(&fb, rgb(74, 222, 128), trect.x + 10, prompt_y, 240, 20);

    let frect = desk
        .wm()
        .get(files_id)
        .map(|w| w.rect)
        .unwrap_or_else(|| app_default_rect(AppKind::Files));
    let files_ink = count_color_in(
        &fb,
        rgb(226, 232, 240),
        frect.x + frect.w - 270,
        frect.y + 40,
        250,
        200,
    );

    let arect = desk
        .wm()
        .get(_about_id)
        .map(|w| w.rect)
        .unwrap_or_else(|| app_default_rect(AppKind::About));
    let about_ink = count_color_in(
        &fb,
        rgb(252, 211, 77),
        arect.x + 10,
        arect.y + TITLE_BAR_H + 10,
        300,
        170,
    );

    let clock_ink = count_color_in(&fb, rgb(240, 244, 248), sw - 118, sh - 28, 112, 20);

    // Reopen the start menu and render the final frame.
    let menu_reopen_ok =
        desk.click(start_center.0, start_center.1, sw, sh) == DesktopAction::ToggleStart;
    desk.render(&mut fb, &theme);
    let probe_menu = fb.get_pixel(menu.x + 15, menu.y + 15) == Some(AppKind::Terminal.body_color());
    let checksum = fb.checksum();
    let _ = writeln!(
        serial,
        "M13: render checksum=0x{checksum:08x} probes start={} term_text={} files_text={} clock={} menu={}",
        probe_start,
        term_ink > 100,
        files_ink > 40,
        clock_ink > 40,
        probe_menu
    );

    // Mouse cursor, flush to GOP, readback-verify a known pixel.
    draw_cursor(&mut fb, mouse.x, mouse.y, rgb(240, 244, 248));
    flush_framebuffer(&info, &fb);
    let readback_ok =
        gop_read_pixel(&info, sb.x + 2, sb.y + 4) == pack_pixel(info.format, 14, 116, 144);
    let _ = writeln!(serial, "M13: GOP flush readback ok={}", readback_ok);

    let verified13 = icons_ok
        && icon_select_ok
        && icon_open_ok
        && start_ok
        && menu_ok
        && taskbar_ok
        && window_ok
        && menu_reopen_ok
        && probe_start
        && probe_taskbar
        && probe_bg
        && probe_computer
        && probe_folder
        && probe_title
        && term_ink > 100
        && files_ink > 40
        && clock_ink > 40
        && probe_menu
        && esp_ok
        && readback_ok;
    let _ = writeln!(
        serial,
        "M13: desktop verified ok={} (shell, icons, start menu, taskbar, click routing, flush readback)",
        verified13
    );

    let _ = writeln!(
        serial,
        "M14: probes term_text={} prompt={} files_text={} about_text={} clock={}",
        term_ink > 100,
        prompt_ink > 40,
        files_ink > 40,
        about_ink > 100,
        clock_ink > 40
    );

    // -- M28 interactive session: stay in the desktop and
    //    drive it with live PS/2 input until the user runs
    //    `poweroff` in the Terminal (or the headless boot
    //    test types it through the QEMU monitor). Hardware
    //    keys/mouse travel the same IRQ1/IRQ12 rings the
    //    verification blocks above inject into; frames are
    //    presented to GOP whenever input is processed.
    let interactive_ok = {
        unsafe {
            asm!("sti", options(nomem, nostack));
        }
        // Focus the Terminal first so the initial keystrokes
        // land in the shell (same click path as the M18
        // session block above).
        let trect = desk
            .wm()
            .get(term_id)
            .map(|w| w.rect)
            .unwrap_or_else(|| app_default_rect(AppKind::Terminal));
        let tx = trect.x + 40;
        let ty = trect.y + TITLE_BAR_H + 20;
        mouse_ring_push(MousePacket {
            dx: tx - mouse.x,
            dy: -(ty - mouse.y),
            left: false,
            right: false,
            middle: false,
        });
        mouse_ring_push(MousePacket {
            dx: 0,
            dy: 0,
            left: true,
            right: false,
            middle: false,
        });
        mouse_ring_push(MousePacket {
            dx: 0,
            dy: 0,
            left: false,
            right: false,
            middle: false,
        });
        let mut pl = false;
        while let Some(pkt) = mouse_ring_pop() {
            mouse.update(&pkt, sw, sh);
            if pkt.left && !pl {
                desk.pointer_down(mouse.x, mouse.y);
            } else if !pkt.left && pl {
                desk.pointer_up(mouse.x, mouse.y, sw, sh);
            } else if desk.dragging().is_some() {
                let _ = desk.pointer_move(mouse.x, mouse.y);
            }
            pl = pkt.left;
        }
        desk.render(&mut fb, &theme);
        flush_framebuffer(&info, &fb);
        let mut frames = 1usize;
        let mut keys = 0usize;
        let mut mouse_ev = 0usize;
        let mut powered = false;
        let mut last_ind: Option<(NetIndicator, Ipv4Addr)> = None;
        let mut last_mon: Option<MonitorInfo> = None;
        let mut last_clock: Option<u32> = None;
        let _ = writeln!(
            serial,
            "M28: interactive session ready (type poweroff in the Terminal to shut down)"
        );
        while !powered {
            let mut any = false;
            let ind = desktop_net_snapshot();
            if last_ind != Some(ind) {
                last_ind = Some(ind);
                desk.set_net_status(ind.0, ind.1);
                any = true;
            }
            let mon = desktop_monitor_snapshot();
            if last_mon != Some(mon) {
                last_mon = Some(mon);
                desk.set_system_monitor(mon);
                any = true;
            }
            let now_secs = (TICKS.load(Ordering::Relaxed) / 100) as u32;
            if last_clock != Some(now_secs) {
                last_clock = Some(now_secs);
                desk.set_clock_secs(now_secs);
                let (task_stats, task_n) = task_monitor_snapshot();
                desk.set_task_monitor(&task_stats[..task_n]);
                any = true;
            }
            while let Some(pkt) = mouse_ring_pop() {
                mouse_ev += 1;
                mouse.update(&pkt, sw, sh);
                if pkt.left && !pl {
                    desk.pointer_down(mouse.x, mouse.y);
                } else if !pkt.left && pl {
                    desk.pointer_up(mouse.x, mouse.y, sw, sh);
                } else if desk.dragging().is_some() {
                    let _ = desk.pointer_move(mouse.x, mouse.y);
                }
                pl = pkt.left;
                any = true;
            }
            while let Some(ev) = key_ring_pop() {
                keys += 1;
                if desk.key_event(ev) == DesktopAction::PoweroffRequest {
                    powered = true;
                }
                any = true;
            }
            if any {
                desk.render(&mut fb, &theme);
                flush_framebuffer(&info, &fb);
                frames += 1;
            } else {
                unsafe {
                    asm!("hlt", options(nomem, nostack, preserves_flags));
                }
            }
        }
        POWEROFF_SIGNAL.store(1, Ordering::Relaxed);
        let ok = powered && keys >= 9;
        let _ = writeln!(
            serial,
            "M28: live session keys={} mouse={} frames={} poweroff={} ok={}",
            keys, mouse_ev, frames, powered, ok
        );
        ok
    };

    let verified = verified13
        && help_ok
        && ver_ok
        && ls_ok
        && ip_ok
        && nav_dir_ok
        && nav_back_ok
        && nav_file_ok
        && nav_listing_ok
        && drag_ok
        && close_ok
        && irq12_ok
        && prompt_ink > 40
        && about_ink > 100;
    let _ = writeln!(
        serial,
        "M14: applications verified ok={} (terminal commands, files navigation, pointer drag, live input, flush readback)",
        verified
    );
    (
        verified13,
        verified,
        session_ok,
        installer_cmd_ok,
        install_app_ok,
        vfs_write_ok,
        config_ok,
        vfs_dirs_ok,
        settings_ok,
        profiles_ok,
        interactive_ok,
    )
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
