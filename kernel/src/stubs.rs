//! Interrupt stubs for the installed vectors (M02+M03).
//! ```text
//!   [rsp+0]  vector number (pushed by the stub)
//!   [rsp+8]  error code (pushed by CPU, or a dummy 0 from the stub)
//!   [rsp+16] RIP, [rsp+24] CS, [rsp+32] RFLAGS (pushed by CPU)
//! ```
//! Vectors with a CPU-pushed error code (8, 10-14, 17, 21, 29, 30) skip
//! the dummy push. Installed vectors: 0-47 (exceptions + PIC IRQs),
//! 64 (LAPIC timer), 65 (IPI), 255 (LAPIC spurious). The common handler
//! saves registers, aligns the stack, and calls the Rust dispatcher
//! (`superos_kernel_handler`, `extern "sysv64"`, frame pointer in RDI),
//! matching `InterruptFrame` in `main.rs`.
//! Keep the stub list and `superos_stub_address` in sync when editing.

use core::arch::global_asm;

global_asm!(
    ".global superos_int_stub_0",
    "superos_int_stub_0:",
    "push 0", // dummy error code: keeps the frame layout uniform
    "push 0",
    "jmp superos_common_handler",
    ".global superos_int_stub_1",
    "superos_int_stub_1:",
    "push 0", // dummy error code: keeps the frame layout uniform
    "push 1",
    "jmp superos_common_handler",
    ".global superos_int_stub_2",
    "superos_int_stub_2:",
    "push 0", // dummy error code: keeps the frame layout uniform
    "push 2",
    "jmp superos_common_handler",
    ".global superos_int_stub_3",
    "superos_int_stub_3:",
    "push 0", // dummy error code: keeps the frame layout uniform
    "push 3",
    "jmp superos_common_handler",
    ".global superos_int_stub_4",
    "superos_int_stub_4:",
    "push 0", // dummy error code: keeps the frame layout uniform
    "push 4",
    "jmp superos_common_handler",
    ".global superos_int_stub_5",
    "superos_int_stub_5:",
    "push 0", // dummy error code: keeps the frame layout uniform
    "push 5",
    "jmp superos_common_handler",
    ".global superos_int_stub_6",
    "superos_int_stub_6:",
    "push 0", // dummy error code: keeps the frame layout uniform
    "push 6",
    "jmp superos_common_handler",
    ".global superos_int_stub_7",
    "superos_int_stub_7:",
    "push 0", // dummy error code: keeps the frame layout uniform
    "push 7",
    "jmp superos_common_handler",
    ".global superos_int_stub_8",
    "superos_int_stub_8:",
    "push 8",
    "jmp superos_common_handler",
    ".global superos_int_stub_9",
    "superos_int_stub_9:",
    "push 0", // dummy error code: keeps the frame layout uniform
    "push 9",
    "jmp superos_common_handler",
    ".global superos_int_stub_10",
    "superos_int_stub_10:",
    "push 10",
    "jmp superos_common_handler",
    ".global superos_int_stub_11",
    "superos_int_stub_11:",
    "push 11",
    "jmp superos_common_handler",
    ".global superos_int_stub_12",
    "superos_int_stub_12:",
    "push 12",
    "jmp superos_common_handler",
    ".global superos_int_stub_13",
    "superos_int_stub_13:",
    "push 13",
    "jmp superos_common_handler",
    ".global superos_int_stub_14",
    "superos_int_stub_14:",
    "push 14",
    "jmp superos_common_handler",
    ".global superos_int_stub_15",
    "superos_int_stub_15:",
    "push 0", // dummy error code: keeps the frame layout uniform
    "push 15",
    "jmp superos_common_handler",
    ".global superos_int_stub_16",
    "superos_int_stub_16:",
    "push 0", // dummy error code: keeps the frame layout uniform
    "push 16",
    "jmp superos_common_handler",
    ".global superos_int_stub_17",
    "superos_int_stub_17:",
    "push 17",
    "jmp superos_common_handler",
    ".global superos_int_stub_18",
    "superos_int_stub_18:",
    "push 0", // dummy error code: keeps the frame layout uniform
    "push 18",
    "jmp superos_common_handler",
    ".global superos_int_stub_19",
    "superos_int_stub_19:",
    "push 0", // dummy error code: keeps the frame layout uniform
    "push 19",
    "jmp superos_common_handler",
    ".global superos_int_stub_20",
    "superos_int_stub_20:",
    "push 0", // dummy error code: keeps the frame layout uniform
    "push 20",
    "jmp superos_common_handler",
    ".global superos_int_stub_21",
    "superos_int_stub_21:",
    "push 21",
    "jmp superos_common_handler",
    ".global superos_int_stub_22",
    "superos_int_stub_22:",
    "push 0", // dummy error code: keeps the frame layout uniform
    "push 22",
    "jmp superos_common_handler",
    ".global superos_int_stub_23",
    "superos_int_stub_23:",
    "push 0", // dummy error code: keeps the frame layout uniform
    "push 23",
    "jmp superos_common_handler",
    ".global superos_int_stub_24",
    "superos_int_stub_24:",
    "push 0", // dummy error code: keeps the frame layout uniform
    "push 24",
    "jmp superos_common_handler",
    ".global superos_int_stub_25",
    "superos_int_stub_25:",
    "push 0", // dummy error code: keeps the frame layout uniform
    "push 25",
    "jmp superos_common_handler",
    ".global superos_int_stub_26",
    "superos_int_stub_26:",
    "push 0", // dummy error code: keeps the frame layout uniform
    "push 26",
    "jmp superos_common_handler",
    ".global superos_int_stub_27",
    "superos_int_stub_27:",
    "push 0", // dummy error code: keeps the frame layout uniform
    "push 27",
    "jmp superos_common_handler",
    ".global superos_int_stub_28",
    "superos_int_stub_28:",
    "push 0", // dummy error code: keeps the frame layout uniform
    "push 28",
    "jmp superos_common_handler",
    ".global superos_int_stub_29",
    "superos_int_stub_29:",
    "push 29",
    "jmp superos_common_handler",
    ".global superos_int_stub_30",
    "superos_int_stub_30:",
    "push 30",
    "jmp superos_common_handler",
    ".global superos_int_stub_31",
    "superos_int_stub_31:",
    "push 0", // dummy error code: keeps the frame layout uniform
    "push 31",
    "jmp superos_common_handler",
    ".global superos_int_stub_32",
    "superos_int_stub_32:",
    "push 0", // dummy error code: keeps the frame layout uniform
    "push 32",
    "jmp superos_common_handler",
    ".global superos_int_stub_33",
    "superos_int_stub_33:",
    "push 0", // dummy error code: keeps the frame layout uniform
    "push 33",
    "jmp superos_common_handler",
    ".global superos_int_stub_34",
    "superos_int_stub_34:",
    "push 0", // dummy error code: keeps the frame layout uniform
    "push 34",
    "jmp superos_common_handler",
    ".global superos_int_stub_35",
    "superos_int_stub_35:",
    "push 0", // dummy error code: keeps the frame layout uniform
    "push 35",
    "jmp superos_common_handler",
    ".global superos_int_stub_36",
    "superos_int_stub_36:",
    "push 0", // dummy error code: keeps the frame layout uniform
    "push 36",
    "jmp superos_common_handler",
    ".global superos_int_stub_37",
    "superos_int_stub_37:",
    "push 0", // dummy error code: keeps the frame layout uniform
    "push 37",
    "jmp superos_common_handler",
    ".global superos_int_stub_38",
    "superos_int_stub_38:",
    "push 0", // dummy error code: keeps the frame layout uniform
    "push 38",
    "jmp superos_common_handler",
    ".global superos_int_stub_39",
    "superos_int_stub_39:",
    "push 0", // dummy error code: keeps the frame layout uniform
    "push 39",
    "jmp superos_common_handler",
    ".global superos_int_stub_40",
    "superos_int_stub_40:",
    "push 0", // dummy error code: keeps the frame layout uniform
    "push 40",
    "jmp superos_common_handler",
    ".global superos_int_stub_41",
    "superos_int_stub_41:",
    "push 0", // dummy error code: keeps the frame layout uniform
    "push 41",
    "jmp superos_common_handler",
    ".global superos_int_stub_42",
    "superos_int_stub_42:",
    "push 0", // dummy error code: keeps the frame layout uniform
    "push 42",
    "jmp superos_common_handler",
    ".global superos_int_stub_43",
    "superos_int_stub_43:",
    "push 0", // dummy error code: keeps the frame layout uniform
    "push 43",
    "jmp superos_common_handler",
    ".global superos_int_stub_44",
    "superos_int_stub_44:",
    "push 0", // dummy error code: keeps the frame layout uniform
    "push 44",
    "jmp superos_common_handler",
    ".global superos_int_stub_45",
    "superos_int_stub_45:",
    "push 0", // dummy error code: keeps the frame layout uniform
    "push 45",
    "jmp superos_common_handler",
    ".global superos_int_stub_46",
    "superos_int_stub_46:",
    "push 0", // dummy error code: keeps the frame layout uniform
    "push 46",
    "jmp superos_common_handler",
    ".global superos_int_stub_47",
    "superos_int_stub_47:",
    "push 0", // dummy error code: keeps the frame layout uniform
    "push 47",
    "jmp superos_common_handler",
    ".global superos_int_stub_64",
    "superos_int_stub_64:",
    "push 0", // dummy error code: keeps the frame layout uniform
    "push 64",
    "jmp superos_common_handler",
    ".global superos_int_stub_65",
    "superos_int_stub_65:",
    "push 0", // dummy error code: keeps the frame layout uniform
    "push 65",
    "jmp superos_common_handler",
    ".global superos_int_stub_255",
    "superos_int_stub_255:",
    "push 0", // dummy error code: keeps the frame layout uniform
    "push 255",
    "jmp superos_common_handler",
    ".global superos_common_handler",
    "superos_common_handler:",
    "push rax",
    "push rcx",
    "push rdx",
    "push rsi",
    "push rdi",
    "push r8",
    "push r9",
    "push r10",
    "push r11",
    "push rbp",
    "mov rbp, rsp", // rbp = frame pointer (base of saved registers)
    "and rsp, -16", // SysV stack alignment for the call
    "mov rdi, rbp", // handler is extern "sysv64": first arg in RDI
    "call superos_kernel_handler",
    "mov rsp, rbp",
    "pop rbp",
    "pop r11",
    "pop r10",
    "pop r9",
    "pop r8",
    "pop rdi",
    "pop rsi",
    "pop rdx",
    "pop rcx",
    "pop rax",
    "add rsp, 16", // pop vector + error code slots
    "iretq"
);

extern "C" {
    pub fn superos_int_stub_0();
    pub fn superos_int_stub_1();
    pub fn superos_int_stub_2();
    pub fn superos_int_stub_3();
    pub fn superos_int_stub_4();
    pub fn superos_int_stub_5();
    pub fn superos_int_stub_6();
    pub fn superos_int_stub_7();
    pub fn superos_int_stub_8();
    pub fn superos_int_stub_9();
    pub fn superos_int_stub_10();
    pub fn superos_int_stub_11();
    pub fn superos_int_stub_12();
    pub fn superos_int_stub_13();
    pub fn superos_int_stub_14();
    pub fn superos_int_stub_15();
    pub fn superos_int_stub_16();
    pub fn superos_int_stub_17();
    pub fn superos_int_stub_18();
    pub fn superos_int_stub_19();
    pub fn superos_int_stub_20();
    pub fn superos_int_stub_21();
    pub fn superos_int_stub_22();
    pub fn superos_int_stub_23();
    pub fn superos_int_stub_24();
    pub fn superos_int_stub_25();
    pub fn superos_int_stub_26();
    pub fn superos_int_stub_27();
    pub fn superos_int_stub_28();
    pub fn superos_int_stub_29();
    pub fn superos_int_stub_30();
    pub fn superos_int_stub_31();
    pub fn superos_int_stub_32();
    pub fn superos_int_stub_33();
    pub fn superos_int_stub_34();
    pub fn superos_int_stub_35();
    pub fn superos_int_stub_36();
    pub fn superos_int_stub_37();
    pub fn superos_int_stub_38();
    pub fn superos_int_stub_39();
    pub fn superos_int_stub_40();
    pub fn superos_int_stub_41();
    pub fn superos_int_stub_42();
    pub fn superos_int_stub_43();
    pub fn superos_int_stub_44();
    pub fn superos_int_stub_45();
    pub fn superos_int_stub_46();
    pub fn superos_int_stub_47();
    pub fn superos_int_stub_64();
    pub fn superos_int_stub_65();
    pub fn superos_int_stub_255();
}

/// Address of the assembly stub for `vector`.
/// Falls back to stub 0 for vectors that are never installed.
pub fn superos_stub_address(vector: u8) -> u64 {
    match vector {
        0 => superos_int_stub_0 as *const () as u64,
        1 => superos_int_stub_1 as *const () as u64,
        2 => superos_int_stub_2 as *const () as u64,
        3 => superos_int_stub_3 as *const () as u64,
        4 => superos_int_stub_4 as *const () as u64,
        5 => superos_int_stub_5 as *const () as u64,
        6 => superos_int_stub_6 as *const () as u64,
        7 => superos_int_stub_7 as *const () as u64,
        8 => superos_int_stub_8 as *const () as u64,
        9 => superos_int_stub_9 as *const () as u64,
        10 => superos_int_stub_10 as *const () as u64,
        11 => superos_int_stub_11 as *const () as u64,
        12 => superos_int_stub_12 as *const () as u64,
        13 => superos_int_stub_13 as *const () as u64,
        14 => superos_int_stub_14 as *const () as u64,
        15 => superos_int_stub_15 as *const () as u64,
        16 => superos_int_stub_16 as *const () as u64,
        17 => superos_int_stub_17 as *const () as u64,
        18 => superos_int_stub_18 as *const () as u64,
        19 => superos_int_stub_19 as *const () as u64,
        20 => superos_int_stub_20 as *const () as u64,
        21 => superos_int_stub_21 as *const () as u64,
        22 => superos_int_stub_22 as *const () as u64,
        23 => superos_int_stub_23 as *const () as u64,
        24 => superos_int_stub_24 as *const () as u64,
        25 => superos_int_stub_25 as *const () as u64,
        26 => superos_int_stub_26 as *const () as u64,
        27 => superos_int_stub_27 as *const () as u64,
        28 => superos_int_stub_28 as *const () as u64,
        29 => superos_int_stub_29 as *const () as u64,
        30 => superos_int_stub_30 as *const () as u64,
        31 => superos_int_stub_31 as *const () as u64,
        32 => superos_int_stub_32 as *const () as u64,
        33 => superos_int_stub_33 as *const () as u64,
        34 => superos_int_stub_34 as *const () as u64,
        35 => superos_int_stub_35 as *const () as u64,
        36 => superos_int_stub_36 as *const () as u64,
        37 => superos_int_stub_37 as *const () as u64,
        38 => superos_int_stub_38 as *const () as u64,
        39 => superos_int_stub_39 as *const () as u64,
        40 => superos_int_stub_40 as *const () as u64,
        41 => superos_int_stub_41 as *const () as u64,
        42 => superos_int_stub_42 as *const () as u64,
        43 => superos_int_stub_43 as *const () as u64,
        44 => superos_int_stub_44 as *const () as u64,
        45 => superos_int_stub_45 as *const () as u64,
        46 => superos_int_stub_46 as *const () as u64,
        47 => superos_int_stub_47 as *const () as u64,
        64 => superos_int_stub_64 as *const () as u64,
        65 => superos_int_stub_65 as *const () as u64,
        255 => superos_int_stub_255 as *const () as u64,
        _ => superos_int_stub_0 as *const () as u64,
    }
}
