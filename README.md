# SuperOS

An independent desktop operating system for x86_64 PCs and laptops, built
from scratch: `no_std` Rust kernel, UEFI-first boot, and an original desktop
environment developed milestone by milestone (M01 → M22). SuperOS does not
use the Linux kernel.

> **Status: M56 (SuperOS 1.9.0 Stable release) — complete. SuperOS 1.9.0 released.**
> The kernel boots as a UEFI application, logs over serial, parses the
> firmware memory map, draws to the GOP framebuffer, then installs its
> own GDT/IDT, remaps the PIC with a 100 Hz PIT timer, and enables its
> own identity-mapped page tables before exiting boot services.
> Boot-time self-tests (int3 exception path, timer IRQ counting) run
> in the QEMU/OVMF CI boot test; the serial marker `SUPEROS_BOOT_OK`
> A preemptive scheduler (M04) runs kernel workers plus a ring-3
> user task that enters via `SYSCALL` and exchanges IPC messages
> with the bootstrap task (M05), and a kernel heap carved from
> UEFI conventional memory serves as the global allocator (M06), a device registry + PS/2 keyboard driver sit on IOAPIC IRQ routing (M07), an ATA PIO driver mounts the boot disk's FAT32 ESP through a VFS (M08), ring-3 processes run in per-task page tables with fault containment and validated syscall pointers (M09), and a PCI/e1000 driver carries a small ARP/IPv4/ICMP/DHCP/UDP/TCP stack proven against a host echo server (M10), a GOP graphics engine renders 2D primitives and bitmap/PSF2 text from a back buffer (M11), a window manager/compositor paints a three-window desktop with focus, z-order, damage tracking and a PS/2 mouse cursor (M12), and the original SuperOS desktop shell adds icons, a taskbar with clock, a start menu, and per-app window contents — boot log, live ESP file listing, system info — all routed through one click handler (M13), and the M14 system applications make those windows work: a Terminal that executes commands (`help`, `ls`, `ip`, …) from real keyboard events, a Files app that navigates the ESP with live VFS listings and file views, an About page composed from system info, plus window dragging, working close buttons, and live PS/2 mouse/keyboard interrupt input (M14), and an audio subsystem that plays a PIT-channel-2 PC speaker boot jingle and streams generated stereo sine buffers through an AC'97 codec via bus-master DMA to completion (M15), plus ACPI power management that discovers RSDP/XSDT/FADT firmware tables (captured pre-ExitBootServices), parses the DSDT _S5 sleep types, probes the HPET, inventories PCI hardware, and powers the machine off with a real S5 soft-off at the end of boot (M16), and an installer that writes a fresh GPT + FAT32 ESP onto a second disk — streaming the bootloader and ESP payload across — repairs a lost primary GPT from its backup, and is proven end-to-end by byte-verifying the written image host-side and booting the installed disk (M17), and a full-system integration milestone that aggregates every subsystem into one verified report, drives the desktop through a live input-ring session (click-to-focus, type, execute), and holds a two-round mailbox IPC conversation with a ring-3 service application (M18), and its first packaged alpha release: canonical version identity, a Terminal `install` command that runs the installer from the shell, and a versioned, checksummed, host-verified release image built by CI (M19), and a beta release with a writable system: in-place FAT32 file create/delete from the Terminal (`note`/`del`), `/SUPEROS.CFG` provisioning applied to the shell user, and a GUI Install app that runs the installer from its window button (M20), capped by a release-candidate freeze: tick-bounded DHCP with static fallback proven by a degraded-network CI boot, an 8-round IPC soak, and a user guide (M21) — released as **SuperOS 1.0.0 Stable** with no functional delta from the RC tree (M22), and post-1.0 development opens with a fully mutable ESP filesystem — `mkdir`/`mv`/`rmdir` from the Terminal on the real FAT32 volume (M23), and a Settings app whose accent picker tints the shell live and writes `/SUPEROS.CFG` back to the ESP (M24), and user profiles — a `users=` list in `/SUPEROS.CFG` with a Terminal `switch` command that applies the profile in About and rewrites the current user (M25), and a ring-3 file syscall (`SYS_READ_FILE`) that lets user processes read ESP files — its second parked app also exposed and fixed a latent shared syscall user-RSP bug (M26) — released as **SuperOS 1.1.0 Stable** (M27), and post-1.1 development opens with a live interactive session — boot stays in the desktop on real PS/2 input until the Terminal `poweroff` command shuts the machine down (M28), and a ring-3 write syscall (`SYS_WRITE_FILE`) letting user processes create ESP files — proven by a write app the kernel read-back-verifies and cleans up (M29), and a ring-3 networking syscall (`SYS_UDP_ROUNDTRIP`) that round-trips UDP datagrams to a host echo service through the retained kernel stack — its arrival exposed and fixed a latent bug where syscall handlers ran with interrupts off (M30) — released as **SuperOS 1.2.0 Stable** (M31), and post-1.2 development opens with a ring-3 TCP round-trip syscall — user processes can open TCP connections to host echo services through the retained kernel stack, verified by a parked TCP app (M32) — released as **SuperOS 1.3.0 Stable** (M33), and post-1.3 development opens with a ring-3 TCP server syscall — user processes accept TCP connections on a listen port and echo payloads back, proven against a real host client over SLIRP hostfwd (M34), and a ring-3 ICMP ping syscall letting user processes measure round-trip time to a peer through the same retained stack (M35) — released as **SuperOS 1.4.0 Stable** (M36), and post-1.4 development opens with a ring-3 DNS resolver syscall — user processes resolve names through the SLIRP DNS service via the retained stack (M37), and a ring-3 TCP HTTP server syscall — user processes accept connections and serve real HTTP/1.0 responses to host clients over SLIRP hostfwd, the first four-argument syscall (M38), and a live desktop network indicator in the taskbar — status dot plus IPv4 address driven by the retained stack's gateway-resolution state (M39) — released as **SuperOS 1.5.0 Stable** (M40), and post-1.5 development opens with a ring-3 HTTP client syscall — user processes fetch real HTTP responses from host servers through the retained stack (M41), and a live Desktop System Monitor application — network identity, frame counters, and uptime refreshed from the retained stack in the interactive shell session (M42), and a ring-3 UDP server-echo syscall — user processes receive datagrams on a listen port and echo them back to the sender through the retained stack (M43) — released as **SuperOS 1.6.0 Stable** (M44), and post-1.6 development opens with a ring-3 file-append syscall — user processes extend ESP files in place without truncating them (M45) and enumerate directories through SYS_LIST_DIR — newline-joined ESP listings straight from a parked app (M46), and a Desktop Task Monitor app summarizing live scheduler state (running/ready/finished counts, tick totals) from the task table (M47) — released as **SuperOS 1.7.0 Stable** (M48), and post-1.7 development opens with a ring-3 file-stat syscall — user processes inspect ESP entries (size/cluster/attr) without opening them (M49), and rename/move ESP entries from ring 3 (M50), and create/remove directories (M51) — released as **SuperOS 1.8.0 Stable** (M52), and post-1.8 development opens by completing the ring-3 file lifecycle with a delete syscall (M53) and detailed (name/size/attr) directory listings (M54), and per-task working directories with relative path resolution in every file syscall (M55) — released as **SuperOS 1.9.0 Stable** (M56). See [`RELEASE_NOTES.md`](RELEASE_NOTES.md).
> The serial marker `SUPEROS_BOOT_OK`
> and emulator exit code 33 prove the full sequence. See [`docs/milestones/M27.md`](docs/milestones/M27.md) and [`docs/milestones/M28.md`](docs/milestones/M28.md) and [`docs/milestones/M29.md`](docs/milestones/M29.md) and [`docs/milestones/M30.md`](docs/milestones/M30.md) and [`docs/milestones/M31.md`](docs/milestones/M31.md) and [`docs/milestones/M32.md`](docs/milestones/M32.md) and [`docs/milestones/M33.md`](docs/milestones/M33.md) and [`docs/milestones/M34.md`](docs/milestones/M34.md) and [`docs/milestones/M35.md`](docs/milestones/M35.md) and [`docs/milestones/M36.md`](docs/milestones/M36.md) and [`docs/milestones/M37.md`](docs/milestones/M37.md) and [`docs/milestones/M38.md`](docs/milestones/M38.md) and [`docs/milestones/M39.md`](docs/milestones/M39.md) and [`docs/milestones/M40.md`](docs/milestones/M40.md) and [`docs/milestones/M41.md`](docs/milestones/M41.md) and [`docs/milestones/M42.md`](docs/milestones/M42.md) and [`docs/milestones/M43.md`](docs/milestones/M43.md) and [`docs/milestones/M44.md`](docs/milestones/M44.md) and [`docs/milestones/M45.md`](docs/milestones/M45.md) and [`docs/milestones/M46.md`](docs/milestones/M46.md) and [`docs/milestones/M47.md`](docs/milestones/M47.md) and [`docs/milestones/M48.md`](docs/milestones/M48.md) and [`docs/milestones/M49.md`](docs/milestones/M49.md) and [`docs/milestones/M50.md`](docs/milestones/M50.md) and [`docs/milestones/M51.md`](docs/milestones/M51.md) and [`docs/milestones/M52.md`](docs/milestones/M52.md) and [`docs/milestones/M53.md`](docs/milestones/M53.md) and [`docs/milestones/M54.md`](docs/milestones/M54.md) and [`docs/milestones/M55.md`](docs/milestones/M55.md) and [`docs/milestones/M56.md`](docs/milestones/M56.md).

## Architecture (current and planned)

```
SuperOS Desktop Experience      (shell + applications: M13-M14 complete)
Audio + Multimedia (PC speaker + AC97 DMA: M15 complete)
Power Management + Hardware Inventory (ACPI RSDP/FADT/_S5, HPET, S5 off: M16 complete)
Installer + Recovery (GPT/FAT32 writer, ATA PIO writes, backup-GPT repair: M17 complete)
Full-System Integration (subsystem report, live session, ring-3 app IPC: M18 complete)
1.0.0 Stable (final release gate, versioned stable artifact: M22 complete)
VFS Completeness (mkdir/mv/rmdir lifecycle on the real ESP: M23 complete)
Settings App + Config Persistence (accent theme, SUPEROS.CFG write-back: M24 complete)
User Profiles (users= list, switch command, config write-back: M25 complete)
Ring-3 File Syscall (SYS_READ_FILE + read-verify app: M26 complete)
1.1.0 Stable (final release gate, versioned stable artifact: M27 complete)
Interactive Session (live PS/2 desktop loop, Terminal poweroff -> ACPI S5: M28 complete)
Ring-3 File Write (SYS_WRITE_FILE + write-verify app: M29 complete)
Ring-3 Networking (SYS_UDP_ROUNDTRIP + UDP echo app: M30 complete)
1.4.0 Stable (final release gate, versioned stable artifact: M36 complete)
Ring-3 DNS Resolve (SYS_DNS_RESOLVE + example.com app: M37 complete)
Ring-3 TCP HTTP Server (SYS_TCP_SERVE_HTTP + real HTTP/1.0 replies: M38 complete)
Desktop Network Indicator (live taskbar dot + IPv4 from stack snapshot: M39 complete)
1.5.0 Stable (final release gate, versioned stable artifact: M40 complete)
Ring-3 HTTP Client (SYS_HTTP_GET + host-fetch app: M41 complete)
Desktop System Monitor (live network identity + frame counters app: M42 complete)
Ring-3 UDP Server Echo (SYS_UDP_SERVER_ECHO + hostfwd datagram proof: M43 complete)
1.6.0 Stable (final release gate, versioned stable artifact: M44 complete)
Ring-3 File Append (SYS_APPEND_FILE + seed/append/readback app: M45 complete)
Ring-3 Directory List (SYS_LIST_DIR + root listing app: M46 complete)
Desktop Task Monitor (live scheduler summary app: M47 complete)
1.7.0 Stable (final release gate, versioned stable artifact: M48 complete)
Ring-3 File Stat (SYS_FILE_STAT + size/attr proof app: M49 complete)
Ring-3 File Rename (SYS_RENAME_FILE + move proof app: M50 complete)
Ring-3 Mkdir/Rmdir (SYS_MKDIR/SYS_RMDIR + three-stage proof app: M51 complete)
SuperOS 1.8.0 Stable (final release gate, versioned stable artifact: M52 complete)
Ring-3 File Delete (SYS_DELETE_FILE + delete proof app: M53 complete)
Ring-3 Detailed Listing (SYS_LIST_DIR_DETAILED + records proof app: M54 complete)
Per-Task Working Directory (SYS_CHDIR/SYS_GETCWD + relative-path proof app: M55 complete)
SuperOS 1.9.0 Stable (final release gate, versioned stable artifact: M56 complete)
  Desktop shell | compositor/window manager | applications
System Services                 (integrated under M18: storage, network, audio, power, installer)
  Audio | network | storage | input | device management
SuperOS Kernel                  (this crate, `kernel/`)
  Memory | scheduler | syscalls/IPC | VFS | drivers | security
Hardware Abstraction Layer
  CPU | GPU (GOP framebuffer) | RAM | storage | USB
Physical hardware / UEFI firmware
```

| Component          | Technology                              |
| ------------------ | --------------------------------------- |
| Kernel             | Rust `#![no_std]`, zero dependencies    |
| CPU architecture   | x86_64                                  |
| Boot               | UEFI (custom Rust loader path)          |
| Memory pages       | 4 KiB                                   |
| Interrupts         | IDT / APIC (M02+)                       |
| Graphics           | GOP linear framebuffer → GPU drivers    |
| Filesystem         | VFS + FAT32 read path live (M08)        |
| Testing            | Rust unit tests + QEMU/OVMF boot tests  |
| CI/CD              | GitHub Actions                          |

Rust is the primary OS language. Assembly is used only where CPU-specific
operations require it; Python only for build tooling. See [`ROADMAP.md`](ROADMAP.md)
for the full milestone plan and [`AGENTS.md`](AGENTS.md) for development rules.

## Repository layout

```
SuperOS/
├── kernel/                 # the no_std kernel crate (lib + UEFI binary)
│   └── src/
│       ├── lib.rs          # pure logic: pixel packing, memory-map summary
│       └── main.rs         # UEFI entry point, serial, GOP, ExitBootServices
├── tools/
│   └── build_image.py      # stdlib-only GPT + FAT32 ESP image builder
├── scripts/
│   ├── build-image.sh      # build kernel + disk image
│   └── boot-test.sh        # QEMU/OVMF boot test (checks serial marker)
├── docs/
│   ├── audit/              # Phase 0 repository audit
│   └── milestones/         # per-milestone scope and evidence reports
├── artifacts/              # built images (git-ignored, CI uploads them)
└── .github/workflows/      # CI: fmt, clippy, tests, build, QEMU boot
```

## Building

Prerequisites: Rust (the exact toolchain is pinned in
[`rust-toolchain.toml`](rust-toolchain.toml): 1.85.1 + the
`x86_64-unknown-uefi` target), Python 3. No other tools are needed to
produce the bootable image.

```bash
./scripts/build-image.sh
# -> artifacts/super-os-uefi.img  (GPT disk image, FAT32 ESP, EFI/BOOT/BOOTX64.EFI)
```

Equivalent manual steps:

```bash
cargo build --release --target x86_64-unknown-uefi -p superos-kernel
python3 tools/build_image.py \
  target/x86_64-unknown-uefi/release/superos-kernel.efi \
  artifacts/super-os-uefi.img
```

## Booting in QEMU

Requires `qemu-system-x86_64` and OVMF firmware (Debian/Ubuntu packages
`qemu-system-x86` and `ovmf`; paths auto-detected, or set `OVMF_CODE` /
`OVMF_VARS`):

```bash
./scripts/boot-test.sh artifacts/super-os-uefi.img boot.log
cat boot.log   # look for SUPEROS_BOOT_OK
```

CI performs the same boot test on every push and uploads the image, its
SHA-256 checksum, and the serial boot log as workflow artifacts.

## Testing and quality gates

```bash
cargo fmt --all --check                                        # formatting
cargo clippy --target x86_64-unknown-uefi -p superos-kernel -- -D warnings
cargo test -p superos-kernel --lib                             # host unit tests
```

Rules: no milestone is marked complete without evidence (test output,
boot log, image hash) recorded in `docs/milestones/`. Boot success is
never claimed without an actual boot log.

## License

MIT — see [`LICENSE`](LICENSE).
