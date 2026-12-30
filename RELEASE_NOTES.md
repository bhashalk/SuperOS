# SuperOS 0.20.0-beta — Release Notes

**M20 Beta Release.** Builds on the M19 alpha artifact
(versioned, checksummed, host-verified) with a writable
system: the VFS creates and deletes real files on the ESP,
`/SUPEROS.CFG` provisioning configures the shell user, and
a GUI Install app drives the system installer. Version
identity lives in lib constants (`SUPEROS_VERSION_*` in
`kernel/src/lib.rs`, mirrored by `kernel/Cargo.toml`) and
is shown by the boot banner, the terminal `ver` command,
window titles, and the About window.

## Running it

```bash
scripts/build-release.sh        # or use the CI artifact
qemu-system-x86_64 \
  -drive file=artifacts/super-os-0.20.0-beta.img,format=raw,if=ide,index=0 \
  -bios /usr/share/OVMF/OVMF_CODE_4M.fd \
  -m 256M -smp 4 -display default
```

CI proves the image twice per run: it boots the source image
and installs onto a blank disk (M17), byte-verifies the
installed copy host-side, then boots the installed disk —
every run ending in a real ACPI S5 power-off. The boot-test
gate requires the full M08–M20 verification chain
(`M20: beta verified ok=true`, subsystems 17/17).

## What's in the beta

- **Boot & kernel core (M01–M06):** UEFI-first Rust `no_std`
  kernel; GDT/IDT, identity paging, PIC/PIT + LAPIC
  preemption, SMP AP bring-up, heap from UEFI memory map.
- **Devices (M07):** IOAPIC IRQ routing, PS/2 keyboard/mouse.
- **Storage & VFS (M08, M17):** ATA PIO driver, GPT parsing,
  FAT32 ESP with a path-based VFS; a GPT/FAT32 *writer* and
  installer that partitions a target disk, formats it, and
  streams the ESP payload across; backup-GPT recovery when
  the primary header is lost. From the desktop, the
  Terminal `install` command runs the same installer (M19).
- **Beta features (M20):** in-place FAT32 file writes via
  the Terminal (`note <text>` creates/overwrites
  `/NOTE.TXT`, `del` removes it; chains freed/reallocated
  in both FATs, FSInfo maintained); `/SUPEROS.CFG`
  (`user=…`, `accent=…`) shipped on the ESP, copied by the
  installer, and applied to the shell user shown in About;
  a GUI Install app (start menu + desktop icon) whose
  button runs the same M17 installer phase and reports
  status on the window.
- **Processes (M05, M09):** ring-3 tasks in per-task page
  tables, SYSCALL ABI (write/yield/getpid/IPC/exit), mailbox
  IPC, fault containment for bad user pointers.
- **Networking (M10):** PCI + e1000, ARP/IPv4/ICMP/DHCP/UDP/
  TCP client proven against a host echo server.
- **Graphics & desktop (M11–M14):** GOP framebuffer engine,
  PSF2 text, window manager/compositor, desktop shell with
  Terminal (live commands), Files (ESP navigation), About.
- **Audio (M15):** PC-speaker jingle + AC'97 DMA playback.
- **Power (M16):** ACPI RSDP/XSDT/FADT discovery captured
  pre-ExitBootServices, DSDT `_S5` handling, HPET/PCI
  inventory, real S5 soft-off.
- **Integration (M18):** aggregated subsystem report,
  live input-ring session, ring-3 service app IPC rounds.

## Known limitations (beta)

- The desktop is exercised by scripted CI sessions plus the
  live ring path; there is no persistent user session model,
  window content beyond the four built-in apps, or bundled
  third-party applications. File writes are single-file
  create/overwrite/delete (no rename, no directories).
- Storage is a single ESP on the primary IDE channel
  (LBA28 PIO); the installer triggers on target-disk
  presence or the Terminal `install` command.
- Networking is kernel-side polling (no user socket API);
  audio output devices are PC speaker + AC'97 only.
- `/SUPEROS.CFG` is read-only provisioning (no settings
  GUI yet); no package system or multi-user support yet
  (post-beta roadmap).

## Verification

- 132 host unit tests (`cargo test -p superos-kernel --lib`),
  clippy `-D warnings` on the UEFI target, `cargo fmt` —
  all in CI on every push.
- Boot proof is CI-only (QEMU/OVMF): source boot, install,
  host byte-verification of the installed image, and
  installed-disk boot, each gating on the full milestone
  marker chain and QEMU exit code 0 (ACPI S5).
- Milestone history: `docs/milestones/M01.md` … `M19.md`.
