# SuperOS 1.9.0 — Release Notes

**M56 — SuperOS 1.9.0 Stable.** The ring-3 file-management
completion release, built on the 1.8.0 base:

- **M53** adds `SYS_DELETE_FILE`: ring-3 apps delete ESP
  files, completing the file lifecycle (create, write,
  append, read, stat, rename, delete, mkdir, rmdir, list).
- **M54** adds `SYS_LIST_DIR_DETAILED`: ring-3 apps receive
  full directory records (name, size, first cluster,
  attribute), checksummed against the kernel's own listing.
- **M55** adds per-task working directories
  (`SYS_CHDIR`/`SYS_GETCWD`): every file syscall resolves
  relative paths against the calling task's cwd, proven by
  a three-stage mkdir/chdir/write/read/rmdir app.

`artifacts/super-os-1.9.0-stable.img` with SHA256SUMS.

# SuperOS 1.8.0 — Release Notes

**M52 — SuperOS 1.8.0 Stable.** The ring-3 file-management
release, built on the 1.7.0 base:

- **M49** adds `SYS_FILE_STAT`: ring-3 apps inspect ESP
  entries (size, first cluster, attribute) without opening
  them, proven by a seed/stat/read-back parked app.
- **M50** adds `SYS_RENAME_FILE`: ring-3 apps rename/move
  ESP entries, proven byte-exact across the rename.
- **M51** adds `SYS_MKDIR`/`SYS_RMDIR`: ring-3 apps create
  and remove empty directories, proven by a three-stage
  mkdir/seed/read/rmdir protocol.

`artifacts/super-os-1.8.0-stable.img` with SHA256SUMS.

# SuperOS 1.7.0 — Release Notes

**M48 — SuperOS 1.7.0 Stable.** The ring-3 file-services
and task-visibility release, built on the 1.6.0 base:

- **M45** adds `SYS_APPEND_FILE`: ring-3 apps extend ESP
  files in place (creating them when missing), with the
  FAT32 layer filling the tail cluster read-modify-write
  and extending the chain — proven by seed/append/read-back
  from a parked app.
- **M46** adds `SYS_LIST_DIR`: ring-3 apps enumerate ESP
  directories as newline-joined name listings, proven
  against the boot ESP root from a parked app.
- **M47** adds the Desktop Task Monitor app: live scheduler
  state (running/ready/finished/faulted counts, tick and
  switch totals, top task) refreshed from the task table
  every second in the interactive session.

`artifacts/super-os-1.7.0-stable.img` with SHA256SUMS.

# SuperOS 1.6.0 — Release Notes

**M44 — SuperOS 1.6.0 Stable.** The ring-3 networking
release, built on the 1.5.0 base:

- **M41** adds `SYS_HTTP_GET`: ring-3 apps fetch real
  HTTP/1.0 responses from host servers through the retained
  stack, proven byte-for-byte against a host HTTP server.
- **M42** adds the Desktop System Monitor app: network
  identity, live TX/RX frame counters, and uptime refreshed
  from the retained stack in the interactive session.
- **M43** adds `SYS_UDP_SERVER_ECHO`: ring-3 apps receive
  UDP datagrams on a listen port and echo them back to the
  sender, proven against a real host client over SLIRP
  hostfwd.

`artifacts/super-os-1.6.0-stable.img` with SHA256SUMS.

# SuperOS 1.5.0 — Release Notes

**M40 — SuperOS 1.5.0 Stable.** The ring-3 services and live
desktop release, built on the 1.4.0 base:

- **M37** adds `SYS_DNS_RESOLVE`: ring-3 apps resolve names
  through the SLIRP DNS service via the retained stack,
  proven by resolving `example.com` from a parked app.
- **M38** adds `SYS_TCP_SERVE_HTTP`: the first four-argument
  syscall; ring-3 apps accept TCP connections and serve
  real HTTP/1.0 responses, proven against a host client
  over SLIRP hostfwd.
- **M39** adds the desktop network indicator: a live
  taskbar status dot + IPv4 address driven by the stack's
  gateway-resolution state, repainted in the session loop.

`artifacts/super-os-1.5.0-stable.img` with SHA256SUMS.

# SuperOS 1.4.0 — Release Notes

**M36 — SuperOS 1.4.0 Stable.** The ring-3 TCP server release,
built on the 1.3.0 base:

- **M34** adds `SYS_TCP_SERVER_ECHO`: `TcpClient` gains a
  passive-open listener, and ring-3 apps can accept TCP
  connections on a listen port, echo payloads back, and
  close gracefully — proven against a real host client over
  QEMU SLIRP hostfwd in both boots. A correct RST for SYNs
  to unbound ports keeps forwarded connects honest.
- **M35** adds `SYS_ICMP_PING`: ring-3 apps measure ICMP
  round-trip time to any peer through the retained stack.

`artifacts/super-os-1.4.0-stable.img` with SHA256SUMS.

# SuperOS 1.3.0 — Release Notes

**M33 — SuperOS 1.3.0 Stable.** The ring-3 networking release,
built on the 1.2.0 base:

- **M32** adds `SYS_TCP_ROUNDTRIP`: ring-3 apps open real TCP
  connections through the retained kernel stack — connect,
  send, bounded echo wait, close — proven by a parked TCP app
  that verifies the echoed bytes byte-for-byte and reports
  back over IPC. User processes now have full TCP/IP.

`artifacts/super-os-1.3.0-stable.img` with SHA256SUMS.

# SuperOS 1.2.0 — Release Notes

**M31 — SuperOS 1.2.0 Stable.** The interactive-session
release, built on the 1.1.0 base:

- **M28** makes boot end where a user session begins: the
  desktop stays live on real PS/2 input after verification,
  and the Terminal's new `poweroff` command shuts the
  machine down through ACPI S5. CI proves the path by
  typing `poweroff` through the QEMU monitor.
- **M29** adds `SYS_WRITE_FILE`: ring-3 apps create ESP
  files through a validated, copy-in syscall, proven by a
  write-verify app the kernel read-back-checks and cleans
  up after.
- **M30** adds `SYS_UDP_ROUNDTRIP`: ring-3 apps exchange a
  UDP datagram with a host echo service through the
  retained kernel stack and verify the echoed bytes.
  Getting there exposed a latent kernel bug — syscall
  entry cleared IF via SFMASK and the stub never
  re-enabled it, so tick-bounded waits inside handlers
  could never time out; the stub now `sti`s before
  dispatch.

Everything from 1.1.0 carries over, now 23 subsystems in
the boot report, with the full M08–M31 gate chain proven
by CI on every push (both boot runs plus the
degraded-network boot). Version identity lives in lib
constants (`SUPEROS_VERSION_*` in `kernel/src/lib.rs`,
mirrored by `kernel/Cargo.toml`); the release artifact is
`artifacts/super-os-1.2.0-stable.img` with SHA256SUMS.

# SuperOS 1.2.0 — Development Notes

**M28 — Interactive session.** Boot no longer ends with an
immediate power-off: after verification the desktop stays
live, driven by real PS/2 keyboard/mouse interrupts, and
the Terminal gains a `poweroff` command whose submission
shuts the machine down through ACPI S5. The headless CI
boots prove the whole path by typing `poweroff` through
the QEMU monitor (`scripts/sendkeys.py`) — the same code
path a user's keystrokes take. Version identity flips to
**1.2.0 / Dev** for this cycle.

**M29 — Ring-3 file write.** `SYS_WRITE_FILE` (nr 7) lets
ring-3 processes create-or-overwrite ESP files: the payload
is copied into the kernel, the volume is mounted fresh per
call, and the write goes through the same FAT32 create path
as the shell's `note` command. A new write-verify app
(task 10) writes a 36-byte probe to `/M29OUT.TXT`; the
kernel recomputes its checksum from the IPC report, reads
the file back byte-exact, and deletes it again so the ESP
keeps its shipped shape. The boot report grows to 22
subsystems.

**M30 — Ring-3 networking.** `SYS_UDP_ROUNDTRIP` (nr 8)
sends one UDP datagram from ring 3 through the retained
kernel stack (`NET_STACK`, stored by the M10 phase) and
waits, bounded, for the reply, writing it back over the
user buffer. A twelfth task runs the echo app: it
round-trips a 22-byte probe to the host UDP echo service
(10.0.2.2:10008 via SLIRP; CI's echo server gained a UDP
thread), verifies the echoed bytes in its own buffer, and
reports over the usual parked-app IPC protocol. The hunt
for a degraded-boot wedge exposed a latent kernel bug
with real reach: `SYSCALL` entry clears IF via SFMASK and
the stub never re-enabled it, so tick-bounded waits
inside handlers could never time out (earlier handlers
survived on instant successes); the stub now `sti`s
before dispatch. Report grows to 23 subsystems.

# SuperOS 1.1.0 — Release Notes

**M27 — SuperOS 1.1.0 Stable.** The post-1.0 feature
release, built milestone by milestone on the 1.0.0 base:

- **M23** completes the writable ESP filesystem: Terminal
  `mkdir`/`mv`/`rmdir` on the real FAT32 volume.
- **M24** adds the Settings app: six accent colors applied
  live to the focused title bars and written back to
  `/SUPEROS.CFG`.
- **M25** adds user profiles: a `users=` list and a
  Terminal `switch` command that applies the profile (About
  follows) and rewrites the current user.
- **M26** adds `SYS_READ_FILE`: ring-3 apps read ESP files
  through a range-validated syscall, proven by a second
  user app whose byte count and checksum the kernel
  recomputes and matches. That app also exposed — and M26
  fixed — a latent shared syscall user-RSP bug that could
  return a preempted handler with another task's stack
  pointer.

Everything from 1.0.0 carries over (verified boot, storage
with writes, installer + recovery, isolation, networking
with degraded fallback, graphics/windowing/desktop, audio,
ACPI power-off), now 21 subsystems in the boot report. CI
proves the whole chain on every push, including both boot
runs behind the `M27: stable verified` gate and the
degraded-network boot. Version identity lives in lib
constants (`SUPEROS_VERSION_*` in `kernel/src/lib.rs`,
mirrored by `kernel/Cargo.toml`); the release artifact is
`artifacts/super-os-1.1.0-stable.img` with `SHA256SUMS.txt`.

# SuperOS 1.1.0 — Development (M23–M24)

Post-1.0 development. **M23** completes the writable ESP
filesystem: the Terminal gains `mkdir`, `mv`, and `rmdir`
backed by real FAT32 directory creation, rename (including
cross-directory moves and file replacement), and empty-only
directory removal — verified end-to-end at boot on the real
ESP (net-zero lifecycle) and by two new host tests. The
system report grows to 18 verified subsystems. **M24** adds
the Settings app: six accent colors applied live to the
focused title bars and written back to `/SUPEROS.CFG` on the
ESP (report now 19 subsystems). **M25** adds user profiles:
a `users=` list in `/SUPEROS.CFG` and a Terminal `switch`
command that applies the profile (About follows) and writes
the current user back (report now 20 subsystems). **M26**
adds `SYS_READ_FILE`: ring-3 apps read ESP files through a
range-validated syscall (fresh mount per call), proven by a
second user app whose byte count and checksum the kernel
recomputes and matches — and which shook out a latent
shared syscall user-RSP bug, fixed per-task (report now 21
subsystems). Next: the 1.1.0 release (M27).

# SuperOS 1.0.0 — Release Notes

**M22 — SuperOS 1.0 Stable.** The first stable release,
cut from the M21 release-candidate tree with no functional
changes beyond the version identity (1.0.0, codename
Stable) and the final `M22: stable verified` gate line.
Everything is proven end-to-end in CI on every push:
boot, storage/VFS with writes, installer + recovery
host-verified byte-for-byte, ring-3 isolation and IPC
soak, networking (DHCP plus a degraded-no-DHCP boot),
graphics/windowing/desktop, audio, ACPI power-off, and
the versioned, checksummed release artifact. Version
identity lives in lib constants (`SUPEROS_VERSION_*` in
`kernel/src/lib.rs`, mirrored by `kernel/Cargo.toml`) and
is shown by the boot banner, the terminal `ver` command,
window titles, and the About window.

## Running it

```bash
scripts/build-release.sh        # or use the CI artifact
qemu-system-x86_64 \
  -drive file=artifacts/super-os-1.0.0-stable.img,format=raw,if=ide,index=0 \
  -bios /usr/share/OVMF/OVMF_CODE_4M.fd \
  -m 256M -smp 4 -display default
```

CI proves the image twice per run: it boots the source image
and installs onto a blank disk (M17), byte-verifies the
installed copy host-side, then boots the installed disk —
every run ending in a real ACPI S5 power-off. The boot-test
gate requires the full M08–M22 verification chain
(`M22: stable verified ok=true`, subsystems 17/17), and
an extra CI boot with an unanswered DHCP server proves
the degraded-network path
(`scripts/degraded-network-test.sh`).

## What's in 1.0.0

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
- **1.0.0 Stable (M22):** version identity 1.0.0 Stable;
  final release gate line; tagged `v1.0.0`. No functional
  delta from RC1 (0.21.0) — the candidate tree is the
  stable tree.
- **Release-candidate hardening (M21):** feature freeze;
  DHCP/ARP timeouts are tick-bounded with a static-address
  fallback and a `M21: degraded networking` boot marker;
  8-round IPC soak against the ring-3 service app (edge
  args 0 and 0xFFFFFFFF included) plus a 256-round
  host-side protocol soak test; `USER_GUIDE.md`.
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

## Known limitations (1.0.0)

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

- 133 host unit tests (`cargo test -p superos-kernel --lib`),
  clippy `-D warnings` on the UEFI target, `cargo fmt` —
  all in CI on every push.
- Boot proof is CI-only (QEMU/OVMF): source boot, install,
  host byte-verification of the installed image, and
  installed-disk boot, each gating on the full milestone
  marker chain and QEMU exit code 0 (ACPI S5).
- Milestone history: `docs/milestones/M01.md` … `M19.md`.
