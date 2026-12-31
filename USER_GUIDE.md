# SuperOS User Guide

Welcome to SuperOS — a small original x86-64 desktop operating
system (UEFI-first, written in Rust, no Linux underneath).
This guide covers running the release image, the desktop,
and the built-in applications.

## Running SuperOS

Build the release image (needs a Rust toolchain with the
`x86_64-unknown-uefi` target and Python 3):

```bash
scripts/build-release.sh
# produces artifacts/super-os-<version>-<codename>.img
# and artifacts/SHA256SUMS.txt
```

Boot it in QEMU with OVMF firmware:

```bash
qemu-system-x86_64 \
  -drive file=artifacts/super-os-1.1.0-stable.img,format=raw,if=ide,index=0 \
  -bios /usr/share/OVMF/OVMF_CODE_4M.fd \
  -m 256M -smp 4 -display default \
  -device AC97
```

Adding a second, blank disk (`if=ide,index=1`, 64 MiB) lets
the installer write a fresh SuperOS installation onto it —
see *Installing* below. After the boot verification the
desktop stays live on real keyboard/mouse input; type
`poweroff` in the Terminal to shut the machine down (a
real ACPI power-off — on a bare machine the system waits
for you, then powers down).

## The desktop

After boot you get the SuperOS desktop: icons on the left,
a taskbar with a **Start** button and a clock, and windows
that can be moved (drag the title bar), focused (click),
and closed (the × button at the top-right of the title bar).
Use the PS/2 mouse and keyboard; both are live.

Apps (double-click an icon, or use the Start menu):

- **Terminal** — a command shell (below).
- **Files** — browses the boot disk's EFI System Partition.
  Click a folder to enter it, `..` to go up, a file to view
  its contents.
- **About SuperOS** — version, configured user, network
- **Settings** — accent color picker; writes the choice back to `/SUPEROS.CFG`
  address, CPU, attached devices, and task counts.
- **SuperOS Installer** — runs the system installer (below).

## Terminal commands

| Command | Effect |
|---|---|
| `help` | List commands |
| `ver` | Print the SuperOS version |
| `ls` | List the ESP root (same view as Files) |
| `ip` | Show the IPv4 address and its source (DHCP or static fallback) |
| `note <text>` | Write `<text>` to `/NOTE.TXT` on the boot disk (creates or overwrites) |
| `del` | Delete `/NOTE.TXT` |
| `mkdir <dir>` | Create a directory on the ESP |
| `mv <src> <dst>` | Rename/move a file or directory |
| `rmdir <dir>` | Remove an empty directory |
| `install` | Run the installer (same as the Install app) |
| `switch <user>` | Switch current user profile |
| `poweroff` | Shut down the machine (ACPI S5) |

`note`/`del` are real file operations: the file persists on
the ESP and can be inspected in Files or from the host with
any FAT32 tool.

## Installing SuperOS to another disk

With a second disk attached (primary slave), either run
`install` in the Terminal or click **Install SuperOS** in
the Installer app. The installer partitions the target
disk (GPT), formats a FAT32 ESP, and copies the bootloader
and system files (`EFI/BOOT/BOOTX64.EFI`, `SUPEROS.TXT`,
`FONT.PSF`, `SUPEROS.CFG`). If the target already has a
SuperOS ESP it is verified instead of rewritten, and if the
primary GPT header is damaged it is restored from the
backup GPT. With no second disk the installer skips
cleanly — nothing is overwritten.

## Configuration (`/SUPEROS.CFG`)

The ESP ships a small provisioning file, read at boot:

```
user=builder
users=builder,alice,guest
accent=0
```

`user=` sets the user name shown in About. Unknown keys are
ignored; missing keys fall back to defaults (`user`).

`accent=` (0-5) selects the focused title-bar color. Change it
live from the Settings app (desktop icon or Start menu): the
choice is applied immediately and written back to
`/SUPEROS.CFG`, so it survives reboots.

`users=` lists the switchable profiles (comma-separated, up
to 4). `switch <user>` changes the current user and writes
the new `user=` back to `/SUPEROS.CFG`; names not in the
list are rejected.

## Networking

The kernel brings up the Intel e1000 NIC, runs DHCP, and
verifies ARP/ICMP/TCP against the gateway. If DHCP does not
answer, it falls back to a static SLIRP-style address
(`10.0.2.15/24`, gateway `10.0.2.2`) and continues booting;
the Terminal `ip` command shows which source was used.

## Troubleshooting

- **Nothing on screen** — the kernel draws to the GOP
  framebuffer; try `-display default` with UEFI firmware
  (OVMF). Serial boot markers require `-serial stdio` or a
  log file.
- **`install` says skipped** — no target disk on the
  primary slave channel (`if=ide,index=1`).
- **Clock shows 00:00:00 in automated runs** — expected in
  headless CI, where there is no physical input device
  activity; on a desktop with real devices the clock and
  input are live.

## Known limitations

- Single ESP on the primary IDE channel (LBA28 PIO).
- No package system yet; user profiles are switchable
  names only (no per-user home directory or isolation).
- Audio is PC speaker + AC'97 only; networking is
  kernel-side (no general socket API; ring-3 apps can
  round-trip a single UDP datagram via
  SYS_UDP_ROUNDTRIP). Ring-3 apps may read and write ESP
  files (SYS_READ_FILE / SYS_WRITE_FILE).
