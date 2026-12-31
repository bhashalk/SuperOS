# SuperOS Roadmap

A bootable, installable, independent x86_64 desktop OS — own kernel, own
boot path, own desktop — built by milestones. No milestone is marked
complete without verified evidence (build logs, test results, boot logs
recorded in `docs/milestones/`).

| Milestone | Target                              | Status |
| --------- | ----------------------------------- | ------ |
| M00       | Read-only repository audit          | ✅ Preliminary audit done (`docs/audit/`) |
| M01       | Kernel Foundation (UEFI boot)       | ✅ Complete (CI run 52697280885) |
| M02       | CPU Foundations (GDT/IDT, paging)   | ✅ Complete (CI run 52699347681) |
| M03       | CPU Architecture and SMP            | ✅ Complete (CI run 52702746810) |
| M04       | Process and Thread Scheduler        | ✅ Complete (CI run 52703688629) |
| M05       | System Calls and IPC                | ✅ Complete (CI run 52706156067) |
| M06       | Kernel Heap and Memory Hardening    | ✅ Complete (CI run 52708103753) |
| M07       | Driver Framework                    | ✅ Complete (CI run 52710056461) |
| M08       | Storage and VFS (FAT32 first)       | ✅ Complete (CI run 52711868330) |
| M09       | Process Isolation and Security      | ✅ Complete (CI run 52713970369) |
| M10       | Networking Stack                    | ✅ Complete (CI run 52716527539) |
| M11       | Graphics and Display Engine         | ✅ Complete (CI run 52740745055) |
| M12       | Window Manager and Compositor       | ✅ Complete (CI run 52741861536) |
| M13       | Original SuperOS Desktop            | ✅ Complete (CI run 52743817707) |
| M14       | System Applications                 | ✅ Complete (CI run 52745885349) |
| M15       | Audio and Multimedia                | ✅ Complete (CI run 52749686937) |
| M16       | Power Management and Hardware Support | ✅ Complete (CI run 52754200914) |
| M17       | Installer and Recovery              | ✅ Complete (CI run 52761554062) |
| M18       | Full System Integration             | ✅ Complete (CI run 52764138005) |
| M19       | Alpha Release                       | ✅ Complete (CI run 52765632326) |
| M20       | Beta Release                        | ✅ Complete (CI run 52778691372) |
| M21       | Release Candidate                   | ✅ Complete (CI run 52780651203) |
| M22       | SuperOS 1.0 Stable                  | ✅ Complete (CI run 52781544160) — **1.0.0 released** |
| M23       | VFS Completeness (mkdir/mv/rmdir)   | ✅ Complete (CI run 52784739977) |
| M24       | Settings App + Config Persistence   | ✅ Complete (CI run 52787884991) |
| M25       | User Profiles                       | ✅ Complete (CI run 52791088930) |
| M26       | Ring-3 File Syscall                 | ✅ Complete (CI run 52793855835) |
| M27       | SuperOS 1.1.0 Release               | ✅ Complete (CI run 52795234658) — **1.1.0 released** |
| M28       | Interactive Session                 | ✅ Complete (CI run 52879455223) — SuperOS 1.2.0 Dev |
| M29       | Ring-3 File Write Syscall           | ✅ Complete (CI run 52880879103) — SuperOS 1.2.0 Dev |
| M30       | Ring-3 Networking Syscall           | ✅ Complete (CI run 52884409031) — SuperOS 1.2.0 Dev |
| M31       | SuperOS 1.2.0 Release               | ✅ Complete (CI run 52885513557) — **1.2.0 released** |
| M32       | Ring-3 TCP Syscall                | ✅ Complete (CI run 52887617904) — SuperOS 1.3.0 Dev |
| M33       | SuperOS 1.3.0 Release             | ✅ Complete (CI run 52889316253) — **1.3.0 released** |
| M34       | Ring-3 TCP Server Syscall         | ✅ Complete (CI run 52906578085) — SuperOS 1.4.0 Dev |
| M35       | Ring-3 ICMP Ping Syscall          | ✅ Complete (CI run 52907348221) — SuperOS 1.4.0 Dev |
| M36       | SuperOS 1.4.0 Release             | ✅ Complete (CI run 52908071216) — **1.4.0 released** |
| M37       | Ring-3 DNS Resolve Syscall        | ✅ Complete (CI run 52913549018) — SuperOS 1.5.0 Dev |
| M38       | Ring-3 TCP HTTP Server Syscall    | ✅ Complete (CI run 52916195686) — SuperOS 1.5.0 Dev |
| M39       | Desktop Network Indicator         | ✅ Complete (CI run 52917860961) — SuperOS 1.5.0 Dev |
| M40       | SuperOS 1.5.0 Release             | ✅ Complete (CI run 52919044134) — **1.5.0 released** |
| M41       | Ring-3 HTTP Client Syscall        | ✅ Complete (CI run 52923693313) — SuperOS 1.6.0 Dev |
| M42       | Desktop System Monitor            | ✅ Complete (CI run 52925083809) — SuperOS 1.6.0 Dev |
| M43       | Ring-3 UDP Server Echo Syscall    | ✅ Complete (CI run 52926898425) — SuperOS 1.6.0 Dev |
| M44       | SuperOS 1.6.0 Release             | ✅ Complete (CI run 52927852527) — **1.6.0 released** |
| M45       | Ring-3 File Append Syscall        | ✅ Complete (CI run 52929973459) — SuperOS 1.7.0 Dev |
| M46       | Ring-3 Directory List Syscall     | ✅ Complete (CI run 52931328294) — SuperOS 1.7.0 Dev |
| M47       | Desktop Task Monitor              | ✅ Complete (CI run 52932474075) — SuperOS 1.7.0 Dev |
| M48       | SuperOS 1.7.0 Release             | ✅ Complete (CI run 52933524925) — **1.7.0 released** |
| M49       | Ring-3 File Stat Syscall          | ✅ Complete (CI run 52936551602) — SuperOS 1.8.0 Dev |
| M50       | Ring-3 File Rename Syscall        | ✅ Complete (CI run 52937762447) |
| M51       | Ring-3 Mkdir/Rmdir Syscalls       | ✅ Complete (CI run 52941590036) |
| M52       | SuperOS 1.8.0 Release             | ✅ Complete (CI run 52942630517) — **1.8.0 released** |
| M53       | Ring-3 File Delete Syscall        | ✅ Complete (CI run 52946909860) — SuperOS 1.9.0 Dev |
| M54       | Detailed Directory Listing        | ✅ Complete (CI run 52948100498) |
| M55       | Per-Task Working Directory        | ✅ Complete (CI run 52950694502) |
| M56       | SuperOS 1.9.0 Release             | ✅ Complete (CI run 52951803214) — **1.9.0 released** |

## Notes

- **Phase 0 outcome:** the previously referenced SuperOS repository and
  its historical M01/M02 commits could not be located or verified, so by
  owner decision development restarts cleanly at M01 with evidence-based
  gates. Details in `docs/audit/Phase0-preliminary-audit.md`.
- **Boot & testing:** QEMU + OVMF with serial-log verification, unit
  tests on the host, and (from M19) real-hardware validation.
- **Releases:** bootable USB images with SHA-256 checksums, only after
  the release gates for that milestone pass.
