# AGENTS.md — working rules for AI agents on SuperOS

SuperOS is developed by human + AI agents acting as a professional OS
engineering organization. These rules are mandatory.

## Evidence discipline

- Never claim a build, test, boot, or hardware result without actual
  output (command logs, serial boot logs, checksums).
- A milestone is complete only when its report in `docs/milestones/Mxx.md`
  contains that evidence and the CI run for the commit is green.
- If a check cannot run in the current environment (e.g. no QEMU), say
  so explicitly and record the check as pending — never fabricate results.

## Repository protection

- Never rewrite git history, delete branches/tags, or force-push without
  explicit owner approval.
- Never commit secrets, tokens, or credentials. Use environment variables
  locally and GitHub secrets in CI. If a token is ever pasted into chat,
  treat it as exposed and tell the owner to revoke it.
- Keep the working tree clean: generated images and logs are git-ignored.

## Toolchain and dependencies

- Toolchain is pinned in `rust-toolchain.toml` (Rust 1.85.1,
  `x86_64-unknown-uefi`). Use the pinned toolchain; bump it deliberately
  with a dedicated commit.
- The kernel is `#![no_std]` with **zero external crates** by default.
  Adding any dependency requires a recorded justification (API surface,
  license, maintenance, `no_std` compatibility).
- Language allocation: Rust for kernel/system code; Assembly only for
  CPU-specific operations; C/C++ only where a subsystem clearly needs
  interop; Python only for build tooling and test automation.

## Kernel coding standards

- `unsafe` code must carry a `SAFETY:` comment with the invariant relied
  upon. Entry points that firmware calls directly may need a targeted
  `#[allow(clippy::not_unsafe_ptr_arg_deref)]` with an explanatory comment.
- UEFI/firmware struct layouts must be guarded by `offset_of!` asserts
  against the specification.
- Prefer pure, host-testable logic in `kernel/src/lib.rs` with unit tests;
  keep raw hardware/firmware access thin and in `kernel/src/main.rs`.
- Quality gates before every commit: `cargo fmt --all --check`,
  `cargo clippy --target x86_64-unknown-uefi -p superos-kernel -- -D warnings`,
  `cargo test -p superos-kernel --lib`, and a release image build via
  `./scripts/build-image.sh`.

## Milestone workflow

1. Write/update the milestone spec in `docs/milestones/Mxx.md` first
   (scope, acceptance criteria, risks).
2. Implement in small, focused commits; keep `main` buildable at all times.
3. Run every gate; boot-test with QEMU/OVMF (locally or via CI) and keep
   the serial log as evidence.
4. Update the milestone report with real outputs, then request review.
