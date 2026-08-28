#!/usr/bin/env bash
# rp/mayhem/build.sh — build 0vercl0k/rp (rp++, a ROP/JOP gadget finder for PE/ELF/Mach-O
# x86/x64/ARM/ARM64 binaries) as the fuzz target, plus a clean normal-flags binary for the
# golden-output functional suite (mayhem/test.sh).
#
# Target (ported from the retired integration, name kept: rp-lin-x86_64):
#   rp-lin-x86_64 — FILE-INPUT (CLI). `rp-lin --file <path>` opens the file, sniffs its executable
#   format (ELF/PE/Mach-O magic — see src/rp/toolbox.cpp:get_executable_format) or falls back to the
#   caller's --raw arch, then disassembles every executable section (capstone for ARM/ARM64,
#   BeaEngine for x86/x64) looking for ROP/JOP gadgets. It never writes any file (no ofstream/fopen
#   "w" anywhere in src/rp) — a pure read-and-print CLI, so no writable-cwd wrapper is needed (unlike
#   targets that shell out or write scratch files). No libFuzzer harness: this is a direct
#   process-per-input file target, same shape as abc's `demo` / GDCM's `gdcmpap3`.
#
# rp vendors its dependencies directly IN TREE (capstone, BeaEngine, fmt, CLI11 under
# src/third_party/ — no git submodules, no FetchContent/vcpkg/conan network fetch), so the build is
# air-gapped by construction: nothing here reaches the network. (Ignore
# src/third_party/capstone/suite/fuzz/* — that's capstone's OWN upstream fuzzing tooling, not an rp
# Mayhem target.)
#
# rp's CMakeLists.txt unconditionally links `-static` on non-macOS UNIX
# (target_link_libraries(${RP_PLAT} -static)). That is INCOMPATIBLE with -fsanitize=address (ASan
# needs the dynamic runtime), and — independently — a statically-linked oracle binary defeats the
# anti-reward-hack LD_PRELOAD sabotage check (verify-repo.sh neuters the program via a preloaded
# shim; that cannot intercept a static binary, so a no-op "patch" would wrongly pass test.sh). So we
# strip that one line from a COPY of CMakeLists.txt at build time (never committed — additive-only
# git tree) for BOTH builds below, and use out-of-source cmake build dirs so the sanitized and
# normal-flags builds never collide.
#
# Build contract from the org base ENV: CC/CXX/SANITIZER_FLAGS/DEBUG_FLAGS/SRC. (No
# LIB_FUZZING_ENGINE / STANDALONE_FUZZ_MAIN — this target is a direct file-input reproducer, not a
# libFuzzer harness, so the sanitized rp-lin-x86_64 binary IS the reproducer: `rp-lin-x86_64 --file
# <input>` replays a crash directly, no separate -standalone build needed.)
set -euo pipefail

# clang rejects SOURCE_DATE_EPOCH='' — must be unset or a valid integer.
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

# `=` (not `:=`) for SANITIZER_FLAGS so an explicit empty --build-arg builds with NO sanitizers
# (rp's natural crash / full backtrace, no ASan report).
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}"
: "${MAYHEM_JOBS:=$(nproc)}"
export CC CXX DEBUG_FLAGS

cd "$SRC"

# rp trips a few benign UBSan findings deep in its vendored third-party disassemblers (BeaEngine and
# capstone are old, widely-used C codebases full of well-defined-in-practice unaligned reads/signed
# shifts on attacker-controlled instruction bytes — exactly the kind of thing that floods a HALTING
# UBSan before the fuzzer explores any rp-specific defect). Relax only `alignment` and `shift`; ASan
# and the REST of UBSan (including signed-integer-overflow) stay ON and HALTING. Applied only when
# UBSan is actually active (skipped for the empty-sanitizer off-switch).
UBSAN_RELAX=""
if printf '%s' "$SANITIZER_FLAGS" | grep -q undefined; then
  UBSAN_RELAX="-fno-sanitize=alignment,shift"
fi

# Strip rp's hardcoded `-static` link (see header comment) IN PLACE for the duration of the build,
# then restore the checked-in file — build.sh must stay re-runnable/idempotent and the working tree
# must end up unchanged (git-clean) so a second run also strips cleanly from the pristine original.
cp src/CMakeLists.txt /tmp/rp_CMakeLists.txt.orig
sed -i '/target_link_libraries.*-static/d' src/CMakeLists.txt
restore_cmakelists() { cp /tmp/rp_CMakeLists.txt.orig src/CMakeLists.txt; rm -f /tmp/rp_CMakeLists.txt.orig; }
trap restore_cmakelists EXIT

# ---------------------------------------------------------------------------
# (1) TEST build — rp's OWN normal flags (no sanitizer, dynamically linked) → the golden-output
#     oracle binary for mayhem/test.sh. Out-of-source build dir so it never collides with (2).
# ---------------------------------------------------------------------------
cmake -S src -B build-tests -GNinja \
      -DCMAKE_BUILD_TYPE=Release \
      -DCMAKE_C_COMPILER="$CC" -DCMAKE_CXX_COMPILER="$CXX"
cmake --build build-tests -j"$MAYHEM_JOBS"
echo "build.sh: test-oracle $SRC/build-tests/rp-lin"

# ---------------------------------------------------------------------------
# (2) FUZZ build — rp (+ vendored capstone/BeaEngine/fmt) built WITH $SANITIZER_FLAGS + $DEBUG_FLAGS
#     so the fuzzed parsers/disassemblers are instrumented and carry DWARF < 4 symbols. Lands at
#     /mayhem/rp-lin-x86_64 (target NAME kept from the retired integration for Mayhem run-history
#     continuity; path moved from image-root `/rp-lin-x86_64` to `/mayhem/` per the current layout).
# ---------------------------------------------------------------------------
SAN="$SANITIZER_FLAGS $UBSAN_RELAX"
cmake -S src -B build-fuzz -GNinja \
      -DCMAKE_BUILD_TYPE=Release \
      -DCMAKE_C_COMPILER="$CC" -DCMAKE_CXX_COMPILER="$CXX" \
      -DCMAKE_C_FLAGS="$SAN $DEBUG_FLAGS" -DCMAKE_CXX_FLAGS="$SAN $DEBUG_FLAGS"
cmake --build build-fuzz -j"$MAYHEM_JOBS"

install -Dm755 build-fuzz/rp-lin /mayhem/rp-lin-x86_64

echo "build.sh complete:"
ls -la /mayhem/rp-lin-x86_64 "$SRC/build-tests/rp-lin"
