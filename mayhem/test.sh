#!/usr/bin/env bash
#
# rp/mayhem/test.sh — RUN a golden-output functional suite against the normal-flags `rp-lin` driver
# that mayhem/build.sh produced (build-tests/rp-lin) -> CTRF. PATCH-grade oracle: it never compiles
# rp.
#
# rp (0vercl0k/rp++) ships NO test suite upstream (its CI is build-only — see
# .github/workflows/rp.yml — no CMake test target, no fixtures). So we author a self-contained
# KNOWN-ANSWER suite: a tiny hand-authored ELF (mayhem/rp-lin-x86_64/testsuite/gadget_fixture.elf —
# 4.6 KB, `pop rax;ret / pop rbx;ret / nop;nop;ret / nop;ret / xor edi,edi;mov eax,0x3C;syscall`
# machine code assembled straight into an ELF entry point) driving rp's REAL ELF-format detection
# (src/rp/elf.hpp), gadget-search engine (ropsearch_algorithm.cpp), and disassembler
# (BeaEngine, for x86/x64) — then asserting the EXACT gadget set that engine deterministically finds
# in that fixed input. This is a golden-output / known-answer oracle, NOT an "exit 0" check: a no-op
# / exit(0) "patch" prints none of this text and FAILS every assertion below, so it cannot
# reward-hack this oracle. (The fixture is a small, DYNAMICALLY linked ELF — see build.sh's header
# comment on why rp's default `-static` link is stripped — so the anti-reward-hack LD_PRELOAD
# sabotage check can actually neuter the binary.)
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

RP="$SRC/build-tests/rp-lin"
FIXTURE="$SRC/mayhem/rp-lin-x86_64/testsuite/gadget_fixture.elf"
[ -x "$RP" ]      || { echo "missing $RP — run mayhem/build.sh first" >&2; emit_ctrf "rp-golden" 0 1 0; exit 2; }
[ -f "$FIXTURE" ] || { echo "missing $FIXTURE" >&2; emit_ctrf "rp-golden" 0 1 0; exit 2; }

passed=0; failed=0

# check <name> <cmd...> -- <extended-regex-the-output-must-match>
check() {
  local name="$1"; shift
  local -a cmd=()
  while [ "$1" != "--" ]; do cmd+=("$1"); shift; done
  shift
  local want="$1"
  local out
  out="$("${cmd[@]}" 2>&1)"
  if printf '%s\n' "$out" | grep -Eq "$want"; then
    echo "PASS $name"
    passed=$((passed+1))
  else
    echo "FAIL $name — expected /$want/, got:" >&2
    printf '%s\n' "$out" >&2
    failed=$((failed+1))
  fi
}

# 1) ELF format detection: rp must recognize the fixture as an x64 ELF (src/rp/toolbox.cpp
#    get_executable_format sniffing the \x7fELF magic + e_machine).
check "elf_format_detected" \
  "$RP" --file "$FIXTURE" --info 1 -- \
  'FileFormat: Elf, Arch: x64'

# 2) ELF header parsing: exact program/section header counts rp's ELF64 reader must print for this
#    fixed fixture (e_phnum=3 segments, e_shnum=6 sections — from `as`/`ld`'s deterministic layout of
#    the checked-in binary). Two separate line-anchored checks (grep matches per-line, not across the
#    newline between the two fields).
check "elf_header_phnum" \
  "$RP" --file "$FIXTURE" --info 1 -- \
  'e_phentsize *: 0x0038 e_phnum *: 0x0003'
check "elf_header_shnum" \
  "$RP" --file "$FIXTURE" --info 1 -- \
  'e_shentsize *: 0x0040 e_shnum *: 0x0006'

# 3) Gadget search (rop=5): the fixture's hand-assembled entry point contains EXACTLY 14 gadgets —
#    exercises the disassembler + ropsearch_algorithm's overlapping-instruction gadget search.
check "rop_gadget_total_count" \
  "$RP" --file "$FIXTURE" --rop 5 -- \
  'A total of 14 gadgets found\.'

# 4) A specific, known gadget at a known address: `pop rax ; ret` at the fixture's entry point.
check "known_gadget_pop_rax_ret" \
  "$RP" --file "$FIXTURE" --rop 5 -- \
  '0x401000: pop rax ; ret ; \(1 found\)'

# 5) A longer known gadget chain: the fixture's hand-written `xor rdi,rdi; mov rax,0x3C; syscall`
#    (Linux exit(0) sequence) must be found intact by the multi-instruction gadget walker.
check "known_gadget_syscall_chain" \
  "$RP" --file "$FIXTURE" --rop 5 -- \
  '0x401007: xor rdi, rdi ; mov rax, 0x000000000000003C ; syscall ; \(1 found\)'

# 6) --unique dedup: 14 raw gadgets collapse to 12 unique ones (two duplicate `ret ;`-only gadgets
#    fold together) — exercises toolbox.cpp's only_unique_gadgets() dedup path.
check "unique_gadget_dedup_count" \
  "$RP" --file "$FIXTURE" --rop 5 --unique -- \
  'You decided to keep only the unique ones, 12 unique gadgets found\.'

echo "rp golden suite: passed=$passed failed=$failed" >&2
emit_ctrf "rp-golden" "$passed" "$failed"
