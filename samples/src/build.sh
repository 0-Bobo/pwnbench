#!/usr/bin/env bash
# Rebuild the checked-in sample binaries. Run on Linux with gcc.
#   cd samples/src && ./build.sh
set -euo pipefail
cd "$(dirname "$0")"
out=..

gcc -O0 -fno-stack-protector -no-pie -D_FORTIFY_SOURCE=0 \
    -o "$out/elf64_crackme" elf_crackme.c

gcc -O0 -fno-stack-protector -pie -fPIE \
    -o "$out/vuln_pie" vuln_pie.c

gcc -O0 -fstack-protector-all -no-pie \
    -o "$out/vuln_canary" vuln_canary.c

gcc -O0 -fno-stack-protector -no-pie -Wl,-z,execstack \
    -o "$out/vuln_execstack" vuln_execstack.c

gcc -O2 -D_FORTIFY_SOURCE=2 -fstack-protector-strong -no-pie \
    -o "$out/vuln_fortify" vuln_fortify.c

gcc -no-pie -nostdlib -O0 -Wl,-N \
    -o "$out/vuln_rwx" rwx.c

gcc -O0 -fno-stack-protector -no-pie \
    -o "$out/nostrings" nostrings.c

# ── auto-solver (autopwn) fixtures ──
gcc -O0 -fno-stack-protector -no-pie -o "$out/memflag"  memflag.c
gcc -O0 -fno-stack-protector -no-pie -o "$out/ret2win"  ret2win.c
gcc -O0 -fno-stack-protector -no-pie -o "$out/ret2libc" ret2libc.c
gcc -O0 -fno-stack-protector -no-pie -o "$out/ret2libc_csu" ret2libc_csu.c
gcc -O0 -fno-stack-protector -no-pie -o "$out/keycheck" keycheck.c
gcc -O0 -fno-stack-protector -no-pie -o "$out/keygate"  keygate.c
gcc -O0 -fno-stack-protector -no-pie -o "$out/brute_pin" brute_pin.c
gcc -O0 -fno-stack-protector -no-pie -fcf-protection=none -pthread \
    -o "$out/uaf_service" uaf_service.c
gcc -no-pie -nostdlib -O0 -Wl,-N -o "$out/smc" smc.S
gcc -O0 -fno-stack-protector -no-pie -o "$out/arith_check" arith_check.c
gcc -O0 -fno-stack-protector -no-pie -o "$out/vm_flag" vm_flag.c
python3 -c "
import pathlib
pathlib.Path('$out/vm_flag.bytecode').write_bytes(bytes([0x01, 0x02, 0x03]) * 20)
"
gcc -O0 -fno-stack-protector -no-pie -o "$out/secret_cmp" secret_cmp.c

# -g demo variants for the live memory tracer (phase 29), originals untouched:
gcc -O0 -fno-stack-protector -no-pie -g -o "$out/memflag_g"  memflag.c
gcc -O0 -fno-stack-protector -no-pie -fcf-protection=none -pthread -g \
    -o "$out/uaf_service_g" uaf_service.c
gcc -O0 -fno-stack-protector -no-pie -g -o "$out/secret_cmp_g" secret_cmp.c

# ── phase 33: anti-static corpus (fail-before harness; tests/test_antistatic_corpus.py) ──
gcc -O0 -fno-stack-protector -no-pie -o "$out/opaque_predicates" opaque_predicates.c
gcc -O0 -fno-stack-protector -no-pie -o "$out/api_hashing" api_hashing.c
gcc -O0 -fno-stack-protector -no-pie -o "$out/string_encryption" string_encryption.c
gcc -O0 -fno-stack-protector -no-pie -o "$out/control_flow_flattening" control_flow_flattening.c
gcc -O0 -fno-stack-protector -no-pie -o "$out/junk_insertion" junk_insertion.c
gcc -O0 -no-pie -nostdlib -Wl,-N -fcf-protection=none \
    -o "$out/smc_variant" smc_variant.c
gcc -O0 -fno-stack-protector -no-pie -o "$out/tiny_vm" tiny_vm.c

# PE fixtures need a MinGW cross-compiler and are rebuilt manually:
#   x86_64-w64-mingw32-gcc -o ../pe64_hello.exe pe_hello.c
echo "built: vuln_pie vuln_canary vuln_execstack vuln_fortify vuln_rwx nostrings elf64_crackme vm_flag"
