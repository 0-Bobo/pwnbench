/* Phase 33 anti-static corpus: SMC with a position-dependent transform.
 *
 * The 51-byte payload prints the flag via raw syscalls (jmp over the
 * string; pop rsi; write(1, rsi, 17); exit(0) via call/pop). It is stored
 * ROR-8 rotated by (index & 7) and then XORed with 0x5D - the decode key
 * rotates with byte position:
 *
 *   enc[i]  = ror8(plain[i], i & 7) ^ 0x5D
 *   plain[i] = rol8(enc[i] ^ 0x5D, i & 7)
 *
 * triage_web/autopwn/strat_smc.py only tries position-INDEPENDENT
 * per-byte transforms (xor k, rol/ror n, not, add/sub small key set, one
 * composite), so static recovery fails and the harness case stays red
 * until Phase 35 adds keyed/position-dependent unwrapping. (The
 * full-pipeline "smc" strategy additionally falls back to a gdb dynamic
 * dump - that dynamic path is Phase 36 scope and out of the harness.)
 *
 * The stock smc.S sample uses a flat XOR 0x5A decoder that strat_smc
 * already handles; this variant is deliberately outside that set.
 *
 * Build: gcc -O0 -no-pie -nostdlib -Wl,-N -fcf-protection=none
 *        -o ../smc_variant smc_variant.c   (-Wl,-N -> single RWX segment)
 */
typedef unsigned char u8;

static u8 enc[] = {
    0xb6, 0xd0, 0xca, 0x4a, 0x4d, 0x5d, 0x5d, 0x5d, 0xe2, 0xdd, 0x5d, 0x5d,
    0x5d, 0x88, 0x19, 0x5d, 0x5d, 0x5d, 0x9e, 0xfd, 0xd6, 0xbc, 0x5d, 0x5d,
    0x5d, 0xc5, 0xa2, 0xbc, 0x0d, 0x1a, 0xde, 0xa2, 0xa2, 0xa2, 0xc4, 0xd0,
    0x4b, 0x66, 0xb0, 0xbb, 0x30, 0xec, 0x8a, 0x13, 0xab, 0x3e, 0xec, 0x97,
    0x39, 0xe3, 0xdf,
};

static u8 rol8(u8 v, unsigned r) {
    r &= 7;
    return r ? (u8)((v << r) | (v >> (8 - r))) : v;
}

static long sys3(long n, long a, long b, long c) {
    long ret;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(n), "D"(a), "S"(b), "d"(c)
                     : "rcx", "r11", "memory");
    return ret;
}

void _start(void) {
    unsigned int i;
    for (i = 0; i < sizeof(enc); i++)
        enc[i] = rol8((u8)(enc[i] ^ 0x5D), i & 7);
    ((void (*)(void))enc)();
    sys3(60, 0, 0, 0); /* exit(0) if the payload returns */
    __builtin_unreachable();
}
