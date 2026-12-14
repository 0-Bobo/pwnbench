/* Phase 33 anti-static corpus: tiny custom VM.
 *
 * A 227-byte bytecode program for a 7-opcode stack VM re-derives the flag
 * one byte at a time (PUSHC enc / PUSHC key / XOR / DUP / OUT / XOR folds
 * a rolling digest) and only reports success when the folded digest
 * matches the embedded constant (PUSHC digest / CMP / JNZ past the 0xFF
 * abort opcode / HALT). Both the opcode stream (stored XOR 0xA5) and the
 * flag bytes inside its immediates (stored under rolling key 0x5A+i) are
 * encoded, so no plaintext survives anywhere in the image.
 *
 *   opcodes: 0x00 HALT        0x01 PUSHC imm8     0x02 XOR
 *            0x03 DUP         0x04 OUT            0x05 CMP
 *            0x06 JNZ rel8    (any other byte aborts -> guard failed)
 *
 * Ground truth: flag{vm_devirtualized}, digest 0x3c folded over the 22
 * decoded bytes. Current engine failure: the string scan, the flag
 * extractor and a raw byte scan all come back empty, and vm_run
 * decompiles as an opaque dispatch loop. Devirtualization (Phase 35)
 * turns the harness case green.
 *
 * Limitation vs the roadmap sketch: the program is straight-line with a
 * single guard branch - deliberately minimal, but it still exercises the
 * loader, disassembler and static strategies end to end.
 *
 * Build: gcc -O0 -fno-stack-protector -no-pie -o ../tiny_vm tiny_vm.c
 */
#include <stdio.h>
#include <stddef.h>

/* bytecode XOR 0xA5; immediates carry enc byte, rolling key and digest */
static const unsigned char bc_enc[] = {
    0xa4, 0xa5, 0xa4, 0x99, 0xa4, 0xff, 0xa7, 0xa6, 0xa1, 0xa7, 0xa4, 0xc3,
    0xa4, 0x92, 0xa4, 0xfe, 0xa7, 0xa6, 0xa1, 0xa7, 0xa4, 0xaf, 0xa4, 0x98,
    0xa4, 0xf9, 0xa7, 0xa6, 0xa1, 0xa7, 0xa4, 0xce, 0xa4, 0x9f, 0xa4, 0xf8,
    0xa7, 0xa6, 0xa1, 0xa7, 0xa4, 0xa9, 0xa4, 0x80, 0xa4, 0xfb, 0xa7, 0xa6,
    0xa1, 0xa7, 0xa4, 0xd2, 0xa4, 0x8c, 0xa4, 0xfa, 0xa7, 0xa6, 0xa1, 0xa7,
    0xa4, 0xa4, 0xa4, 0xa8, 0xa4, 0xc5, 0xa7, 0xa6, 0xa1, 0xa7, 0xa4, 0xc9,
    0xa4, 0x9b, 0xa4, 0xc4, 0xa7, 0xa6, 0xa1, 0xa7, 0xa4, 0x96, 0xa4, 0xa3,
    0xa4, 0xc7, 0xa7, 0xa6, 0xa1, 0xa7, 0xa4, 0xf2, 0xa4, 0xa3, 0xa4, 0xc6,
    0xa7, 0xa6, 0xa1, 0xa7, 0xa4, 0x97, 0xa4, 0xb7, 0xa4, 0xc1, 0xa7, 0xa6,
    0xa1, 0xa7, 0xa4, 0xe1, 0xa4, 0xa9, 0xa4, 0xc0, 0xa7, 0xa6, 0xa1, 0xa7,
    0xa4, 0x88, 0xa4, 0xb1, 0xa4, 0xc3, 0xa7, 0xa6, 0xa1, 0xa7, 0xa4, 0xfa,
    0xa4, 0xb6, 0xa4, 0xc2, 0xa7, 0xa6, 0xa1, 0xa7, 0xa4, 0x8e, 0xa4, 0xb8,
    0xa4, 0xcd, 0xa7, 0xa6, 0xa1, 0xa7, 0xa4, 0xfb, 0xa4, 0xad, 0xa4, 0xcc,
    0xa7, 0xa6, 0xa1, 0xa7, 0xa4, 0x9a, 0xa4, 0xa3, 0xa4, 0xcf, 0xa7, 0xa6,
    0xa1, 0xa7, 0xa4, 0xf6, 0xa4, 0xa7, 0xa4, 0xce, 0xa7, 0xa6, 0xa1, 0xa7,
    0xa4, 0x9f, 0xa4, 0xb3, 0xa4, 0xc9, 0xa7, 0xa6, 0xa1, 0xa7, 0xa4, 0xe5,
    0xa4, 0xad, 0xa4, 0xc8, 0xa7, 0xa6, 0xa1, 0xa7, 0xa4, 0x80, 0xa4, 0xaf,
    0xa4, 0xcb, 0xa7, 0xa6, 0xa1, 0xa7, 0xa4, 0xe4, 0xa4, 0xb7, 0xa4, 0xca,
    0xa7, 0xa6, 0xa1, 0xa7, 0xa4, 0x99, 0xa0, 0xa3, 0xa4, 0x5a, 0xa5,
};
#define BC_LEN (sizeof(bc_enc) / sizeof(bc_enc[0]))
#define FLAG_LEN 22u
#define BC_XOR 0xA5u

static int vm_run(const unsigned char *prog, size_t n, unsigned char *out,
                  size_t out_cap, size_t *out_len) {
    unsigned char st[64];
    size_t sp = 0;
    size_t pc = 0;

    *out_len = 0;
    while (pc < n) {
        unsigned char op = prog[pc++];
        switch (op) {
        case 0x00: /* HALT: digest guard passed */
            return 1;
        case 0x01: /* PUSHC imm8 */
            if (sp >= sizeof(st) || pc >= n)
                return 0;
            st[sp++] = prog[pc++];
            break;
        case 0x02: /* XOR */
            if (sp < 2)
                return 0;
            st[sp - 2] ^= st[sp - 1];
            sp--;
            break;
        case 0x03: /* DUP */
            if (sp == 0 || sp >= sizeof(st))
                return 0;
            st[sp] = st[sp - 1];
            sp++;
            break;
        case 0x04: /* OUT: write top of stack */
            if (sp == 0 || *out_len >= out_cap)
                return 0;
            out[(*out_len)++] = st[--sp];
            break;
        case 0x05: /* CMP: push equality of top two */
            if (sp < 2)
                return 0;
            st[sp - 2] = (unsigned char)(st[sp - 2] == st[sp - 1]);
            sp--;
            break;
        case 0x06: /* JNZ rel8 */
            if (sp == 0 || pc >= n)
                return 0;
            {
                signed char rel = (signed char)prog[pc++];
                if (st[--sp] != 0)
                    pc = (size_t)((ptrdiff_t)pc + rel);
            }
            break;
        default: /* 0xFF abort: digest guard failed */
            return 0;
        }
    }
    return 0;
}

int main(void) {
    unsigned char prog[256];
    unsigned char out[32];
    size_t out_len = 0;
    size_t i;

    for (i = 0; i < BC_LEN; i++)
        prog[i] = (unsigned char)(bc_enc[i] ^ BC_XOR);
    if (vm_run(prog, BC_LEN, out, sizeof(out), &out_len) && out_len == FLAG_LEN) {
        out[out_len] = '\0';
        puts((char *)out);
    }
    return 0;
}
