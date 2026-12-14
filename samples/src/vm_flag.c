/* Tiny stack-machine VM: reads a bytecode companion file (argv[1], up to 512
 * bytes) and interprets exactly three one-byte opcodes against an internal,
 * fixed, pre-encoded byte table. The flag is only reconstructed when the
 * bytecode is the exact, complete, correctly-ordered program - any other
 * byte or an incomplete program is an immediate decode failure.
 *
 *   OP_PUSH (0x01)  push the NEXT byte of the internal enc[] table (the VM
 *                    owns the encoded data; the bytecode only drives control
 *                    flow, it never carries an operand itself)
 *   OP_XORK (0x02)  XOR the top-of-stack byte with the fixed key 0x37
 *   OP_OUT  (0x03)  pop the top-of-stack byte and append it to the output
 *
 * enc[] holds the flag's ASCII bytes, each already XORed with 0x37 at the
 * time this file was authored - the plaintext flag never appears in source.
 */
#include <stdio.h>

#define MAX_BYTECODE 512
#define STACK_MAX 64
#define OP_PUSH 0x01
#define OP_XORK 0x02
#define OP_OUT 0x03
#define XOR_KEY 0x37

static const unsigned char enc[] = {
    0x51, 0x5B, 0x56, 0x50, 0x4C, 0x41, 0x5A, 0x68, 0x55, 0x4E,
    0x43, 0x52, 0x54, 0x58, 0x53, 0x52, 0x68, 0x58, 0x5C, 0x4A,
};
#define ENC_LEN (sizeof(enc) / sizeof(enc[0]))

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s <bytecode-file>\n", argv[0]);
        return 1;
    }

    FILE *fh = fopen(argv[1], "rb");
    if (!fh) {
        fprintf(stderr, "cannot open bytecode file\n");
        return 1;
    }
    unsigned char bytecode[MAX_BYTECODE];
    size_t n = fread(bytecode, 1, sizeof(bytecode), fh);
    fclose(fh);

    unsigned char stack[STACK_MAX];
    size_t sp = 0;
    size_t enc_idx = 0;
    unsigned char out[ENC_LEN];
    size_t out_len = 0;

    for (size_t i = 0; i < n; i++) {
        unsigned char op = bytecode[i];
        switch (op) {
        case OP_PUSH:
            if (sp >= STACK_MAX) {
                fprintf(stderr, "stack overflow\n");
                return 1;
            }
            if (enc_idx >= ENC_LEN) {
                fprintf(stderr, "no more internal data to push\n");
                return 1;
            }
            stack[sp++] = enc[enc_idx++];
            break;
        case OP_XORK:
            if (sp == 0) {
                fprintf(stderr, "stack underflow\n");
                return 1;
            }
            stack[sp - 1] = (unsigned char)(stack[sp - 1] ^ XOR_KEY);
            break;
        case OP_OUT:
            if (sp == 0) {
                fprintf(stderr, "stack underflow\n");
                return 1;
            }
            if (out_len >= ENC_LEN) {
                fprintf(stderr, "output overflow\n");
                return 1;
            }
            out[out_len++] = stack[--sp];
            break;
        default:
            fprintf(stderr, "bad opcode 0x%02x at offset %zu\n", op, i);
            return 1;
        }
    }

    if (out_len != ENC_LEN) {
        fprintf(stderr, "incomplete program: wrote %zu of %zu bytes\n", out_len, ENC_LEN);
        return 1;
    }

    fwrite(out, 1, out_len, stdout);
    fputc('\n', stdout);
    return 0;
}
