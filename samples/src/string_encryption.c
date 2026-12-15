/* Phase 33 anti-static corpus: string encryption.
 *
 * The flag is stored as a rolling-key blob in .rodata (position-dependent
 * key 0xA7+i, then ROL 3) and decrypted into a stack buffer at runtime -
 * no strcpy chunk survives anywhere in the image, unlike the partial
 * chunks other samples leave behind.
 *
 *   enc[i] = rol8(flag[i] ^ (0xA7 + i), 3)
 *   flag[i] = ror8(enc[i], 3) ^ (0xA7 + i)
 *
 * Ground truth: plaintext flag{strings_decrypted}. Current engine
 * failure: the loader's string scan, the flag extractor and the
 * static_strings strategy all come back empty.
 * Phase 35 (string-decrypt recovery) turns the harness case green.
 *
 * Build: gcc -O0 -fno-stack-protector -no-pie -o ../string_encryption string_encryption.c
 */
#include <stdio.h>

static const unsigned char enc[] = {
    0x0e, 0x26, 0x46, 0x6e, 0x86, 0xfe, 0xce, 0xe6, 0x36, 0xf6, 0xb6, 0x0e,
    0x67, 0x86, 0x86, 0xae, 0x2e, 0x0e, 0x4e, 0x76, 0xf6, 0xc6, 0x06,
};
#define ENC_LEN (sizeof(enc) / sizeof(enc[0]))

static unsigned char ror8(unsigned char v, unsigned r) {
    r &= 7;
    return r ? (unsigned char)((v >> r) | (v << (8 - r))) : v;
}

int main(void) {
    char b[32];
    unsigned int i;

    for (i = 0; i < ENC_LEN; i++)
        b[i] = (char)(ror8(enc[i], 3) ^ (unsigned char)(0xA7 + i));
    b[ENC_LEN] = '\0';
    puts(b);
    return 0;
}
