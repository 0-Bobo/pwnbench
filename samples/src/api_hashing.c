/* Phase 33 anti-static corpus: API hashing.
 *
 * libc's puts is resolved at runtime through a djb2 hash table; the API
 * name never appears in the import table or in .rodata (the encoded name
 * blob is decoded onto the stack only long enough to pass it to dlsym),
 * and the call goes through a function pointer. The flag is printed via
 * the resolved pointer.
 *
 * Ground truth: the hash table maps djb2("puts") = 0x7c9c7b11 -> puts,
 * and the printed flag is flag{api_unhashed}. Current engine failure:
 * the import surface exposes only dlsym, the resolved call is indirect,
 * and no decompiled line names puts.
 * Phase 35 (API-hash resolution) turns the harness case green.
 *
 * Build: gcc -O0 -fno-stack-protector -no-pie -o ../api_hashing api_hashing.c
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* "puts" XOR 0x42 - plaintext never in .rodata */
static const unsigned char enc_puts[] = { 0x32, 0x37, 0x36, 0x31 };
#define ENC_XOR 0x42u
#define HASH_PUTS 0x7c9c7b11u

static uint32_t djb2(const unsigned char *s) {
    uint32_t h = 5381u;
    while (*s)
        h = h * 33u + *s++;
    return h;
}

int main(void) {
    char name[8];
    char b[32];
    unsigned int i;
    void *fn;

    strcpy(b, "flag{");
    strcat(b, "api_unhashed}");

    for (i = 0; i < sizeof(enc_puts); i++)
        name[i] = (char)(enc_puts[i] ^ ENC_XOR);
    name[sizeof(enc_puts)] = '\0';

    if (djb2((const unsigned char *)name) != HASH_PUTS)
        return 1;
    fn = dlsym(RTLD_DEFAULT, name);
    if (!fn)
        return 1;
    ((int (*)(const char *))fn)(b);
    return 0;
}
