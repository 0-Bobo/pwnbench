/* Phase 33 anti-static corpus: junk insertion.
 *
 * Real code is interleaved with junk blocks reached only by taken jumps.
 * Two forms are handled by the current engine's skip_junk (eb/7x rel8
 * with displacement 1..6, marker blobs decode to mov eax, 0x22222222 if
 * ever mis-decoded), and three forms it misses (eb rel8 with displacement
 * 10, two-byte jcc 0F 84 rel32, e9 rel32 - marker blobs decode to movabs
 * rax, 0x1111111111111111). All conditional jumps are taken at runtime
 * (eax zeroed first), so execution lands cleanly past every blob.
 *
 * Ground truth: no instruction exists inside any junk block and
 * flag{junk_skipped} prints. Current engine failure: skip_junk=True
 * still decodes the three missed blobs as movabs instructions.
 * Phase 34 (junk-resync beyond eb01/7x01) turns the harness case green.
 *
 * Build: gcc -O0 -fno-stack-protector -no-pie -o ../junk_insertion junk_insertion.c
 */
#include <stdio.h>
#include <string.h>

static void win(void) {
    char b[32];
    strcpy(b, "flag{");
    strcat(b, "junk_skipped}");
    puts(b);
}

int main(void) {
    long res = 0;
    __asm__ volatile(
        "jmp 1f\n"                                  /* handled: eb rel8, disp 6 */
        ".byte 0xb8,0x22,0x22,0x22,0x22,0x22\n"
        "1:\n"
        "jmp 2f\n"                                  /* missed: eb rel8, disp 10 */
        ".byte 0x48,0xb8,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11\n"
        "2:\n"
        "xor %%eax, %%eax\n"
        "je 3f\n"                                   /* handled: 7x rel8, disp 6 */
        ".byte 0xb8,0x22,0x22,0x22,0x22,0x22\n"
        "3:\n"
        "xor %%eax, %%eax\n"
        ".byte 0x0f,0x84\n"                         /* missed: 0F 84 rel32 */
        ".long 4f-.-4\n"
        ".byte 0x48,0xb8,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11\n"
        "4:\n"
        ".byte 0xe9\n"                              /* missed: e9 rel32 */
        ".long 5f-.-4\n"
        ".byte 0x48,0xb8,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11\n"
        "5:\n"
        "mov $1, %%rax\n"
        : "=a"(res)
        :
        : "cc", "memory");
    if (res == 1)
        win();
    return 0;
}
