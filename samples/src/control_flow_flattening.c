/* Phase 33 anti-static corpus: control-flow flattening.
 *
 * A simple three-byte checker against the embedded constant 0xC0FFEE is
 * flattened into a dispatcher loop: while(1) { switch (state) { ... } }.
 * The TRUE control-flow shape is a linear compare chain - state 1 -> 2 ->
 * 3 -> win - but the flattened form turns it into a dispatcher back-edge
 * fan-in that the current engine decompiles as goto soup.
 *
 * Ground truth: linear checker over 0xC0FFEE; flag{cfg_unflattened} is
 * printed when every byte check passes. Current engine failure: the
 * decompiled main contains a repeated goto back to the dispatcher label
 * plus a dozen opaque case gotos. Phase 34 (flattened-CFG recovery)
 * turns the harness case green.
 *
 * Build: gcc -O0 -fno-stack-protector -no-pie -o ../control_flow_flattening control_flow_flattening.c
 */
#include <stdio.h>
#include <string.h>

static void win(void) {
    char b[32];
    strcpy(b, "flag{");
    strcat(b, "cfg_unflattened}");
    puts(b);
}

int main(void) {
    volatile unsigned int key = 0xC0FFEEu;
    unsigned int acc = 0;
    int state = 0;

    while (state != 99) {
        switch (state) {
        case 0:
            acc = 0u;
            state = 1;
            break;
        case 1:
            acc ^= key & 0xFFu;                 /* 0xEE */
            state = ((acc & 0xFFu) == 0xEEu) ? 2 : 98;
            break;
        case 2:
            acc ^= (key >> 8) & 0xFFu;          /* acc -> 0x11 */
            state = ((acc & 0xFFu) == 0x11u) ? 3 : 98;
            break;
        case 3:
            acc ^= (key >> 16) & 0xFFu;         /* acc -> 0xD1 */
            state = ((acc & 0xFFu) == 0xD1u) ? 4 : 98;
            break;
        case 4:
            win();
            state = 99;
            break;
        case 98:
            puts("nope");
            state = 99;
            break;
        default:
            state = 99;
            break;
        }
    }
    return 0;
}
