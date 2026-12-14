/* Phase 33 anti-static corpus: opaque predicates.
 *
 * main() branches on arithmetic tautologies over an unobservable value,
 * so the "dead" paths are statically indistinguishable from live ones:
 * decoy() executes at exactly zero runtime, yet every linear disassembly
 * (and the current engine's decompilation) presents it as a reachable
 * call site.
 *
 *   pred_true_1(x): x * (x + 1) is always even        -> guard always true
 *   pred_true_2(x): x and x*x always share parity     -> guard always true
 *   pred_false(x):  x * (x + 2) is always even, never -> guard always false
 *                   odd
 *
 * Ground truth: the only reachable path prints flag{opaque_pruned};
 * decoy()/decoy2() never run. Current engine failure: decompiled main
 * still names the decoy calls as if they were live.
 * Phase 34 (opaque-predicate resolution) turns the harness case green.
 *
 * Build: gcc -O0 -fno-stack-protector -no-pie -o ../opaque_predicates opaque_predicates.c
 */
#include <stdio.h>
#include <string.h>

static void decoy(void) { puts("decoy: dead path"); }
static void decoy2(void) { puts("decoy2: dead path"); }

static void win(void) {
    char b[32];
    strcpy(b, "flag{");
    strcat(b, "opaque_pruned}");
    puts(b);
}

int main(void) {
    volatile unsigned int seed = 0xC4A7u;
    unsigned int x = seed;

    if (((x * (x + 1u)) & 1u) == 0u)   /* tautology */
        win();
    else
        decoy();

    if ((x & 1u) == ((x * x) & 1u))    /* tautology */
        puts("opaque checks passed");
    else
        decoy2();

    if (((x * (x + 1u)) & 1u) == 1u)   /* always false: consecutive product is even */
        decoy2();

    return 0;
}
