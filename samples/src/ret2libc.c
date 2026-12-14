#include <stdio.h>
#include <unistd.h>
void vuln(void) { char buf[32]; read(0, buf, 256); }
void gadgets(void) { __asm__("pop %rdi; ret"); }
int main(void) { setvbuf(stdout, 0, 2, 0); puts("overflow me:"); vuln(); puts("bye"); return 0; }
