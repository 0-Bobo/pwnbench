// autopwn fixture: ret2libc-exploitable only via a ret2csu-style fallback.
// Like ret2libc.c (read() overflow into a 32-byte buffer, no win function,
// dynamically linked, puts available for a GOT leak) but with NO pop-rdi-style
// register-setting gadget anywhere: the only register-control bytes are a
// hand-embedded classic csu gadget pair, the shape __libc_csu_init used to
// provide on pre-2.34 glibc toolchains. Exercises strat_ret2libc's fallback
// leak chain: csu_pop -> csu_call(puts@GOT with edi=low32 of &puts@GOT) ->
// back to main -> strike built from the identified libc's own gadgets.
#include <stdio.h>
#include <unistd.h>

void vuln(void) { char buf[32]; read(0, buf, 256); }

// Never called - just gadget bytes for the strategy's ROP scan to find.
// AT&T syntax; the two sequences are the classic __libc_csu_init pair:
//   csu_pop : pop rbx; pop rbp; pop r12; pop r13; pop r14; pop r15; ret
//   csu_call: mov rdx,r13; mov rsi,r14; mov edi,r15d; call [r12+rbx*8];
//             add rsp,8; pop rbx; pop rbp; pop r12..r15; ret
__asm__(
    ".text\n"
    ".globl csu_pop_gadget\n"
    "csu_pop_gadget:\n"
    "    pop %rbx\n"
    "    pop %rbp\n"
    "    pop %r12\n"
    "    pop %r13\n"
    "    pop %r14\n"
    "    pop %r15\n"
    "    ret\n"
    ".globl csu_call_gadget\n"
    "csu_call_gadget:\n"
    "    mov %r13, %rdx\n"
    "    mov %r14, %rsi\n"
    "    mov %r15d, %edi\n"
    "    call *(%r12,%rbx,8)\n"
    "    add $8, %rsp\n"
    "    pop %rbx\n"
    "    pop %rbp\n"
    "    pop %r12\n"
    "    pop %r13\n"
    "    pop %r14\n"
    "    pop %r15\n"
    "    ret\n"
);

int main(void) {
    setvbuf(stdout, 0, 2, 0);
    puts("overflow me:");
    vuln();
    puts("bye");
    return 0;
}
