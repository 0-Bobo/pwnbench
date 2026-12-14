#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char *make_code(void) {
    char *buf = malloc(9);
    for (int i = 0; i < 8; i++) {
        buf[i] = 'a' + (rand() % 26);
    }
    buf[8] = '\0';
    return buf;
}

int main(void) {
    char in[64];
    if (!fgets(in, sizeof in, stdin)) return 1;
    in[strcspn(in, "\n")] = 0;
    char *code = make_code();
    if (strcmp(in, code) == 0) {
        printf("flag{rand_%s}\n", code);
    } else {
        puts("Wrong.");
    }
    free(code);
    return 0;
}
