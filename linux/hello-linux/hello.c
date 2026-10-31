#include <unistd.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv) {
    const char *m = "hello from a static musl binary\n";
    write(1, m, strlen(m));
    for (int i = 1; i < argc; i++) {
        write(1, argv[i], strlen(argv[i]));
        write(1, "\n", 1);
    }
    char *p = malloc(1 << 20);
    memset(p, 0x5a, 1 << 20);
    printf("malloc ok, argc=%d, pid=%d, env HOME=%s\n", argc, (int)getpid(), getenv("HOME") ? getenv("HOME") : "(none)");
    return 7;
}
