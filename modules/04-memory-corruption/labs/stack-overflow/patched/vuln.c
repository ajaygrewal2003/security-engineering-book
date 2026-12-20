/*
 * PATCHED: same program, memory-safe, and built with the standard mitigations on.
 *
 * Source-level fix:
 *   - read the length, then CLAMP it to the buffer size (reject over-long records).
 *   - never copy more than sizeof(r.buf).
 * Compile-level defense in depth (see test.sh): stack canary (-fstack-protector-strong),
 *   PIE + ASLR (-fPIE -pie), NX (default), RELRO + BIND_NOW, _FORTIFY_SOURCE=2.
 *
 * win() still exists so that the exploit targets the same program; the only difference
 * is that the overflow can no longer happen, so the function pointer is never corrupted.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct record {
    char buf[64];
    void (*handler)(void);
};

static void normal_handler(void) {
    puts("[handler] record processed normally");
}

void win(void) {
    puts("WIN");
    fflush(stdout);
    _exit(0);
}

static void read_record(void) {
    struct record r;
    r.handler = normal_handler;

    unsigned int len;
    if (fread(&len, 1, 4, stdin) != 4) return;

    if (len > sizeof r.buf) {                       /* FIX: reject over-long input */
        fprintf(stderr, "[read_record] record too long (%u > %zu), refusing\n",
                len, sizeof r.buf);
        return;
    }
    size_t got = fread(r.buf, 1, len, stdin);       /* bounded by len <= sizeof buf */
    (void)got;

    printf("[read_record] read %zu bytes; handler = %p\n", got, (void *)r.handler);
    fflush(stdout);
    r.handler();
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("[main] win() is at %p\n", (void *)&win);
    fflush(stdout);
    read_record();
    puts("[main] done");
    return 0;
}
