/*
 * VULNERABLE: a classic stack buffer overflow.
 *
 * read_record() reads a length-prefixed record into a fixed 64-byte stack buffer using
 * the attacker-supplied length, with no bound check. A struct on the same stack frame
 * holds a function pointer (the "handler") that is called after the read. By overflowing
 * past the buffer we overwrite that function pointer and redirect execution to win().
 *
 * We overwrite an adjacent function pointer (not the saved return address) on purpose:
 * it's deterministic, it needs no ROP, and it works the same with or without ASLR of
 * the stack, because win()'s address is in the (non-PIE) text segment at a fixed VA.
 *
 * Build (see test.sh): gcc -O0 -g -fno-stack-protector -no-pie -z execstack? NO.
 *   We do NOT need an executable stack; we jump to existing code (win). We disable the
 *   stack canary (-fno-stack-protector) and PIE (-no-pie) so the control-flow hijack is
 *   observable and win()'s address is fixed. The patched build turns both back on.
 *
 * Layout of the frame (grows down; lower addresses at the bottom):
 *
 *     higher addresses
 *     +------------------------+
 *     | saved return address   |
 *     | saved rbp              |
 *     +------------------------+
 *     | struct record r:       |
 *     |   void (*handler)(void)|  <-- overwrite THIS with &win
 *     |   char buf[64]         |  <-- overflow starts here, writes upward
 *     +------------------------+
 *     lower addresses
 *
 * The compiler is free to reorder, so vuln.c pins the layout: buf first, then handler,
 * by putting them in a struct in that declared order and never taking addresses that
 * would force spilling. test.sh verifies the exploit actually works before trusting it.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct record {
    char buf[64];
    void (*handler)(void);   /* adjacent to buf, at a higher address */
};

static void normal_handler(void) {
    puts("[handler] record processed normally");
}

/* The target. In a real exploit this would be system("/bin/sh") or shellcode. */
void win(void) {
    puts("[win] control-flow hijacked: this function was never supposed to run");
    /* A marker the exploit script greps for, plus a shell to show full control. */
    puts("WIN");
    fflush(stdout);
    execl("/bin/sh", "sh", "-c", "echo SHELL_UID=$(id -u)", (char *)NULL);
    _exit(0);
}

static void read_record(void) {
    struct record r;
    r.handler = normal_handler;

    /* length-prefixed input: 4-byte little-endian length, then that many bytes */
    unsigned int len;
    if (fread(&len, 1, 4, stdin) != 4) return;

    /* BUG: no check that len <= sizeof r.buf */
    char *tmp = malloc(len ? len : 1);
    if (!tmp) return;
    size_t got = fread(tmp, 1, len, stdin);
    memcpy(r.buf, tmp, got);          /* overflow: got can exceed 64 */
    free(tmp);

    printf("[read_record] read %zu bytes; handler = %p\n", got, (void *)r.handler);
    fflush(stdout);
    r.handler();                      /* indirect call through the (possibly overwritten) pointer */
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("[main] win() is at %p\n", (void *)&win);   /* the "info leak" the exploit uses */
    fflush(stdout);
    read_record();
    puts("[main] done");
    return 0;
}
