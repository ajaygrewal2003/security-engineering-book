/*
 * VULNERABLE: use-after-free leading to control-flow hijack via the glibc tcache.
 *
 * A `session` object holds a function pointer (think: a vtable, a callback, an ops table).
 * The program frees a session but keeps using the dangling pointer. The attacker allocates
 * a same-sized object in between; glibc's tcache hands back the very chunk that was just
 * freed (LIFO, per size class), so the attacker's data now backs the freed session. When
 * the program calls session->greet(), it calls through the attacker-controlled pointer.
 *
 * This is deterministic: tcache returns the most-recently-freed chunk of a size class
 * first, so free(session) then malloc(same size) reuses that address, no heap grooming
 * or races needed. win()'s address is fixed (-no-pie).
 *
 * Commands on stdin, one per line:
 *   new            allocate the session (prints its address)
 *   free           free the session  (BUG: pointer not cleared -> dangling)
 *   alloc <hex>    malloc a same-sized buffer and fill its first 8 bytes with <hex>
 *                  (this is the attacker reclaiming the freed chunk and planting a pointer)
 *   greet          call session->greet()  (uses the dangling pointer)
 *   winaddr        print &win
 *
 * Build: gcc -O0 -g -no-pie -fno-stack-protector -o uaf uaf.c
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct session {
    char user[24];
    void (*greet)(struct session *);     /* 8-byte function pointer at offset 24 */
};

static void real_greet(struct session *s) {
    printf("[greet] hello, %s\n", s->user);
}

void win(struct session *s) {
    (void)s;
    puts("[win] called through a dangling pointer");
    puts("WIN");
    fflush(stdout);
    _exit(0);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    struct session *s = NULL;
    char line[128];

    while (fgets(line, sizeof line, stdin)) {
        line[strcspn(line, "\n")] = 0;
        if (!strcmp(line, "new")) {
            s = malloc(sizeof *s);
            strcpy(s->user, "alice");
            s->greet = real_greet;
            printf("[new] session at %p (size %zu)\n", (void *)s, sizeof *s);
        } else if (!strcmp(line, "free")) {
            free(s);                     /* BUG: s is not set to NULL -> dangling pointer */
            puts("[free] freed");
        } else if (!strncmp(line, "alloc ", 6)) {
            unsigned long long val = strtoull(line + 6, NULL, 16);
            /* attacker allocates an object the SAME SIZE as session; tcache reuses the chunk */
            unsigned long long *p = malloc(sizeof(struct session));
            memset(p, 0, sizeof(struct session));
            p[3] = val;                  /* offset 24 = the greet pointer slot */
            printf("[alloc] reclaimed %p, planted %#llx at offset 24\n", (void *)p, val);
        } else if (!strcmp(line, "greet")) {
            s->greet(s);                 /* use: calls through (possibly hijacked) pointer */
        } else if (!strcmp(line, "winaddr")) {
            printf("win is at %p\n", (void *)&win);
        }
    }
    return 0;
}
