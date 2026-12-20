/*
 * PATCHED: no use-after-free.
 *
 * Two independent fixes (defense in depth):
 *   1. free-then-null: after free(s), set s = NULL. Every use is guarded by `if (!s)`,
 *      so a dangling access becomes a clean "no session" error instead of calling through
 *      freed memory. This is the real bug fix.
 *   2. Don't store a raw callable pointer that attacker-reclaimed heap can set. Instead
 *      keep an integer "kind" and dispatch through a switch to functions chosen by the
 *      program. Even if a stale object were somehow reused, there is no function pointer
 *      in the object to hijack. (Modern C++ hardening, CFI and "no function pointers in
 *      heap objects" follow the same idea.)
 *
 * Also build with hardening on: -fsanitize=address would catch the UAF at runtime in
 * testing; production builds use hardened allocators (see LAB.md). Here we just build
 * with mitigations and rely on the source fix so the test is allocator-independent.
 *
 * Build: gcc -O2 -g -fPIE -pie -fstack-protector-strong -D_FORTIFY_SOURCE=2 -o uaf uaf.c
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct session {
    char user[24];
    int kind;                 /* 0 = normal greet; no raw callable pointer in the object */
};

void win(void) { puts("WIN"); fflush(stdout); _exit(0); }   /* still present as a target */

static void do_greet(struct session *s) {
    switch (s->kind) {
        case 0: printf("[greet] hello, %s\n", s->user); break;
        default: puts("[greet] unknown kind");          break;   /* never reaches win() */
    }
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
            s->kind = 0;
            printf("[new] session at %p (size %zu)\n", (void *)s, sizeof *s);
        } else if (!strcmp(line, "free")) {
            free(s);
            s = NULL;                       /* FIX 1: no dangling pointer */
            puts("[free] freed");
        } else if (!strncmp(line, "alloc ", 6)) {
            unsigned long long val = strtoull(line + 6, NULL, 16);
            unsigned long long *p = malloc(sizeof(struct session));
            memset(p, 0, sizeof(struct session));
            p[3] = val;
            printf("[alloc] reclaimed %p\n", (void *)p);
        } else if (!strcmp(line, "greet")) {
            if (!s) { puts("[greet] no active session"); continue; }   /* guard */
            do_greet(s);                    /* FIX 2: dispatch by kind, not a pointer */
        } else if (!strcmp(line, "winaddr")) {
            printf("win is at %p\n", (void *)&win);
        }
    }
    return 0;
}
