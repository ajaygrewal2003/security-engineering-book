/*
 * PATCHED: the format string is now a constant, and user input is an ARGUMENT.
 *
 *   printf("%s", line);   // user text can never be interpreted as conversions
 *
 * Rule: the format string is always a literal the programmer controls. Untrusted data
 * goes through %s (or is escaped). This build also defines _FORTIFY_SOURCE=2, which makes
 * glibc reject a %n in a writable-memory format string at runtime, a second layer that
 * stops the write primitive even if a format-string bug slipped back in elsewhere.
 *
 * Build: gcc -O2 -g -no-pie -D_FORTIFY_SOURCE=2 -o fmt fmt.c
 */
#include <stdio.h>
#include <string.h>

char secret[32] = "S3CR3T-canary-2f9a";

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    char line[256];
    printf("secret is stored at %p\n", (void *)secret);
    printf("enter text: ");
    fflush(stdout);
    if (!fgets(line, sizeof line, stdin)) return 0;
    line[strcspn(line, "\n")] = 0;
    printf("you said: %s\n", line);      /* FIX: constant format, data as argument */
    return 0;
}
