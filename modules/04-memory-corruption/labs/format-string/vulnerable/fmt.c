/*
 * VULNERABLE: format string bug.
 *
 * printf(user_input) treats attacker data as a format string. That gives the attacker:
 *   - a READ primitive: %p/%x walk the varargs (registers then stack); %s dereferences
 *     a pointer taken from the stack; positional %7$p reads the Nth argument slot.
 *   - a WRITE primitive: %n writes the number of bytes printed so far to a pointer taken
 *     from the args. With a pointer placed on the stack and width specifiers, %n writes
 *     an arbitrary value to an arbitrary address.
 *
 * This lab demonstrates the read primitive deterministically: a secret lives in a global,
 * and the program prints its address. The attacker uses a positional %s to leak the secret
 * through the format bug, with no bounds issue and no crash. (The chapter explains the %n
 * write primitive and GOT overwrite; FORTIFY blocks %n in writable formats, and this build
 * does not define _FORTIFY_SOURCE.)
 *
 * Build: gcc -O0 -g -no-pie -fno-stack-protector -o fmt fmt.c   (no -D_FORTIFY_SOURCE)
 */
#include <stdio.h>
#include <string.h>
#include <unistd.h>

/* The secret an attacker wants but should never be printed. */
char secret[32] = "S3CR3T-canary-2f9a";

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    char line[256];

    /* Give the attacker the address, modeling an info leak they'd otherwise get via %p. */
    printf("secret is stored at %p\n", (void *)secret);
    printf("enter text: ");
    fflush(stdout);
    if (!fgets(line, sizeof line, stdin)) return 0;
    line[strcspn(line, "\n")] = 0;

    printf("you said: ");
    printf(line);                 /* BUG: user input used as the format string */
    printf("\n");
    return 0;
}
