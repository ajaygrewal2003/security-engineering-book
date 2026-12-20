/*
 * VULNERABLE: listdir - a "helper" that lists the current directory.
 *
 * It calls system("ls -la"). system() runs /bin/sh -c "ls -la", and the shell
 * resolves "ls" by searching $PATH, which the CALLER controls. If an attacker puts a
 * directory containing their own "ls" first in PATH, their program runs instead.
 *
 * In this lab the bug is shown in your own user context: the hijacked "ls" simply
 * runs with your privileges. The chapter explains why the same pattern in a program
 * that runs with more privilege than its caller (setuid, sudo rule, root cron job,
 * privileged daemon spawning helpers) turns into privilege escalation.
 *
 * Build: gcc -O0 -o listdir listdir.c
 */
#include <stdio.h>
#include <stdlib.h>

int main(void) {
    printf("[listdir] directory listing:\n");
    fflush(stdout);
    return system("ls -la") == 0 ? 0 : 1;      /* BUG: relative command, inherited PATH */
}
