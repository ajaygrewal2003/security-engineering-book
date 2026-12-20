/*
 * PATCHED: listdir - same behaviour, no shell, no PATH lookup, clean environment.
 *
 *  1. No system(): no /bin/sh, so no PATH search, no IFS/word-splitting, no
 *     shell metacharacter injection.
 *  2. execve() with an ABSOLUTE path: the binary that runs is fixed at compile time.
 *  3. A minimal, explicit environment for the child (PATH, LC_ALL only). Variables
 *     such as LD_PRELOAD, LD_LIBRARY_PATH, BASH_ENV, ENV, IFS, PYTHONPATH from the
 *     caller never reach it.
 *
 * Build: gcc -O0 -o listdir listdir.c
 */
#include <stdio.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void) {
    char *const argv[] = {"ls", "-la", NULL};
    char *const envp[] = {"PATH=/usr/bin:/bin", "LC_ALL=C", NULL};

    printf("[listdir] directory listing:\n");
    fflush(stdout);

    pid_t pid = fork();
    if (pid < 0) { perror("fork"); return 1; }
    if (pid == 0) {
        execve("/bin/ls", argv, envp);           /* absolute path, explicit env */
        perror("execve");
        _exit(127);
    }
    int status;
    if (waitpid(pid, &status, 0) < 0) { perror("waitpid"); return 1; }
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : 1;
}
