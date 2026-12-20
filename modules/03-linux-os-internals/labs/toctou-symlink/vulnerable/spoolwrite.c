/*
 * VULNERABLE: spoolwrite SPOOLDIR NAME
 *
 * A "privileged" helper that appends one line (read from stdin) to a file the
 * calling user owns inside a spool directory. Imagine it runs as root (setuid or via
 * a daemon) so that it can write to a root-owned spool directory on users' behalf.
 *
 * Policy it tries to enforce, by CHECKING the path:
 *   - access(path, W_OK) for the REAL uid succeeds
 *   - lstat(path): a regular file, not a symlink
 *   - owned by the real uid
 * ...and only THEN opens the path by name.
 *
 * Time-of-check to time-of-use (TOCTOU): between the checks and open(), the path is
 * looked up again. Whoever controls the directory entry can swap the checked file for
 * a symlink to something else, and open() follows it. Here the window is the time it
 * takes to read the payload from stdin, which the caller controls, so the race is
 * deterministic. (In real bugs the window is microseconds and attackers win it by
 * retrying in a loop, slowing the victim with deep directory trees, or using inotify.)
 *
 * The test runs as whatever user you are; the effect it checks is mechanical: the
 * helper ends up writing to a file other than the one it checked.
 *
 * Build: gcc -O0 -o spoolwrite spoolwrite.c
 */
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc != 3 || strchr(argv[2], '/')) {
        fprintf(stderr, "usage: %s SPOOLDIR NAME\n", argv[0]);
        return 2;
    }
    char path[PATH_MAX];
    snprintf(path, sizeof path, "%s/%s", argv[1], argv[2]);

    /* ---- time of CHECK ---- */
    struct stat st;
    if (access(path, W_OK) != 0) { perror("access"); return 1; }
    if (lstat(path, &st) != 0) { perror("lstat"); return 1; }
    if (!S_ISREG(st.st_mode)) { fprintf(stderr, "refused: not a regular file\n"); return 1; }
    if (st.st_uid != getuid()) { fprintf(stderr, "refused: not your file\n"); return 1; }
    printf("CHECKED %s\n", path);
    fflush(stdout);

    /* ---- the window: read what to append (caller controls how long this takes) ---- */
    char line[256];
    if (!fgets(line, sizeof line, stdin)) return 1;

    /* ---- time of USE: path resolved AGAIN, symlinks followed ---- */
    int fd = open(path, O_WRONLY | O_APPEND);                  /* BUG */
    if (fd < 0) { perror("open"); return 1; }
    if (write(fd, line, strlen(line)) < 0) { perror("write"); return 1; }
    close(fd);
    printf("WROTE\n");
    return 0;
}
