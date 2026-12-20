/*
 * PATCHED: spoolwrite SPOOLDIR NAME (same interface)
 *
 * Rule: check the OBJECT you will use, not the NAME you looked up earlier.
 *
 *  1. Open the spool directory once: open(dir, O_DIRECTORY|O_NOFOLLOW). All further
 *     lookups are relative to this fd (openat), so a renamed/replaced parent path
 *     can't redirect us.
 *  2. NAME must be a single component (no '/'), so openat can't walk elsewhere.
 *  3. openat(dirfd, NAME, O_WRONLY|O_APPEND|O_NOFOLLOW|O_CLOEXEC): if NAME is a symlink
 *     at this moment, the open fails with ELOOP. No symlink is ever followed.
 *  4. fstat(fd) checks the file we actually HOLD: regular file, owned by the caller,
 *     exactly one hard link (defeats hard-link attacks, where NAME is a second name
 *     for a protected file; also see fs.protected_hardlinks).
 *  5. Then read the payload and write through the SAME fd. Swapping the directory
 *     entry after step 3 changes nothing: the fd still refers to the checked inode.
 *
 * For a real setuid program you'd also drop privileges to the caller (setresuid/
 * setfsuid) around the open so that the kernel's own permission check applies, which
 * is stronger than any access() emulation.
 *
 * Build: gcc -O0 -o spoolwrite spoolwrite.c
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc != 3 || strchr(argv[2], '/') || !strcmp(argv[2], ".") || !strcmp(argv[2], "..")) {
        fprintf(stderr, "usage: %s SPOOLDIR NAME\n", argv[0]);
        return 2;
    }
    int dirfd = open(argv[1], O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dirfd < 0) { perror("open spooldir"); return 1; }

    int fd = openat(dirfd, argv[2], O_WRONLY | O_APPEND | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) { perror("openat (symlinks refused)"); return 1; }

    struct stat st;
    if (fstat(fd, &st) != 0) { perror("fstat"); return 1; }
    if (!S_ISREG(st.st_mode)) { fprintf(stderr, "refused: not a regular file\n"); return 1; }
    if (st.st_uid != getuid()) { fprintf(stderr, "refused: not your file\n"); return 1; }
    if (st.st_nlink != 1) { fprintf(stderr, "refused: file has %lu links\n", (unsigned long)st.st_nlink); return 1; }
    printf("CHECKED %s/%s\n", argv[1], argv[2]);
    fflush(stdout);

    char line[256];
    if (!fgets(line, sizeof line, stdin)) return 1;

    if (write(fd, line, strlen(line)) < 0) { perror("write"); return 1; }   /* same object */
    close(fd);
    close(dirfd);
    printf("WROTE\n");
    return 0;
}
