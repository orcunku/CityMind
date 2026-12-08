/* Test-only fault point for SQLite's DELETE rollback-journal commit. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int unlink(const char *path)
{
    const char *target = getenv("CITYMIND_TEST_COMMIT_JOURNAL");
    if (target && strcmp(path, target) == 0) {
        kill(getpid(), SIGKILL);
        _exit(127);
    }
    int (*next_unlink)(const char *) = dlsym(RTLD_NEXT, "unlink");
    return next_unlink(path);
}
