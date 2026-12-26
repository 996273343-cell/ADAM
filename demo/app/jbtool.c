// Tiny helper used by the jb-exec-probe: records who it ran as.
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    const char *tag = argc > 1 ? argv[1] : "tool";
    char path[256];
    snprintf(path, sizeof path, "/private/var/mobile/.jbtool_%s", tag);
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    dprintf(fd >= 0 ? fd : STDOUT_FILENO,
            "uid=%d euid=%d gid=%d egid=%d tag=%s\n",
            getuid(), geteuid(), getgid(), getegid(), tag);
    if (fd >= 0) close(fd);
    fprintf(stderr, "[jbtool] ran tag=%s uid=%d euid=%d\n", tag, getuid(),
            geteuid());
    return 0;
}
