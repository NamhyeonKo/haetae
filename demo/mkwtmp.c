/* build a demo wtmp: mkwtmp <file> <user> <tty> <host> <seconds-ago> [...repeat] */
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <utmp.h>

int main(int argc, char **argv)
{
    if (argc < 6 || (argc - 2) % 4) { fprintf(stderr, "usage: %s file user tty host secs_ago ...\n", argv[0]); return 2; }
    int fd = open(argv[1], O_WRONLY | O_CREAT | O_TRUNC, 0664);
    if (fd < 0) { perror(argv[1]); return 1; }
    for (int i = 2; i + 3 < argc; i += 4) {
        struct utmp u;
        memset(&u, 0, sizeof u);
        u.ut_type = USER_PROCESS;
        u.ut_pid = 1000 + i;
        strncpy(u.ut_user, argv[i], sizeof u.ut_user);
        strncpy(u.ut_line, argv[i + 1], sizeof u.ut_line);
        strncpy(u.ut_host, argv[i + 2], sizeof u.ut_host);
        u.ut_tv.tv_sec = (int32_t)(time(NULL) - atol(argv[i + 3]));
        if (write(fd, &u, sizeof u) != (ssize_t)sizeof u) { perror("write"); return 1; }
    }
    close(fd);
    return 0;
}
