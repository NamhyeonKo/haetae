/* view — shows the head of a file (3 KB, 60 lines) line by line.
 * The AI may only view files another inspection tool reported in this session (harness.c allow list). */
#include "haetae.h"

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

#define VIEW_MAX 3072
#define VIEW_LINES 60

int tool_view(int argc, char **argv, emit_fn emit)
{
    (void)argc;
    char buf[VIEW_MAX + 1], d[LINE_MAX_LEN];
    struct stat st;
    TRACE("open(\"%s\", O_RDONLY|O_NOFOLLOW) ; fstat ; read(<= %d)", argv[0], VIEW_MAX);
    int fd = open(argv[0], O_RDONLY | O_NOFOLLOW);   /* no symlinks: blocks bypassing the secret-file check */
    if (fd < 0) return -1;
    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode)) { close(fd); errno = EINVAL; return -1; }
    ssize_t n = read(fd, buf, VIEW_MAX);
    close(fd);
    if (n < 0) return -1;
    buf[n] = '\0';
    if (memchr(buf, '\0', (size_t)n)) {
        emit("INFO", "view", argv[0], T("binary file, content not shown", "바이너리 파일이라 내용을 표시하지 않음"));
        return 0;
    }
    int ln = 0;
    for (char *p = buf; *p && ln < VIEW_LINES;) {
        char *e = strchr(p, '\n');
        if (e) *e = '\0';
        snprintf(d, sizeof d, "L%d: %s", ++ln, p);
        emit("INFO", "view", argv[0], d);
        if (!e) break;
        p = e + 1;
    }
    if (st.st_size > n || ln == VIEW_LINES) {
        snprintf(d, sizeof d, T("...(head only, %lld bytes in total)", "...(앞부분만 표시, 전체 %lld bytes)"), (long long)st.st_size);
        emit("INFO", "view", argv[0], d);
    }
    if (!ln) emit("INFO", "view", argv[0], T("empty file", "빈 파일"));
    return 0;
}
