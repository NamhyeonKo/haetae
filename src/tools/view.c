/* view — 파일 앞부분(3KB, 60줄)을 줄 단위로 보여준다.
 * AI는 이번 세션에서 다른 점검 도구가 보고한 파일만 볼 수 있다(harness.c 허용 목록). */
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
    TRACE("open(\"%s\", O_RDONLY) ; fstat ; read(<= %d)", argv[0], VIEW_MAX);
    int fd = open(argv[0], O_RDONLY);
    if (fd < 0) return -1;
    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode)) { close(fd); errno = EINVAL; return -1; }
    ssize_t n = read(fd, buf, VIEW_MAX);
    close(fd);
    if (n < 0) return -1;
    buf[n] = '\0';
    if (memchr(buf, '\0', (size_t)n)) {
        emit("INFO", "view", argv[0], "바이너리 파일이라 내용을 표시하지 않음");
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
        snprintf(d, sizeof d, "...(앞부분만 표시, 전체 %lld bytes)", (long long)st.st_size);
        emit("INFO", "view", argv[0], d);
    }
    if (!ln) emit("INFO", "view", argv[0], "빈 파일");
    return 0;
}
