#ifndef HAETAE_EXCEPTION_H
#define HAETAE_EXCEPTION_H

#include <limits.h>
#include <sys/types.h>

#define EXCEPTION_ITEMS_MAX 128
#define EXCEPTION_FP_LEN 51
#define EXCEPTION_SOURCE_MAX 3
#define EXCEPTION_SUDO_PATH "/etc/sudoers.d/90-haetae-exception"

enum exception_source { EX_SSH_KEYS, EX_SSH_KEYS2, EX_SUDO };
enum exception_input { EX_INPUT_ERROR = -1, EX_INPUT_MISSING, EX_INPUT_OK };

struct exception_identity {
    char host[256], root[PATH_MAX], account[64], home[PATH_MAX];
    uid_t uid;
};

struct exception_item {
    enum exception_source source;
    int line;
    char fingerprint[EXCEPTION_FP_LEN];
};

struct exception_snapshot {
    struct exception_item items[EXCEPTION_ITEMS_MAX];
    size_t count;
    int input[EXCEPTION_SOURCE_MAX];
    int error_line[EXCEPTION_SOURCE_MAX];
    char error[EXCEPTION_SOURCE_MAX][128];
};

void exception_command(int argc, char **argv);
int exception_identity(const char *account, struct exception_identity *id);
int exception_source_path(const struct exception_identity *id, enum exception_source source,
                          char *out, size_t size);
int exception_read(const char *root, const char *path, size_t limit, char **text);
int exception_read_source(const struct exception_identity *id, enum exception_source source,
                          struct exception_snapshot *out, char **text);
void exception_input_error(struct exception_snapshot *out, enum exception_source source,
                           int line, const char *message);
int exception_add_item(struct exception_snapshot *out, const struct exception_item *item);
int exception_has_item(const struct exception_snapshot *s, const struct exception_item *item);
void exception_collect_ssh(const struct exception_identity *id, struct exception_snapshot *out);
void exception_collect_sudo(const struct exception_identity *id, struct exception_snapshot *out);

#endif
