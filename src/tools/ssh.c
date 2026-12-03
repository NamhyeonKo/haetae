/* ssh — sshd 설정(root 로그인·비밀번호 로그인·빈 비밀번호)과 사용자별 authorized_keys.
 * 공격자가 키를 심어 두는 것은 가장 흔한 지속 수단이다. */
#include "haetae.h"
#include "exception.h"

#include <dirent.h>
#include <limits.h>
#include <openssl/evp.h>
#include <pwd.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

static emit_fn E;
static char seen[8][32];          /* sshd는 같은 키워드의 첫 값만 쓴다 */
static int nseen;

static void config_line(const char *src, char *l)
{
    char key[32], val[128], d[LINE_MAX_LEN];
    if (sscanf(l, "%31s %127s", key, val) != 2 || key[0] == '#') return;
    for (int i = 0; i < nseen; i++) if (!strcasecmp(seen[i], key)) return;
    if (nseen < 8) snprintf(seen[nseen++], sizeof seen[0], "%s", key);
    if (!strcasecmp(key, "PermitRootLogin") && !strcasecmp(val, "yes")) {
        snprintf(d, sizeof d, "root 직접 로그인 허용 (PermitRootLogin yes, %s). prohibit-password 또는 no 권장", src);
        E("MEDIUM", "ssh", src, d);
    } else if (!strcasecmp(key, "PasswordAuthentication") && !strcasecmp(val, "yes")) {
        snprintf(d, sizeof d, "비밀번호 로그인 허용 → 무차별 대입 대상 (%s). 키 인증만 권장", src);
        E("MEDIUM", "ssh", src, d);
    } else if (!strcasecmp(key, "PermitEmptyPasswords") && !strcasecmp(val, "yes")) {
        snprintf(d, sizeof d, "빈 비밀번호 로그인 허용 (%s)", src);
        E("HIGH", "ssh", src, d);
    } else if (!strcasecmp(key, "Port") && strcmp(val, "22")) {
        snprintf(d, sizeof d, "sshd 포트 %s (%s)", val, src);
        E("INFO", "ssh", src, d);
    }
}

static void config_file(const char *shown)
{
    char real[PATH_MAX];
    char *buf = read_file(sys_path(shown, real, sizeof real), 256 * 1024, NULL);
    if (!buf) return;
    for (char *save = NULL, *l = strtok_r(buf, "\n", &save); l; l = strtok_r(NULL, "\n", &save))
        config_line(shown, l + strspn(l, " \t"));
    free(buf);
}

static int keys_file(const struct passwd *pw, const char *name)
{
    char shown[PATH_MAX], real[PATH_MAX], d[LINE_MAX_LEN], t[32];
    snprintf(shown, sizeof shown, "%s/.ssh/%s", pw->pw_dir, name);
    struct stat st;
    sys_path(shown, real, sizeof real);
    TRACE("stat(\"%s\")", real);
    if (stat(real, &st) < 0) return 0;
    char *buf = read_file(real, 256 * 1024, NULL);
    int keys = 0;
    char comments[200] = "";
    for (char *save = NULL, *l = buf ? strtok_r(buf, "\n", &save) : NULL; l; l = strtok_r(NULL, "\n", &save)) {
        l += strspn(l, " \t");
        if (!*l || *l == '#') continue;
        keys++;
        char *c = strrchr(l, ' ');                            /* 마지막 필드 = 주석(보통 user@host) */
        size_t L = strlen(comments);
        if (c && L < sizeof comments - 40) snprintf(comments + L, sizeof comments - L, "%s%.32s", L ? ", " : "", c + 1);
    }
    free(buf);
    fmt_time(st.st_mtime, t, sizeof t);
    const char *level = "INFO", *why = "";
    if (st.st_mode & (S_IWGRP | S_IWOTH)) { level = "HIGH"; why = "다른 사용자가 수정 가능. "; }
    else if (time(NULL) - st.st_mtime < 7 * 86400) { level = "MEDIUM"; why = "최근 7일 안에 키가 추가·변경됨. "; }
    snprintf(d, sizeof d, "%s%s 계정 키 %d개 (%s), 모드 %04o, 수정 %s", why, pw->pw_name, keys,
             comments, st.st_mode & 07777, t);
    E(level, "ssh", shown, d);
    return keys;
}

/* 같은 홈 디렉터리를 쓰는 계정(예: toor → /root)은 한 번만 검사 */
static int home_seen(const char *dir, char seen[][256], int *n)
{
    for (int i = 0; i < *n; i++) if (!strcmp(seen[i], dir)) return 1;
    if (*n < 512) snprintf(seen[(*n)++], 256, "%s", dir);
    return 0;
}

int tool_ssh(int argc, char **argv, emit_fn emit)
{
    (void)argc; (void)argv;
    char real[PATH_MAX], shown[PATH_MAX], d[128];
    E = emit;
    nseen = 0;
    /* Ubuntu: sshd_config 맨 위에서 sshd_config.d 의 .conf 파일들을 먼저 Include → 그쪽 값이 우선 */
    sys_path("/etc/ssh/sshd_config.d", real, sizeof real);
    TRACE("opendir(\"%s\")", real);
    DIR *dp = opendir(real);
    struct dirent *e;
    while (dp && (e = readdir(dp))) {
        size_t n = strlen(e->d_name);
        if (n < 6 || strcmp(e->d_name + n - 5, ".conf")) continue;
        snprintf(shown, sizeof shown, "/etc/ssh/sshd_config.d/%s", e->d_name);
        config_file(shown);
    }
    if (dp) closedir(dp);
    config_file("/etc/ssh/sshd_config");

    int users = 0, keys = 0, nseenh = 0;
    static char seenh[512][256];
    struct passwd *pw;
    pw_open();
    while ((pw = pw_next())) {
        if (pw->pw_dir[0] != '/' || home_seen(pw->pw_dir, seenh, &nseenh)) continue;
        int k = keys_file(pw, "authorized_keys") + keys_file(pw, "authorized_keys2");
        users += k > 0;
        keys += k;
    }
    pw_close();
    snprintf(d, sizeof d, "authorized_keys: 계정 %d개에 키 %d개", users, keys);
    emit("INFO", "ssh", "-", d);
    return 0;
}

/* Exception evidence uses the actual wire-format key, never the display comment. */
static int ed25519_fingerprint(const char *base64, char out[EXCEPTION_FP_LEN])
{
    static const unsigned char fields[] = "\0\0\0\x0b" "ssh-ed25519\0\0\0\x20";
    unsigned char key[51], digest[32], encoded[45];
    unsigned int digest_len = 0;
    if (strlen(base64) != 68 || strchr(base64, '=') ||
        EVP_DecodeBlock(key, (const unsigned char *)base64, 68) != sizeof key ||
        memcmp(key, fields, sizeof fields - 1) ||
        !EVP_Digest(key, sizeof key, digest, &digest_len, EVP_sha256(), NULL) ||
        digest_len != sizeof digest)
        return -1;
    EVP_EncodeBlock(encoded, digest, sizeof digest);
    encoded[43] = '\0';  /* OpenSSH omits Base64 padding. */
    snprintf(out, EXCEPTION_FP_LEN, "SHA256:%s", encoded);
    return 0;
}

void exception_collect_ssh(const struct exception_identity *id, struct exception_snapshot *out)
{
    for (enum exception_source source = EX_SSH_KEYS; source <= EX_SSH_KEYS2; source++) {
        char *text = NULL;
        if (exception_read_source(id, source, out, &text) != EX_INPUT_OK) continue;
        int number = 0;
        for (char *cursor = text, *line; (line = strsep(&cursor, "\n")); ) {
            number++;
            line += strspn(line, " \t\r");
            if (!*line || *line == '#') continue;
            char *save = NULL;
            const char *kind = strtok_r(line, " \t\r", &save);
            const char *key = strtok_r(NULL, " \t\r", &save);
            struct exception_item item = { .source = source, .line = number };
            if (!key || strcmp(kind, "ssh-ed25519") || ed25519_fingerprint(key, item.fingerprint) < 0) {
                exception_input_error(out, source, number, "옵션 없는 Ed25519 키 형식만 지원");
                continue;
            }
            if (exception_add_item(out, &item) < 0) break;
        }
        free(text);
    }
}
