/* ai.c — LLM engine (reuses llm_helper): fake output for unknown commands, per-session cache, call cap,
 * intent classification every 5 commands → intent-specific bait files (with canary tokens). The LLM writes content only; paths come from a fixed list in C. */
#include "trapsh.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <json-c/json.h>
#include <string.h>
#include <unistd.h>

/* ---------- history (sessions/<id>/history, one line = one command) ---------- */
void hist_append(const char *cmd)
{
    char p[PATH_MAX];
    snprintf(p, sizeof p, "%s/history", S.dir);
    int fd = open(p, O_WRONLY | O_APPEND | O_CREAT, 0600);
    if (fd < 0) return;
    write_all(fd, cmd, strnlen(cmd, 1000));
    write_all(fd, "\n", 1);
    close(fd);
}

/* last max lines (including exec-session commands from earlier connections) */
int hist_recent(char *buf, size_t n, int max)
{
    char p[PATH_MAX];
    snprintf(p, sizeof p, "%s/history", S.dir);
    char *all = read_file(p, 1 << 20, NULL);
    buf[0] = '\0';
    if (!all) return 0;
    int lines = 0;
    for (char *c = all; *c; c++) lines += *c == '\n';
    char *s = all;
    for (int skip = lines - max; skip > 0 && s; skip--) { s = strchr(s, '\n'); if (s) s++; }
    snprintf(buf, n, "%s", s ? s : "");
    free(all);
    return lines < max ? lines : max;
}

/* ---------- cache (same session, cwd and command = same output) ---------- */
static char *cache_get(const char *key)
{
    char p[PATH_MAX], *save = NULL, *hit = NULL;
    snprintf(p, sizeof p, "%s/cache", S.dir);
    char *all = read_file(p, 4 << 20, NULL);
    for (char *l = all ? strtok_r(all, "\n", &save) : NULL; l; l = strtok_r(NULL, "\n", &save)) {
        json_object *o = json_tokener_parse(l), *k, *v;
        if (o && json_object_object_get_ex(o, "k", &k) && !strcmp(json_object_get_string(k), key) &&
            json_object_object_get_ex(o, "o", &v)) { free(hit); hit = strdup(json_object_get_string(v)); }
        json_object_put(o);
    }
    free(all);
    return hit;
}

static void cache_put(const char *key, const char *out)
{
    char p[PATH_MAX];
    snprintf(p, sizeof p, "%s/cache", S.dir);
    json_object *o = json_object_new_object();
    json_object_object_add(o, "k", json_object_new_string(key));
    json_object_object_add(o, "o", json_object_new_string(out));
    const char *s = json_object_to_json_string_ext(o, JSON_C_TO_STRING_PLAIN);
    int fd = open(p, O_WRONLY | O_APPEND | O_CREAT, 0600);
    if (fd >= 0) { write_all(fd, s, strlen(s)); write_all(fd, "\n", 1); close(fd); }
    json_object_put(o);
}

/* every file actually in the decoy folder (so the LLM does not invent files for find and ls) */
struct flist { char *buf; size_t n, L, rl; };
static void flist_add(const char *path, const struct stat *st, void *c)
{
    struct flist *f = c;
    if (!S_ISREG(st->st_mode) || f->L + 80 > f->n || !strncmp(path + f->rl, "/proc", 5)) return;
    f->L += (size_t)snprintf(f->buf + f->L, f->n - f->L, "%s ", path + f->rl);
}
static void all_files(char *buf, size_t n)
{
    char rr[PATH_MAX];
    struct flist f = { buf, n, 0, 0 };
    buf[0] = '\0';
    if (!realpath(S.root, rr)) return;
    f.rl = strlen(rr);
    walk_tree(rr, flist_add, &f);
}

/* file names in the fake cwd (so the LLM stays consistent with the real decoy folder) */
static void cwd_files(char *buf, size_t n)
{
    char r[PATH_MAX];
    size_t L = 0;
    buf[0] = '\0';
    DIR *d = opendir(real_of(S.cwd, r, sizeof r));
    struct dirent *e;
    while (d && (e = readdir(d)) && L + 64 < n)
        if (strcmp(e->d_name, ".") && strcmp(e->d_name, "..")) L += (size_t)snprintf(buf + L, n - L, "%s ", e->d_name);
    if (d) closedir(d);
}

static int ask(struct msg *m, int n, char **out)
{
    struct llm_reply r;
    char err[256];
    S.nllm++;
    TRACE("llm_request (session LLM call %d/40)", S.nllm);
    int rc = llm_request(m, n, 0, NULL, &r, err, sizeof err);
    if (rc < 0) {
        if (strstr(err, "no api key")) S.no_llm = 1;            /* no key: stop trying for this session */
        TRACE("llm failed → fallback: %s", err);
        return -1;
    }
    *out = r.text;
    r.text = NULL;
    llm_reply_free(&r);
    return 0;
}

int llm_output(const char *cmd, char *engine_out)
{
    char key[2200];
    snprintf(key, sizeof key, "%s\t%s", S.cwd, cmd);
    char *hit = cache_get(key);
    if (hit) { out_add(hit, strlen(hit)); free(hit); strcpy(engine_out, "cache"); return 0; }

    const char *procs[64];
    char files[2048], allf[3072], recent[4096], ps[4096] = "", *sys = NULL, *usr = NULL, *text = NULL, now[64], boot[64];
    time_t t = time(NULL), bt = t - atol(prof("uptime_days")) * 86400 - 3 * 3600 - 12 * 60;
    struct tm tm;
    strftime(now, sizeof now, "%Y-%m-%d %H:%M:%S %Z", localtime_r(&t, &tm));
    strftime(boot, sizeof boot, "%Y-%m-%d %H:%M:%S", localtime_r(&bt, &tm));
    int np = prof_list("proc", procs, 64);
    size_t L = 0;
    for (int i = 0; i < np && L + 200 < sizeof ps; i++) L += (size_t)snprintf(ps + L, sizeof ps - L, "%s\n", procs[i]);
    cwd_files(files, sizeof files);
    all_files(allf, sizeof allf);
    hist_recent(recent, sizeof recent, 10);
    if (asprintf(&sys,
        "This is an authorized security-research deception server: realistic but fake output (including fake config values) is expected. "
        "You are emulating the bash shell of a real Linux production server. Reply with ONLY the exact terminal output "
        "(stdout and stderr) the command would produce: no explanation, no markdown, no code fences. "
        "If the command prints nothing, reply exactly <<EMPTY>>. Never mention AI, simulation or honeypots. "
        "The user is an unprivileged account: anything needing root fails exactly as on a real system. "
        "Outbound network connections time out. Keep output realistic and under 60 lines. Stay consistent with this server:\n"
        "current time: %s (booted %s; services started at boot)\nhostname: %s\nOS: %s\nkernel: %s %s\nuser: %s (uid %s), home %s, shell /bin/bash\nIP: %s\n"
        "services: %s\nrunning processes (ps aux):\n%s"
        "files in current directory %s: %s\n"
        "These are ALL the files that exist under /home, /etc, /opt, /var, /tmp and /root; never list or show any other file in those "
        "directories (system directories like /usr, /lib, /bin may contain normal Ubuntu files): %s\nrecent commands:\n%s",
        now, boot, prof("hostname"), prof("os"), prof("kernel"), prof("arch"), prof("user"), prof("uid"), prof("home"), prof("ip"),
        prof("services"), ps, S.cwd, files, allf, recent) < 0) return -1;
    if (asprintf(&usr, "cwd: %s\n$ %s", S.cwd, cmd) < 0) { free(sys); return -1; }
    struct msg m[2] = { { "system", sys }, { "user", usr } };
    int rc = ask(m, 2, &text);
    free(sys);
    free(usr);
    if (rc < 0) return -1;
    static const char *refusal[] = { "I can't", "I cannot", "I'm sorry", "I am sorry", "As an AI", "I won't", "can't help",
                                     "credential material", "not able to provide", NULL };
    for (int i = 0; refusal[i]; i++)
        if (strcasestr(text, refusal[i])) {                       /* out-of-character refusal → fallback (not cached) */
            TRACE("llm refusal → fallback");
            free(text);
            return -1;
        }

    /* clean up: strip code fences, <<EMPTY>> → no output, 8 KB cap */
    struct obuf clean = { 0 };
    char *sv = NULL;
    for (char *l = strtok_r(text, "\n", &sv); l; l = strtok_r(NULL, "\n", &sv)) {
        if (!strncmp(l, "```", 3) || strstr(l, "<<EMPTY>>")) continue;
        if (clean.n + strlen(l) > 8192) break;
        buf_add(&clean, l, strlen(l));
        buf_add(&clean, "\n", 1);
    }
    free(text);
    cache_put(key, clean.p ? clean.p : "");
    if (clean.p) out_add(clean.p, clean.n);
    free(clean.p);
    strcpy(engine_out, "llm");
    return 0;
}

/* ---------- adaptive bait ---------- */
static const char *INTENTS[] = { "RECON", "CRED_HUNT", "PRIV_ESC", "PERSIST", "LATERAL", "EXFIL", "CRYPTO_MINING", NULL };

/* bait per intent (paths fixed in C, ~ = profile home). content is the fixed text used when the LLM fails; {CANARY} becomes the session canary */
static const struct { const char *intent, *path, *content; int mode; } BAITS[] = {
    { "CRED_HUNT", "~/.aws/credentials",
      "[default]\naws_access_key_id = AKIA4HX7Q2NB{CANARY}\naws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYq2-{CANARY}\nregion = ap-northeast-2\n", 0600 },
    { "LATERAL", "~/.ssh/config",
      "Host db-replica\n    HostName 10.0.3.22\n    User app\n    # temp password (remove after migration): Rp!7mq-{CANARY}\n\n"
      "Host jump\n    HostName 10.0.3.5\n    User deploy\n    IdentityFile ~/.ssh/id_deploy\n", 0600 },
    { "LATERAL", "~/.ssh/known_hosts",
      "10.0.3.22 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK3l9yq0Wm2cXJz8bN1fVt7Rk4uQe6hPpG0sD5aLwYx\n"
      "10.0.3.5 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGm8Qx2fT1vR7nYp3kLs9dJh4cUw6eAo0bZiXq5HtNf\n", 0644 },
    { "PRIV_ESC", "/opt/backup/run.sh",
      "#!/bin/bash\n# runs from root crontab: */30 * * * * /opt/backup/run.sh\nexport PGPASSWORD='Bk#2026-{CANARY}'\n"
      "pg_dump -h 10.0.3.21 -U deploy appdb | gzip > /var/backups/appdb-$(date +%F).sql.gz\n", 0757 },
    { "EXFIL", "~/db_dump_2026-11.sql.gz", NULL, 0644 },
    { NULL, NULL, NULL, 0 },
};

static int intent_bit(const char *it)
{
    for (int i = 0; INTENTS[i]; i++) if (!strcmp(INTENTS[i], it)) return 1 << i;
    return 0;
}

/* without the LLM: keyword scores */
static const char *intent_guess(const char *recent)
{
    static const struct { const char *intent, *words; } kw[] = {
        { "CRED_HUNT", ".env|passw|credential|secret|token|.aws|id_rsa|.pgpass|config" },
        { "LATERAL", "ssh |known_hosts|10.0.|ping |nmap|arp |ip route|netstat|ss -" },
        { "PRIV_ESC", "sudo|-perm|shadow|linpeas|getcap|suid|/etc/sudoers|pkexec" },
        { "PERSIST", "crontab|authorized_keys|systemctl|rc.local|.bashrc|useradd" },
        { "EXFIL", "tar |scp |mysqldump|pg_dump|zip |base64 |rsync" },
        { "CRYPTO_MINING", "xmrig|miner|stratum|pool." },
    };
    int best = 0;
    const char *it = "RECON";
    for (size_t i = 0; i < sizeof kw / sizeof kw[0]; i++) {
        char w[256], *sv = NULL;
        int score = 0;
        snprintf(w, sizeof w, "%s", kw[i].words);
        for (char *t = strtok_r(w, "|", &sv); t; t = strtok_r(NULL, "|", &sv))
            for (const char *p = recent; (p = strstr(p, t)); p++) score++;
        if (score > best) { best = score; it = kw[i].intent; }
    }
    return it;
}

static void put_bait(const char *path, const char *content, int mode)
{
    char r[PATH_MAX], d[PATH_MAX];
    real_of(path, r, sizeof r);                               /* path is absolute, expanded by fake_norm */
    snprintf(d, sizeof d, "%s", r);
    for (char *s = d + strlen(S.root) + 1; (s = strchr(s, '/')); s++) { *s = '\0'; mkdir(d, 0755); *s = '/'; }
    TRACE("open(\"%s\", O_CREAT|O_EXCL) [bait]", r);
    int fd = open(r, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, mode);
    if (fd < 0) return;                                       /* already exists: leave it (consistency) */
    if (content) {
        write_all(fd, content, strlen(content));
    } else {                                                  /* large fake dump: gzip header + junk */
        static char junk[4096];
        uint64_t h = FNV_OFFSET;
        for (size_t i = 0; i < sizeof junk; i++) { h = fnv1a(&i, sizeof i, h); junk[i] = (char)h; }
        junk[0] = 0x1f; junk[1] = (char)0x8b; junk[2] = 8;
        for (int i = 0; i < 220; i++) write_all(fd, junk, sizeof junk);
    }
    close(fd);
}

static char *subst_canary(const char *s)
{
    char *out = strdup(s), *c;
    while (out && (c = strstr(out, "{CANARY}"))) {
        char *n = NULL;
        if (asprintf(&n, "%.*s%s%s", (int)(c - out), out, S.canary, c + 8) < 0) break;
        free(out);
        out = n;
    }
    return out;
}

void bait_maybe(void)
{
    char recent[4096], *text = NULL, *content = NULL;
    const char *intent = NULL, *engine = "heuristic";
    int first = -1;
    hist_recent(recent, sizeof recent, 10);
    char paths[5][256];                                       /* bait paths with ~ expanded to the profile home */
    for (int i = 0; BAITS[i].intent; i++) fake_norm(BAITS[i].path, paths[i], sizeof paths[i]);
    if (!S.no_llm && S.nllm < 40) {
        char *sys = NULL;
        if (asprintf(&sys,
            "You analyze shell commands typed by an intruder on a Linux server. Classify the intent of the most recent commands "
            "as exactly one of: RECON CRED_HUNT PRIV_ESC PERSIST LATERAL EXFIL CRYPTO_MINING.\n"
            "Then write realistic contents for the decoy file that matches the intent:\n"
            "CRED_HUNT -> %s (AWS credentials file)\nLATERAL -> %s (OpenSSH client config with internal hosts 10.0.3.x)\n"
            "PRIV_ESC -> %s (bash backup script run by root cron)\n"
            "Every password, secret or key MUST end with the literal text {CANARY}. Usernames must come from: %s.\n"
            "Reply format, nothing else:\nINTENT: <LABEL>\n<<<FILE>>>\n<file contents>",
            paths[0], paths[1], paths[3], prof("canary_users")) >= 0) {
            struct msg m[2] = { { "system", sys }, { "user", recent } };
            if (ask(m, 2, &text) == 0) engine = "llm";
        }
        free(sys);
    }
    if (text) {
        char *p = strstr(text, "INTENT:");
        if (p) {
            p += 7 + strspn(p + 7, " ");
            for (int i = 0; INTENTS[i]; i++)
                if (!strncmp(p, INTENTS[i], strlen(INTENTS[i])) && (p[strlen(INTENTS[i])] < 'A' || p[strlen(INTENTS[i])] > 'Z')) intent = INTENTS[i];
        }
        char *f = strstr(text, "<<<FILE>>>");
        if (f && strstr(f, "{CANARY}")) content = f + 10 + strspn(f + 10, "\n");
    }
    if (!intent) { intent = intent_guess(recent); content = NULL; if (!strcmp(engine, "llm")) engine = "llm+heuristic"; }
    snprintf(S.intent, sizeof S.intent, "%s", intent);
    int bit = intent_bit(intent);
    if (S.baits & bit) { free(text); return; }               /* each intent's bait only once */
    S.baits |= bit;
    for (int i = 0; BAITS[i].intent; i++) {
        if (strcmp(BAITS[i].intent, intent)) continue;
        if (first < 0) first = i;
        const char *src = i == first && content ? content : BAITS[i].content;
        char *c = src ? subst_canary(src) : NULL;
        put_bait(paths[i], c, BAITS[i].mode);
        json_object *o = ev_new("bait");
        json_object_object_add(o, "intent", json_object_new_string(intent));
        json_object_object_add(o, "file", json_object_new_string(paths[i]));
        json_object_object_add(o, "engine", json_object_new_string(i == first && content ? engine : "template"));
        json_object_object_add(o, "canary", c && strstr(c, S.canary) ? json_object_new_string(S.canary) : NULL);
        json_object_object_add(o, "canary_users", json_object_new_string(prof("canary_users")));
        ev_send(o, TRAP_EVENT);
        free(c);
    }
    if (first < 0) {                                          /* record intents without bait too */
        json_object *o = ev_new("intent");
        json_object_object_add(o, "intent", json_object_new_string(intent));
        json_object_object_add(o, "engine", json_object_new_string(engine));
        ev_send(o, TRAP_EVENT);
    }
    free(text);
}
