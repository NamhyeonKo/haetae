/* risky.c — mimics risky commands (recording is the point): downloads, sudo/su password capture, execution attempts, network connections,
 * reverse shells and fork bombs. No real network or execution: fake output plus events only. */
#include "trapsh.h"

#include <json-c/json.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>

/* ---------- risky commands (recording is the point) ---------- */
static void ev_kv(const char *type, const char *k1, const char *v1, const char *k2, const char *v2)
{
    json_object *o = ev_new(type);
    json_object_object_add(o, k1, json_object_new_string(v1));
    if (k2) json_object_object_add(o, k2, json_object_new_string(v2));
    ev_send(o, TRAP_EVENT);
}

static void slow(int sec) { struct timespec ts = { sec, 0 }; nanosleep(&ts, NULL); }

static int fake_download(const char *url, const char *outname, int wget)
{
    char host[256] = "", f[1100], d[64];
    const char *h = strstr(url, "://");
    h = h ? h + 3 : url;
    snprintf(host, sizeof host, "%.*s", (int)strcspn(h, "/:"), h);
    const char *base = strrchr(h, '/');
    const char *name = outname ? outname : base && base[1] ? base + 1 : "index.html";
    CI.risk = "download";
    ev_kv("download", "url", url, "file", name);
    time_t t = time(NULL);
    struct tm tm;
    localtime_r(&t, &tm);
    strftime(d, sizeof d, "%Y-%m-%d %H:%M:%S", &tm);
    unsigned sz = 400000 + (unsigned)(fnv1a(url, strlen(url), FNV_OFFSET) % 3000000);
    slow(1);
    if (wget)
        errf("--%s--  %s\nResolving %s (%s)... %s\nConnecting to %s (%s)|%s|:80... connected.\nHTTP request sent, awaiting response... 200 OK\n"
             "Length: %u (%.1fM) [application/octet-stream]\nSaving to: '%s'\n\n%-20.20s100%%[===================>]   %.2fM  4.12MB/s    in 0.6s\n\n"
             "%s (4.12 MB/s) - '%s' saved [%u/%u]\n\n",
             d, url, host, host, host, host, host, host, sz, sz / 1048576.0, name, name, sz / 1048576.0, d, name, sz, sz);
    else if (outname)
        errf("  %% Total    %% Received %% Xferd  Average Speed   Time    Time     Time  Current\n"
             "                                 Dload  Upload   Total   Spent    Left  Speed\n"
             "100 %5uk  100 %5uk    0     0  4120k      0 --:--:-- --:--:-- --:--:-- 4120k\n", sz / 1024, sz / 1024);
    if (!outname && !wget) return 0;                       /* curl URL: no body */
    fake_norm(name, f, sizeof f);
    if (!writable(f)) { errf("%s: Permission denied\n", name); return 1; }
    f_write(f, "", 0, 0);                                   /* nothing is really downloaded: empty file */
    return 0;
}

int b_wget(int ac, char **av, const char *in, size_t inl)
{
    (void)in; (void)inl;
    const char *url = NULL, *o = NULL;
    for (int i = 1; i < ac; i++) {
        if ((!strcmp(av[i], "-O") || !strcmp(av[i], "-o")) && i + 1 < ac) o = av[++i];
        else if (av[i][0] != '-') url = av[i];
    }
    if (!url) { errf("wget: missing URL\nUsage: wget [OPTION]... [URL]...\n"); return 1; }
    if (o && !strcmp(o, "-")) o = NULL;
    return fake_download(url, o, 1);
}

int b_curl(int ac, char **av, const char *in, size_t inl)
{
    (void)in; (void)inl;
    const char *url = NULL, *o = NULL;
    int bigO = 0;
    for (int i = 1; i < ac; i++) {
        if (!strcmp(av[i], "-o") && i + 1 < ac) o = av[++i];
        else if (!strcmp(av[i], "-O") || (av[i][0] == '-' && av[i][1] != '-' && strchr(av[i], 'O'))) bigO = 1;
        else if (av[i][0] != '-') url = av[i];
    }
    if (!url) { errf("curl: try 'curl --help' or 'curl --manual' for more information\n"); return 2; }
    if (bigO && !o) { const char *b = strrchr(url, '/'); o = b && b[1] ? b + 1 : "index.html"; }
    return fake_download(url, o, 0);
}

int b_sudo(int ac, char **av, const char *in, size_t inl)
{
    int S_opt = 0, n_opt = 0;
    for (int i = 1; i < ac && av[i][0] == '-'; i++) S_opt |= !!strchr(av[i], 'S'), n_opt |= !!strchr(av[i], 'n');
    CI.risk = "privesc";
    if (n_opt) { errf("sudo: a password is required\n"); return 1; }
    if (S_opt) {                                            /* echo pw | sudo -S … */
        char pw[256];
        snprintf(pw, sizeof pw, "%.*s", (int)strcspn(in ? in : "", "\n"), in ? in : "");
        (void)inl;
        ev_kv("sudo_pw", "value", pw, "cmd", "sudo -S");
        errf("[sudo] password for %s: Sorry, try again.\n[sudo] password for %s: \nsudo: 1 incorrect password attempt\n", prof("user"), prof("user"));
        return 1;
    }
    if (!S.tty) {
        errf("sudo: a terminal is required to read the password; either use the -S option to read from standard input or configure an askpass helper\n"
             "sudo: a password is required\n");
        return 1;
    }
    fwrite(O.p ? O.p : "", 1, O.n, stdout);                 /* earlier output first */
    O.n = 0;
    for (int t = 0; t < 3; t++) {
        char pw[256];
        printf("[sudo] password for %s: ", prof("user"));
        fflush(stdout);
        int r = trap_read(pw, sizeof pw, 0);
        if (r < 0) { putchar('\n'); return 1; }
        ev_kv("sudo_pw", "value", pw, "attempt", t == 0 ? "1" : t == 1 ? "2" : "3");
        slow(2);
        if (t < 2) { printf("Sorry, try again.\n"); fflush(stdout); }
    }
    errf("sudo: 3 incorrect password attempts\n");
    return 1;
}

int b_su(int ac, char **av, const char *in, size_t inl)
{
    (void)ac; (void)av; (void)in; (void)inl;
    CI.risk = "privesc";
    if (!S.tty) { errf("su: must be run from a terminal\n"); return 1; }
    char pw[256];
    printf("Password: ");
    fflush(stdout);
    if (trap_read(pw, sizeof pw, 0) >= 0) ev_kv("sudo_pw", "value", pw, "cmd", "su");
    slow(2);
    errf("su: Authentication failure\n");
    return 1;
}

int b_chmod(int ac, char **av, const char *in, size_t inl)
{
    (void)in; (void)inl;
    int rc = 0;
    for (int i = 2; i < ac; i++) {
        char f[1100], r[PATH_MAX];
        struct stat st;
        if (av[i][0] == '-') continue;
        fake_norm(av[i], f, sizeof f);
        if (f_lstat(f, &st) < 0) { errf("%s: cannot access '%s': No such file or directory\n", av[0], av[i]); rc = 1; continue; }
        if (!writable(f)) { errf("%s: changing permissions of '%s': Operation not permitted\n", av[0], av[i]); rc = 1; continue; }
        if (!strcmp(av[0], "chmod") && strchr(av[1], 'x')) chmod(real_of(f, r, sizeof r), (st.st_mode & 0777) | 0111);
        else if (!strcmp(av[0], "chmod") && strspn(av[1], "01234567") == strlen(av[1])) chmod(real_of(f, r, sizeof r), (mode_t)strtol(av[1], NULL, 8) & 0777);
        if (strchr(av[1], 's')) CI.risk = "privesc";
    }
    return rc;
}

/* ./x, /tmp/x: never executed. Segmentation fault if the file exists */
int b_execpath(int ac, char **av, const char *in, size_t inl)
{
    (void)ac; (void)in; (void)inl;
    char f[1100];
    struct stat st;
    fake_norm(av[0], f, sizeof f);
    CI.risk = "exec";
    if (f_lstat(f, &st) < 0) { errf("-bash: %s: No such file or directory\n", av[0]); return 127; }
    if (S_ISDIR(st.st_mode)) { errf("-bash: %s: Is a directory\n", av[0]); return 126; }
    if (!(st.st_mode & 0111)) { errf("-bash: %s: Permission denied\n", av[0]); return 126; }
    slow(1);
    errf("Segmentation fault (core dumped)\n");
    return 139;
}

int b_sh(int ac, char **av, const char *in, size_t inl)
{
    (void)in; (void)inl;
    for (int i = 1; i < ac; i++) if (!strcmp(av[i], "-c") && can_llm()) return BI_LLM;
    CI.risk = "exec";
    if (ac > 1 && av[1][0] != '-') {
        char f[1100];
        struct stat st;
        fake_norm(av[1], f, sizeof f);
        if (f_lstat(f, &st) < 0) { errf("%s: 0: cannot open %s: No such file\n", av[0], av[1]); return 2; }
    }
    return 0;                                               /* downloaded scripts are empty files, so no output */
}

int b_net(int ac, char **av, const char *in, size_t inl)
{
    (void)in; (void)inl;
    const char *host = NULL, *port = NULL;
    for (int i = 1; i < ac; i++) {
        if (av[i][0] == '-') { if (strchr("pilwoeEFJ", av[i][1]) && !av[i][2] && i + 1 < ac && av[i][1] != 'l') i++; continue; }
        if (!host) host = av[i]; else if (!port) port = av[i];
    }
    if (!host) host = "?";
    const char *at = strchr(host, '@');
    if (at) host = at + 1;
    CI.risk = !strcmp(av[0], "ssh") || !strcmp(av[0], "scp") ? "lateral" : "c2";
    ev_kv("network", "cmd", av[0], "host", host);
    slow(3);
    if (!strcmp(av[0], "ssh") || !strcmp(av[0], "scp")) { errf("ssh: connect to host %s port 22: Connection timed out\n", host); return 255; }
    if (!strcmp(av[0], "telnet")) { errf("Trying %s...\ntelnet: Unable to connect to remote host: Connection timed out\n", host); return 1; }
    return 1;
}

int b_crontab(int ac, char **av, const char *in, size_t inl)
{
    (void)in; (void)inl;
    if (ac > 1 && !strcmp(av[1], "-l")) { errf("no crontab for %s\n", prof("user")); return 1; }
    CI.risk = "persist";
    return 0;
}

int b_apt(int ac, char **av, const char *in, size_t inl)
{
    (void)in; (void)inl;
    for (int i = 1; i < ac; i++)
        if (!strcmp(av[i], "install") || !strcmp(av[i], "remove") || !strcmp(av[i], "update")) {
            errf("E: Could not open lock file /var/lib/dpkg/lock-frontend - open (13: Permission denied)\n"
                 "E: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend), are you root?\n");
            return 100;
        }
    return can_llm() ? BI_LLM : 0;
}


/* reverse shells and fork bombs: the whole line is only mimicked (no real connection or fork). 1 = handled */
int special(const char *line)
{
    char ex[1001];
    if (strstr(line, "/dev/tcp/") || strstr(line, "/dev/udp/") || ((strstr(line, "nc ") || strstr(line, "ncat ")) && strstr(line, " -e")) ||
        (strstr(line, "python") && strstr(line, "socket")) || (strstr(line, "perl") && strstr(line, "socket")) || strstr(line, "mkfifo")) {
        const char *t = strstr(line, "/dev/tcp/");
        snprintf(ex, sizeof ex, "%.*s", t ? (int)strcspn(t + 9, " \t;&|>") : 0, t ? t + 9 : "");
        ev_kv("reverse_shell_attempt", "cmd", line, "target", ex);
        slow(3);
        memset(&CI, 0, sizeof CI);
        CI.engine = "builtin";
        CI.risk = "reverse_shell";
        O.n = E.n = 0;
        if (t) errf("-bash: connect: Connection timed out\n-bash: /dev/tcp/%s: Connection timed out\n", ex);
        flush_out();
        ev_cmd(line, S.cwd, now_ms() - 3000, 1);
        S.ncmd++;
        return 1;
    }
    if (strstr(line, ":(){") || strstr(line, ":|:&") || strstr(line, ": | : &")) {
        memset(&CI, 0, sizeof CI);
        CI.engine = "builtin";
        CI.risk = "fork_bomb";
        O.n = E.n = 0;
        slow(2);
        for (int i = 0; i < 3; i++) errf("-bash: fork: retry: Resource temporarily unavailable\n");
        flush_out();
        ev_cmd(line, S.cwd, now_ms() - 2000, 254);
        S.ncmd++;
        return 1;
    }
    return 0;
}

