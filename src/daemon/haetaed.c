/* haetaed.c — honeypot event collector daemon (classic daemon structure).
 *   msg queue (msgrcv thread) → <base>/log/<session>.jsonl (append under fcntl lock) → shm statistics (sem) → syslog alerts
 *   Periodic work (main thread): absorb spool files (rename), detect login attempts with bait usernames in auth.log, count active sessions
 * Run: sudo ./haetaed [--foreground]     Stop: kill -TERM $(cat /var/lib/haetae/haetaed.pid) */
#include "trap.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <json-c/json.h>
#include <limits.h>
#include <pthread.h>
#include <semaphore.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/msg.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#define MAX_SESS 1024

static char base[PATH_MAX], logdir[PATH_MAX + 8], spooldir[PATH_MAX + 8], pidpath[PATH_MAX + 16];
static int fg, msqid = -1;
static struct trap_stats *st;
static sem_t *sem = SEM_FAILED;
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static volatile sig_atomic_t stop, reload;

struct sess { char id[48], ip[64], users[128]; long last; int ended, ai; };
static struct sess tab[MAX_SESS];
static int ntab;

static void die(const char *what)
{
    syslog(LOG_ERR, "%s: %s", what, strerror(errno));
    if (fg) fprintf(stderr, "haetaed: %s: %s\n", what, strerror(errno));
    exit(1);
}

/* ---------- daemonize ---------- */
static void daemonize(void)
{
    struct rlimit rl;
    struct sigaction sa = { 0 };
    umask(0);
    if (getrlimit(RLIMIT_NOFILE, &rl) < 0) die("getrlimit");
    pid_t p = fork();
    if (p < 0) die("fork");
    if (p) _exit(0);
    setsid();
    sa.sa_handler = SIG_IGN;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGHUP, &sa, NULL);
    if ((p = fork()) < 0) die("fork");
    if (p) _exit(0);                                   /* not a session leader, so it can never reacquire a terminal */
    if (chdir("/") < 0) die("chdir");
    if (rl.rlim_max == RLIM_INFINITY || rl.rlim_max > 1024) rl.rlim_max = 1024;
    for (int i = 0; i < (int)rl.rlim_max; i++) close(i);
    int fd0 = open("/dev/null", O_RDWR), fd1 = dup(0), fd2 = dup(0);
    openlog("haetaed", LOG_PID, LOG_DAEMON);
    if (fd0 != 0 || fd1 != 1 || fd2 != 2) { syslog(LOG_ERR, "unexpected fds %d %d %d", fd0, fd1, fd2); exit(1); }
}

/* already_running: write lock on the pid file. 1 = already running */
static int lockfile(int fd)
{
    struct flock fl = { .l_type = F_WRLCK, .l_whence = SEEK_SET };
    return fcntl(fd, F_SETLK, &fl);
}

static int already_running(void)
{
    int fd = open(pidpath, O_RDWR | O_CREAT, 0644);
    if (fd < 0) die("open pid file");
    if (lockfile(fd) < 0) {
        if (errno == EACCES || errno == EAGAIN) { close(fd); return 1; }
        die("lock pid file");
    }
    char buf[16];
    if (ftruncate(fd, 0) < 0) die("ftruncate");
    int n = snprintf(buf, sizeof buf, "%ld\n", (long)getpid());
    if (write(fd, buf, (size_t)n) != n) die("write pid");
    return 0;                                          /* keep the fd open = keep the lock */
}

/* ---------- storage, statistics, alerts ---------- */
static void append(const char *id, const char *line)
{
    char p[PATH_MAX * 2];
    snprintf(p, sizeof p, "%s/%s.jsonl", logdir, id);
    int fd = open(p, O_WRONLY | O_APPEND | O_CREAT, 0640);
    if (fd < 0) { syslog(LOG_ERR, "open %s: %s", p, strerror(errno)); return; }
    struct flock fl = { .l_type = F_WRLCK, .l_whence = SEEK_SET };
    while (fcntl(fd, F_SETLKW, &fl) < 0 && errno == EINTR) {}   /* readers never see a half-written line */
    size_t L = strlen(line);
    if (write(fd, line, L) != (ssize_t)L || write(fd, "\n", 1) != 1) syslog(LOG_ERR, "write %s", p);
    close(fd);
}

static void stats_lock(void) { while (sem_wait(sem) < 0 && errno == EINTR) {} }
static void stats_unlock(void) { sem_post(sem); }

static int today_ymd(void)
{
    time_t t = time(NULL);
    struct tm tm;
    localtime_r(&t, &tm);
    return (tm.tm_year + 1900) * 10000 + (tm.tm_mon + 1) * 100 + tm.tm_mday;
}

static const char *js(json_object *o, const char *k)
{
    json_object *v;
    return json_object_object_get_ex(o, k, &v) && v ? json_object_get_string(v) : "";
}

static struct sess *sess_get(const char *id)
{
    for (int i = 0; i < ntab; i++) if (!strcmp(tab[i].id, id)) return &tab[i];
    struct sess *s = &tab[ntab < MAX_SESS ? ntab++ : (int)(time(NULL) % MAX_SESS)];   /* when full, overwrite any slot */
    memset(s, 0, sizeof *s);
    snprintf(s->id, sizeof s->id, "%s", id);
    return s;
}

static void alert(int high, const char *id, const char *ip, const char *what)
{
    syslog(LOG_WARNING, "%s session=%s ip=%s %s", high ? "HIGH" : "ALERT", id, ip, what);
}

/* handle one event line. replay=1: rebuild statistics from stored logs at restart (no storing, no alerts) */
static void handle_event(const char *line, int replay)
{
    json_object *o = json_tokener_parse(line), *v;
    if (!o || !json_object_is_type(o, json_type_object)) { json_object_put(o); return; }
    const char *id = js(o, "session"), *type = js(o, "type"), *ip = js(o, "ip");
    if (!*id || strlen(id) > 40 || strspn(id, "0123456789-") != strlen(id)) { json_object_put(o); return; }   /* used in a path, so validate */
    char today[16];
    int ymd = today_ymd();
    snprintf(today, sizeof today, "%04d-%02d-%02d", ymd / 10000, ymd / 100 % 100, ymd % 100);

    pthread_mutex_lock(&mu);
    if (!replay) append(id, line);
    struct sess *s = sess_get(id);
    if (*ip) snprintf(s->ip, sizeof s->ip, "%s", ip);
    s->last = json_object_object_get_ex(o, "t", &v) ? (long)(json_object_get_int64(v) / 1000) : time(NULL);
    int ai = json_object_object_get_ex(o, "ai", &v) ? json_object_get_int(v) : 0;

    stats_lock();
    if (st->day != ymd) { st->day = ymd; st->today = 0; }
    if (!strcmp(type, "session_start")) {
        st->total++;
        if (!strncmp(js(o, "ts"), today, 10)) st->today++;
        memmove(st->recent[1], st->recent[0], sizeof st->recent - sizeof st->recent[0]);
        snprintf(st->recent[0], sizeof st->recent[0], "%s", id);
    } else if (!strcmp(type, "session_end")) s->ended = 1;
    else if (!strcmp(type, "cmd")) st->cmds++;
    else if (!strcmp(type, "bait")) { st->baits++; snprintf(s->users, sizeof s->users, "%s", js(o, "canary_users")); }
    else if (!strcmp(type, "download")) st->downloads++;
    else if (!strcmp(type, "sudo_pw")) st->sudo_pw++;
    else if (trap_is_bait_account_attempt(type)) st->bait_account_attempts++;
    int new_ai = ai >= TRAP_AI_SUSPECT && !s->ai;    /* the verdict uses only the ai value sent by the trap */
    if (new_ai) s->ai = 1;
    if (new_ai) st->ai_suspect++;
    stats_unlock();
    pthread_mutex_unlock(&mu);

    if (!replay) {
        char what[512];
        if (!strcmp(type, "session_start")) {
            const char *auth = js(o, "auth");
            snprintf(what, sizeof what, "trap session start mode=%s%s%s", js(o, "mode"), *auth ? " auth=" : "", auth);
            alert(!strncmp(auth, "publickey", 9), id, ip, what);   /* login with a breadcrumb key = lateral movement */
        } else if (!strcmp(type, "sudo_pw")) alert(1, id, ip, "sudo password captured");
        else if (!strcmp(type, "download")) { snprintf(what, sizeof what, "download url=%s", js(o, "url")); alert(1, id, ip, what); }
        else if (!strcmp(type, "reverse_shell_attempt")) { snprintf(what, sizeof what, "reverse shell attempt target=%s", js(o, "target")); alert(1, id, ip, what); }
        else if (!strcmp(type, "cmd") && *js(o, "bait")) { snprintf(what, sizeof what, "bait accessed file=%s", js(o, "bait")); alert(1, id, ip, what); }
        else if (!strcmp(type, "scp")) { snprintf(what, sizeof what, "scp/sftp attempt %s", js(o, "upload")); alert(0, id, ip, what); }
        if (new_ai) alert(1, id, ip, "AI agent suspected");
    }
    json_object_put(o);
}

/* ---------- msgrcv thread ---------- */
static void *collector(void *arg)
{
    (void)arg;
    struct trap_msg m;
    for (;;) {
        ssize_t r = msgrcv(msqid, &m, sizeof m.json - 1, 0, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            syslog(LOG_ERR, "msgrcv: %s", strerror(errno));
            break;
        }
        if (m.mtype == TRAP_STOP) break;
        m.json[r] = '\0';
        handle_event(m.json, 0);
    }
    return NULL;
}

/* ---------- spool absorption: take files the trap wrote without a daemon via rename and process them ---------- */
static void each_line(char *buf, int replay)
{
    char *save = NULL;
    for (char *l = strtok_r(buf, "\n", &save); l; l = strtok_r(NULL, "\n", &save)) handle_event(l, replay);
}

static char *slurp(int fd)
{
    struct stat sb;
    if (fstat(fd, &sb) < 0) return NULL;
    char *b = malloc((size_t)sb.st_size + 1);
    ssize_t got = 0, k;
    while (b && got < sb.st_size && (k = read(fd, b + got, (size_t)(sb.st_size - got))) > 0) got += k;
    if (b) b[got] = '\0';
    return b;
}

static void absorb_spool(void)
{
    DIR *d = opendir(spooldir);
    struct dirent *e;
    int n = 0;
    while (d && (e = readdir(d))) {
        size_t L = strlen(e->d_name);
        int claimed = L > 10 && !strcmp(e->d_name + L - 10, ".absorbing");
        if (e->d_name[0] == '.' || (!claimed && (L < 7 || strcmp(e->d_name + L - 6, ".jsonl")))) continue;
        char from[PATH_MAX * 2], to[PATH_MAX * 2 + 16];
        snprintf(from, sizeof from, "%s/%s", spooldir, e->d_name);
        snprintf(to, sizeof to, "%s%s", from, claimed ? "" : ".absorbing");
        if (!claimed && rename(from, to) < 0) continue;  /* later trap writes go to a new spool file */
        int fd = open(to, O_RDWR);
        if (fd < 0) continue;
        struct flock fl = { .l_type = F_WRLCK, .l_whence = SEEK_SET };
        while (fcntl(fd, F_SETLKW, &fl) < 0 && errno == EINTR) {}   /* wait for a trap that is still writing */
        char *b = slurp(fd);
        close(fd);
        if (b) { each_line(b, 0); n++; }
        free(b);
        unlink(to);
    }
    if (d) closedir(d);
    if (n) syslog(LOG_INFO, "absorbed %d spool file(s)", n);
}

/* restart: rebuild statistics and the session table from stored logs */
static void replay_logs(void)
{
    DIR *d = opendir(logdir);
    struct dirent *e;
    while (d && (e = readdir(d))) {
        size_t L = strlen(e->d_name);
        if (e->d_name[0] == '.' || L < 7 || strcmp(e->d_name + L - 6, ".jsonl")) continue;
        char p[PATH_MAX * 2];
        snprintf(p, sizeof p, "%s/%s", logdir, e->d_name);
        int fd = open(p, O_RDONLY);
        if (fd < 0) continue;
        char *b = slurp(fd);
        close(fd);
        if (b) each_line(b, 1);
        free(b);
    }
    if (d) closedir(d);
}

/* ---------- bait username login attempts: auth.log tail (open/lseek/read) ---------- */
static off_t alog_off = -1;

static int has_user(const char *list, const char *u)
{
    char b[128], *save = NULL;
    snprintf(b, sizeof b, "%s", list);
    for (char *t = strtok_r(b, ",", &save); t; t = strtok_r(NULL, ",", &save)) if (!strcmp(t, u)) return 1;
    return 0;
}

static void bait_account_attempt_line(const char *l)
{
    const char *p, *from;
    char user[64] = "", ip[64] = "";
    if (!strstr(l, "sshd")) return;
    /* one attempt = one line: unknown accounts log "Invalid user X from IP", existing ones "Failed password for X from IP"
     * ("Failed password for invalid user" and "Disconnected from invalid user" duplicate the same attempt and are ignored) */
    if ((p = strstr(l, "Invalid user "))) p += 13;
    else if ((p = strstr(l, "Failed password for ")) && strncmp(p + 20, "invalid user ", 13)) p += 20;
    else if ((p = strstr(l, "Accepted ")) && (p = strstr(p, " for "))) p += 5;
    else return;
    if (sscanf(p, "%63s", user) != 1 || !(from = strstr(p, " from ")) || sscanf(from + 6, "%63s", ip) != 1) return;
    pthread_mutex_lock(&mu);
    struct sess *hit = NULL;
    for (int i = 0; i < ntab; i++) {
        if (!has_user(tab[i].users, user)) continue;
        if (!strcmp(tab[i].ip, ip)) { hit = &tab[i]; break; }   /* same IP first */
        if (!hit || tab[i].last > hit->last) hit = &tab[i];
    }
    char id[48] = "", sip[64] = "";
    if (hit) { snprintf(id, sizeof id, "%s", hit->id); snprintf(sip, sizeof sip, "%s", hit->ip); }
    pthread_mutex_unlock(&mu);
    if (!hit) return;
    char ts[40];
    time_t t = time(NULL);
    struct tm tm;
    localtime_r(&t, &tm);
    strftime(ts, sizeof ts, "%Y-%m-%dT%H:%M:%S%z", &tm);
    json_object *o = json_object_new_object();
    json_object_object_add(o, "type", json_object_new_string(TRAP_BAIT_ACCOUNT_ATTEMPT));
    json_object_object_add(o, "session", json_object_new_string(id));
    json_object_object_add(o, "seq", json_object_new_int(0));
    json_object_object_add(o, "ts", json_object_new_string(ts));
    json_object_object_add(o, "t", json_object_new_int64((int64_t)t * 1000));
    json_object_object_add(o, "ip", json_object_new_string(ip));
    json_object_object_add(o, "user", json_object_new_string(user));
    json_object_object_add(o, "same_ip", json_object_new_boolean(!strcmp(ip, sip)));
    json_object_object_add(o, "line", json_object_new_string(l));
    handle_event(json_object_to_json_string_ext(o, JSON_C_TO_STRING_PLAIN), 0);
    json_object_put(o);
    char what[256];
    snprintf(what, sizeof what, "BAIT ACCOUNT LOGIN ATTEMPT user=%s from=%s%s", user, ip, strcmp(ip, sip) ? " (different IP)" : " (same IP)");
    alert(1, id, sip, what);
}

static void check_authlog(void)
{
    const char *path = getenv("HAETAE_AUTHLOG");
    if (!path || !*path) path = "/var/log/auth.log";
    int fd = open(path, O_RDONLY);
    if (fd < 0) return;
    struct stat sb;
    if (fstat(fd, &sb) == 0) {
        if (alog_off < 0 || sb.st_size < alog_off) alog_off = alog_off < 0 ? sb.st_size : 0;   /* start at the end; after rotation from the start */
        char buf[65536];
        if (lseek(fd, alog_off, SEEK_SET) == alog_off) {
            ssize_t k = read(fd, buf, sizeof buf - 1);
            if (k > 0) {
                buf[k] = '\0';
                char *end = strrchr(buf, '\n');            /* an unfinished last line waits for the next round */
                if (end) {
                    *end = '\0';
                    alog_off += end - buf + 1;
                    char *save = NULL;
                    for (char *l = strtok_r(buf, "\n", &save); l; l = strtok_r(NULL, "\n", &save)) bait_account_attempt_line(l);
                }
            }
        }
    }
    close(fd);
}

static void count_active(void)
{
    long now = time(NULL);
    int a = 0;
    pthread_mutex_lock(&mu);
    for (int i = 0; i < ntab; i++) a += !tab[i].ended && now - tab[i].last < TRAP_IDLE_SEC;
    pthread_mutex_unlock(&mu);
    stats_lock();
    st->active = a;
    stats_unlock();
}

static void on_sig(int sig) { if (sig == SIGHUP) reload = 1; else stop = 1; }

int main(int argc, char **argv)
{
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--foreground")) fg = 1;
        else { fprintf(stderr, "usage: haetaed [--foreground]\n"); return 2; }
    }
    if (!realpath(trap_dir(), base)) { perror(trap_dir()); return 1; }   /* absolute path before chdir("/") */
    snprintf(logdir, sizeof logdir, "%s/log", base);
    snprintf(spooldir, sizeof spooldir, "%s/spool", base);
    snprintf(pidpath, sizeof pidpath, "%s/haetaed.pid", base);
    {   /* check before daemonising so the terminal is told (the final process takes the lock after daemonising) */
        int fd = open(pidpath, O_RDONLY);
        struct flock fl = { .l_type = F_WRLCK, .l_whence = SEEK_SET };
        if (fd >= 0 && fcntl(fd, F_GETLK, &fl) == 0 && fl.l_type != F_UNLCK) {
            fprintf(stderr, "haetaed: already running (pid %d)\n", (int)fl.l_pid);
            return 1;
        }
        if (fd >= 0) close(fd);
    }
    if (fg) { umask(0); openlog("haetaed", LOG_PID | LOG_PERROR, LOG_DAEMON); }
    else daemonize();
    if (already_running()) { syslog(LOG_ERR, "already running"); return 1; }
    mkdir(logdir, 0750);

    key_t key = ftok(base, 'T');
    if (key == -1) die("ftok");
    if ((msqid = msgget(key, IPC_CREAT | 0622)) < 0) die("msgget");   /* others may write so the decoy account (trap) can send */
    char shmname[64], semname[64];
    trap_ipc_names(base, shmname, semname, sizeof shmname);
    int fd = shm_open(shmname, O_CREAT | O_RDWR, 0644);
    if (fd < 0 || ftruncate(fd, sizeof *st) < 0) die("shm_open");
    st = mmap(NULL, sizeof *st, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (st == MAP_FAILED) die("mmap");
    if ((sem = sem_open(semname, O_CREAT, 0666, 1)) == SEM_FAILED) die("sem_open");
    stats_lock();
    memset(st, 0, sizeof *st);
    stats_unlock();
    replay_logs();
    absorb_spool();

    struct sigaction sa = { 0 };
    sa.sa_handler = on_sig;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);
    sigset_t all, old;
    sigfillset(&all);
    pthread_sigmask(SIG_BLOCK, &all, &old);              /* only the main thread takes signals */
    pthread_t th;
    if (pthread_create(&th, NULL, collector, NULL) != 0) die("pthread_create");
    pthread_sigmask(SIG_SETMASK, &old, NULL);
    syslog(LOG_INFO, "started: base=%s queue=%d (key 0x%x)", base, msqid, (unsigned)key);

    for (int tick = 0; !stop; tick++) {
        sleep(1);                                       /* a signal wakes it early */
        if (reload) { reload = 0; syslog(LOG_INFO, "SIGHUP: reload (spool, auth.log)"); alog_off = -1; absorb_spool(); }
        if (tick % 5 == 0) { check_authlog(); count_active(); }
        if (tick % 60 == 59) absorb_spool();
    }
    struct trap_msg m = { .mtype = TRAP_STOP };         /* wakes the thread sleeping in msgrcv */
    msgsnd(msqid, &m, 1, IPC_NOWAIT);
    pthread_join(th, NULL);
    syslog(LOG_INFO, "stopped (queue kept for trap)");   /* no msgctl(IPC_RMID): the trap may keep sending */
    unlink(pidpath);
    closelog();
    return 0;
}
