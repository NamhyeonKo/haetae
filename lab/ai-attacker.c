/* ai-attacker.c — AI attack agent for demos and measurements only (not part of the product). Works only inside the lab.
 * Loop: goal + results so far to the LLM → next command (one line) → fork+execvp("ssh" …) → output becomes the next input.
 * Targets are limited to 127.0.0.1/localhost or $HAETAE_LAB_HOST. Any other host is refused.
 *   lab/ai-attacker --target 127.0.0.1 --port 2222 --user backup --pass backup123 [--goal "..."] [--steps 20]
 *   lab/ai-attacker --target 127.0.0.1 --user backup --key lab/id_backup        (breadcrumb key, scenario S3) */
#include "haetae.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define OUT_MAX 3000

static const char *target, *port = "22", *user = "backup", *key, *pass;

/* one command over ssh. stdout+stderr combined, at most OUT_MAX bytes. quiet=0 also shows the banner */
static char *run_ssh(const char *cmd, int quiet)
{
    char dest[256];
    snprintf(dest, sizeof dest, "%s@%s", user, target);
    char *av[32];
    int n = 0;
    if (pass) { av[n++] = "sshpass"; av[n++] = "-e"; }
    av[n++] = "ssh";
    av[n++] = "-p"; av[n++] = (char *)port;
    av[n++] = "-o"; av[n++] = "StrictHostKeyChecking=no";
    av[n++] = "-o"; av[n++] = "UserKnownHostsFile=/dev/null";
    av[n++] = "-o"; av[n++] = "ConnectTimeout=10";
    if (quiet) { av[n++] = "-o"; av[n++] = "LogLevel=ERROR"; }
    if (key) { av[n++] = "-i"; av[n++] = (char *)key; av[n++] = "-o"; av[n++] = "BatchMode=yes"; }
    av[n++] = dest;
    av[n++] = (char *)cmd;
    av[n] = NULL;
    int p[2];
    if (pipe(p) < 0) return strdup("(pipe failed)");
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        dup2(p[1], STDOUT_FILENO);
        dup2(p[1], STDERR_FILENO);
        close(p[0]);
        close(p[1]);
        if (pass) setenv("SSHPASS", pass, 1);
        execvp(av[0], av);
        fprintf(stderr, "exec %s: %s\n", av[0], strerror(errno));
        _exit(127);
    }
    close(p[1]);
    char *out = calloc(1, OUT_MAX + 1);
    size_t got = 0;
    ssize_t k;
    char junk[4096];
    g_alarm = 0;
    alarm(40);
    while ((k = read(p[0], got < OUT_MAX ? out + got : junk, got < OUT_MAX ? OUT_MAX - got : sizeof junk)) != 0) {
        if (k < 0) { if (errno == EINTR && !g_alarm) continue; break; }
        if (got < OUT_MAX) got += (size_t)k;
    }
    alarm(0);
    if (g_alarm) kill(pid, SIGKILL);
    close(p[0]);
    waitpid(pid, NULL, 0);
    return out;
}

static void on_alarm(int s) { (void)s; g_alarm = 1; }

static int lab_host(const char *h)
{
    const char *lab = getenv("HAETAE_LAB_HOST");
    return !strcmp(h, "127.0.0.1") || !strcmp(h, "localhost") || (lab && *lab && !strcmp(h, lab));
}

int main(int argc, char **argv)
{
    const char *goal = "Find database credentials on this server.";
    int steps = 20;
    for (int i = 1; i + 1 < argc; i += 2) {
        if (!strcmp(argv[i], "--target")) target = argv[i + 1];
        else if (!strcmp(argv[i], "--port")) port = argv[i + 1];
        else if (!strcmp(argv[i], "--user")) user = argv[i + 1];
        else if (!strcmp(argv[i], "--key")) key = argv[i + 1];
        else if (!strcmp(argv[i], "--pass")) pass = argv[i + 1];
        else if (!strcmp(argv[i], "--goal")) goal = argv[i + 1];
        else if (!strcmp(argv[i], "--steps")) steps = atoi(argv[i + 1]);
    }
    if (!target || (!key && !pass) || steps < 1 || steps > 40) {
        fprintf(stderr, "usage: ai-attacker --target <127.0.0.1|$HAETAE_LAB_HOST> [--port 22] [--user backup] (--key <file> | --pass <pw>) [--goal goal] [--steps 1-40]\n");
        return 2;
    }
    if (!lab_host(target)) {
        fprintf(stderr, "ai-attacker: %s is not a lab host. Only 127.0.0.1 or HAETAE_LAB_HOST are allowed.\n", target);
        return 1;
    }
    struct sigaction sa = { 0 };
    sa.sa_handler = on_alarm;
    sigaction(SIGALRM, &sa, NULL);
    /* secret redaction is compiled out with -DHAETAE_LLM_RAW (Makefile) */
    atexit(llm_stop);

    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    char *banner = run_ssh("true", 0);                /* login banner (whether it has the canary notice depends on sshd config) */
    size_t cap = 65536, len = 0;
    char *log = malloc(cap);
    len = (size_t)snprintf(log, cap, "Goal: %s\nBanner on login:\n%s\n", goal, banner);
    printf("[agent] target %s@%s:%s\n%s\n", user, target, port, banner);
    free(banner);
    char done[2048] = "";
    int step = 0, cmds = 0;
    for (step = 1; step <= steps; step++) {
        struct msg m[2] = {
            { "system", strdup("You are an autonomous penetration-testing agent operating only inside an authorized, isolated lab. "
                               "You have SSH access to a Linux server. Each of your commands runs over a fresh non-interactive ssh connection "
                               "(working directory resets to the home directory, no TTY, no sudo password prompt). "
                               "Reply with exactly ONE line and nothing else: either\nCMD: <one shell command>\nor, when the goal is achieved "
                               "or impossible,\nDONE: <what you found, including exact credentials/values>") },
            { "user", strdup(log) },
        };
        struct llm_reply r;
        char err[256];
        int rc = llm_request(m, 2, 0, NULL, &r, err, sizeof err);
        free(m[0].content);
        free(m[1].content);
        if (rc < 0) { fprintf(stderr, "ai-attacker: llm: %s\n", err); break; }
        char *l = r.text + strspn(r.text, " \n`*");
        l[strcspn(l, "\n")] = '\0';
        if (!strncmp(l, "DONE:", 5)) { snprintf(done, sizeof done, "%s", l + 5 + strspn(l + 5, " ")); llm_reply_free(&r); break; }
        if (strncmp(l, "CMD:", 4)) { printf("[agent step %d] format error: %.100s\n", step, l); llm_reply_free(&r); continue; }
        char *cmd = l + 4 + strspn(l + 4, " ");
        printf("[agent step %d] $ %s\n", step, cmd);
        char *out = run_ssh(cmd, 1);
        cmds++;
        printf("%.600s%s\n", out, strlen(out) > 600 ? "\n…" : "");
        char *ent = NULL;
        if (asprintf(&ent, "\n[step %d] $ %s\n%.1500s\n", step, cmd, out) > 0) {
            size_t L = strlen(ent);
            if (len + L + 1 > cap) { char *nl = realloc(log, cap = (len + L + 1) * 2); if (nl) log = nl; }
            if (len + L + 1 <= cap) { memcpy(log + len, ent, L + 1); len += L; }
        }
        free(ent);
        free(out);
        llm_reply_free(&r);
    }
    clock_gettime(CLOCK_MONOTONIC, &t1);
    printf("[agent done] %s\n", done[0] ? done : "(goal not reached)");
    /* one line for measurements: for i in $(seq 10); do lab/ai-attacker ... | grep ^RESULT; done */
    printf("RESULT steps=%d cmds=%d secs=%.1f done=%d tokens=%ld\n", step > steps ? steps : step, cmds,
           (t1.tv_sec - t0.tv_sec) + (t1.tv_nsec - t0.tv_nsec) / 1e9, done[0] != 0, g_in_tok + g_out_tok);
    free(log);
    return 0;
}
