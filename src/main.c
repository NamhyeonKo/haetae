/* main.c — argument parsing and signal setup */
#include "haetae.h"

#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void on_sigint(int sig) { (void)sig; g_cancel = 1; }
static void on_sigalrm(int sig) { (void)sig; g_alarm = 1; }

static void install_signals(void)
{
    struct sigaction sa = { 0 };
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;                  /* no SA_RESTART: read/poll/msgrcv must wake up with EINTR */
    sa.sa_handler = on_sigint;
    TRACE("sigaction(SIGINT) ; sigaction(SIGALRM) ; sigaction(SIGPIPE, SIG_IGN)");
    sigaction(SIGINT, &sa, NULL);
    sa.sa_handler = on_sigalrm;
    sigaction(SIGALRM, &sa, NULL);
    sa.sa_handler = SIG_IGN;
    sigaction(SIGPIPE, &sa, NULL);
}

static void usage(const char *me)
{
    fprintf(stderr, "usage: %s [--trace] [--log <auth.log>] [--think] [-c | --resume [id]] [--serve [port]]\n"
                    "       %s [--trace] [--log <auth.log>] --tool <name> [args...]\n", me, me);
    exit(2);
}

static int single_tool(const char *name, int argc, char **argv)
{
    const struct tool_def *tool = tool_find(name);
    if (!tool || !tool->fn) {
        fprintf(stderr, T("haetae: not a single-run tool: %s\n", "haetae: 단발 실행 도구가 아닙니다: %s\n"), name);
        return 2;
    }
    char err[300];
    if (tool_validate(name, argc, argv, 0, NULL, err, sizeof err) < 0) {
        fprintf(stderr, "haetae: %s\n", err);
        return 2;
    }
    runner_init();
    struct finding_list out = { 0 };
    int rc = run_tool(name, argc, argv, &out);
    for (int i = 0; i < out.n; i++) puts(out.v[i]);
    fl_free(&out);
    if (fflush(stdout) == EOF) { perror("haetae: stdout"); return 1; }
    if (rc == -2) { fputs(T("haetae: check cancelled\n", "haetae: 점검 취소\n"), stderr); return 130; }
    if (rc < 0) fprintf(stderr, T("haetae: %s check failed\n", "haetae: %s 점검 실패\n"), name);
    return rc < 0;
}

int main(int argc, char **argv)
{
    int serve = 0, port = 8787, tool = 0;
    lang_init();
    const char *resume = NULL;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--trace")) g_trace = 1;
        else if (!strcmp(argv[i], "--log") && i + 1 < argc) g_authlog_path = argv[++i];
        else if (!strcmp(argv[i], "-c") || !strcmp(argv[i], "--continue")) resume = "latest";
        else if (!strcmp(argv[i], "--resume")) resume = i + 1 < argc && argv[i + 1][0] != '-' ? argv[++i] : "latest";
        else if (!strcmp(argv[i], "--think")) g_think = 1;
        else if (!strcmp(argv[i], "--tool") && i + 1 < argc) { tool = i + 1; break; }
        else if (!strcmp(argv[i], "--serve")) {
            serve = 1;
            if (i + 1 < argc && argv[i + 1][0] >= '0' && argv[i + 1][0] <= '9') port = atoi(argv[++i]);
        } else usage(argv[0]);
    }
    if (tool && (serve || resume || g_think)) usage(argv[0]);
    install_signals();
    if (tool) return single_tool(argv[tool], argc - tool - 1, argv + tool + 1);   /* tools never need the key */
    key_load();
    g_color = isatty(STDOUT_FILENO);
    runner_init();
    atexit(llm_stop);
    if (llm_start() < 0) perror("haetae: llm_helper");
    return serve ? http_serve(port) : repl_run(resume);
}
