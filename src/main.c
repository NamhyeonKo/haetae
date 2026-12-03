/* main.c — 인자 처리와 시그널 설치 */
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
    sa.sa_flags = 0;                  /* SA_RESTART 없음: read/poll/msgrcv가 EINTR로 깨어나야 함 */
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
    fprintf(stderr, "usage: %s [--trace] [--think] [--log <auth.log>] [-c | --resume [id]] [--serve [port]]\n", me);
    exit(2);
}

int main(int argc, char **argv)
{
    int serve = 0, port = 8787;
    const char *resume = NULL;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--trace")) g_trace = 1;
        else if (!strcmp(argv[i], "--log") && i + 1 < argc) g_authlog_path = argv[++i];
        else if (!strcmp(argv[i], "-c") || !strcmp(argv[i], "--continue")) resume = "latest";
        else if (!strcmp(argv[i], "--resume")) resume = i + 1 < argc && argv[i + 1][0] != '-' ? argv[++i] : "latest";
        else if (!strcmp(argv[i], "--think")) g_think = 1;
        else if (!strcmp(argv[i], "--serve")) {
            serve = 1;
            if (i + 1 < argc && argv[i + 1][0] >= '0' && argv[i + 1][0] <= '9') port = atoi(argv[++i]);
        } else usage(argv[0]);
    }
    g_color = isatty(STDOUT_FILENO);
    install_signals();
    runner_init();
    atexit(llm_stop);
    if (llm_start() < 0) perror("haetae: llm_helper");
    return serve ? http_serve(port) : repl_run(resume);
}
