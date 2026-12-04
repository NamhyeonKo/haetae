/* repl.c — interactive prompt. Raw mode (tcsetattr) reads one byte at a time for ↑↓ history and backspace. */
#include "haetae.h"

#include <errno.h>
#include <json-c/json.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>

#define HIST_MAX 50

static struct termios orig;
static int raw_on;
static char *hist[HIST_MAX];
static int nhist;
static struct analysis g_direct;        /* results of checks run directly (for /report) */
static struct chat g_chat;              /* current session file */

static void term_restore(void)
{
    if (raw_on) {
        TRACE("tcsetattr(stdin, restore)");
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &orig);
        raw_on = 0;
    }
}

static void term_raw(void)
{
    TRACE("tcgetattr(stdin)");
    if (tcgetattr(STDIN_FILENO, &orig) < 0) return;
    struct termios t = orig;
    t.c_lflag &= ~(ICANON | ECHO);       /* keep ISIG: Ctrl+C → SIGINT */
    t.c_cc[VMIN] = 1;
    t.c_cc[VTIME] = 0;
    TRACE("tcsetattr(stdin, ~ICANON ~ECHO)");
    if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &t) == 0) {
        raw_on = 1;
        atexit(term_restore);
    }
}

static void redraw(const char *prompt, const char *buf)
{
    printf("\r\033[K%s%s", prompt, buf);
    fflush(stdout);
}

static void hist_add(const char *line)
{
    if (nhist && !strcmp(hist[nhist - 1], line)) return;
    if (nhist == HIST_MAX) { free(hist[0]); memmove(hist, hist + 1, (HIST_MAX - 1) * sizeof *hist); nhist--; }
    hist[nhist++] = strdup(line);
}

int read_line(const char *prompt, char *buf, size_t n)
{
    buf[0] = '\0';
    if (!g_interactive) {                 /* piped input: line by line, the rest of a long line is dropped */
        if (!fgets(buf, (int)n, stdin)) return -1;
        if (!strchr(buf, '\n')) { int c; while ((c = getchar()) != EOF && c != '\n') {} }
        buf[strcspn(buf, "\r\n")] = '\0';
        printf("%s%s\n", prompt, buf);
        return (int)strlen(buf);
    }
    size_t len = 0;
    int hi = nhist;
    fputs(prompt, stdout);
    fflush(stdout);
    for (;;) {
        unsigned char c;
        ssize_t r = read(STDIN_FILENO, &c, 1);
        if (r < 0) {
            if (errno == EINTR && g_cancel) { g_cancel = 0; puts("^C"); return -2; }
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) return -1;
        if (c == '\n' || c == '\r') { putchar('\n'); break; }
        if (c == 4) { if (!len) { putchar('\n'); return -1; } continue; }     /* Ctrl+D */
        if (c == 127 || c == 8) {                                            /* delete one UTF-8 character */
            if (len) {
                do len--; while (len && ((unsigned char)buf[len] & 0xC0) == 0x80);
                buf[len] = '\0';
                redraw(prompt, buf);
            }
            continue;
        }
        if (c == 27) {                                                       /* ESC [ A / B */
            unsigned char seq[2];
            if (read(STDIN_FILENO, seq, 2) != 2 || seq[0] != '[') continue;
            if (seq[1] == 'A' && hi > 0) hi--;
            else if (seq[1] == 'B' && hi < nhist) hi++;
            else continue;
            snprintf(buf, n, "%s", hi < nhist ? hist[hi] : "");
            len = strlen(buf);
            redraw(prompt, buf);
            continue;
        }
        if (c < 32 || len + 1 >= n) continue;
        buf[len++] = (char)c;
        buf[len] = '\0';
        putchar(c);
        fflush(stdout);
    }
    if (len) hist_add(buf);
    return (int)len;
}

static void cmd_help(void)
{
    puts(T("Inspection tools (all read-only; the AI uses the same tools):", "점검 도구 (모두 읽기 전용, AI도 같은 도구를 씁니다):"));
    for (const struct tool_def *t = tool_list(); t->name; t++) printf("  /%s\n", TOOL_HELP(t));
    puts(T("  /scan                  run every no-argument check in parallel\n"
         "\nSessions (~/.haetae/sessions/<id>.jsonl):\n"
         "  /sessions              list saved sessions\n"
         "  /resume <id|latest>    continue an earlier session (at startup: haetae -c, haetae --resume <id>)\n"
         "  /new                   start a new session\n"
         "  /history               replay this session\n"
         "  /compact               summarise earlier turns to shrink context (the file keeps the original)\n"
         "  /think [on|off]        think mode: deeper reasoning, shows a reasoning summary\n"
         "\nOther:\n"
         "  /report                save results of checks you ran as a JSON report\n"
         "  /cost                  LLM tokens and cost\n"
         "  /exit                  quit (Ctrl+D)\n"
         "Anything else is a question for the AI. e.g. Any signs this server was breached recently?",
         "  /scan                  인자 없는 점검 전부 병렬 실행\n"
         "\n세션 (~/.haetae/sessions/<id>.jsonl):\n"
         "  /sessions              저장된 세션 목록\n"
         "  /resume <id|latest>    지난 세션 이어서 대화 (실행 시: haetae -c, haetae --resume <id>)\n"
         "  /new                   새 세션 시작\n"
         "  /history               이번 세션 대화 다시 보기\n"
         "  /compact               지난 대화를 요약해 맥락 줄이기 (원본은 파일에 보존)\n"
         "  /think [on|off]        생각 모드: 더 깊이 추론하고 생각 요약을 보여줌\n"
         "\n기타:\n"
         "  /report                직접 실행한 점검 결과를 JSON 보고서로 저장\n"
         "  /cost                  LLM 토큰·비용\n"
         "  /exit                  종료 (Ctrl+D)\n"
         "그 외 입력은 AI에게 묻는 질문입니다. 예) 이 서버 최근에 뚫린 흔적 있어?"));
}

static void print_cost(void)
{
    printf(T("LLM usage: %ld input tokens, %ld output tokens, about $%.5f\n", "LLM 사용량: 입력 %ld 토큰, 출력 %ld 토큰, 약 $%.5f\n"),
           g_in_tok, g_out_tok, llm_cost(g_in_tok, g_out_tok));
}

/* direct run: show results and record them in the session as by=user (the AI uses them in follow-ups) */
static void run_and_show(struct tool_req *reqs, char calls[][256], int n)
{
    struct finding_list out[16] = { { 0 } }, all = { 0 };
    int r = run_tools_parallel(reqs, n, out);
    for (int i = 0; i < n; i++) {
        if (r != -2) chat_add(&g_chat, chat_tool_entry("user", calls[i], 0, NULL, reqs[i].ms, &out[i]));
        for (int k = 0; k < out[i].n; k++) { fl_add(&all, out[i].v[k]); fl_add(&g_direct.findings, out[i].v[k]); }
        fl_free(&out[i]);
    }
    if (r == -2) puts(T("^C analysis cancelled", "^C 분석 취소"));
    print_findings(&all);
    fl_free(&all);
}

static void cmd_ask(const char *q)
{
    struct analysis a = { 0 };
    char id[48], path[4096];
    a.question = strdup(q);
    log_event("ASK", "%s", q);
    int rc = harness_ask(&g_chat, q, &a);
    if (rc == -2) {
        puts(T("^C analysis cancelled", "^C 분석 취소"));
    } else if (rc >= 0 && report_save(&a, id, sizeof id, path, sizeof path) == 0) {
        json_object *o = json_object_new_object();
        json_object_object_add(o, "type", json_object_new_string("report"));
        json_object_object_add(o, "id", json_object_new_string(id));
        chat_add(&g_chat, o);
        printf(T("%sreport %s · session %s · this question $%.5f%s\n", "%s보고서 %s · 세션 %s · 이번 질문 $%.5f%s\n"), g_color ? "\033[90m" : "", id, g_chat.id,
               llm_cost(a.in_tok, a.out_tok), color_reset());
    }
    analysis_free(&a);
}

static int open_session(const char *id)
{
    char err[256];
    struct chat c;
    if (chat_load(&c, id, err, sizeof err) < 0) { printf("haetae: %s\n", err); return -1; }
    chat_close(&g_chat);
    g_chat = c;
    int q = 0;
    for (int i = 0; i < g_chat.n; i++) q += !strcmp(chat_type(&g_chat, i), "user");
    printf(T("Continuing session %s (%d questions, %d lines). /history shows earlier turns\n",
             "세션 %s 이어서 시작 (질문 %d개, 줄 %d개). /history 로 지난 대화 보기\n"), g_chat.id, q, g_chat.n);
    return 0;
}

int repl_run(const char *resume_id)
{
    char line[2048], *av[8];
    g_interactive = isatty(STDIN_FILENO);
    chat_init(&g_chat);
    if (g_interactive) term_raw();
    printf(T("haetae v%s — server security analysis CLI. /help lists commands\n", "haetae v%s — 서버 보안 분석 CLI. /help 로 명령 보기\n"), HAETAE_VERSION);
    if (sys_root_set()) printf(T("%s[demo mode] treating HAETAE_ROOT=%s as the system root%s\n", "%s[시연 모드] HAETAE_ROOT=%s 아래를 시스템 루트로 봅니다%s\n"),
                               level_color("MEDIUM"), getenv("HAETAE_ROOT"), color_reset());
    if (resume_id && open_session(resume_id) < 0) return 1;

    for (;;) {
        g_cancel = 0;
        int r = read_line(g_think ? T("haetae (think)> ", "haetae (생각)> ") : "haetae> ", line, sizeof line);
        if (r == -1) break;
        if (r == -2) continue;
        char *p = line + strspn(line, " \t");
        size_t L = strlen(p);
        while (L && (p[L - 1] == ' ' || p[L - 1] == '\t')) p[--L] = '\0';
        if (!*p) continue;
        g_cancel = 0;
        size_t w = strcspn(p, " \t");
        char first[64];
        snprintf(first, sizeof first, "%.*s", (int)(w < 63 ? w : 63), p + 1);
        /* A question that starts with a path, like "fix /opt/backup.sh": not a command name and contains another / */
        if (*p != '/' || (!tool_find(first) && memchr(p + 1, '/', w ? w - 1 : 0))) { cmd_ask(p); continue; }

        char cl[512];
        snprintf(cl, sizeof cl, "%s", p);
        int ac = 0;
        for (char *sv = NULL, *t = strtok_r(p, " \t", &sv); t && ac < 8; t = strtok_r(NULL, " \t", &sv))
            av[ac++] = t;
        const char *cmd = av[0] + 1;
        if (!strcmp(cmd, "exit") || !strcmp(cmd, "quit")) break;
        if (!strcmp(cmd, "help")) { cmd_help(); continue; }
        if (!strcmp(cmd, "cost")) { print_cost(); continue; }
        if (!strcmp(cmd, "sessions")) { chat_list_print(15); continue; }
        if (!strcmp(cmd, "resume")) { open_session(ac > 1 ? av[1] : "latest"); continue; }
        if (!strcmp(cmd, "history")) { if (g_chat.n) harness_print_history(&g_chat); else puts(T("Nothing recorded yet.", "아직 기록이 없습니다.")); continue; }
        if (!strcmp(cmd, "new")) {
            chat_close(&g_chat);
            puts(T("Starting a new session. (The file is created on the first record.)", "새 세션을 시작합니다. (첫 기록 때 파일이 만들어집니다)"));
            continue;
        }
        if (!strcmp(cmd, "compact")) {
            int rc = g_chat.n ? harness_compact(&g_chat, 0, 1) : 0;
            if (rc == 0) puts(T("Nothing to compact.", "압축할 대화가 없습니다."));
            continue;
        }
        if (!strcmp(cmd, "think")) {
            g_think = ac > 1 ? !strcmp(av[1], "on") : !g_think;
            if (g_ko) printf("생각 모드 %s (%s)\n", g_think ? "켜짐" : "꺼짐",
                             g_think ? "추론을 더 하고 생각 요약을 보여줍니다. 느리고 비용이 조금 더 듭니다" : "빠른 분석");
            else printf("Think mode %s (%s)\n", g_think ? "on" : "off",
                        g_think ? "more reasoning with a summary shown; slower and slightly more expensive" : "fast analysis");
            continue;
        }
        if (!strcmp(cmd, "report")) {
            char id[48], path[4096];
            g_direct.in_tok = g_in_tok;
            g_direct.out_tok = g_out_tok;
            snprintf(g_direct.session, sizeof g_direct.session, "%s", g_chat.id);
            if (report_save(&g_direct, id, sizeof id, path, sizeof path) == 0)
                printf(T("Report saved: %s (%d findings)\n", "보고서 저장: %s (발견 %d건)\n"), path, g_direct.findings.n);
            continue;
        }
        if (!strcmp(cmd, "scan")) {
            struct tool_req reqs[16];
            char calls[16][256];
            int n = 0;
            for (; SCAN_TOOLS[n] && n < 16; n++) {
                memset(&reqs[n], 0, sizeof reqs[n]);
                snprintf(reqs[n].name, sizeof reqs[n].name, "%s", SCAN_TOOLS[n]);
                snprintf(calls[n], sizeof calls[0], "%s", SCAN_TOOLS[n]);
            }
            log_event("CMD", "/scan");
            run_and_show(reqs, calls, n);
            continue;
        }
        if (!tool_find(cmd)) { printf("haetae: unknown command: %s (try /help)\n", av[0]); continue; }
        char err[300];
        if (tool_validate(cmd, ac - 1, av + 1, 0, &g_chat, err, sizeof err) < 0) { printf("haetae: %s\n", err); continue; }
        log_event("CMD", "%s", cl);
        if (!tool_find(cmd)->fn) {                     /* filter, count: session results only */
            struct finding_list fl = { 0 };
            local_tool(&g_chat, cmd, ac - 1, av + 1, &fl);
            print_findings(&fl);
            chat_add(&g_chat, chat_tool_entry("user", cl + 1, 0, NULL, 0, &fl));
            fl_free(&fl);
            continue;
        }
        struct tool_req req = { .argc = ac - 1 > 3 ? 3 : ac - 1 };
        char calls[1][256];
        snprintf(req.name, sizeof req.name, "%s", cmd);
        snprintf(calls[0], sizeof calls[0], "%s", cl + 1);
        for (int i = 0; i < req.argc; i++) req.argv[i] = av[i + 1];
        run_and_show(&req, calls, 1);
    }
    print_cost();
    if (g_chat.n) printf(T("Session saved: %s  (continue: haetae --resume %s)\n", "세션 저장됨: %s  (이어서: haetae --resume %s)\n"), g_chat.path, g_chat.id);
    chat_close(&g_chat);
    analysis_free(&g_direct);
    for (int i = 0; i < nhist; i++) free(hist[i]);
    return 0;
}
