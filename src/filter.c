/* filter.c — result-only filter tools (filter, count).
 * Like UNIX grep, sort, head and wc, small tools that compose, but their only input is tool results already
 * recorded in this session file. They never touch system files, /proc or the network, so they do not widen the LLM's reach.
 *
 *   filter <tool|all> [HIGH,MEDIUM,…] [keyword…] [top N]   → matching result lines (grep + head)
 *   count  <tool|all> [level|target|tool]                    → counts per key (sort | uniq -c)
 */
#include "haetae.h"

#include <json-c/json.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

static int is_levels(const char *s)
{
    char buf[64], *save = NULL;
    snprintf(buf, sizeof buf, "%s", s);
    int n = 0;
    for (char *t = strtok_r(buf, ",", &save); t; t = strtok_r(NULL, ",", &save), n++)
        if (strcmp(t, "HIGH") && strcmp(t, "MEDIUM") && strcmp(t, "LOW") && strcmp(t, "INFO")) return 0;
    return n > 0;
}

int filter_validate(const char *name, int argc, char **argv, char *err, size_t errsz)
{
    if (argc < 1) { snprintf(err, errsz, T("usage: %s <tool|all> …", "usage: %s <도구|all> …"), name); return -1; }
    const struct tool_def *t = tool_find(argv[0]);
    if (strcmp(argv[0], "all") && (!t || !t->fn)) { snprintf(err, errsz, T("%s: not a tool with results: %s", "%s: 결과를 볼 도구 이름이 아님: %s"), name, argv[0]); return -1; }
    if (!strcmp(name, "count")) {
        if (argc > 2 || (argc == 2 && strcmp(argv[1], "level") && strcmp(argv[1], "target") && strcmp(argv[1], "tool"))) {
            snprintf(err, errsz, "%s", T("usage: count <tool|all> [level|target|tool]", "usage: count <도구|all> [level|target|tool]"));
            return -1;
        }
        return 0;
    }
    for (int i = 1; i < argc; i++)
        if (!strcmp(argv[i], "top")) {
            if (i + 1 >= argc || atoi(argv[i + 1]) < 1 || atoi(argv[i + 1]) > 200) { snprintf(err, errsz, "%s", T("top takes 1-200", "top 뒤에는 1-200")); return -1; }
            i++;
        }
    return 0;
}

/* collect this session's tool results (deduplicated). With src=all, filter/count's own results are skipped */
static void collect(struct chat *c, const char *src, struct finding_list *out)
{
    for (int i = 0; i < c->n; i++) {
        json_object *v, *f;
        if (strcmp(chat_type(c, i), "tool") || (json_object_object_get_ex(c->e[i], "blocked", &v) && json_object_get_boolean(v)) ||
            !json_object_object_get_ex(c->e[i], "call", &v) || !json_object_object_get_ex(c->e[i], "findings", &f)) continue;
        const char *call = json_object_get_string(v);
        size_t L = strcspn(call, " ");
        if (strcmp(src, "all") ? strlen(src) != L || strncmp(call, src, L) : !strncmp(call, "filter", L) || !strncmp(call, "count", L))
            continue;
        for (size_t k = 0; k < json_object_array_length(f); k++) {
            const char *line = json_object_get_string(json_object_array_get_idx(f, k));
            int dup = 0;
            for (int j = 0; j < out->n && !dup; j++) dup = !strcmp(out->v[j], line);
            if (!dup) fl_add(out, line);
        }
    }
}

static void do_filter(struct chat *c, int argc, char **argv, struct finding_list *out)
{
    struct finding_list all = { 0 };
    const char *levels = NULL, *words[8];
    int nw = 0, top = 50, shown = 0;
    collect(c, argv[0], &all);
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "top") && i + 1 < argc) top = atoi(argv[++i]);
        else if (is_levels(argv[i])) levels = argv[i];
        else if (nw < 8) words[nw++] = argv[i];
    }
    for (int r = 0; r < 4; r++)                               /* highest risk first (sort) */
        for (int i = 0; i < all.n && shown < top; i++) {
            if (level_rank(all.v[i]) != r) continue;
            char lv[8];
            snprintf(lv, sizeof lv, "%.*s", (int)strcspn(all.v[i], "\t"), all.v[i]);
            if (levels && !strstr(levels, lv)) continue;   /* no level name is a substring of another */
            int ok = 1;
            for (int w = 0; w < nw && ok; w++) ok = strcasestr(all.v[i], words[w]) != NULL;  /* grep -i, all words */
            if (!ok) continue;
            fl_add(out, all.v[i]);
            shown++;
        }
    char d[LINE_MAX_LEN];
    snprintf(d, sizeof d, T("%s: %d results, showing %d%s", "%s 결과 %d건 중 %d건 표시%s"), argv[0], all.n, shown,
             all.n ? "" : T(" (no results from this tool in the session: run it first)", " (이 세션에 해당 도구 결과가 없음: 먼저 도구를 실행)"));
    char line[LINE_MAX_LEN];
    snprintf(line, sizeof line, "INFO\tfilter\t-\t%s", d);
    fl_add(out, line);
    fl_free(&all);
}

struct kc { int n, k; };

static int by_count(const void *a, const void *b) { return ((const struct kc *)b)->n - ((const struct kc *)a)->n; }

static void do_count(struct chat *c, int argc, char **argv, struct finding_list *out)
{
    struct finding_list all = { 0 }, keys = { 0 };
    const char *by = argc > 1 ? argv[1] : "level";
    int field = !strcmp(by, "level") ? 0 : !strcmp(by, "tool") ? 1 : 2;
    collect(c, argv[0], &all);
    struct kc *cnt = calloc(all.n + 1, sizeof *cnt);
    for (int i = 0; cnt && i < all.n; i++) {                  /* uniq -c */
        char buf[LINE_MAX_LEN], *f[4];
        split_finding(all.v[i], buf, sizeof buf, f);
        int k = 0;
        while (k < keys.n && strcmp(keys.v[k], f[field])) k++;
        if (k == keys.n) { fl_add(&keys, f[field]); cnt[k].k = k; }
        cnt[k].n++;
    }
    if (cnt) qsort(cnt, keys.n, sizeof *cnt, by_count);      /* sort -rn */
    char line[LINE_MAX_LEN];
    for (int i = 0; cnt && i < keys.n && i < 30; i++) {
        snprintf(line, sizeof line, T("INFO\tcount\t%s\t%d", "INFO\tcount\t%s\t%d건"), keys.v[cnt[i].k], cnt[i].n);
        fl_add(out, line);
    }
    snprintf(line, sizeof line, T("INFO\tcount\t-\t%s: %d results counted by %s (%d distinct)", "INFO\tcount\t-\t%s 결과 %d건을 %s 기준으로 셈 (종류 %d개)"),
             argv[0], all.n, by, keys.n);
    fl_add(out, line);
    free(cnt);
    fl_free(&keys);
    fl_free(&all);
}

int local_tool(struct chat *c, const char *name, int argc, char **argv, struct finding_list *out)
{
    TRACE("%s: using existing results from the session file (no system access)", name);
    if (!strcmp(name, "count")) do_count(c, argc, argv, out);
    else do_filter(c, argc, argv, out);
    return 0;
}
