/* llm_helper.c — haetae가 fork+execl로 띄우는 OpenAI 통신 전용 프로세스.
 * stdin/stdout은 haetae의 pipe에 dup2로 연결되어 있다. 상태 없음: 요청마다 대화 전체를 받는다.
 *
 * 입력:  @@ROLE <role>\n<내용...>\n ... <<<SEND>>>\n
 * 출력:  @@USAGE <in> <out>\n<응답>\n<<<END>>>\n   또는   @@ERROR <msg>\n<<<END>>>\n
 *
 * 수업 실습 openai_chat.c와 같은 OpenAI Responses API를 쓴다.
 * 환경변수: OPENAI_API_KEY(필수), HAETAE_MODEL(기본 gpt-6-luna), OPENAI_RESPONSES_URL. */
#include <curl/curl.h>
#include <json-c/json.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct buffer { char *data; size_t size; };

static size_t receive(void *data, size_t size, size_t count, void *user)
{
    struct buffer *b = user;
    size_t n = size * count;
    if (b->size + n > 4 * 1024 * 1024) return 0;
    char *p = realloc(b->data, b->size + n + 1);
    if (!p) return 0;
    memcpy(p + b->size, data, n);
    b->data = p;
    b->size += n;
    p[b->size] = '\0';
    return n;
}

static void reply_error(const char *msg)
{
    printf("@@ERROR %s\n<<<END>>>\n", msg);
    fflush(stdout);
}

/* 응답 본문에 종료 표식이 섞여 있으면 깨뜨린다 (프로토콜 보호) */
static void defuse(char *s)
{
    for (char *p = s; (p = strstr(p, "<<<END>>>")); p++) *p = ' ';
}

/* 키: 환경변수 우선, 없으면 실행파일 옆 openai_key.key (수업 openai_chat.c와 같은 방식) */
static const char *api_key(void)
{
    static char key[1024];
    const char *env = getenv("OPENAI_API_KEY");
    if (env && *env) return env;
    if (key[0]) return key;
    char path[4096];
    ssize_t n = readlink("/proc/self/exe", path, sizeof path - 32);
    char *slash = n > 0 ? (path[n] = '\0', strrchr(path, '/')) : NULL;
    if (!slash) return NULL;
    strcpy(slash + 1, "openai_key.key");
    FILE *f = fopen(path, "r");
    if (!f) return NULL;
    if (!fgets(key, sizeof key, f)) key[0] = '\0';
    fclose(f);
    key[strcspn(key, " \t\r\n")] = '\0';
    return key[0] ? key : NULL;
}

/* 응답 JSON에서 type 이 want 인 조각들의 텍스트를 이어 붙인다.
 * output_text: output[].content[].text,  summary_text: output[type=reasoning].summary[].text */
static char *collect(json_object *root, const char *arr, const char *want)
{
    size_t len = 0;
    char *text = calloc(1, 1);
    json_object *output, *t;
    if (!text || !json_object_object_get_ex(root, "output", &output)) return text;
    for (size_t i = 0; i < json_object_array_length(output); i++) {
        json_object *item = json_object_array_get_idx(output, i), *parts;
        if (!json_object_object_get_ex(item, arr, &parts) || !json_object_is_type(parts, json_type_array)) continue;
        for (size_t j = 0; j < json_object_array_length(parts); j++) {
            json_object *c = json_object_array_get_idx(parts, j);
            if (!json_object_object_get_ex(c, "type", &t) || strcmp(json_object_get_string(t), want) ||
                !json_object_object_get_ex(c, "text", &t)) continue;
            const char *s = json_object_get_string(t);
            size_t n = strlen(s);
            char *p = realloc(text, len + n + 2);
            if (!p) return text;
            text = p;
            if (len) text[len++] = '\n';
            memcpy(text + len, s, n + 1);
            len += n;
        }
    }
    return text;
}

/* 1 = 요약 요청을 빼고 다시 시도할 것 (조직 인증이 없으면 reasoning summary 가 거부됨) */
static int post(json_object *input, int think, int summary)
{
    const char *key = api_key();
    const char *model = getenv("HAETAE_MODEL");
    const char *url = getenv("OPENAI_RESPONSES_URL");
    if (!key || !*key) { reply_error("no api key (OPENAI_API_KEY 또는 openai_key.key)"); return 0; }
    if (!model || !*model) model = "gpt-6-luna";
    if (!url || !*url) url = "https://api.openai.com/v1/responses";

    json_object *body = json_object_new_object();
    json_object_object_add(body, "model", json_object_new_string(model));
    json_object_object_add(body, "input", json_object_get(input));
    json_object_object_add(body, "max_output_tokens", json_object_new_int(think ? 6000 : 2000));
    json_object_object_add(body, "store", json_object_new_boolean(0));
    json_object *reasoning = json_object_new_object();
    json_object_object_add(reasoning, "effort", json_object_new_string(think ? "medium" : "low"));
    if (think && summary) json_object_object_add(reasoning, "summary", json_object_new_string("concise"));  /* auto·detailed는 요약을 자주 생략 */
    json_object_object_add(body, "reasoning", reasoning);

    int retry = 0;
    char auth[1200];
    snprintf(auth, sizeof auth, "Authorization: Bearer %s", key);
    struct curl_slist *headers = curl_slist_append(NULL, auth);
    headers = curl_slist_append(headers, "Content-Type: application/json");
    struct buffer resp = { 0 };
    json_object *root = NULL, *v, *msg, *usage, *t;
    char *text = NULL, *thought = NULL;
    CURL *curl = curl_easy_init();
    if (!curl || !headers) { reply_error("curl init failed"); goto out; }
    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);  /* 키를 다른 곳에 보내지 않는다 */
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, json_object_to_json_string(body));
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, receive);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &resp);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 10L);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, think ? 65L : 30L);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);

    CURLcode st = curl_easy_perform(curl);
    if (st != CURLE_OK) { reply_error(curl_easy_strerror(st)); goto out; }
    long http = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http);
    root = resp.data ? json_tokener_parse(resp.data) : NULL;
    if (http < 200 || http >= 300) {
        const char *m = root && json_object_object_get_ex(root, "error", &v) &&
                        json_object_object_get_ex(v, "message", &msg) ? json_object_get_string(msg) : "request failed";
        if (think && summary && http == 400 && (strstr(m, "summary") || strstr(m, "verif"))) { retry = 1; goto out; }
        char e[512];
        snprintf(e, sizeof e, "HTTP %ld: %s", http, m);
        for (char *p = e; *p; p++) if (*p == '\n') *p = ' ';
        reply_error(e);
        goto out;
    }
    if (!root) { reply_error("invalid JSON from API"); goto out; }

    text = collect(root, "content", "output_text");
    thought = think ? collect(root, "summary", "summary_text") : NULL;
    long in = 0, outk = 0;
    if (json_object_object_get_ex(root, "usage", &usage)) {
        if (json_object_object_get_ex(usage, "input_tokens", &t)) in = json_object_get_int64(t);
        if (json_object_object_get_ex(usage, "output_tokens", &t)) outk = json_object_get_int64(t);
    }
    if (!text || !*text) {
        reply_error("empty response (max_output_tokens reached?)");
    } else {
        defuse(text);
        printf("@@USAGE %ld %ld\n", in, outk);
        if (thought && *thought) {                     /* 여러 줄이라 JSON 문자열 한 줄로 */
            json_object *js = json_object_new_string(thought);
            printf("@@THINK %s\n", json_object_to_json_string_ext(js, JSON_C_TO_STRING_PLAIN | JSON_C_TO_STRING_NOSLASHESCAPE));
            json_object_put(js);
        }
        printf("%s\n<<<END>>>\n", text);
        fflush(stdout);
    }
out:
    free(text);
    free(thought);
    json_object_put(root);
    curl_easy_cleanup(curl);
    curl_slist_free_all(headers);
    json_object_put(body);
    free(resp.data);
    return retry;
}

static void do_request(json_object *input, int think)
{
    if (post(input, think, 1)) post(input, think, 0);
}

static void flush_message(json_object *input, const char *role, char *content, size_t len)
{
    if (!role[0]) return;
    if (len && content[len - 1] == '\n') content[--len] = '\0';
    json_object *m = json_object_new_object();
    json_object_object_add(m, "role", json_object_new_string(role));
    json_object_object_add(m, "content", json_object_new_string_len(content ? content : "", (int)len));
    json_object_array_add(input, m);
}

int main(void)
{
    if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) return 1;
    char *line = NULL, *content = NULL, role[32] = "";
    int think = 0;
    size_t lcap = 0, len = 0;
    ssize_t n;
    json_object *input = json_object_new_array();

    while ((n = getline(&line, &lcap, stdin)) > 0) {
        if (!strcmp(line, "<<<SEND>>>\n")) {
            flush_message(input, role, content, len);
            do_request(input, think);
            json_object_put(input);
            input = json_object_new_array();
            role[0] = '\0';
            len = 0;
            think = 0;
            continue;
        }
        if (!strcmp(line, "@@OPT think\n")) { think = 1; continue; }
        if (!strncmp(line, "@@ROLE ", 7)) {
            flush_message(input, role, content, len);
            snprintf(role, sizeof role, "%s", line + 7);
            role[strcspn(role, "\n")] = '\0';
            len = 0;
            continue;
        }
        char *p = realloc(content, len + (size_t)n + 1);
        if (!p) break;
        content = p;
        memcpy(content + len, line, (size_t)n + 1);
        len += (size_t)n;
    }
    json_object_put(input);
    free(line);
    free(content);
    curl_global_cleanup();
    return 0;
}
