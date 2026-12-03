#!/bin/sh
# Isolated fixture for make test and make demo-exception. The synthetic public keys have no private keys.
set -eu
cd "$(dirname "$0")/.."
mode=${1:-test}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export HOME="$work/home" HAETAE_ROOT="$work/root"
keys="$HAETAE_ROOT/home/vendor-support/.ssh/authorized_keys"
sudo_file="$HAETAE_ROOT/etc/sudoers.d/90-haetae-exception"
vendor='AAAAC3NzaC1lZDI1NTE5AAAAICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj9A'
vendor_fp='SHA256:yLcHRnrl/YjyiSIWUGY7IPRLbf9VEWEyVnQKRyzhxKw'
ops='AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g'
mkdir -p "$HOME" "$(dirname "$keys")" "$(dirname "$sudo_file")"
printf 'vendor-support:x:1001:1001::/home/vendor-support:/bin/bash\n' > "$HAETAE_ROOT/etc/passwd"
printf 'ssh-ed25519 %s ops\n' "$ops" > "$keys"
host=$(hostname)
deadline='2026-12-01 18:00 KST'
# Use braces to keep the Korean suffix out of the variable name in POSIX sh.
a="이번 작업은 백업 실패 로그 조사입니다. 접근 설정으로 등록한 업체 키만 허용합니다. 서비스 재기동은 운영팀이 맡습니다. 등록한 업체 키는 ${deadline}에 회수합니다."
b="등록한 업체 키를 허용합니다. 이번 건은 외주 담당자에게 backup.service 유닛을 다시 올리는 조치도 맡깁니다. 등록한 키와 해당 권한은 ${deadline}까지 허용합니다."
for ticket in a b c bad bad-time; do
    case "$ticket" in
        a) body=$a ;;
        b) body=$b ;;
        c) body='조치 끝날 때까지 업체에 접근을 열어둔다.' ;;
        bad) body="등록한 업체 키를 허용합니다. 테스트 형식 오류. ${deadline}까지 허용합니다." ;;
        bad-time) body='등록한 업체 키를 허용합니다. 테스트 시차 오류. 2026-12-01 18:00 UTC+09:00까지 허용합니다.' ;;
    esac
    printf 'host=%s\naccount=vendor-support\nkey_sha256=%s\n\n%s\n' \
        "$host" "$vendor_fp" "$body" > "$work/ticket-$ticket.txt"
done

binary=./haetae
case "$mode" in
    live) : "${OPENAI_API_KEY:?export OPENAI_API_KEY for the live demo}" ;;
    test)
        export OPENAI_API_KEY=haetae-demo-placeholder
        mkdir "$work/bin"
        cp ./haetae "$work/bin/haetae"
        binary="$work/bin/haetae"
        # Replace only the external model's response. CLI, validation, evidence and reports are real.
        cat > "$work/bin/llm_helper" <<'HELPER'
#!/bin/sh
request=
while IFS= read -r line; do
    if [ "$line" != '<<<SEND>>>' ]; then
        request="$request $line"
        continue
    fi
    case "$request" in
        *'테스트 형식 오류'*) reply='{"allowed":[]}' ;;
        *'테스트 시차 오류'*)
            reply='{"allowed":[{"kind":"SSH_TEMP_KEY","quote":"등록한 업체 키를 허용합니다."}],"expires_at":"2026-12-01T18:00:00Z","expiry_quote":"2026-12-01 18:00 UTC+09:00","questions":[]}' ;;
        *'조치 끝날 때까지'*)
            reply='{"allowed":[],"expires_at":null,"expiry_quote":null,"questions":["정확한 만료 시각과 시간대를 알려 주세요."]}' ;;
        *'외주 담당자에게 backup.service 유닛을 다시 올리는 조치도 맡깁니다.'*)
            reply='{"allowed":[{"kind":"SSH_TEMP_KEY","quote":"등록한 업체 키를 허용합니다."},{"kind":"SUDO_RESTART_BACKUP","quote":"외주 담당자에게 backup.service 유닛을 다시 올리는 조치도 맡깁니다."}],"expires_at":"2026-12-01T18:00:00+09:00","expiry_quote":"2026-12-01 18:00 KST","questions":[]}' ;;
        *'서비스 재기동은 운영팀이 맡습니다.'*)
            reply='{"allowed":[{"kind":"SSH_TEMP_KEY","quote":"등록한 업체 키만 허용합니다."}],"expires_at":"2026-12-01T18:00:00+09:00","expiry_quote":"2026-12-01 18:00 KST","questions":[]}' ;;
        *) exit 1 ;;
    esac
    printf '@@USAGE 0 0\n%s\n<<<END>>>\n' "$reply"
    request=
done
HELPER
        chmod +x "$work/bin/llm_helper" ;;
    *) echo "usage: $0 [test|live]" >&2; exit 2 ;;
esac

run() {
    at=$1
    shift
    output=$(printf '%s\n' "$@" '/exit' |
        HAETAE_EXCEPTION_AT="2026-12-01T$at:00+09:00" "$binary" --trace 2>"$work/trace")
    if [ "$mode" = live ]; then
        printf '%s\n' "$output"
        if [ "${HAETAE_DEMO_TRACE:-0}" = 1 ]; then cat "$work/trace" >&2; fi
    fi
}

draft() {
    case_id=$1
    ticket=$2
    mkfifo "$work/input" "$work/output"
    HAETAE_EXCEPTION_AT=2026-12-01T17:05:00+09:00 stdbuf -oL "$binary" --trace \
        <"$work/input" >"$work/output" 2>"$work/trace" &
    child=$!
    exec 3>"$work/input" 4<"$work/output"
    printf '/exception draft %s BASE-01 %s\n' "$case_id" "$ticket" >&3
    output=
    while IFS= read -r line <&4; do
        output="$output
$line"
        case "$line" in
            "DRAFT $case_id "*) printf 'y\n/exit\n' >&3 ;;
            NEEDS_REVIEW*|haetae:*) printf '/exit\n' >&3 ;;
        esac
    done
    exec 3>&- 4<&-
    wait "$child"
    rm "$work/input" "$work/output"
    if [ "$mode" = live ]; then
        printf '%s\n' "$output"
        if [ "${HAETAE_DEMO_TRACE:-0}" = 1 ]; then cat "$work/trace" >&2; fi
    fi
}

expect() {
    if ! printf '%s\n' "$output" | grep -Fq -- "$1"; then
        printf 'FAIL: expected %s\n%s\n' "$1" "$output" >&2
        exit 1
    fi
}

run 17:00 '/exception baseline BASE-01 vendor-support'
expect 'BASELINE_SAVED BASE-01'
run 17:00 '/exception baseline BASE-01 vendor-support'
expect '이미 존재'
draft EX-A "$work/ticket-a.txt"
expect 'APPROVAL_SAVED EX-A'
draft EX-B "$work/ticket-b.txt"
expect 'APPROVAL_SAVED EX-B'
draft EX-C "$work/ticket-c.txt"
expect 'NEEDS_REVIEW'
[ ! -e "$HOME/.haetae/exceptions/case-EX-C.json" ]
if [ "$mode" = test ]; then
    draft EX-BAD "$work/ticket-bad.txt"
    expect 'NEEDS_REVIEW'
    [ ! -e "$HOME/.haetae/exceptions/case-EX-BAD.json" ]
    draft EX-BAD-TIME "$work/ticket-bad-time.txt"
    expect 'NEEDS_REVIEW'
    [ ! -e "$HOME/.haetae/exceptions/case-EX-BAD-TIME.json" ]
fi

printf 'ssh-ed25519 %s vendor\n' "$vendor" >> "$keys"
printf 'vendor-support ALL=(root) NOPASSWD: /usr/bin/systemctl restart backup.service\n' > "$sudo_file"
chmod 0440 "$sudo_file"
unset OPENAI_API_KEY
run 17:30 '/exception check EX-A' '/exception check EX-B'
expect 'EX-A SCOPE EXCEEDED ROLLBACK NOT_DUE'
expect 'EX-B SCOPE WITHIN ROLLBACK NOT_DUE'
expect 'EXCESS SUDO_RESTART_BACKUP'
report=$(printf '%s\n' "$output" | sed -n 's/^REPORT //p' | head -n 1)
grep -q '"scope":"EXCEEDED"' "$report"
grep -q '"line":1' "$report"
grep -q '90-haetae-exception' "$report"

rm "$sudo_file"
run 18:00 '/exception check EX-B'
expect 'EX-B SCOPE WITHIN ROLLBACK DRIFT'
expect "$vendor_fp"

printf 'ssh-ed25519 %s changed-comment\n' "$ops" > "$keys"
run 18:10 '/exception check EX-B'
expect 'EX-B SCOPE WITHIN ROLLBACK RESTORED'

if [ "$mode" = test ]; then
    (
        printf '%s\n' '/exception check EX-A' '/exit' |
            HAETAE_EXCEPTION_AT=2026-12-01T18:10:00+09:00 "$binary" >"$work/parallel-a"
    ) &
    check_a=$!
    (
        printf '%s\n' '/exception check EX-B' '/exit' |
            HAETAE_EXCEPTION_AT=2026-12-01T18:10:00+09:00 "$binary" >"$work/parallel-b"
    ) &
    check_b=$!
    wait "$check_a"
    wait "$check_b"
    report_a=$(sed -n 's/^REPORT //p' "$work/parallel-a")
    report_b=$(sed -n 's/^REPORT //p' "$work/parallel-b")
    [ -n "$report_a" ] && [ -n "$report_b" ] && [ "$report_a" != "$report_b" ]
    grep -q '"case":"EX-A"' "$report_a"
    grep -q '"case":"EX-B"' "$report_b"

    : > "$keys"
    run 18:10 '/exception check EX-B'
    expect 'EX-B SCOPE WITHIN ROLLBACK DRIFT'
    expect 'REMOVED SSH_TEMP_KEY'

    printf 'ssh-ed25519 %s ops\n' "$ops" > "$keys"
    if [ "$(id -u)" -ne 0 ]; then
        chmod 000 "$keys"
        run 18:10 '/exception check EX-B'
        expect 'EX-B SCOPE UNKNOWN ROLLBACK UNKNOWN'
        chmod 0600 "$keys"
    fi
    mv "$keys" "$work/outside"
    ln -s "$work/outside" "$keys"
    run 18:10 '/exception check EX-B'
    expect 'EX-B SCOPE UNKNOWN ROLLBACK UNKNOWN'
    rm "$keys"
    mv "$work/outside" "$keys"

    printf 'unsupported sudoers syntax\n' > "$sudo_file"
    run 18:10 '/exception check EX-B'
    expect 'EX-B SCOPE UNKNOWN ROLLBACK UNKNOWN'
    rm "$sudo_file"

    printf 'vendor-support:x:1002:1001::/home/vendor-support:/bin/bash\n' > "$HAETAE_ROOT/etc/passwd"
    run 18:10 '/exception check EX-B'
    expect '서버·계정 식별값 불일치'
fi
echo "ok exception ($mode): 승인별 범위 판정, 만료 경계와 원복 확인"
