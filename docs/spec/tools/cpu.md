# tool: cpu
침해 서버의 가장 흔한 수익화 = 코인 채굴기.
- `/proc/<pid>/stat`의 utime+stime을 **0.5초 간격으로 두 번** 읽어 순간 사용률 계산 (`sysconf(_SC_CLK_TCK)`), 상위 5개
- 80% 이상 + (채굴기 이름 xmrig·kdevtmpfsi·kinsing… 또는 삭제된/임시폴더 실행파일) → HIGH, 80% 이상 → MEDIUM, 나머지 INFO
- `/proc/loadavg`, 코어 수 INFO
- 완료 기준: demo `/tmp/.kdevtmpfsi`(yes 복사본, 실행 후 삭제) → HIGH
