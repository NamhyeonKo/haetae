# tool: conns
ESTABLISHED TCP 연결로 리버스 쉘·C2 통신을 찾는다 (`ports`는 LISTEN만 봄).
- `/proc/net/tcp{,6}` 상태 01, 소켓 inode → `/proc/*/fd`의 `socket:[inode]` 링크로 프로세스(net.c, 한 번만 훑어 표로 만듦)
- 판정: 백도어 포트(4444 등) → HIGH / 쉘·인터프리터(sh, bash, nc, python…)가 외부로 연결 → HIGH (리버스 쉘) / 삭제됐거나 임시폴더 실행파일이 통신 → HIGH / 쉘이 로컬 소켓 보유 → MEDIUM / 나머지 외부 연결 INFO, 평범한 로컬 연결은 개수만
- 들어온/나가는 연결 구분: 로컬 포트가 내 LISTEN 포트면 들어온 연결
- 완료 기준: demo `nc -d 127.0.0.1 4444` → HIGH + `fix: kill <pid>`
