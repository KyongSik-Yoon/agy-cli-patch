# Upstream `agy` 버전 감지 및 호환성 검증 절차 (`UPSTREAM_SYNC.md`)

`agy`(Antigravity CLI) 새 버전이 배포될 때 기존 12개 패치 시그니처가 깨지지 않았는지 빠르게 감지·검증하기 위한 자동화 절차입니다.

> **보안 원칙**: 상세 오프셋 및 `--doctor` 원시 로그는 로컬 캐시(`~/.cache/agy-cli-patch/upstream-baselines/`)에만 격리하고, Git 추적 파일(`scripts/upstream-baseline.json`)에는 검증된 `agy` 버전·패치 통과 개수·패치 ID 목록 등 공개 메타데이터만 기록합니다.

## 1. 경량 버전 감지 (`scripts/upstream-check.sh`)

```bash
./scripts/upstream-check.sh              # 공식 releases API(또는 mise/로컬 폴백)와 기준선 비교
./scripts/upstream-check.sh --local-only # 네트워크 없이 로컬 agy 바이너리와 기준선 비교
./scripts/upstream-check.sh --json       # JSON 출력
./scripts/upstream-check.sh --exit-code  # 신버전 감지 시 exit 10
```

`.github/workflows/upstream-check.yml`이 매일 09:00 KST에 자동 실행되어 신버전 감지 시 중복 없이 추적 Issue를 생성합니다.

## 2. 비파괴 호환성 검증 및 기준선 갱신 (`scripts/upstream-verify.sh`)

`agy-cli-patch --doctor`와 `-p all,patch-info --dry-run`을 바이너리 쓰기 없이 실행해 12개 패치의 매칭 상태를 이전 기준선과 비교합니다.

```bash
# 로컬 agy 바이너리 기준 호환성 리포트 생성
./scripts/upstream-verify.sh

# 특정 바이너리 지정
./scripts/upstream-verify.sh --bin /path/to/antigravity

# 검증 통과 후 공개 기준선(scripts/upstream-baseline.json) 갱신
./scripts/upstream-verify.sh --save-baseline
```
