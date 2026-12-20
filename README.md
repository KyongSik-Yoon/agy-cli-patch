# agy-cli-patch

[Homepage](https://agy-cli-patch.ksyoon.com/) · [Releases](https://github.com/KyongSik-Yoon/agy-cli-patch/releases)

`agy`(Antigravity CLI — **Linux & macOS**, **x86_64 & ARM64/Apple Silicon**) 바이너리의 스트리밍 출력 방식, 마크다운 렌더링 결함, 서브에이전트 모델 티어를 동적 심볼/시그니처 탐색으로 패치하는 초고속 모듈형 도구(Rust)입니다.

릴리즈마다 바뀌는 고정 주소나 스택 변위에 의존하지 않고, `mmap` 제로카피 매핑으로 **ELF64**(Linux) 및 **Mach-O 64**(macOS)의 텍스트 섹션과 Go `.gopclntab`(`ftab`·`funcname`·`cutab`·`filetab`) 메타데이터를 파싱하여 대상 함수를 찾고, 심볼 이름이 바뀌어도 소스 파일 경로(`filetab`)로 폴백합니다. 지정 함수 안에서 패턴이 사라진 버전은 그 함수가 직접 부르는 헬퍼를 1~2단계 따라가 같은 시그니처를 찾습니다. 함수 내부에서는 `CALL`/`BL` 피호출 심볼 역탐색·문자열 VA 역참조·CFG 분기 추적으로 아키텍처별(`x86_64` / `ARM64`) 패치 지점을 검증한 뒤 적용합니다(외부 크레이트 의존성 0, Linux `FICLONE` reflink 및 macOS `codesign -f -s -` 자동 서명 지원). 단, `banner`·`patch-info`·`task-log-cap` 패치는 Linux ARM64에서 지원하지 않고(실행 세그먼트에 문자열·트램펄린을 넣을 여유 공간이 없음), macOS Intel(x86_64)에서는 `patch-info`만 쓸 수 없습니다(정보 문자열을 넣을 0xcc 패딩이 부족). macOS Apple Silicon에서는 티어 고정 패치(`pro-tier`·`flash-tier`·`flash-lite-tier`)와 `task-log-cap`을 포함한 모든 패치를 쓸 수 있습니다.

## 지원하는 패치 목록 (`--list`)

| 패치 ID | 대상 심볼 | 설명 |
| :--- | :--- | :--- |
| `nodrip` | `store.cutAtRuneBoundary` | 16ms마다 12바이트씩 끊어 찍는 타자기 딜레이(`textDrip`)를 제거하고 수신 즉시 반영 |
| `batch` | `render.renderPlannerBody` | 응답 생성 중(`Status == 1, 2, 8, 11`)에는 본문 출력을 보류하고, 완료(`DONE`) 시 완성된 마크다운 전체를 한 번에 출력 |
| `cjk-bold` | `goldmark/parser.ScanDelimiter` | `` **"문구"**라는 ``, `` **용어(`code`)**는 ``처럼 닫는 `**` 앞 구두점과 뒤 한글 조사가 결합될 때 볼드가 풀리는 현상 수정 |
| `tilde-strike` | `goldmark/extension.(*strikethroughParser).Parse` | `1.5.0~1.5.6`, `H2~H6` 같은 범위 표기용 단일 물결표(`~`)에 취소선이 그어지는 현상 방지 (`~~` 2개만 취소선으로 인식) |
| `code-theme` | `render.glamourStyleForScheme` (1.5.14+ `render.glamourStyle`) | `colorScheme: terminal` 사용 시 흐린 회색(`#d0d0d0`)으로 묻히는 코드 블록 테마(`native`)를 선명한 테마(기본 `vs`)로 교체 |
| `task-log-cap` | `tools.(*runningCommand).waitInBackground.func1` | 백그라운드 `run_command` 출력이 커질 때 매초 전체 덮어쓰기($O(N^2)$)·UTF-8 복사·GC 폭주를 막도록 태스크 로그 상한(256KB) 적용 (**agy 1.5.30 이하만**. 1.5.31부터는 agy가 새로 나온 로그만 뒤에 붙여서 필요 없고, 상한을 걸면 로그만 잘리므로 자동으로 뺌. Linux ARM64 제외) |
| `compact` | `utils.GetCheckpointConfig`, `config.applyFeatureProviderCheckpointOverrideConfig` | 내장 자동 컴팩션(CHECKPOINT) 발동 임계값(기본 256k)을 `32k~1000k`로 조절 (`180k`로 낮춰 `200k` 단가 할증 전 조기 요약 또는 `500k+`로 높여 1M 모델 원문 맥락 유지, **기본 꺼짐**) |
| `pro-tier` | `modelutils.modelIDForTier` | `invoke_subagent` 등에서 `pro` 티어가 서버가 계정별로 정한 모델(예: `gemini-4-hydrogen-tiered-xhigh`) 대신 고른 모델(기본 `gemini-4-carbon-high`)로 실행되도록 고정 (**기본 꺼짐**) |
| `flash-tier` | `modelutils.modelIDForTier` | `flash` 티어를 고른 모델(기본 `gemini-4-neon-medium`)로 고정. `flash_lite`가 없을 때 agy 유틸리티 작업도 이 티어를 씀 (Neon은 1.5.12+, **기본 꺼짐**) |
| `flash-lite-tier` | `modelutils.modelIDForTier` | `flash_lite` 티어를 고른 모델(기본 `gemini-4-hydrogen-low`)로 고정. agy 유틸리티 작업도 이 티어를 먼저 씀 (Hydrogen은 1.5.9+, **기본 꺼짐**) |
| `banner` | `render.BannerWithInfo` | 상단 `Antigravity CLI 1.5.7` 옆에 `(patch v0.3.3)` 형태로 패치 버전 표시 (Linux ARM64 제외) |
| `patch-info` | `render.BuildHeader` | 로고 아래에 적용된 패치 목록과 모델 티어·컴팩션·코드 테마 설정 표시 (Linux ARM64 제외, macOS Intel은 agy 1.5.30 이상, **기본 꺼짐** — `-p all,patch-info`처럼 명시해야 적용) |

## 설치 및 빌드

### 원라이너 설치 (프리빌트 바이너리)

Linux(`x86_64`, `aarch64`)와 macOS(`x86_64`, `Apple Silicon`)용 GitHub Releases 바이너리를 내려받아 `~/.local/bin/agy-cli-patch`에 설치합니다.

```bash
curl -fsSL https://raw.githubusercontent.com/KyongSik-Yoon/agy-cli-patch/main/install.sh | sh
```

### 소스에서 직접 빌드

외부 의존성이 없으므로 Rust 툴체인만 있으면 인터넷 연결 없이도 빠르게 빌드됩니다.

```bash
git clone https://github.com/KyongSik-Yoon/agy-cli-patch.git
cd agy-cli-patch
./install.sh --build          # 빌드 후 ~/.local/bin/agy-cli-patch 복사
./install.sh --build --link   # 빌드 후 target/release 바이너리로 심볼릭 링크
```

또는 `cargo install --path .`로 설치할 수 있습니다.

## 사용법

### 1. 대화형(Interactive) 모드

터미널에서 인자 없이 실행하면 `패치 선택 → 출력 방식 → 확인` 3단계 화면이 열립니다.

```bash
agy-cli-patch
```

- **패치 선택**: `↑↓`(또는 `j`/`k`)로 이동, `space`나 숫자키로 선택, `a`로 전체 선택/해제. `code-theme` 줄에서는 `-`/`+`로 추천 테마(`vs`, `solarized-light`, `bw`, `github`, `catppuccin-latte`, `xcode`)를 순환하거나 `e`로 바이너리에 내장된 Chroma 테마 이름을 직접 입력합니다. `compact` 줄에서는 `-`/`+`로 ±10k씩 증감하거나 `e`를 눌러 `180k`·`160000`처럼 임의 토큰 임계값을 직접 입력합니다. 티어 고정 줄(`pro-tier`·`flash-tier`·`flash-lite-tier`)에서는 `-`/`+`로 이 바이너리에 들어 있는 모델 ID(1.5.13 기준 23개: carbon·hydrogen·neon·argon·Claude Opus/Sonnet·3.8 Flash, 사고 수준별)를 순환하거나 `e`로 목록에 없는 ID를 직접 입력합니다. 기본 모델이 바이너리에 없는 옛 버전에서는 켤 때 알리고 `-`/`+`로 고르게 합니다. 커서가 가리키는 패치의 설명과 대상 심볼이 하단에 표시됩니다. 실행 전에 각 패치를 대상 바이너리에 미리 대조하므로, 적용할 수 없는 패치(예: Linux ARM64의 `banner`)는 `✕`와 사유가 표시되고 선택되지 않습니다. `batch`를 켜면 `nodrip`도 함께 켜집니다.
- **출력 방식**: 새 실행 파일(이름을 바로 편집, 생성 경로와 `~/.local/bin` 링크를 미리 보여줌) 또는 기본 agy에 직접 덮어쓰기(in-place) 중에서 고릅니다. 원본과 같은 경로나 존재하지 않는 디렉토리는 막고, 기존 링크가 다른 파일을 가리키면 교체된다고 경고합니다.
- **확인**: 적용할 패치와 출력 경로를 확인한 뒤 `enter`로 실행합니다. `esc`로 이전 단계, `q`나 `ctrl+c`로 종료합니다(터미널 상태는 항상 복구됩니다).

외부 크레이트 없이 ANSI 이스케이프로 그리며, `NO_COLOR` 환경변수를 설정하면 색 없이 표시됩니다.

### 2. CLI 옵션 모드

원하는 패치 조합(`-p`)과 최종 실행 파일 이름(`-o`)을 직접 지정할 수 있습니다. 생성된 바이너리는 자동으로 `~/.local/bin/<이름>`에 심볼릭 링크됩니다.

```bash
# 사용 가능한 패치 ID 및 설명 확인
agy-cli-patch --list

# 기본 활성 패치 전체를 적용해 agy-batch 생성 ('all'은 기본 꺼짐 패치를 포함하지 않음)
agy-cli-patch -p all -o agy-batch

# 시작 화면 배너 아래에 적용된 패치·설정 요약까지 표시
agy-cli-patch -p all,patch-info -o agy-batch

# 바이너리에 고정된 서브에이전트 티어 표를 한 줄로 확인 (읽기 전용, 고정 안 됐으면 빈 줄)
agy-cli-patch --tiers

# 새 agy 버전에서 어떤 패치가 아직 맞는지, 왜 실패하는지 진단 (쓰기 없음)
agy-cli-patch --doctor

# 실제로 쓸 패치와 오프셋만 미리 확인 (쓰기 없음)
agy-cli-patch -p all,patch-info --dry-run

# 일괄 출력(batch)만 빼고 나머지 패치를 적용해 agy-nodrip 생성
agy-cli-patch -p nodrip,cjk-bold,tilde-strike,code-theme,task-log-cap,banner -o agy-nodrip

# 터미널 스킴 코드 블록 테마 변경 (colorScheme: terminal 가독성 개선, 기본 vs)
agy-cli-patch -p all --code-theme bw -o agy-batch
agy-cli-patch -p all,code-theme=solarized-light -o agy-batch

# 자동 컴팩션 앞당기기 (200k 초과 할증·핸드오프 프리필 방지) / 늦추기 (1M 모델 원문 맥락 유지)
agy-cli-patch -p all --compact 180k -o agy-batch
agy-cli-patch -p all --compact 500k -o agy-long

# 인라인 값으로 특정 토큰 임계값 지정 (32k~1000k)
agy-cli-patch -p all,compact=160k -o agy-batch

# 서브에이전트 티어 고정: pro→carbon-high, flash→neon-medium, flash_lite→hydrogen-low (x86_64)
agy-cli-patch -p all,pro-tier,flash-tier,flash-lite-tier -o agy-batch

# 티어별 모델 지정 (옵션 또는 인라인)
agy-cli-patch -p all --pro-tier gemini-4-carbon-high --flash-tier gemini-4-neon-high -o agy-batch
agy-cli-patch -p all,pro-tier=gemini-4-carbon-medium -o agy-batch
agy-cli-patch -p all --flash-tier gemini-helium-medium --flash-lite-tier gemini-helium-low -o agy-batch

# 마크다운 패치 2종만 적용해 agy-md 생성
agy-cli-patch -p cjk-bold,tilde-strike -o agy-md

# 기본 프리셋 2종(agy-batch, agy-nodrip) 한 번에 갱신
agy-cli-patch --preset

# 원본 바이너리 경로를 직접 지정할 때
agy-cli-patch --bin /path/to/antigravity -p all -o agy-batch

# 원본을 antigravity.orig로 백업하고 기본 agy 바이너리에 직접 덮어쓰기 / 복구
agy-cli-patch -p all --in-place
agy-cli-patch --restore
```

## 주의 사항

### agy 업데이트로 패치 지점이 바뀌었을 때

- `--doctor`는 기본 꺼짐 패치까지 전부 해석해 `적용 가능` 또는 `건너뜀: 사유`를 보여줍니다. 바이너리·백업을 쓰지 않습니다.
- `--dry-run`은 실제 선택(`-p`, `--compact`, 티어 옵션) 그대로 해석만 하고 쓰지 않습니다.
- `-p all`처럼 `all`로 포함된 기본 패치가 실패하면 경고 후 건너뛰고 나머지를 적용합니다. `-p all,banner`처럼 직접 이름을 적은 패치나 `--compact`·`--pro-tier` 같은 옵션으로 지정한 패치는 실패 시 중단합니다(대화형 선택은 항상 엄격).

### agy 자체 업데이트

agy는 실행할 때마다 백그라운드로 새 버전을 확인하고, 있으면 **설치된 위치의 `antigravity` 바이너리를 직접 교체**합니다. 그 결과:

- `--in-place`로 적용한 패치가 업데이트와 함께 사라집니다. 다시 `agy-cli-patch -p all --in-place`를 실행하면 됩니다(대상의 버전이 백업과 달라지고 패치가 풀린 것을 감지하면 `antigravity.orig` 백업도 새 버전으로 갱신. 같은 버전이면 패치 조합과 상관없이 백업을 그대로 둡니다).
- v0.2.6 이하에서 `nodrip`을 뺀 조합으로 `--in-place`를 쓴 적이 있다면 `antigravity.orig`가 패치본으로 덮였을 수 있습니다(`--restore` 후에도 패치가 남아 있으면 이 경우). agy를 다시 설치하고 `antigravity.orig`를 지운 뒤 `--in-place`를 다시 실행하면 새 원본으로 백업됩니다.
- mise로 설치한 경우 디렉토리명과 실제 버전이 어긋납니다(예: `~/.local/share/mise/installs/agy/1.5.6/antigravity`가 실제로는 1.5.7). 패처는 경로와 함께 실제 버전을 출력하므로 `[*] 대상 바이너리: … (버전 1.5.7)` 줄로 확인할 수 있습니다.

버전 관리를 mise 등 패키지 매니저에만 맡기려면 자체 업데이트를 끕니다. 값은 반드시 `true`여야 합니다(`1`은 적용되지 않음).

```bash
export AGY_CLI_DISABLE_AUTO_UPDATE=true
```

mise를 쓴다면 `~/.config/mise/config.toml`에 넣을 수 있습니다.

```toml
[env]
AGY_CLI_DISABLE_AUTO_UPDATE = "true"
```

### `-o`와 심볼릭 링크

`-o`에 경로(`/tmp/agy-test` 등)를 주더라도 `~/.local/bin/<파일 이름>` 심볼릭 링크가 함께 생성되며, 같은 이름의 기존 링크는 덮어씌워집니다(다른 파일을 가리키던 링크라면 `[!]` 경고를 출력). 테스트용 바이너리를 만들 때는 기존 명령과 겹치지 않는 이름을 쓰세요.

원본을 망가뜨리는 출력은 대화형 모드와 `-o` 모두에서 거부합니다.

- 결과물 경로가 대상 바이너리, 패치 원본, `antigravity.orig` 백업과 같은 경우 (원본에 적용하려면 `--in-place`)
- `~/.local/bin/<파일 이름>` 자리에 원본 바이너리가 있어 링크로 바뀌게 되는 경우
- `~/.local/bin/<파일 이름>` 자리에 링크가 아닌 일반 파일·디렉토리가 있는 경우 (원래 쓰던 다른 프로그램을 지우지 않도록. `--preset`도 동일)
- 결과물이 곧 `~/.local/bin/<파일 이름>`인 경우(agy가 `~/.local/bin`에 설치된 경우)에는 링크를 따로 만들지 않습니다.

### 티어 고정 패치(`pro-tier`·`flash-tier`·`flash-lite-tier`)가 바꾸는 범위

- `invoke_subagent`, 사용자 정의 에이전트 frontmatter의 `model:`, 훅의 model은 모두 티어(`inherit`/`flash_lite`/`flash`/`pro`)로만 모델을 받고, 실제 모델은 서버가 계정별로 내려주는 티어 목록에서 고릅니다. 티어 고정 패치는 그 티어가 고른 모델을 돌려주게 바꾸므로, 같은 티어를 쓰는 다른 기능도 같은 모델을 씁니다.
  - `inherit`(기본값)는 부르는 에이전트의 모델을 그대로 쓰므로 바뀌지 않습니다.
  - agy 유틸리티 모델은 `flash_lite`, 없으면 `flash` 티어를 씁니다. 그래서 `flash-lite-tier`·`flash-tier`는 유틸리티 작업에도 적용되고, `pro-tier`는 적용되지 않습니다.
  - PolicyGuardian 판정과 language server는 설정에서 읽은 티어를 쓰므로, 그 티어를 고정했다면 함께 바뀝니다(정적 분석 기준).
- 사고 수준(effort)은 모델 ID 끝(`-low`/`-medium`/`-high`/`-xhigh`)으로 정해집니다. `invoke_subagent`에는 effort 인자가 없어서 같은 티어로 뜨는 서브에이전트는 모두 고른 ID의 수준으로 돕니다(패치 전 서버의 `pro` 값 `gemini-4-hydrogen-tiered-xhigh`도 xhigh 하나로 고정). 카본은 `-high`가 가장 높습니다.
- 모델 ID는 바이너리에 문자열로 들어 있는 것과 Helium(`gemini-helium-xhigh`·`-high`·`-medium`·`-low`)을 쓸 수 있습니다. Helium은 서버 목록으로만 내려오고 바이너리(1.6.1 기준)에는 ID가 없어서, 패치가 빈 자리(x86_64는 함수 사이 `0xcc` 패딩, macOS ARM64는 `__TEXT` 끝)에 ID를 직접 써 넣습니다. Linux ARM64에는 빈 자리가 없어 Helium을 고를 수 없습니다. 그 밖의 없는 ID를 주면 패치하지 않고 알립니다. 서버 모델 목록(`agy models`)에 없는 ID는 서브에이전트를 띄울 때 모델을 찾지 못해 실패할 수 있으니 `agy models`에 나오는 ID를 쓰세요.
- `agy-cli-patch --tiers [--bin <경로>]`는 지금 바이너리에 고정된 티어만 `pro=…,flash=…,flash_lite=…` 한 줄로 출력합니다. 실행 중인 agy의 `/proc/<pid>/exe`처럼 업데이트로 교체돼 지워진 파일도 읽으므로, 라우팅 훅이 실제 티어 표를 확인하는 데 씁니다([agy-decision-lab](https://github.com/KyongSik-Yoon/agy-decision-lab)의 `AGY_TIER_MODELS=auto`).
- PreToolUse 훅이 `invoke_subagent`의 `Model` 인자를 다른 티어로 바꾸면 그 티어가 쓰입니다. 실행 결과에 `A pre-tool hook changed the arguments of this tool call` 이 보이면 훅이 바꾼 것입니다.
- 로컬 설정으로 티어를 바꾸는 장치(`admin_settings.json`의 `models.tiers`, `AGY_LLM_GATEWAY_TIER_PRO`·`_FLASH`·`_FLASH_LITE`)는 바이너리를 분석해 보면 LLM 게이트웨이 모드에서만 읽혀, 일반 로그인 환경에서는 효과가 없는 것으로 보입니다.

### remote-control 데몬

`agy-batch remote-control serve` 등으로 데몬을 띄워 두었다면, 해당 바이너리를 다시 생성하기 전에 데몬을 멈추고 생성 후 재시작하세요. agy를 재설치해 데몬이 `not signed in`으로 종료되면 `agy-batch remote-control start`로 다시 등록합니다.

## 새로운 패치 추가하기

`src/main.rs`의 `PATCH_REGISTRY` 배열에 `PatchSpec` 항목을 추가하면 대화형 UI와 `--list`, `-p` 옵션에 자동으로 반영됩니다.

## 면책 조항 및 라이선스 (Disclaimer & License)

- 본 저장소는 어떠한 독점 바이너리나 소스 코드도 포함·재배포하지 않는 비공식 로컬 패치 도구입니다.
- 로컬 바이너리 수정에 따른 모든 책임은 사용자 본인에게 있으며, 공식 고객 지원 대상에서 제외될 수 있습니다.
- 코드 자체는 [MIT License](./LICENSE)로 배포됩니다.
