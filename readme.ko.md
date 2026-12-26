<p align="center">
  <img src="CollaboCore_Icon.png" width="200">

<br>

<sub>
    Meet our mascot: a cute little friend from one of my games.
    <br>
    (Human-made! / untouched ANIMAL BOX)
  </sub>
</p>

<h1 align="center">CollaboCore</h1>

<p align="center"><a href="readme.md">English</a> | <b>한국어</b></p>

관리자도 편안하고 / 에이전트도 편안한 - 올인원 샌드박스 머신 

 * 📦 **다운로드:** [CollaboCore Releases](https://github.com/jkhda456/CollaboCore/releases)

더 많은 기능이 필요하다면
 * 📦 **다운로드:** [CollaboAddons Releases](https://github.com/jkhda456/CollaboAddons/releases)
 * 📦 **다운로드:** [CollaboIDE Releases](https://github.com/jkhda456/CollaboIDE/releases)

## ⚡ 간편한 사용

바로 Launcher 를 실행하고 끝!

<p align="center">
  <img src="screenshot.png" width="600">

<br>

사용이 끝나면 그냥 닫으시면 됩니다! 아니면 shutdown / poweroff 를 치세요! 이건 컴퓨터거든요!

## 🌀 편안함

 * WASM 기반의 리눅스 커널([tombl/linux](https://github.com/tombl/linux), 7.1)이 네이티브 프로세스로 구동됩니다.
 * 네트워크 / 로깅 / 내 파일 공유를 한번에
 * 에이전트에게 루트쉘을 줘도 안전합니다.

## 🚀 launcher.conf 로 간편(?)한 관리

처음 실행하면 마법사가 설정을 도와줍니다(`./launcher --wizard`로 다시 열 수 있습니다). 
직접 설정하려면 런타임 폴더의 `launcher.conf` 를 고치면 됩니다. 아니면 --config 로 별도 설정을 만들어 관리하세요!

```ini
# 내 프로젝트를 /work 로, 참고 자료는 읽기 전용으로
mount = ~/projects/my-app:/work
mount = ~/datasets:/data:ro

# 여기 적은 곳만 접속 허용 (allow 가 하나도 없으면 모든 곳에 접속 가능)
allow = api.anthropic.com
allow = preset:github
allow = preset:pypi

# 모든 접속과 실행된 프로그램을 시간과 함께 기록
log-file = logs/sandbox.log

# 샌드박스 안의 에이전트 — 키는 호스트에만 있고 샌드박스에서는 보이지 않음
addon = agent
addon-config = agent:apiKey=${LLM_API_KEY}
```

## 🤖 에이전트 쓰기

**내장 에이전트** — `agent`. Anthropic API나 OpenAI 호환 서버(Ollama, LM Studio, llama.cpp 등)에 연결합니다.

**쓰던 에이전트를 MCP로 연결** — 작업만 샌드박스 안에서 수행할 수 있습니다. Claude Code라면 이렇게요!:

```sh
claude mcp add sandbox -- /path/to/launcher --mcp
```

**샌드박스 안에서 Claude Code 실행** 

```sh
claude-code-install latest /work/.claude-code     # 약 340 MB, downloads.claude.ai 허용 필요
/work/.claude-code/bin/claude                     # api.anthropic.com 허용 필요
```

## 🧰 탑재된 도구들

| | |
|---|---|
| **언어** | Python 3.13과 pip, Perl 5.44, bash |
| **도구** | git, git-lfs, svn, curl, ssh, scp, rsync, smbclient, dig, screen, ripgrep, jq, openssl, 7z, zip, zstd 등 |
| **네트워크** | 허용·차단 목록, 프리셋, 호스트가 대신 붙이는 키, 로그 |

내 컴퓨터의 서비스(localhost)는 `allow-loopback = yes`로 켜기 전에는 접속할 수 없습니다.

## 🧩 애드온

`agent`와 `c-sh` 가 기본으로 들어 있습니다. 나머지는 필요할 때 받으세요.

```sh
./launcher --addons list
./launcher --addons get c-docu wpe
./launcher --addons enable c-docu wpe
```

그러나 그딴건 다 필요없고 둠을 돌릴 수도 있습니다.

```sh
./launcher --addons get doom
./launcher --addons enable doom
./launcher                      # 그리고 doom 을 치세요!
```

## 💻 지원 환경과 업데이트

Windows(x64, arm64), macOS(Apple Silicon), Linux(x64, arm64)를 지원합니다. 다운로드는 약 70 MB, 압축을 풀면
약 210 MB입니다. 좀 크긴 하네요!?

```sh
./launcher --update --apply     # launcher.conf, work/, 받은 애드온은 그대로 유지
```

## 📄 라이선스

[GPL-3.0](LICENSE)입니다. 함께 들어 있는 구성 요소는 각자의 라이선스를 따르며, 전문은 `app/licenses`에 있습니다.
[tombl/linux](https://github.com/tombl/linux), Wasmtime, BusyBox, musl, CPython, unkernel을 비롯한 여러
오픈소스 프로젝트 위에서 만들었습니다.
