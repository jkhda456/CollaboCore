= WASM 기반의 미니 가상화 샌드박스 환경 (상세)

짧은 소개는 [readme.md](readme.md)에 있습니다.

다음과 같은 기능들을 구현합니다.

 * wasm 기반의 가상화
 * 미니 리눅스 커널 가상화 시스템
 * 로컬 디스크 마운트
 * 관리되는 네트워크 트래픽
 * python 기반의 마이크로 개발 환경
 * 제한된 호스트 기능 접근 (프록시 형태)
 * 허용시 호스트의 임의의 프로그램 접근 (GUI/쉘 모두 접근)

---

## 한눈에 보기

collaboCore는 AI 에이전트용으로 **이미 격리된 리눅스 머신**입니다. WebAssembly로 컴파일한 리눅스 커널
(tombl/linux, 7.1)이 앱 프로세스 안에서 돌고, 부팅하면 로그인 없이 root 셸이 뜹니다.
Flutter 데스크톱 앱(macOS / Windows / Linux)은 Dart 패키지 `collabo_core`로 샌드박스를 띄우고,
명령을 실행하고, 로컬 폴더를 공유하고, 네트워크와 호스트 접근을 통제합니다.

```
 Flutter 앱 ── package:collabo_core (Dart) ──stdio JSON──▶ collabo-core 엔진 (Rust + wasmtime, 단독 실행 파일)
                                                           │ WebAssembly 리눅스 커널 (CPU당 스레드 1개)
                                                           │  ├ virtio-console : root 셸
                                                           │  ├ virtio-fs      : 로컬 폴더 마운트
                                                           │  ├ virtio-net     : 소켓 (정책 적용, 자체 TCP/IP)
                                                           │  └ virtio-vsock   : 1024 에이전트 exec
                                                           │                     1080 HTTP 요청 API
                                                           │                     1081 호스트 기능 프록시
                                                           └ 게스트: busybox, CPython 3.13, hfetch, hostcall
```

같은 커널과 게스트 이미지로 **브라우저 버전**(`dist/web`, IndexedDB에 zip 워크스페이스)도 빌드됩니다.

## 기능별 구현과 검증 상태

| 기능 | 구현 | 검증 |
|---|---|---|
| wasm 기반 가상화 | 커널이 wasm 모듈, CPU마다 스레드 1개. 단독 실행 엔진은 **Rust + wasmtime**(`engine/`, 11MB); 브라우저에서는 같은 커널을 V8이 돌린다 | Linux x64에서 부팅·실행, 종단 시험 42개 |
| 미니 리눅스 커널 | tombl/linux 7.1 (LLVM 19), musl + busybox + 자체 `/init`, 로그인 없는 root 셸. busybox `vi`는 UTF-8(한글 등 넓은 글자·결합 문자)을 글자 단위로 편집하도록 패치(`userspace/patches/busybox-vi-utf8.patch`). musl `brk`는 4 GiB 메모리 끝까지 정수 연산으로(`userspace/patches/musl-brk-4gib.patch`) | 부팅 ~4초, 시험 통과. vi: 터미널에서 한글 표시·이동·편집 44개(`tests/test_vi_utf8.py`) |
| 로컬 디스크 마운트 | virtio-fs(FUSE 서버를 엔진이 직접 구현), 여러 개, 읽기 전용 옵션. `exportZip`으로 폴더를 무압축 zip으로 | 양방향 읽기·쓰기, 1MiB 해시 일치, 심볼릭 링크, 읽기 전용 거부(EROFS), Python에서 사용 |
| 관리되는 네트워크 | 두 경로 모두 한 정책: 허용/차단 목록, 호스트 localhost 차단, **API 키 주입**(게스트는 키를 못 봄), 모든 시도를 이벤트로 보고. 요청 레벨은 rustls(사설 CA는 `COLLABO_CORE_CA_FILE`), 패킷 레벨은 엔진 안의 작은 TCP/IP(ARP·ICMP·DNS·TCP 프록시) | 로컬 HTTPS 서버·실제 인터넷으로 시험(요청 API, python `collabo_core`, 소켓, DNS 차단) |
| Python 개발 환경 | CPython 3.13.14, 표준 라이브러리 290모듈 중 269 (빠진 것: Windows·macOS 전용, fork·ctypes·공유 메모리·디스플레이가 필요한 것, `_dbm`/`_uuid`). ssl/hashlib(OpenSSL 3.5), sqlite3, bz2·lzma, readline(libedit — GPL인 GNU readline 대신)·curses, venv, `mmap`(복사 방식). **pip 26.2 기본 탑재**(venv도 ensurepip로 자체 pip), openai SDK + pydantic v2 + jiter 기본 탑재(Rust 확장을 게스트용으로 컴파일해 인터프리터에 내장). `collabo_core` 모듈 | 게스트 스모크 31, 표준 라이브러리·패키지 13(엔진·V8 둘 다; `pip list`/`pip check`, venv+pip), openai 종단(호스트 키 주입·스트리밍), 실제 PyPI에서 pip 설치 |
| 네트워크 도구 | `tools.cpio` 오버레이(14MB): **curl 8.21**(OpenSSL), **ssh**(dropbear 2026.92 dbclient, 비밀번호·공개키), **git 2.55**(https·ssh), **GNU screen 5.0.2**(아래). busybox의 `wget`·`nc`·`telnet`·`ftpget`은 기본 이미지. 런처 연동: 모두 같은 네트워크 정책과 이벤트를 거치고, **`network.ask`**면 목록에 없는 host:port를 앱에 물음, **`sshAgent`**로 호스트의 ssh-agent를 빌려줌(개인키는 샌드박스에 안 들어옴, 서명마다 물을 수 있음), **`secrets`가 curl·git·python의 직접 HTTPS에도 주입**(해당 호스트만 엔진이 TLS를 종단) | 종단: curl/nc/telnet, ssh(에이전트 서명 허가·거부, 목록·서명 외 요청 거부), git clone over ssh, ask(거부·기억·한 번만), 직접 HTTPS에 키 주입(curl·python, 게스트엔 키 없음). 실제 인터넷: GitHub에서 git clone(https, 주입 경유), curl |
| 제한된 호스트 기능 (프록시) | vsock 1081: 앱이 등록한 함수만 호출 가능 (`hostcall`, `collabo_core.host.call`) | 결과/오류/미등록 함수 |
| 허용 시 호스트 프로그램 (GUI/셸) | `hostExec`: deny(기본) / ask(앱에 매번 물음) / allow. 셸 명령은 출력·종료코드 반환, GUI는 분리 실행 | Linux에서 셸·분리 실행, 허용/거부 |
| Flutter 모듈 (macOS/Windows/Linux) | 순수 Dart 패키지 + 플랫폼별 런타임 폴더 6종 + 데모 앱(`flutter/collabo_core_demo`, 세 플랫폼 빌드 설정 포함) | Dart 시험 18개, **Flutter 엔진 안에서 실제 샌드박스**(위젯 시험), 세 플랫폼 번들 규칙 실행 확인 (Linux) |

### 플랫폼별 검증 상태

| | Linux x64 | macOS (arm64/x64) | Windows (x64/arm64) | Linux arm64 |
|---|---|---|---|---|
| 런타임 패키지 (엔진을 각 플랫폼에서 cargo로 빌드) | ✔ 94MB | CI 준비 | ✔ win-x64 (Windows 11 ARM VM, x64 에뮬레이션) / arm64 CI 준비 | CI 준비 |
| 런타임 종단 시험 42개 | ✔ 실행 | CI 준비 | CI 준비 (win-x64 엔진으로 collabo_ide 도구 계층 시험은 통과) | CI 준비 |
| Dart 패키지 시험 18개 | ✔ 실행 | CI 준비 | CI 준비 | – |
| Flutter 엔진 안 샌드박스 (위젯 시험) | ✔ 실행 | CI 준비 | CI 준비 | – |
| 앱 번들에 런타임 동봉 | ✔ CMake 규칙 실행 | ✔ 빌드 단계 스크립트 실행(Xcode 변수 모의), 프로젝트 파일 파서 검증 | ✔ CMake 규칙 실행 | – |
| Flutter 데스크톱 빌드 (`flutter build`) | GTK 개발 패키지 필요(sudo) | CI 준비 | CI 준비 | – |

이 저장소를 만든 머신은 Linux x64 VM 하나입니다. 엔진은 네이티브 코드라 **다른 OS의 실행 파일은 그 OS에서
빌드해야** 하고(이전 Node 런타임은 공식 바이너리를 받아 쓰므로 Wine으로 돌려볼 수 있었지만, 이제는 해당되지
않습니다), macOS·Windows 확인은 두 경로로 합니다.
- **CI** (`.github/workflows/collabo-core.yml`): Linux에서 커널·게스트 이미지를 한 번 만들고, macOS 14/13,
  Windows 2022/11-arm, Ubuntu x64/arm64 러너가 **각자 엔진을 빌드해서** 종단 시험 42개, Dart 시험,
  Flutter 데모의 `flutter test`·`flutter build`를 돌립니다.
- **시험 키트** (`python3 build.py testkit`): 런타임 + 이식형 종단 시험을 한 폴더로. 런타임 자체는 아무것도
  필요 없고, 시험 스크립트만 대상 PC의 Node 20+를 씁니다. Windows `run-tests-windows.cmd`,
  macOS·Linux `sh run-tests.sh`.

엔진이 처리하는 Windows 차이: 마운트 구현이 호스트 OS의 파일 API를 직접 쓰므로 `O_NONBLOCK`/`O_NOFOLLOW` 같은
유닉스 전용 플래그 문제가 사라졌습니다(대신 심볼릭 링크는 절대 호스트에서 따라가지 않고, 유닉스에서는
`O_NOFOLLOW`로 한 번 더 막습니다). 남는 Windows 차이: 심볼릭 링크 생성에 개발자 모드나 관리자 권한이 필요하고,
파일에 실행 비트가 없으며(`python3 x.py`는 되지만 `./x.sh`는 `sh x.sh`로), `chmod`는 읽기 전용 여부만 바꿉니다.

## 왜 자체 엔진인가 (Node 제거, wasmrun 검토 결과)

처음에는 Node.js(V8)로 단독 실행했습니다. 필요한 WASM 기능이 모두 있고 커널의 호스트 JS가 그대로 돌기 때문입니다.
하지만 배포물에 **node 바이너리만 90MB**(패키지 121MB)가 들어가서, 경량 샌드박스라는 전제가 무너졌습니다.

`third_party/wasmrun`(참고용 저장소)의 WASM 인터프리터는 단일 스레드이고 threads/atomics(0xFE), SIMD(0xFD),
shared memory가 없어서 이 커널을 부팅할 수 없습니다. 그래서 **Rust + wasmtime**으로 호스트를 다시 썼습니다
(`engine/`, 약 6,500줄): 커널이 기대하는 33개 import, packed virtqueue, binfmt_wasm(게스트 프로그램을 런타임에
컴파일), virtio 콘솔·vsock·fs·net, HTTP 요청 API, 호스트 기능, 앱과 주고받는 stdio 제어 프로토콜.

결과: **런타임 패키지 121MB → 34MB**(엔진 10.9MB + 커널·이미지 23MB), 명령 실행도 빨라졌습니다(게스트 프로그램의
컴파일 결과를 캐시: 명령당 1.2초 → 2~100ms). wasmrun에서는 **에이전트 API 설계**를 가져왔습니다: 세션 단위 exec가
`{stdout, stderr, exitCode, durationMs}`를 돌려주는 형태, LLM용 도구 스키마(`SandboxTools`), 샌드박스 대신
호스트가 네트워크를 관리하는 구조.

브라우저 버전은 계속 V8(브라우저)에서 같은 커널과 같은 게스트 이미지를 돌립니다. 게스트 프로그램의 예외 명령
인코딩만 양쪽이 모두 받아들이는 표준(`exnref`)으로 통일했습니다(`docs/note.md` 참조).

## 폴더 구성

```
collaboCore/
  readme.md                 짧은 소개 (영문)
  readme.detail.md          이 문서: 기능별 구현·검증, Flutter 통합, 설정, 보안 모델, 제어 프로토콜
  build.py                  빌드·시험·정리·배포·내보내기 (`python3 build.py --help`)
  kernel/linux/             tombl/linux (wasm 브랜치)          kernel/build.sh
  userspace/                musl, compiler-rt, busybox, /init, hfetch, hostcall, collabo-agentd -> initramfs.cpio
                            patches/: busybox 에 대한 우리 패치(vi 의 UTF-8)
  python/                   CPython 3.13 크로스 빌드 -> python.cpio. build-deps(C 라이브러리), build-rust-toolchain,
                            build-native(pydantic-core·jiter), install-packages(openai 등), lib/(collabo_core, mmap)
  host/                     웹·데스크톱 공용 호스트 모듈 (HTTP 요청 프로토콜, zip, zip 워크스페이스)
  engine/                   데스크톱 엔진 (Rust + wasmtime): machine, virtio, vsock, fs, net, http, hostfn, protocol
  runtime/src/              같은 기능의 Node 구현 — 브라우저 쪽 참조이자 엔진 포팅의 원본 (배포물에는 들어가지 않음)
  web/                      브라우저 페이지 (index.html, 패널, serve.py)
  dart/collabo_core/        Flutter/Dart 패키지 (+ example/, test/)
  flutter/collabo_core_demo/ Flutter 데스크톱 데모 앱 (Linux/macOS/Windows 번들 설정, 위젯 시험)
  .github/workflows/        macOS·Windows·ARM 검증 CI
  patches/                  third_party/distro에 적용하는 패치 3건 (브라우저 경로용)
  scripts/                  bootstrap-tools, build-engine(커널·이미지 모으기), build-web, package-runtime,
                            make-testkit, sync-web, clean, release, export-source
  tests/                    run.sh 와 시험들
  third_party/distro        tombl/distro (커널 호스트 JS, 게스트 네트워크, NodeFS)
  third_party/wasmrun       참고용 (위 설명)
  docs/note.md              작업 기록 (함정과 결정의 이유)
  dist/                     빌드 결과: engine/, web/, runtime/collabo-core-<platform>/ (+ .tar.gz/.zip)
```

## 빌드

Ubuntu x64 기준. 처음 한 번 시스템 패키지(sudo)를 설치합니다.

```sh
sudo apt-get install -y make flex bison bc pkg-config libncurses-dev device-tree-compiler \
     wabt clang-19 lld-19 llvm-19 rsync python3 openssl git curl xz-utils patch
python3 build.py deps                   # 빠진 시스템 도구 확인
python3 build.py                        # 처음이면 커널 ~15분, Python ~10분 (1코어 기준)
python3 build.py --help                 # 단계와 명령 목록
python3 build.py engine web runtime     # 일부 단계만
python3 build.py status                 # 단계별 산출물 현황
python3 build.py test --all             # 단위 + 게스트 부팅 + 런타임 + Dart + Flutter 데모 시험
python3 build.py release                # dist/release: 플랫폼별 아카이브 + SHA256SUMS + VERSION
python3 build.py clean [dist|build|all] # 산출물 정리 (DRY=1 로 먼저 확인)
python3 build.py export /path/CollaboCore  # 커밋할 소스만 복사 (빌드 산출물·클론 제외)
python3 build.py testkit /path/kit      # 다른 PC에서 돌릴 시험 키트
python3 build.py perms [--git]          # 스크립트 실행 비트 복구 (--git: 인덱스에도 기록)
```

**실행 비트가 없어도 빌드됩니다.** `build.py`는 모든 스크립트를 `bash 스크립트`로 부르고, 스크립트끼리도 서로를
`bash`로 부릅니다. 다른 프로그램이 직접 실행하는 파일(make의 CC인 `userspace/bin/wasm-cc`, PATH의
`userspace/tools/bzip2`)은 빌드가 시작할 때 `chmod +x`로 되살립니다. 어떤 파일이 스크립트인지는 확장자가 아니라
첫 줄 `#!`로 판단합니다(`wasm-cc`처럼 확장자가 없는 파일이 있어서). 게스트의 `/etc/rc`도 이미지에 넣을 때 같은
기준으로 755가 됩니다 — 예전에는 호스트의 모드를 그대로 따라서, 권한이 빠진 체크아웃에서는 `/etc/rc`가 조용히
실행되지 않았습니다. 줄바꿈은 `.gitattributes`가 LF로 고정합니다(Windows 배치 파일만 CRLF).

Xcode 빌드 단계는 `/bin/sh collabo_core_embed.sh`로 부르므로 macOS 쪽도 실행 비트에 기대지 않습니다.

커널(`kernel/linux`)과 호스트 JS(`third_party/distro`)는 각자 git 이력을 가진 상위 저장소라 여기에 커밋하지 않고
`scripts/bootstrap-tools.sh`가 clone합니다. Node(브라우저 빌드·시험용), pnpm, CMake, Ninja, Binaryen,
Rust 툴체인도 같은 스크립트가 `.tools/`에 root 없이 받습니다(체크섬 검증). CPython·zlib 소스는
`python/build.sh`가 받아 sha256으로 확인합니다(`python/sources.lock`, `python/packages.lock`; C 소스는 distro가 핀한 NAR 해시와 같은 트리). 커널과 게스트 이미지는 크로스 빌드라 이 Linux에서 한 번 만들고
모든 플랫폼이 같은 것을 씁니다. **엔진은 네이티브 코드라 각 OS에서 `python3 build.py runtime`(= `bash scripts/package-runtime.sh`, Windows에서는 bash 없이 `scripts/package-runtime-windows.ps1`)로 빌드합니다**
(CI가 여섯 플랫폼을 담당).

## Flutter 통합

### 1. 패키지 추가
```yaml
dependencies:
  collabo_core:
    path: ../collaboCore/dart/collabo_core
```

### 2. 런타임 폴더를 앱과 함께 배포
**`flutter/collabo_core_demo`가 그대로 쓸 수 있는 본보기입니다.** 세 플랫폼의 설정이 들어 있습니다:
`linux/CMakeLists.txt`, `windows/CMakeLists.txt` 끝의 `install(DIRECTORY …)`, `macos/collabo_core_embed.sh` +
Runner 빌드 단계 "Embed collaboCore runtime". 런타임 경로는 CMake 변수·환경 변수 `COLLABO_CORE_RUNTIME_DIR`로
바꿀 수 있습니다(기본 `collaboCore/dist/runtime`).

`dist/runtime/collabo-core-<platform>/`을 앱 옆 `collabo_core_runtime/`에 둡니다.
`CollaboRuntime.locate()`는 `<실행파일 폴더>/collabo_core_runtime`(Windows·Linux),
`<App>.app/Contents/Resources/collabo_core_runtime`(macOS)에서 찾고, 그 안의
`collabo-core-<platform>/`도 인식하므로 여러 아키텍처 폴더를 함께 넣어도 됩니다.
개발 중에는 `COLLABO_CORE_RUNTIME=<collaboCore>/dist/runtime`.

아래는 데모 앱에 들어 있는 설정의 요지입니다. 세 규칙 모두 이 머신에서 실행해 결과 배치를 확인했습니다. 실제
`flutter build macos/windows`는 해당 OS(또는 CI)에서만 됩니다.

- **Linux** (`linux/CMakeLists.txt` 끝):
  ```cmake
  install(DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/../../collaboCore/dist/runtime/collabo-core-linux-x64"
          DESTINATION "${CMAKE_INSTALL_PREFIX}/collabo_core_runtime" USE_SOURCE_PERMISSIONS COMPONENT Runtime)
  ```
- **Windows** (`windows/CMakeLists.txt` 끝):
  ```cmake
  install(DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/../../collaboCore/dist/runtime/collabo-core-win-x64"
          DESTINATION "${CMAKE_INSTALL_PREFIX}/collabo_core_runtime" COMPONENT Runtime)
  ```
- **macOS** (Xcode › Runner › Build Phases › Run Script, "Embed Frameworks" 뒤):
  ```sh
  dest="${BUILT_PRODUCTS_DIR}/${CONTENTS_FOLDER_PATH}/Resources/collabo_core_runtime"
  mkdir -p "$dest"
  for a in darwin-arm64 darwin-x64; do rsync -a --delete "${SRCROOT}/../../collaboCore/dist/runtime/collabo-core-$a" "$dest/"; done
  codesign --force --options runtime --entitlements "${SRCROOT}/Runner/EngineHelper.entitlements" \
           --sign "${EXPANDED_CODE_SIGN_IDENTITY}" "$dest"/*/bin/collabo-core-engine
  ```
  엔진은 wasm을 기계어로 컴파일해서 실행하므로(wasmtime의 JIT) `com.apple.security.cs.allow-jit`와
  `com.apple.security.cs.allow-unsigned-executable-memory`가 필요합니다. 앱이 **App Sandbox**를 쓰면 자식
  프로세스가 상속받아야 하므로(`com.apple.security.inherit`) 사용자가 고르지 않은 폴더는 마운트할 수 없고, 앱에는
  `com.apple.security.network.client`가 필요합니다. App Store 밖(Developer ID) 배포라면 App Sandbox를 끄는 편이
  단순합니다(데모 앱은 App Sandbox를 껐습니다). 엔진은 우리가 빌드한 바이너리이므로 **앱과 같은 인증서로 서명**
  하면 됩니다. **서명·공증은 실제 Mac에서 확인이 필요합니다.**

### 3. 사용
```dart
import 'package:collabo_core/collabo_core.dart';

final sandbox = await CollaboCore.start(CollaboConfig(
  mounts: [Mount(hostPath: projectDir, guestPath: '/work')],
  network: NetworkPolicy(
    allow: ['api.anthropic.com', '*.github.com', 'pypi.org'],
    secrets: [Secret(host: 'api.anthropic.com', header: 'x-api-key', value: apiKey)],
    extraAllowedHeaders: ['anthropic-version'],
  ),
  hostExec: HostExecPolicy.ask,
  hostFunctions: ['app.notify'],
));

sandbox.console.listen(terminal.write);                 // 게스트 root 셸 (xterm 위젯 등에 연결)
sandbox.networkEvents.listen((e) => log.add(e));        // 모든 네트워크 시도, 차단 포함
sandbox.onPermission = (req) => showDialog(... '$req 허용?');   // hostExec: ask
sandbox.onHostCall('app.notify', (args) async => notify(args['message']));

final r = await sandbox.run('python3 -m pytest -q', cwd: '/work');
print(r.exitCode, r.stdoutText);

final tools = SandboxTools(sandbox);   // LLM 도구: run_command, read_file, write_file, list_directory
// Messages API 요청의 "tools": tools.definitions, tool_use 블록마다 await tools.call(name, input)

await sandbox.exportZip('/work', '/Users/me/result.zip');
await sandbox.stop();
```
실행 가능한 예: `dart/collabo_core/example/main.dart`.

## 설정 (`CollaboConfig` ↔ 런타임 `start.config`)

| 항목 | 기본 | 의미 |
|---|---|---|
| `cpus` | min(4, 호스트 CPU) | 가상 CPU (각각 스레드 1개) |
| `python` | true | Python 오버레이(62MB: 인터프리터 16, 표준 라이브러리 11, pip 9, openai 등 패키지 24) 포함 |
| `tools` | true | 네트워크 도구 오버레이(14MB: curl, ssh, git, screen) 포함 |
| `mounts[]` | [] | `{hostPath, guestPath, readOnly}`. guestPath는 영문·숫자·`. _ - /`, 시스템 폴더 불가 |
| `network` | allow `*` | `false`면 네트워크 없음. `{allow, deny, allowHostLoopback=false, secrets[], extraAllowedHeaders[], ask=false}`. `ask`: 두 목록 어디에도 없는 host:port는 거부 대신 `permission`(kind `network`)으로 앱에 물음 |
| `hostExec` | `deny` | `deny` / `ask` / `allow` |
| `hostFunctions` | [] | 앱이 제공하는 함수 이름 |
| `permissionTimeoutMs` | 120000 | ask에 답이 없으면 거부 |
| `sshAgent` | `off` | `off` / `ask`(서명마다 `permission` kind `ssh-agent`) / `allow`. 게스트 `SSH_AUTH_SOCK`이 호스트의 ssh-agent로 이어짐. 목록·서명만 통과(키 추가·삭제·잠금 거부) |
| `sshAgentSocket` | 없음 | 쓸 에이전트. 없으면 `$SSH_AUTH_SOCK`(macOS/Linux), `\\.\pipe\openssh-ssh-agent`(Windows) |

`permission`에 대한 답(`reply {id, allow, remember}`, Dart는 `onPermission`에서 `request.remember = false`)은
network·ssh-agent의 경우 기본으로 세션 동안 기억됩니다(같은 host:port, 같은 키). `policy.update`가 기억을 지웁니다.
`sshAgent`를 켜려면 시작할 때 `off`가 아니어야 합니다(게스트 쪽 중계가 부팅 때 뜸).

패턴: `example.com`(정확히), `*.example.com`(하위 도메인), `*`(전부). deny가 allow보다 우선.
비밀 헤더는 **https 요청에만** 붙고, 게스트가 같은 헤더를 보내도 호스트 값으로 덮어씁니다. 값은 이벤트·로그·
`start` 응답에 나오지 않습니다.

## 게스트 안에서

| 도구 | 용도 |
|---|---|
| `hfetch [-X M] [-H 'N: v'] [-d DATA\|@FILE] [-i] [-f] URL` | 호스트를 통한 HTTP(S) 요청. 종료코드 0/2 거부·실패/3 잘림/22 HTTP 오류 |
| `python3` + `import collabo_core` | `get/post/...`, `install_urllib()`, `openai_client()`, `HostTransport`(httpx2), `collabo_core.host.call/exec/open/list` |
| `hostcall --list`, `hostcall NAME '{json}'`, `hostcall --exec [--gui] [--cwd D] -- CMD...` | 호스트 기능 / 호스트 프로그램 |
| 소켓 (`python socket`, `wget`, `nc`, `telnet`) | NIC 경로. DNS는 호스트가 답하고 허용된 이름의 주소로만 연결 |
| `ping` | 호스트가 실제 ICMP echo를 보내고(관리자 권한 불필요: Linux·macOS는 ICMP 데이터그램 소켓, Windows는 IcmpSendEcho) 그 응답과 왕복 시간을 게스트에 돌려줌. 같은 정책(`ask`면 "주소 (ping)"으로 물음), 이벤트 kind `ping`(`rttMs`). 192.0.2.1(게이트웨이=엔진)은 엔진이 바로 답함. TTL은 실제 값이 아님(64), traceroute는 안 됨 |
| `curl`, `git` (tools.cpio) | 게스트 자체 TLS(Mozilla CA). `secrets`가 있는 호스트는 엔진이 키를 넣어 줌(아래) |
| `screen` (tools.cpio) | 세션·창·분리(`C-a d`)·재접속(`screen -r`), `screen -dmS 이름 명령`과 `-X`로 터미널 없이도. 소켓은 `~/.screen`, 설정은 `/etc/screenrc`(시작 화면 끔, 창 셸 프롬프트)와 `~/.screenrc`. fork 가 없어 백엔드는 screen 을 다시 실행해 만들고, 창 셸은 clone(CLONE_VM\|CLONE_VFORK) 자식이 pty 를 제어 터미널로 잡고 exec(`nettools/patches/screen-nofork.patch`). PAM·utmp·telnet 없음. 끝내기는 `C-a C-\`(5.0 은 `C-a \` 가 없다) |
| `ssh`(=`dbclient`), `dropbearkey` | `ssh -p PORT user@host`. `-y`는 처음 보는 호스트 키 자동 수락. `sshAgent`가 켜져 있으면 호스트 에이전트의 키로 인증, 콘솔에서는 비밀번호도 됨. scp·sftp는 없음(`git`은 ssh로 됨) |

HTTPS는 두 길이 있습니다. **호스트를 통해**(`hfetch`, `collabo_core`, `collabo_core.openai_client()`): 호스트가
정책을 적용하고 보관 중인 API 키를 넣습니다. **게스트가 직접**(curl, git, Python `ssl`, OpenSSL +
`/etc/ssl/cert.pem`): 데스크톱 엔진의 NIC로 나가며 같은 허용 목록이 적용됩니다(브라우저 경로에는 원시 TCP가 없어
이 길이 없습니다). 직접 연결이라도 **`secrets`에 있는 호스트면 엔진이 TLS를 받아** 요청 머리에 키를 넣고, 진짜
호스트로는 실제 루트 인증서로 검증한 TLS로 보냅니다(`engine/src/intercept.rs`). 이를 위해 세션마다 만든 CA를
게스트가 신뢰합니다(부팅 때 `/etc/ssl/cert.pem`에 추가; 개인키는 엔진 프로세스에만 있음). 그 밖의 호스트는 종단 간
TLS 그대로이고, 비밀 호스트라도 TLS가 아닌 연결(ssh:22 등)은 손대지 않습니다. 이 경로는 HTTP/1.1만 쓰고 연결마다
요청 하나(`Connection: close`)입니다. 예: GitHub 토큰을
`Secret(host: 'github.com', header: 'authorization', value: 'Basic ' + base64('x-access-token:TOKEN'))`로 주면
게스트의 `git clone https://github.com/...`이 토큰을 모른 채로 인증됩니다.

```python
import collabo_core
client = collabo_core.openai_client()          # openai.OpenAI; 키는 호스트의 secrets
client.chat.completions.create(model="...", messages=[{"role": "user", "content": "hi"}])
```

pip가 탑재되어 있습니다(`pip`, `pip3`, `python3 -m pip`; python.org처럼 ensurepip도 있어 `python3 -m venv`가
자체 pip를 가짐). 기본 탑재된 openai 등이 정상 설치본으로 보입니다(`pip list`, `pip check`; 플랫폼 태그는
`linux_wasm`). 루트 파일시스템은 메모리에 있어 `pip install`한 것은 재시작하면 사라집니다 — 남기려면 마운트한
폴더에 venv를 두십시오(`python3 -m venv /work/env`). 설치는 순수 파이썬 패키지만 됩니다: 네이티브 확장(.so)은
dlopen이 없어 불러올 수 없고, numpy 같은 C 확장은 이미지에 내장해야 합니다(pydantic-core·jiter처럼).
ctypes는 없습니다(libffi가 이 ABI로 이식되어 있지 않음).

## 보안 모델 요약
- 게스트는 호스트 파일시스템을 **마운트한 폴더만** 봅니다. 호스트 프로그램 실행은 기본 거부.
- 네트워크는 정책을 거쳐야만 나갑니다. 두 경로 모두 호스트 자신(localhost)은 기본 차단.
- API 키와 ssh 개인키는 샌드박스에 들어오지 않습니다: 키는 엔진이 요청에 넣고(요청 API, 비밀 호스트로의 직접
  HTTPS), ssh 서명은 호스트 에이전트가 합니다(목록·서명만 중계).
- 앱이 종료되면(런타임의 stdin이 닫히면) 샌드박스도 종료됩니다.
- 한계: 같은 사용자 권한으로 도는 엔진 프로세스가 경계입니다(별도 OS 샌드박스 없음). 마운트한 폴더를
  **호스트의 다른 프로세스가 동시에** 재구성하는 경우(심볼릭 링크 바꿔치기 등)까지 막지는 못합니다.

## 제어 프로토콜
Dart 없이 다른 언어에서 쓰려면 매니페스트의 `entry`에 `--stdio`를 붙여 띄우고 줄 단위 JSON을 주고받습니다
(`bin/collabo-core-engine --kernel app/images/vmlinux.wasm --initramfs app/images/initramfs.cpio
--python-image app/images/python.cpio --tools-image app/images/tools.cpio --stdio`).
메서드와 이벤트 목록은 `engine/src/protocol.rs` 머리말에 있습니다. 같은 실행 파일로 터미널에서 바로 쓸 수도 있습니다:
`bin/collabo-core-engine --kernel … --initramfs … --mount .:/work` (게스트 셸),
`bin/collabo-core-engine exec --kernel … --initramfs … --mount .:/work -- python3 script.py`.
