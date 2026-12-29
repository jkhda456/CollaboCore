/// Configuration of a sandbox. Serialized to the runtime's `start` request
/// (runtime/src/sandbox.mjs `normalizeConfig` validates it again).
class CollaboConfig {
  const CollaboConfig({
    this.cpus,
    this.memory,
    this.diskWriteTotal,
    this.diskWriteRate,
    this.sharedMemory = true,
    this.allowOutsideLinks = false,
    this.python = true,
    this.tools = true,
    this.gui,
    this.addons = const {},
    this.mounts = const [],
    this.network = const NetworkPolicy(),
    this.networkEnabled = true,
    this.hostExec = HostExecPolicy.deny,
    this.hostFunctions = const [],
    this.serial = const SerialPolicy(),
    this.permissionTimeout = const Duration(minutes: 2),
    this.quiet = false,
    this.consoleColumns = 120,
    this.consoleRows = 40,
  });

  /// Virtual CPUs; one host thread each. Default: min(4, host CPUs).
  final int? cpus;

  /// The most memory the sandbox's RAM (files in /tmp, its file cache) and programs take together,
  /// in bytes, from 256 MiB to 4 GiB. A program past it is refused (malloc fails). null: no limit.
  /// The engine's own 100 to 200 MB come on top.
  final int? memory;

  /// The most bytes the sandbox writes to its mounted folders in one run, all of them together
  /// (writing over old data counts, removing files gives nothing back), and per second. Past the
  /// total the folders are full to it. At least 1 MiB; null: no limit. Image files are not counted.
  final int? diskWriteTotal;
  final int? diskWriteRate;

  /// Memory shared between the sandbox's processes (shared maps of tmpfs files and memfds,
  /// `shm_open`, SysV shared memory). false: such a map is a copy of each process's own. On
  /// Windows programs then start faster, about 4 ms each, which shell scripts and builds notice.
  final bool sharedMemory;

  /// Symbolic links the sandbox makes in a mount that lead out of it (`/etc/passwd`, `../../x`)
  /// become real links of the host's, which its programs may follow. false: they are links to the
  /// sandbox only, and small files to the host.
  final bool allowOutsideLinks;

  /// Boot with CPython 3.13 and pip (adds ~62 MB to what is loaded at start).
  final bool python;

  /// Boot with the tools image: curl, ssh (dropbear), git, screen and the display for GUI programs
  /// (`gui`; adds ~15 MB). busybox's wget, nc and telnet are always there.
  final bool tools;

  /// The display for GUI programs (`gui`, in the tools image): its limits and what agents may do
  /// with it. Null: the defaults (1024x768 windows, at most 1920x1080; screenshots, input and the
  /// clipboard allowed). Headless either way, and nothing runs until a GUI program starts.
  final GuiSettings? gui;

  /// Add-ons to boot with (addons/README.md), by name, each with its settings (`{}` for none).
  /// None by default. An `apiKey` setting never reaches the sandbox: the host adds it to the
  /// add-on's https requests, like a [Secret]. For the agent add-on (collaboCore's coding agent)
  /// see [AgentSettings]:
  ///
  /// ```dart
  /// addons: {'agent': AgentSettings.openai(baseUrl: 'http://localhost:11434/v1',
  ///     model: 'qwen3-coder').toJson()},
  /// network: NetworkPolicy(allowHostLoopback: true),   // localhost is this computer
  /// ```
  final Map<String, Map<String, Object?>> addons;

  /// Local folders to share with the sandbox.
  final List<Mount> mounts;

  /// Which hosts the sandbox may reach, and secrets the host adds to its requests.
  final NetworkPolicy network;

  /// false: no network device and no request API at all.
  final bool networkEnabled;

  /// May the sandbox run programs on this computer (shell tools and GUI apps)?
  final HostExecPolicy hostExec;

  /// Names of functions this app offers to the sandbox, handled by
  /// [CollaboCore.onHostCall] (guest: `hostcall NAME '{...}'`, python `collabo_core.host.call`).
  final List<String> hostFunctions;

  /// Which of this computer's serial ports (USB serial adapters, on-board UARTs) the sandbox may
  /// open, with the c-sh add-on's `serial:` targets. None by default.
  final SerialPolicy serial;

  /// How long an "ask" permission request waits for [CollaboCore.onPermission] before refusing.
  final Duration permissionTimeout;

  /// No banner on the console.
  final bool quiet;
  final int consoleColumns;
  final int consoleRows;

  Map<String, Object?> toJson() => {
        if (cpus != null) 'cpus': cpus,
        if (memory != null) 'memory': memory,
        if (diskWriteTotal != null) 'diskWriteTotal': diskWriteTotal,
        if (diskWriteRate != null) 'diskWriteRate': diskWriteRate,
        if (!sharedMemory) 'sharedMemory': false,
        if (allowOutsideLinks) 'allowOutsideLinks': true,
        'python': python,
        'tools': tools,
        if (gui != null) 'gui': gui!.toJson(),
        if (addons.isNotEmpty) 'addons': addons,
        'mounts': [for (final m in mounts) m.toJson()],
        'network': networkEnabled ? network.toJson() : false,
        'hostExec': hostExec.name,
        'hostFunctions': hostFunctions,
        if (serial.mode != SerialMode.off) 'serial': serial.toJson(),
        'permissionTimeoutMs': permissionTimeout.inMilliseconds,
        'quiet': quiet,
        'consoleSize': {'cols': consoleColumns, 'rows': consoleRows},
      };
}

/// Settings of the agent add-on: `agent` in the sandbox, collaboCore's own coding agent, which
/// talks to the Anthropic Messages API or to an OpenAI-compatible server (a local LLM). Written
/// to /etc/collabo/addons/agent.json in the sandbox; `agent --show-config` shows them.
///
/// ```dart
/// addons: {'agent': AgentSettings.anthropic(apiKey: key).toJson()},
/// ```
class AgentSettings {
  const AgentSettings({
    this.provider = 'anthropic',
    this.baseUrl,
    this.model,
    this.apiKey,
    this.maxTokens,
    this.stream,
    this.permissionMode,
    this.appendSystemPrompt,
    this.maxTurns,
    this.apiSkipTlsVerify,
    this.mcpSkipTlsVerify,
    this.telegramBotToken,
    this.telegramAllowedUsers,
    this.telegramApiUrl,
    this.telegramMaxFileMB,
    this.autoMemoryEnabled,
    this.waitForServerSeconds,
  });

  /// Anthropic's API (or a gateway that speaks it).
  const AgentSettings.anthropic({String? baseUrl, String? model, String? apiKey, int? maxTokens})
      : this(provider: 'anthropic', baseUrl: baseUrl, model: model, apiKey: apiKey, maxTokens: maxTokens);

  /// An OpenAI-compatible Chat Completions server: Ollama (`http://localhost:11434/v1`),
  /// llama.cpp, vLLM, LM Studio, … The request is made by this computer, so `localhost` is
  /// this computer: that needs [NetworkPolicy.allowHostLoopback]. Without [model], the first
  /// one the server lists is used.
  const AgentSettings.openai({required String baseUrl, String? model, String? apiKey, int? maxTokens})
      : this(provider: 'openai', baseUrl: baseUrl, model: model, apiKey: apiKey, maxTokens: maxTokens);

  /// `anthropic` or `openai`.
  final String provider;
  final String? baseUrl;
  final String? model;

  /// Added by the host to https requests for [baseUrl]'s host; never in the sandbox. (A
  /// plain-http [baseUrl] gets it in the sandbox's settings instead: the host adds keys to
  /// https requests only.)
  final String? apiKey;
  final int? maxTokens;
  final bool? stream;

  /// The mode sessions start in: `default` (ask before commands and edits), `acceptEdits`,
  /// `plan` or `bypassPermissions` (the sandbox is the boundary), which the agent add-on starts in
  /// when null (the claude-code add-on: `default`). With `agent -p` nobody can answer, so in a mode
  /// other than bypass what needs a yes is refused unless the permission rules allow it.
  final String? permissionMode;
  final String? appendSystemPrompt;

  /// Model calls in one prompt before `agent` stops; 300 when null.
  final int? maxTurns;

  /// true: the model's API ([baseUrl]) over https is reached without checking its certificate
  /// (a local server's self-signed one), apart from [mcpSkipTlsVerify]. This computer then does
  /// not add [apiKey] (a [Secret]) to those requests and refuses them: with a key, give it in the
  /// sandbox's own settings, or turn checks off for the whole sandbox
  /// (`NetworkPolicy.skipTlsVerify`).
  /// `agent --api-skip-tls-verify` does the same for one run.
  final bool? apiSkipTlsVerify;

  /// true: MCP servers over https are reached without checking their certificate (a local
  /// server's self-signed one), as `NODE_TLS_REJECT_UNAUTHORIZED=0` does for a Node CLI. This
  /// computer makes the request and skips the check, and refuses it for a host with a [Secret]
  /// (for a private CA, give the engine `COLLABO_CORE_CA_FILE` instead).
  /// `agent --mcp-skip-tls-verify` does the same for one run.
  final bool? mcpSkipTlsVerify;

  /// Remote control of the interactive session from a Telegram chat: the bot's token (from
  /// @BotFather). Like [apiKey], kept by this computer: the sandbox's settings get a placeholder,
  /// which this computer replaces in the URLs of the requests to Telegram.
  final String? telegramBotToken;

  /// Who may control it: Telegram user ids (numbers) or @usernames. No one when null.
  final List<Object>? telegramAllowedUsers;

  /// Another Bot API server; `https://api.telegram.org` when null.
  final String? telegramApiUrl;

  /// The largest photo or file taken from a chat, in MB; 20 when null (what Telegram's own server
  /// lets a bot download; more needs a local Bot API server as [telegramApiUrl]).
  final num? telegramMaxFileMB;

  /// Auto memory: the agent's own notes for later sessions (one file per memory, `MEMORY.md`
  /// their index in each session's prompt, as Claude Code keeps them); on when null.
  final bool? autoMemoryEnabled;

  /// When the model's server does not answer at start (started with the sandbox, a local LLM
  /// still loading its model): ask it again every so many seconds and start once it answers,
  /// instead of failing. Off (fail at once) when null or 0. `agent --wait-for-server [SECONDS]`
  /// does the same for one run.
  final num? waitForServerSeconds;

  Map<String, Object?> toJson() => {
        'provider': provider,
        if (baseUrl != null) 'baseUrl': baseUrl,
        if (model != null) 'model': model,
        if (apiKey != null) 'apiKey': apiKey,
        if (maxTokens != null) 'maxTokens': maxTokens,
        if (stream != null) 'stream': stream,
        if (permissionMode != null) 'permissionMode': permissionMode,
        if (appendSystemPrompt != null) 'appendSystemPrompt': appendSystemPrompt,
        if (maxTurns != null) 'maxTurns': maxTurns,
        if (apiSkipTlsVerify != null) 'apiSkipTlsVerify': apiSkipTlsVerify,
        if (mcpSkipTlsVerify != null) 'mcpSkipTlsVerify': mcpSkipTlsVerify,
        if (telegramBotToken != null) 'telegramBotToken': telegramBotToken,
        if (telegramAllowedUsers != null) 'telegramAllowedUsers': telegramAllowedUsers,
        if (telegramApiUrl != null) 'telegramApiUrl': telegramApiUrl,
        if (telegramMaxFileMB != null) 'telegramMaxFileMB': telegramMaxFileMB,
        if (autoMemoryEnabled != null) 'autoMemoryEnabled': autoMemoryEnabled,
        if (waitForServerSeconds != null) 'waitForServerSeconds': waitForServerSeconds,
      };

  @override
  String toString() => 'AgentSettings($provider, ${baseUrl ?? 'default URL'}, ${model ?? 'default model'}'
      '${apiKey != null ? ', key ***' : ''})';
}

/// Settings of the claude-code add-on (`claude`), which the agent add-on came from and which takes
/// the same ones: `addons: {'claude-code': ClaudeCodeSettings.anthropic(apiKey: key).toJson()}`.
/// The runtime bundles the agent add-on instead.
typedef ClaudeCodeSettings = AgentSettings;

/// Settings of the sandbox's display for GUI programs ([CollaboConfig.gui]): headless, each window
/// a whole canvas of its own (no positions, no overlap), driven by the `gui` command there and by
/// [GuiTools] here. Written to /etc/collabo/gui.json in the sandbox; `gui status` shows them.
///
///   CollaboConfig(gui: const GuiSettings(maxSize: '1280x800', clipboard: false), ...)
class GuiSettings {
  const GuiSettings({this.defaultSize, this.maxSize, this.maxCanvases, this.maxMemoryMB, this.capture, this.input, this.clipboard});

  /// A canvas's size when its program does not ask for one, e.g. `1024x768` (the default).
  final String? defaultSize;

  /// No canvas grows beyond this (`1920x1080` by default; at most 8192x8192).
  final String? maxSize;

  /// Canvases one program may hold at once (8).
  final int? maxCanvases;

  /// All canvases' pixels together, in MiB (256).
  final int? maxMemoryMB;

  /// May screenshots be taken (true)? Off, `gui screenshot` and `gui view` are refused.
  final bool? capture;

  /// May input be sent (true)? Off, `gui click`, `key`, `type`, ... are refused.
  final bool? input;

  /// May the clipboard be read and set from the command line (true)? Programs share it either way.
  final bool? clipboard;

  Map<String, Object?> toJson() => {
        if (defaultSize != null) 'defaultSize': defaultSize,
        if (maxSize != null) 'maxSize': maxSize,
        if (maxCanvases != null) 'maxCanvases': maxCanvases,
        if (maxMemoryMB != null) 'maxMemoryMB': maxMemoryMB,
        if (capture != null) 'capture': capture,
        if (input != null) 'input': input,
        if (clipboard != null) 'clipboard': clipboard,
      };
}

/// A local folder shared with the sandbox (virtio-fs), whose changes are live in both directions;
/// or an image file mounted there: a zip or squashfs (read-only), or a disk with ext4 in it
/// (qcow2, VHDX, raw), which one sandbox at a time may write to.
class Mount {
  const Mount({required this.hostPath, required this.guestPath, this.readOnly = false, this.format});

  /// A folder on this computer (absolute, or relative to the app's working directory).
  final String hostPath;

  /// Where it appears in the sandbox, e.g. `/work`. Letters, digits, `. _ - /` only, and
  /// not a system directory.
  final String guestPath;
  final bool readOnly;

  /// What an image file is, where its extension (.zip, .squashfs, .erofs, .ext4, .qcow2, .vhdx)
  /// does not say it: `ext4`, `qcow2+ext4`, `p2` for a disk's second partition (with commas
  /// between: `vhdx,p2`). `size=8G` makes the file, an empty ext4 of that size, when it is not
  /// there.
  final String? format;

  Map<String, Object?> toJson() => {
        'hostPath': hostPath,
        'guestPath': guestPath,
        'readOnly': readOnly,
        if (format != null) 'format': format,
      };
}

/// The sandbox's network rules. Patterns: `example.com` (exactly), `*.example.com`
/// (subdomains), `*` (anything), and addresses: an IP, a CIDR block (`192.168.1.0/24`,
/// `fd00::/8`) or IPv4 with `*` for its last octets (`192.168.1.*` = 192.168.1.0/24, `10.*` =
/// 10.0.0.0/8; IPv6 takes a CIDR block). [deny] wins over [allow]. [privateNetworks] and the
/// address rules act on the addresses hosts have, beside the names. A rule written wrong
/// (`10.1.2.3/8`, with bits past its prefix; `10.*.0.1`; `fd00::*`) is refused:
/// [CollaboCore.start] and [CollaboCore.updatePolicy] fail with bad-request, and the policy
/// stays as it was.
///
/// `preset:NAME` in either list stands for a named list of rules: the built-in `pypi`,
/// `crates-io`, `go`, `npm`, `registries` (those four) and `github`, or one of [presetFiles].
///
///   NetworkPolicy(allow: ['preset:pypi', 'preset:github'])       // only these
///   NetworkPolicy(deny: ['10.0.0.0/8', '172.16.*'])              // by any name
///   NetworkPolicy(allow: ['*', '192.168.1.0/24'], privateNetworks: PrivateNetworks.deny)
class NetworkPolicy {
  const NetworkPolicy({
    this.allow = const ['*'],
    this.deny = const [],
    this.presetFiles = const [],
    this.allowHostLoopback = false,
    this.secrets = const [],
    this.extraAllowedHeaders = const [],
    this.ask = false,
    this.skipTlsVerify = false,
    this.privateNetworks = PrivateNetworks.allow,
    this.vpn,
    this.dataTotal,
    this.downloadRate,
    this.uploadRate,
  });

  /// The most bytes the sandbox moves through the network in one run, both ways together (at least
  /// 1 MiB): then its connections end and no new ones are made. And the most it gets and sends per
  /// second (at least 10 KiB). Connections to this computer count too. null: no limit. Set at the
  /// start; an update does not change them.
  final int? dataTotal;
  final int? downloadRate;
  final int? uploadRate;

  /// Who the sandbox may reach. An address rule here lets those addresses in (and
  /// exempts them from [privateNetworks]); a name still needs a pattern: a block alone does
  /// not make this computer look up names for the sandbox.
  final List<String> allow;

  /// Who it may never reach, checked first. An address rule here is refused by whatever
  /// name resolves into it too: the address decides, not the name.
  final List<String> deny;

  /// Files on this computer with more presets for `preset:NAME` in [allow] and [deny], written as
  /// the runtime's app/network-presets.conf is: `[name]`, then one rule per line. One named as a
  /// built-in preset replaces it. An update without any keeps the files known so far.
  final List<String> presetFiles;

  /// May the sandbox reach services on this computer (localhost, 127.0.0.0/8, ::1, and any name
  /// that resolves to one of those)? Off by default.
  final bool allowHostLoopback;

  /// Headers the host adds to HTTPS requests from the sandbox (API keys). The sandbox never
  /// sees the values; they are not logged or echoed in events. A redirect to another host does
  /// not take them along: each request (and each redirect, checked like the first) gets the
  /// secrets of its own host.
  final List<Secret> secrets;

  /// Request headers the sandbox may set itself, beyond accept, content-type, authorization
  /// and x-api-key (for example `anthropic-version`).
  final List<String> extraAllowedHeaders;

  /// A host that neither [allow] nor [deny] names is not refused but asked about:
  /// [CollaboCore.onPermission] gets a request of kind "network" with target "host:port"
  /// (curl, git, ssh, python sockets and hfetch alike). The answer holds for that host:port
  /// until the policy changes, unless the handler clears [PermissionRequest.remember].
  /// Useful with a narrow [allow] list, e.g. `allow: ['api.openai.com'], ask: true`.
  final bool ask;

  /// For development only: no HTTPS certificate is checked on the requests this computer makes
  /// for the sandbox (servers with self-signed certificates, on this computer or the LAN); the
  /// [secrets] still go. Programs that do their own TLS in the sandbox (curl, git) still check.
  final bool skipTlsVerify;

  /// The private networks' addresses — 10/8, 172.16/12, 192.168/16, 100.64/10 (carrier-grade
  /// NAT, Tailscale), 169.254/16 (link-local, a cloud's metadata service), fc00::/7, fe80::/10 —
  /// whatever name reaches them: [PrivateNetworks.allow] (the default), [PrivateNetworks.deny]
  /// (the internet only) or [PrivateNetworks.only] (the local networks only). Checked on the
  /// address: an IP in a URL, the addresses a name resolves to (the sandbox's DNS answers keep
  /// only the ones allowed), each redirect. A host [allow] names exactly (no `*`) is exempt,
  /// e.g. `allow: ['*', 'api.anthropic.com'], privateNetworks: PrivateNetworks.only` for the
  /// LAN and one API; a wildcard is not, since whoever runs a domain's DNS picks its addresses.
  /// So is an address an [allow] address rule holds, by any name: `allow: ['*',
  /// '192.168.1.0/24'], privateNetworks: PrivateNetworks.deny` for the internet and one subnet.
  /// Loopback stays [allowHostLoopback]'s. Not asked about with [ask]: a refusal.
  final PrivateNetworks privateNetworks;

  /// A VPN the sandbox's whole network goes through, connected when the sandbox starts
  /// (WireGuard or OpenVPN; see [VpnConfig]). The rules above still decide what may go; what
  /// they allow goes through the tunnel only. Set at [CollaboCore.start]:
  /// [CollaboCore.updatePolicy] leaves the VPN as it is.
  final VpnConfig? vpn;

  Map<String, Object?> toJson() => {
        if (dataTotal != null) 'dataTotal': dataTotal,
        if (downloadRate != null) 'downloadRate': downloadRate,
        if (uploadRate != null) 'uploadRate': uploadRate,
        'allow': allow,
        'deny': deny,
        if (presetFiles.isNotEmpty) 'presetFiles': presetFiles,
        'allowHostLoopback': allowHostLoopback,
        'secrets': [for (final s in secrets) s.toJson()],
        'extraAllowedHeaders': extraAllowedHeaders,
        'ask': ask,
        'skipTlsVerify': skipTlsVerify,
        'privateNetworks': privateNetworks.name,
        if (vpn != null) 'vpn': vpn!.toJson(),
      };
}

/// The VPN in [NetworkPolicy.vpn]: a WireGuard configuration (wg-quick's wg0.conf) or an
/// OpenVPN one (.ovpn), as a file or as its text. The engine opens the tunnel itself before the
/// sandbox boots and keeps it up; names are asked of the tunnel's DNS servers through it, an
/// address the tunnel does not carry (AllowedIPs, the routes the server pushes) is refused,
/// and a tunnel that is down fails connections instead of letting them out another way. Only
/// this computer's own services ([NetworkPolicy.allowHostLoopback]) are still reached
/// directly. Commands such files hold (PostUp, up, down) are never run. Its state comes as
/// `vpn` events ({status: connecting | up | down, detail}).
///
///   NetworkPolicy(vpn: VpnConfig.file('/home/me/vpn/wg0.conf'))
///   NetworkPolicy(vpn: VpnConfig.text(ovpnText, username: 'alice', password: secret))
///
/// Or without a file, the settings one by one, as macOS' and Windows' VPN settings ask for them:
///
///   NetworkPolicy(vpn: VpnConfig.settings('ikev2', 'vpn.example.com', username: 'alice', password: secret))
class VpnConfig {
  const VpnConfig.file(String this.file, {this.dns = const [], this.username, this.password, this.psk})
      : config = null,
        type = null,
        server = null,
        settings = const {},
        options = const [];

  const VpnConfig.text(String this.config, {this.dns = const [], this.username, this.password, this.psk})
      : file = null,
        type = null,
        server = null,
        settings = const {},
        options = const [];

  /// [type]: ikev2, l2tp, sstp, openvpn, wireguard or openconnect; [server]: HOST or HOST:PORT.
  const VpnConfig.settings(
    String this.type,
    String this.server, {
    this.dns = const [],
    this.username,
    this.password,
    this.psk,
    this.settings = const {},
    this.options = const [],
  })  : file = null,
        config = null;

  /// The configuration file's path on this computer (an .ovpn's relative paths are relative
  /// to its folder).
  final String? file;

  /// Or the configuration itself (an .ovpn's files inline: <ca>, <cert>, <key>, ...). Never
  /// echoed back: the start result shows only its length.
  final String? config;

  /// Or the protocol and its server.
  final String? type;
  final String? server;

  /// What else the type needs, by name: auth, ca, cert, key, certPassword, remoteId, localId,
  /// group, privateKey, publicKey, address, allowedIps, protocol, tlsAuth, tlsCrypt, tlsCryptV2
  /// (ca, cert, key, tls*: a file's path). launcher.conf explains each.
  final Map<String, String> settings;

  /// More settings in the protocol's own words (launcher.conf's vpn-option).
  final List<String> options;

  /// DNS servers to ask through the tunnel instead of the configuration's own.
  final List<String> dns;

  /// For a server that asks (an .ovpn's auth-user-pass without a file). The password is never
  /// echoed back or logged.
  final String? username;
  final String? password;

  /// The pre-shared key (IPsec's; WireGuard's with [VpnConfig.settings]). Never echoed back.
  final String? psk;

  Map<String, Object?> toJson() => {
        ...settings,
        if (file != null) 'file': file,
        if (config != null) 'config': config,
        if (type != null) 'type': type,
        if (server != null) 'server': server,
        if (options.isNotEmpty) 'options': options,
        if (dns.isNotEmpty) 'dns': dns,
        if (username != null) 'username': username,
        if (password != null) 'password': password,
        if (psk != null) 'psk': psk,
      };
}

/// The private networks' addresses in [NetworkPolicy.privateNetworks].
enum PrivateNetworks {
  /// Reached like any other address (the default).
  allow,

  /// Never reached: the sandbox reaches the internet only (and this computer, with
  /// [NetworkPolicy.allowHostLoopback]).
  deny,

  /// The only ones reached: the sandbox reaches the local networks only.
  only,
}

class Secret {
  const Secret({required this.host, required this.header, required this.value});

  /// Host pattern the header is added for (https only).
  final String host;
  final String header;
  final String value;

  Map<String, Object?> toJson() => {'host': host, 'header': header, 'value': value};

  @override
  String toString() => 'Secret($host, $header, ***)';
}

/// Whether the sandbox may open this computer's serial ports ([CollaboConfig.serial]).
enum SerialMode {
  /// No serial port is reachable (the default).
  off,

  /// The [SerialPolicy.devices] listed; every other one is asked about
  /// ([CollaboCore.onPermission], kind "serial") as it is opened.
  ask,

  /// The [SerialPolicy.devices] listed, or, when the list is empty, every serial port the system
  /// lists (USB serial adapters, on-board ports; never a terminal or a pty, which must be named).
  allow,
}

/// This computer's serial ports the sandbox may open (`c-sh open NAME serial:/dev/ttyUSB0`,
/// `serial:usb:0403:6001`; `c-sh ports` lists them). A device is named by its path, a glob
/// (`/dev/ttyUSB*`, `/dev/cu.usbserial-*`, `COM3`), or its USB identity `usb:VID:PID[:SERIAL]`
/// in hex, which stays the same wherever the adapter is plugged in. Only terminal devices are
/// ever opened, whatever the list says.
///
///   CollaboConfig(serial: SerialPolicy.allow(['usb:0403:6001']), addons: {'c-sh': {}})
class SerialPolicy {
  const SerialPolicy({this.mode = SerialMode.off, this.devices = const []});

  const SerialPolicy.allow([List<String> devices = const []]) : this(mode: SerialMode.allow, devices: devices);

  const SerialPolicy.ask([List<String> devices = const []]) : this(mode: SerialMode.ask, devices: devices);

  final SerialMode mode;
  final List<String> devices;

  Map<String, Object?> toJson() => {'mode': mode.name, 'devices': devices};
}

enum HostExecPolicy {
  /// Refuse every request to run a host program.
  deny,

  /// Ask the app ([CollaboCore.onPermission]) each time.
  ask,

  /// Run whatever the sandbox asks for. Only for trusted agents.
  allow,
}
