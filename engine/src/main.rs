//! collaboCore engine: runs the sandbox's WebAssembly Linux kernel natively (no browser, no
//! Node.js). The command line is `USAGE` below (`collabo-core-engine --help`); `--stdio` is the
//! control protocol the Flutter/Dart package speaks (protocol.rs); `--mcp` serves the sandbox to an
//! MCP client (mcp.rs).
mod addons;
mod agent;
mod compiled_image;
mod console;
mod devicetree;
mod disk;
mod dns;
mod dylink;
mod egress;
mod fs;
mod hostfn;
mod http;
mod icmp;
mod image_fs;
mod intercept;
mod jit;
mod log;
mod machine;
mod mcp;
mod protocol;
mod serial;
mod share_dir;
mod shared_map;
mod sshagent;
mod threads;
mod module_info;
mod mount_spec;
mod mounts;
mod net;
mod platform;
mod precompile;
mod presets;
mod program_cache;
mod limits;
mod program_memory;
mod user;
mod virtio;
mod vpn;
mod vsock;
mod zip;
mod zip_image;

use std::io::{Read, Write};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};

/// What `--help` prints. The paths in the examples are relative to a runtime folder
/// (dist/runtime/collabo-core-<platform>, scripts/package-runtime.sh).
const USAGE: &str = "\
collabo-core-engine: a Linux machine, compiled to WebAssembly, in this process

Usage:
  collabo-core-engine [OPTIONS]                  the guest's root shell in this terminal
  collabo-core-engine exec [OPTIONS] -- CMD...   run one command in the guest, then stop with
                                                 its exit status (125: it could not be run)
  collabo-core-engine --stdio [IMAGES]           the control protocol on stdin/stdout, for an app
                                                 (the app describes the sandbox in `start`)
  collabo-core-engine --mcp [OPTIONS]            an MCP server on stdin/stdout, for an MCP client
                                                 (Claude Code, an IDE, ...) to start: its model
                                                 runs commands and reads, writes and edits files
                                                 in the guest, in the sandbox the options describe
  collabo-core-engine compile [--no-preempt] IMAGE...
                                                 compile the programs in cpio images (an add-on's)
                                                 ahead, into the image files themselves: a
                                                 machine booting with one maps them instead of
                                                 compiling at their first run (only for this
                                                 computer and engine; --no-preempt for machines
                                                 that run with it)
  collabo-core-engine --help                     this text
  collabo-core-engine --version                  the version and platform (launcher --version too)

Images:
  --kernel FILE             the kernel image, vmlinux.wasm (required)
  --initramfs FILE          a cpio archive to unpack at boot (repeatable, in order)
  --python-image FILE       the CPython overlay (with --stdio: added unless the app turns it off)
  --tools-image FILE        the tools overlay: curl, ssh, git, screen, gui (likewise)
  --addon-dir DIR           where the add-ons are: <name>.cpio + <name>.json

Machine:
  --cpus N                  virtual CPUs (default 2)
  --memory SIZE             the most memory the guest gets, 256M to 4G: its RAM (files in /tmp,
                            the page cache) and its programs' memory together; a program that
                            asks for more is refused. The engine itself takes some 100-200 MB
                            beside it. By default 4 GiB of RAM, and programs' memory beside it
  --disk-write-total SIZE   the most the guest writes to its shared folders (--mount) in this run,
                            all together, writing over old data included: then they are full
                            (ENOSPC). Image files are not counted, they have a size
  --disk-write-rate SIZE    the most it writes there per second (from 1M; 20M: 20 MB/s)
  --no-preempt              no tick interrupting a program in its own code: up to ~15% faster
                            interpreters (Python, shells), but a loop without syscalls then
                            keeps its CPU and cannot be stopped, not even by SIGKILL
  --no-shared-memory        the guest's RAM stays the host's anonymous memory: no memory shared
                            between guest processes (tmpfs/memfd maps fall back to copies).
                            On Windows programs then start faster (about 4 ms each)
  --mount HOST:GUEST[:OPTIONS]
                            share a host folder at an absolute guest path (repeatable; :ro:
                            read-only), or mount an image file there: a .zip or .squashfs
                            (read-only), or the ext4 in a .qcow2 or .vhdx. OPTIONS, separated
                            by commas, say what the extension does not: ro, zip, squashfs,
                            erofs, ext4 (d.img:/data:ext4), qcow2, vhdx, raw, a disk and its
                            filesystem (qcow2+ext4), pN for partition N; size=8G makes the
                            file, an empty ext4, when it is not there (d.qcow2:/data:size=8G)
  --allow-outside-links     symbolic links the guest makes in a shared folder that lead out of it
                            (/etc/passwd, ../../x) become real links of the host's, which its
                            programs may follow. By default they are links to the guest only,
                            small files to the host
  --cwd PATH                the guest directory to run the command in (exec), or the commands
                            (--mcp; default: the first --mount's, else /)
  --arg TEXT                an extra kernel command line argument (repeatable; a bare word
                            that is not an option counts as one too)

Network (the guest's sockets and its request API go through the same policy):
  --allow RULE              a host the guest may reach (repeatable; default: any): example.com,
                            *.example.com (its subdomains), *, or an address: an IP, a CIDR
                            block (192.168.1.0/24, fd00::/8) or IPv4 with * for its last
                            octets (192.168.1.*, 10.*; IPv6 takes a CIDR block), or
                            preset:NAME, a named list of these: pypi, crates-io, go, npm,
                            registries (those four), github, and --network-presets' own
  --deny RULE               one it may not (repeatable, checked first); an address rule is
                            refused by whatever name resolves into it too
  --network-presets FILE    more presets, or others by the same names (repeatable): [name],
                            then one rule per line (app/network-presets.conf is an example)
  --no-network              no outbound connections at all
  --network-total SIZE      the most data the guest moves through the network in this run, both
                            ways together (1M or more): then its connections end, and no new
                            ones are made. Connections to this computer count too
  --network-download-rate SIZE, --network-upload-rate SIZE
                            the most it gets, and sends, per second (bytes; 10K or more)
  --allow-loopback          let the guest reach this computer's own services
  --private-networks allow|deny|only
                            the private networks' addresses (10/8, 172.16/12, 192.168/16,
                            100.64/10, 169.254/16, fc00::/7, fe80::/10), whatever name reaches
                            them: allow (default), deny (the internet only) or only (the local
                            networks only); a host --allow names exactly (no *) is exempt,
                            and so is an address an --allow address rule holds
  --secret HOST:HEADER=VALUE
                            a header the host adds to https requests to HOST (repeatable);
                            the guest never sees it, and it is never logged
  --skip-tls-verify         check no https certificate at all, on any request the host makes
                            for the guest (development against local servers; the app's
                            secrets still go)
  --allow-header NAME[,NAME...]
                            a request header the guest may set on the request API itself,
                            beyond accept, content-type, authorization and x-api-key
                            (repeatable), e.g. an MCP server's own auth header

VPN (the guest's whole network through a tunnel this process opens at start; the policy above
still decides what may go, and nothing goes around the tunnel):
  --vpn FILE                a WireGuard configuration (wg-quick's wg0.conf: [Interface],
                            [Peer]), an OpenVPN one (.ovpn: client, remote, <ca>, ...; UDP
                            or TCP, tls-auth / tls-crypt / tls-crypt-v2) or an IKEv2/IPsec
                            one (strongSwan's swanctl.conf: connections { ... } with
                            secrets { ... }, ipsec.conf with ipsec.secrets beside it, or a
                            .sswan / .mobileconfig profile; a pre-shared key, certificates,
                            EAP-MSCHAPv2, EAP-TLS, PEAP or EAP-TTLS; ESP in UDP), or an
                            SSTP one (PPP in TLS: a NetworkManager .nmconnection, a Windows
                            rasphone.pbk entry or VPNv2 ProfileXML, a pppd peers file running
                            sstpc; MS-CHAPv2, CHAP, PAP or EAP-TLS), or an L2TP/IPsec one
                            (IKEv1 with a pre-shared key, ESP in UDP, L2TP, PPP: those
                            profiles, Apple's .mobileconfig, xl2tpd.conf with ipsec.conf and
                            ipsec.secrets beside it), or an OpenConnect one (Cisco
                            AnyConnect's SSL VPN: a NetworkManager .nmconnection, an
                            AnyConnect profile .xml, Apple's .mobileconfig). Other programs'
                            profiles of these are taken too: NetworkManager's .nmconnection
                            (WireGuard, OpenVPN, strongSwan), Windows' rasphone.pbk and
                            ProfileXML (IKEv2), Apple's (WireGuard, OpenVPN Connect), ChromeOS'
                            .onc (OpenVPN, IKEv2, L2TP/IPsec, WireGuard). Names
                            are asked of the tunnel's DNS servers (DNS =, the pushed
                            dhcp-option DNS, the IKE server's, IPCP's, X-CSTP-DNS) through it, and an address
                            outside what it carries (AllowedIPs, the pushed routes and
                            redirect-gateway, the server's traffic selectors) is refused. Only
                            this computer's own services (--allow-loopback) are still reached
                            directly. The commands such files may hold (PostUp, up, down,
                            updown) are never run
  --vpn-dns IP              a DNS server to ask through the tunnel instead of the
                            configuration's own (repeatable)
  --vpn-user NAME           the user name for a server that asks (OpenVPN's auth-user-pass
                            without a file; IKEv2's EAP identity; PPP's, which Windows'
                            profiles do not hold)
  --vpn-password TEXT       its password, also a profile's PKCS#12 one (never logged;
                            launcher.conf can take it from the environment: vpn-password =
                            ${VPN_PASSWORD})
  --vpn-psk TEXT            the IPsec pre-shared key, for a profile that does not hold it
                            (Windows keeps L2TP's apart; never logged)
 or, instead of --vpn FILE, the settings one by one, as macOS and Windows ask for them (with
 --vpn-user, --vpn-password, --vpn-psk, --vpn-dns; launcher.conf explains each, by type):
  --vpn-type TYPE           wireguard, openvpn, ikev2, l2tp, sstp or openconnect
  --vpn-server HOST[:PORT]  the server
  --vpn-auth METHOD         how this end proves itself, when the settings do not tell
  --vpn-ca FILE             the CA the server's certificate is checked with
  --vpn-cert FILE, --vpn-key FILE, --vpn-cert-password TEXT
                            this end's certificate (PEM) and key, or a PKCS#12 (.p12, .pfx)
                            and its password
  --vpn-remote-id ID, --vpn-local-id ID, --vpn-group NAME
                            the server's and this end's identities; the group
  --vpn-private-key KEY, --vpn-public-key KEY, --vpn-address IP/N, --vpn-allowed-ips IP/N,...
                            WireGuard's (--vpn-psk its preshared key)
  --vpn-protocol udp|tcp, --vpn-tls-auth FILE, --vpn-tls-crypt FILE, --vpn-tls-crypt-v2 FILE
                            OpenVPN's
  --vpn-option SETTING      one more setting of the protocol's own (repeatable)

Logs (none by default; FILE is appended to, each line after its UTC time; - is stderr):
  --log-network FILE        the network log: every request the guest makes ([network])
  --log-exec FILE           the exec log, a history of what ran: [run] for the command exec
                            runs (when it starts, how it ended), [exec] for every program the
                            guest starts, from any shell or script (pid, uid, folder, argv, or
                            why it failed)
  --log-file FILE           both logs in one file (unless --log-network or --log-exec names
                            another place for one of them)
  --log-requests            the same as --log-network - (when no file is named)
  --log-exec-kinds KINDS    which lines the exec log keeps: run, exec or run,exec (default)
  --log-max-size SIZE       a log file grows to at most SIZE bytes (K, M, G: KiB, MiB, GiB);
                            default: no limit. A line longer than 4 KiB is cut, saying how much
  --log-rotate N            when a file reaches that size, move it to FILE.1 (FILE.1 to
                            FILE.2, ...) keeping N old files; default 0: the file is kept and
                            later lines are dropped

Serial ports (the host's, for the c-sh add-on's serial: targets; none by default):
  --serial DEVICE           share a serial device with the guest (repeatable): a path or glob
                            (/dev/ttyUSB0, /dev/ttyACM*, COM3), usb:VID:PID[:SERIAL] in hex
                            (the adapter wherever it is plugged in), or '*' for every serial
                            port the system lists (a terminal or a pty only by name). Only
                            terminal devices are ever opened; the guest lists them with
                            `c-sh ports`

GUI programs (the `gui` command in the tools image; headless until asked):
  --gui-config KEY=VALUE    a setting of the display, written to /etc/collabo/gui.json
                            (repeatable): defaultSize=1024x768, maxSize=1920x1080,
                            maxCanvases=8, maxMemoryMB=256, capture=false, input=false,
                            clipboard=false

Add-ons (optional overlays; addons/README.md):
  --addon NAME              boot with that add-on (repeatable)
  --addon-config NAME:KEY=VALUE
                            one of its settings (repeatable; implies --addon NAME), e.g.
                            agent:provider=openai; an apiKey becomes a --secret, and
                            so does a key the add-on puts in URLs (agent:telegramBotToken)
  --mcpb FILE               an MCP bundle (.mcpb) for the agent add-on (repeatable; implies
                            --addon agent): the guest sees it read-only in /etc/collabo/mcpb,
                            and the agent installs it at boot and as it starts
  --mcpb-config NAME:KEY=VALUE
                            what to give bundle NAME (blender, for Blender's): one of its
                            settings, or a variable of its environment (repeatable)

Terminal:
  --no-raw                  leave this terminal line-buffered (Ctrl-C then ends the engine)
  By default the shell gets this terminal raw and at its size, so keys (Ctrl-C too) reach the
  guest as they are typed and full-screen programs work. Ctrl-] then q leaves; so does
  `shutdown` (or poweroff) in the guest, which stops its programs first and syncs the mounts.

Examples (in a runtime folder):
  bin/collabo-core-engine --kernel app/images/vmlinux.wasm \\
      --initramfs app/images/initramfs.cpio --initramfs app/images/python.cpio \\
      --mount \"$PWD:/work\"
  bin/collabo-core-engine exec --kernel app/images/vmlinux.wasm \\
      --initramfs app/images/initramfs.cpio --no-network -- uname -a
  claude mcp add sandbox -- \"$PWD/bin/collabo-core-engine\" --mcp \\
      --kernel \"$PWD/app/images/vmlinux.wasm\" --initramfs \"$PWD/app/images/initramfs.cpio\" \\
      --mount \"$HOME/project:/work\"     (or, with launcher.conf's options: launcher --mcp)
  manifest.json's `entry` holds the arguments an app starts it with, before --stdio.
";

/// The options that take a value, so `--help` can be told from an option's value.
const TAKES_VALUE: &[&str] = &[
    "--python-image", "--tools-image", "--addon-dir", "--addon", "--addon-config", "--mcpb", "--mcpb-config", "--gui-config", "--kernel",
    "--initramfs", "--cpus", "--memory", "--disk-write-total", "--disk-write-rate", "--network-total", "--network-download-rate", "--network-upload-rate", "--mount", "--allow", "--deny", "--network-presets", "--private-networks", "--secret", "--allow-header", "--cwd", "--arg",
    "--log-network", "--log-exec", "--log-file", "--log-exec-kinds", "--log-max-size", "--log-rotate", "--serial",
    "--vpn", "--vpn-dns", "--vpn-user", "--vpn-password", "--vpn-psk", "--vpn-type", "--vpn-server", "--vpn-auth", "--vpn-ca", "--vpn-cert",
    "--vpn-key", "--vpn-cert-password", "--vpn-remote-id", "--vpn-local-id", "--vpn-group", "--vpn-private-key", "--vpn-public-key",
    "--vpn-address", "--vpn-allowed-ips", "--vpn-protocol", "--vpn-tls-auth", "--vpn-tls-crypt", "--vpn-tls-crypt-v2", "--vpn-option",
];

/// Bytes of a URL a network log line keeps.
const URL_LIMIT: usize = 2048;

/// Which lines --log-exec keeps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CommandKinds {
    /// The command `exec` runs, when it starts and when it ends.
    run: bool,
    /// Every program the guest starts (the kernel reports them).
    exec: bool,
}

impl Default for CommandKinds {
    fn default() -> Self {
        CommandKinds { run: true, exec: true }
    }
}

fn parse_command_kinds(text: &str) -> Result<CommandKinds> {
    let mut kinds = CommandKinds { run: false, exec: false };
    for word in text.split(',').map(str::trim) {
        match word {
            "run" => kinds.run = true,
            "exec" => kinds.exec = true,
            "all" => kinds = CommandKinds { run: true, exec: true },
            _ => anyhow::bail!("--log-exec-kinds {text}: the kinds are run, exec (or run,exec)"),
        }
    }
    Ok(kinds)
}

/// One program the guest started, as a command log line.
fn exec_line(event: &machine::ExecEvent) -> String {
    let mut line = format!(
        "[exec] pid={} uid={} cwd={} file={}",
        event.pid,
        event.uid,
        log::quote(&event.cwd),
        log::quote(&event.file)
    );
    if event.errno != 0 {
        line += &format!(" failed: {}", linux_errno(event.errno));
    } else {
        line += &format!(": {}", log::quote_all(&event.argv));
    }
    log::clean_cut(&line, event.cut)
}

/// A guest errno by its Linux name (the host's own numbers differ on Windows and macOS): the ones
/// an exec can fail with once the file is a wasm program.
fn linux_errno(errno: i32) -> String {
    let name = match errno {
        5 => "EIO (I/O error)",
        7 => "E2BIG (argument list too long)",
        8 => "ENOEXEC (not a program this kernel runs)",
        12 => "ENOMEM (out of memory)",
        13 => "EACCES (permission denied)",
        14 => "EFAULT (bad address)",
        22 => "EINVAL (invalid argument)",
        27 => "EFBIG (file too large)",
        _ => return format!("errno {errno}"),
    };
    name.to_string()
}

/// Whether the command line asks for help: `-h`, `--help` or `help` as an option (not as an
/// option's value, and not in the command after `--`).
fn wants_help(argv: &[String]) -> bool {
    let mut words = argv.iter();
    while let Some(word) = words.next() {
        match word.as_str() {
            "-h" | "--help" | "help" => return true,
            "--" => return false,
            option if TAKES_VALUE.contains(&option) => {
                words.next();
            }
            _ => {}
        }
    }
    false
}

/// `HOST:GUEST[:ro]`. The host path may contain ':' (a Windows drive letter), so the guest
/// path and the read-only marker are taken from the right.
/// A shared folder as a person knows it: absolute, links resolved, without Windows' `\\\\?\\`.
fn host_path(path: &std::path::Path) -> String {
    let full = path.canonicalize().unwrap_or_else(|_| path.to_path_buf()).display().to_string();
    match full.strip_prefix(r"\\?\") {
        Some(rest) if !rest.starts_with("UNC") => rest.to_string(),
        _ => full,
    }
}

/// This process's terminal in raw mode while the guest's console owns it; restored on exit.
/// Notices for this terminal's user held while the guest has it raw.
static HELD_NOTICES: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// Says something to the person at this terminal on stderr: why a guest program was ended, say.
/// While the guest has the terminal raw (its shell, a full-screen program in it), a line written
/// in between lands in the middle of what the guest draws (a trap's report garbled the agent's
/// screen, and came out as a staircase, raw output turning no \n into \r\n); the guest learns
/// of it its own way (SIGSEGV), so the notice is held and said once the terminal is given back
/// ([`host_tty::restore`]). Any other time it is said at once.
pub(crate) fn host_notice(text: String) {
    let mut held = HELD_NOTICES.lock().unwrap();
    if host_tty::active() {
        held.push(text);
    } else {
        eprintln!("{text}");
    }
}

/// The notices held while the terminal was raw (it is not any more).
fn say_held_notices() {
    let held = std::mem::take(&mut *HELD_NOTICES.lock().unwrap());
    if !held.is_empty() {
        eprintln!("[collabo-core] while the guest had this terminal (said only now, not what ended it):");
        for text in held {
            eprintln!("{text}");
        }
    }
}

#[cfg(unix)]
mod host_tty {
    use std::sync::Mutex;

    static SAVED: Mutex<Option<libc::termios>> = Mutex::new(None);

    /// Raw mode for stdin's terminal, if stdin is one. True when it was switched.
    pub fn enter() -> bool {
        // SAFETY: termios calls on fd 0 with a zeroed struct that tcgetattr fills.
        unsafe {
            if libc::isatty(0) == 0 {
                return false;
            }
            let mut termios: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(0, &mut termios) != 0 {
                return false;
            }
            *SAVED.lock().unwrap() = Some(termios);
            let mut raw = termios;
            libc::cfmakeraw(&mut raw);
            libc::tcsetattr(0, libc::TCSANOW, &raw) == 0
        }
    }

    pub fn restore() {
        // (taken first: the lock is not held while the held notices are said)
        let saved = SAVED.lock().unwrap().take();
        if let Some(termios) = saved {
            super::reset_keyboard_modes();
            // SAFETY: the settings tcgetattr gave back.
            unsafe { libc::tcsetattr(0, libc::TCSANOW, &termios) };
            super::say_held_notices();
        }
    }

    pub fn active() -> bool {
        SAVED.lock().unwrap().is_some()
    }

    /// What is typed.
    pub fn input() -> Box<dyn std::io::Read + Send> {
        Box::new(std::io::stdin())
    }

    /// The terminal's size (columns, rows), if stdout is one.
    pub fn size() -> Option<(u16, u16)> {
        // SAFETY: TIOCGWINSZ fills the winsize.
        unsafe {
            let mut size: libc::winsize = std::mem::zeroed();
            (libc::ioctl(1, libc::TIOCGWINSZ, &mut size) == 0 && size.ws_col > 0).then_some((size.ws_col, size.ws_row))
        }
    }
}

/// The console in raw mode: no line editing or echo of its own, Ctrl-C a key (0x03) rather than
/// a signal to this process, keys as VT sequences, and VT output; restored on exit.
#[cfg(windows)]
mod host_tty {
    use std::sync::Mutex;
    use windows_sys::Win32::System::Console::{
        GetConsoleCP, GetConsoleMode, GetConsoleOutputCP, GetConsoleScreenBufferInfo, GetStdHandle, ReadConsoleW,
        SetConsoleCP, SetConsoleMode, SetConsoleOutputCP, CONSOLE_MODE, CONSOLE_SCREEN_BUFFER_INFO,
        DISABLE_NEWLINE_AUTO_RETURN, ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT, ENABLE_PROCESSED_INPUT,
        ENABLE_PROCESSED_OUTPUT, ENABLE_VIRTUAL_TERMINAL_INPUT, ENABLE_VIRTUAL_TERMINAL_PROCESSING, STD_INPUT_HANDLE,
        STD_OUTPUT_HANDLE,
    };

    /// The modes and code pages to put back: (input mode, output mode if it is a console, input
    /// code page, output code page).
    static SAVED: Mutex<Option<(CONSOLE_MODE, Option<CONSOLE_MODE>, u32, u32)>> = Mutex::new(None);

    /// Raw mode for stdin's console, if stdin is one. True when it was switched.
    pub fn enter() -> bool {
        // SAFETY: console calls on this process's standard handles.
        unsafe {
            let (input, output) = (GetStdHandle(STD_INPUT_HANDLE), GetStdHandle(STD_OUTPUT_HANDLE));
            let mut in_mode: CONSOLE_MODE = 0;
            if GetConsoleMode(input, &mut in_mode) == 0 {
                return false;
            }
            let mut out_mode: CONSOLE_MODE = 0;
            let out_mode = (GetConsoleMode(output, &mut out_mode) != 0).then_some(out_mode);
            let raw = (in_mode & !(ENABLE_PROCESSED_INPUT | ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT))
                | ENABLE_VIRTUAL_TERMINAL_INPUT;
            if SetConsoleMode(input, raw) == 0 {
                return false;
            }
            *SAVED.lock().unwrap() = Some((in_mode, out_mode, GetConsoleCP(), GetConsoleOutputCP()));
            if let Some(mode) = out_mode {
                // Without DISABLE_NEWLINE_AUTO_RETURN where the console does not know it.
                let vt = mode | ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING;
                if SetConsoleMode(output, vt | DISABLE_NEWLINE_AUTO_RETURN) == 0 {
                    SetConsoleMode(output, vt);
                }
            }
            SetConsoleCP(65001);
            SetConsoleOutputCP(65001);
            true
        }
    }

    pub fn restore() {
        // (taken first: the lock is not held while the held notices are said)
        let saved = SAVED.lock().unwrap().take();
        if let Some((in_mode, out_mode, in_cp, out_cp)) = saved {
            // While the console still takes escape sequences.
            super::reset_keyboard_modes();
            // SAFETY: the settings the console gave back.
            unsafe {
                SetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), in_mode);
                if let Some(mode) = out_mode {
                    SetConsoleMode(GetStdHandle(STD_OUTPUT_HANDLE), mode);
                }
                SetConsoleCP(in_cp);
                SetConsoleOutputCP(out_cp);
            }
            super::say_held_notices();
        }
    }

    pub fn active() -> bool {
        SAVED.lock().unwrap().is_some()
    }

    /// The console window's size (columns, rows), if stdout is one.
    pub fn size() -> Option<(u16, u16)> {
        // SAFETY: the call fills the zeroed struct.
        unsafe {
            let mut info: CONSOLE_SCREEN_BUFFER_INFO = std::mem::zeroed();
            if GetConsoleScreenBufferInfo(GetStdHandle(STD_OUTPUT_HANDLE), &mut info) == 0 {
                return None;
            }
            let window = info.srWindow;
            let (columns, rows) = (window.Right - window.Left + 1, window.Bottom - window.Top + 1);
            (columns > 0 && rows > 0).then_some((columns as u16, rows as u16))
        }
    }

    /// What is typed, as UTF-8. In raw mode the console is read directly: std's stdin reads a
    /// lone Ctrl-Z as the end of input, which would stop the guest's keyboard.
    pub fn input() -> Box<dyn std::io::Read + Send> {
        if active() {
            Box::new(Console { pending: Vec::new(), high: None })
        } else {
            Box::new(std::io::stdin())
        }
    }

    struct Console {
        pending: Vec<u8>,
        /// A high surrogate whose pair is in the next read.
        high: Option<u16>,
    }

    impl std::io::Read for Console {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            while self.pending.is_empty() {
                let mut units = [0u16; 512];
                let mut read = 0u32;
                // SAFETY: the buffer holds as many units as asked for.
                let ok = unsafe {
                    ReadConsoleW(
                        GetStdHandle(STD_INPUT_HANDLE),
                        units.as_mut_ptr().cast(),
                        units.len() as u32,
                        &mut read,
                        std::ptr::null(),
                    )
                };
                if ok == 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let mut units: Vec<u16> = self.high.take().into_iter().chain(units[..read as usize].iter().copied()).collect();
                if units.last().is_some_and(|unit| (0xd800..0xdc00).contains(unit)) {
                    self.high = units.pop();
                }
                let text: String = char::decode_utf16(units).map(|c| c.unwrap_or('\u{fffd}')).collect();
                self.pending = text.into_bytes();
            }
            let count = buffer.len().min(self.pending.len());
            buffer[..count].copy_from_slice(&self.pending[..count]);
            self.pending.drain(..count);
            Ok(count)
        }
    }
}

#[cfg(not(any(unix, windows)))]
mod host_tty {
    pub fn enter() -> bool {
        false
    }
    pub fn restore() {}
    pub fn active() -> bool {
        false
    }
    pub fn size() -> Option<(u16, u16)> {
        None
    }
    pub fn input() -> Box<dyn std::io::Read + Send> {
        Box::new(std::io::stdin())
    }
}

/// Keyboard modes a guest program asked of this terminal and did not undo, as when the machine
/// stops under it (Ctrl-] q, a crash): kitty's keyboard flags (the whole stack popped) and xterm's
/// modifyOtherKeys (back to the terminal's own). Left on, the shell after it would be sent keys
/// it cannot read, Ctrl-C among them. Only with the terminal taken raw (host_tty::restore).
fn reset_keyboard_modes() {
    use std::io::{IsTerminal, Write};
    let mut out = std::io::stdout();
    if out.is_terminal() {
        let _ = out.write_all(b"\x1b[<99u\x1b[>4m");
        let _ = out.flush();
    }
}

/// Ctrl-] as a terminal sends it when a guest program asked for kitty's keyboard protocol or
/// modifyOtherKeys (the agent's input box does): the plain byte, so that Ctrl-] q still leaves.
fn plain_ctrl_bracket(bytes: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    const ENCODED: [&[u8]; 2] = [b"\x1b[93;5u", b"\x1b[27;5;93~"];
    if !bytes.contains(&0x1b) || !ENCODED.iter().any(|e| bytes.windows(e.len()).any(|w| w == *e)) {
        return std::borrow::Cow::Borrowed(bytes);
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    'scan: while at < bytes.len() {
        for encoded in ENCODED {
            if bytes[at..].starts_with(encoded) {
                out.push(0x1d);
                at += encoded.len();
                continue 'scan;
            }
        }
        out.push(bytes[at]);
        at += 1;
    }
    std::borrow::Cow::Owned(out)
}

/// Leaves with the terminal as it was.
fn exit(code: i32) -> ! {
    host_tty::restore();
    vpn::stop_all();
    std::process::exit(code)
}

/// Writes to a stream of this process, flushing each chunk so output appears as it happens.
/// A raw terminal does not turn \n into \r\n; the kernel's early messages need it done here
/// (the guest's tty already does it for what programs write).
fn writer(to_stderr: bool) -> Box<dyn FnMut(&[u8]) + Send> {
    let mut previous = 0u8;
    Box::new(move |bytes: &[u8]| {
        let converted;
        let bytes = if host_tty::active() && bytes.contains(&b'\n') {
            let mut out = Vec::with_capacity(bytes.len() + 16);
            for &byte in bytes {
                if byte == b'\n' && previous != b'\r' {
                    out.push(b'\r');
                }
                out.push(byte);
                previous = byte;
            }
            converted = out;
            &converted[..]
        } else {
            if let Some(&last) = bytes.last() {
                previous = last;
            }
            bytes
        };
        if to_stderr {
            let mut out = std::io::stderr().lock();
            let _ = out.write_all(bytes);
            let _ = out.flush();
        } else {
            let mut out = std::io::stdout().lock();
            let _ = out.write_all(bytes);
            let _ = out.flush();
        }
    })
}

/// The end of the guest's console output, kept instead of shown: an MCP client logs all of stderr,
/// and wants it only when the machine fails.
#[derive(Clone, Default)]
struct KeptConsole(Arc<Mutex<std::collections::VecDeque<u8>>>);

impl KeptConsole {
    const LIMIT: usize = 16 * 1024;

    fn writer(&self) -> Box<dyn FnMut(&[u8]) + Send> {
        let kept = self.0.clone();
        Box::new(move |bytes: &[u8]| {
            let mut kept = kept.lock().unwrap();
            kept.extend(bytes);
            let extra = kept.len().saturating_sub(KeptConsole::LIMIT);
            kept.drain(..extra);
        })
    }

    fn say(&self) {
        let kept: Vec<u8> = self.0.lock().unwrap().iter().copied().collect();
        eprintln!("[collabo-core] the end of the guest's console:\n{}", String::from_utf8_lossy(&kept));
    }
}

fn main() -> Result<()> {
    let mut kernel_path = None;
    let mut initramfs_paths: Vec<String> = Vec::new();
    let mut cpus = 2u32;
    let mut memory = None;
    let mut args: Vec<String> = Vec::new();
    let mut command: Vec<String> = Vec::new();
    let mut cwd = None;
    let mut exec = false;
    let mut stdio = false;
    let mut mcp = false;
    let mut python_image: Option<String> = None;
    let mut tools_image: Option<String> = None;
    let mut addon_dir: Option<String> = None;
    let mut addon_settings = serde_json::Map::new();
    let mut mcpb_files: Vec<String> = Vec::new();
    let mut mcpb_configs: Vec<String> = Vec::new();
    let mut gui_settings = serde_json::Map::new();
    let mut mounts: Vec<mounts::Mount> = Vec::new();
    let mut policy = http::Policy::default();
    let mut allow: Vec<String> = Vec::new();
    let mut deny: Vec<String> = Vec::new();
    let mut preset_files: Vec<String> = Vec::new();
    let mut network = true;
    let mut log_requests = false;
    let mut log_network: Option<String> = None;
    let mut log_exec: Option<String> = None;
    let mut log_file: Option<String> = None;
    let mut command_kinds = CommandKinds::default();
    let mut log_limits = log::Limits::default();
    let mut raw = true;
    let mut preempt = true;
    let mut share_memory = true;
    let mut outside_links = false;
    let (mut disk_write_total, mut disk_write_rate) = (None, None);
    let (mut network_total, mut download_rate, mut upload_rate) = (None, None, None);
    let mut serial_devices: Vec<String> = Vec::new();
    let mut vpn_file: Option<String> = None;
    let mut vpn_dns: Vec<std::net::IpAddr> = Vec::new();
    let mut vpn_user: Option<String> = None;
    let mut vpn_password: Option<String> = None;
    let mut vpn_psk: Option<String> = None;
    let mut vpn_fields = vpn::fields::Fields::default();

    let argv: Vec<String> = std::env::args().skip(1).collect();
    if wants_help(&argv) {
        print!("{USAGE}");
        return Ok(());
    }
    if argv.len() == 1 && argv[0] == "--version" {
        println!("{}", platform::version_line());
        return Ok(());
    }
    if argv.is_empty() {
        eprint!("{USAGE}");
        exit(2);
    }
    if argv[0] == "compile" {
        exit(precompile::command(&argv[1..])?);
    }
    let mut argv = argv.into_iter();
    while let Some(argument) = argv.next() {
        match argument.as_str() {
            "exec" => exec = true,
            "--stdio" => stdio = true,
            "--mcp" => mcp = true,
            "--python-image" => python_image = argv.next(),
            "--tools-image" => tools_image = argv.next(),
            "--addon-dir" => addon_dir = argv.next(),
            "--addon" => {
                let name = argv.next().context("--addon needs a name")?;
                addon_settings.entry(name).or_insert(serde_json::json!(true));
            }
            "--addon-config" => {
                let spec = argv.next().context("--addon-config needs NAME:KEY=VALUE")?;
                addons::parse_setting(&spec, &mut addon_settings).map_err(anyhow::Error::msg)?;
            }
            "--mcpb" => mcpb_files.push(argv.next().context("--mcpb needs a file (an MCP bundle, .mcpb)")?),
            "--mcpb-config" => mcpb_configs.push(argv.next().context("--mcpb-config needs NAME:KEY=VALUE")?),
            "--gui-config" => {
                let spec = argv.next().context("--gui-config needs KEY=VALUE")?;
                if !spec.contains('=') {
                    anyhow::bail!("--gui-config needs KEY=VALUE");
                }
                // The add-on settings' parser, for the same typing of numbers and true/false.
                addons::parse_setting(&format!("gui:{spec}"), &mut gui_settings).map_err(anyhow::Error::msg)?;
            }
            "--kernel" => kernel_path = argv.next(),
            "--initramfs" => initramfs_paths.extend(argv.next()),
            "--cpus" => cpus = argv.next().context("--cpus needs a number")?.parse()?,
            "--memory" => {
                let size = argv.next().context("--memory needs a size (256M to 4G)")?;
                memory = Some(log::parse_size(&size).and_then(program_memory::check).context("--memory")?);
            }
            option @ ("--disk-write-total" | "--disk-write-rate") => {
                let size = argv.next().with_context(|| format!("{option} needs a size (1M or more)"))?;
                let bytes = log::parse_size(&size).and_then(limits::check).with_context(|| option.to_string())?;
                *(if option == "--disk-write-rate" { &mut disk_write_rate } else { &mut disk_write_total }) = Some(bytes);
            }
            "--network-total" => {
                let size = argv.next().context("--network-total needs a size (1M or more)")?;
                network_total = Some(log::parse_size(&size).and_then(limits::check).context("--network-total")?);
            }
            option @ ("--network-download-rate" | "--network-upload-rate") => {
                let size = argv.next().with_context(|| format!("{option} needs a size (10K or more)"))?;
                let bytes = log::parse_size(&size).and_then(limits::check_network_rate).with_context(|| option.to_string())?;
                *(if option == "--network-upload-rate" { &mut upload_rate } else { &mut download_rate }) = Some(bytes);
            }
            "--mount" => {
                let spec = argv.next().context("--mount needs HOST:GUEST[:OPTIONS]")?;
                mounts.push(mounts::Mount::parse(&spec, mounts.len())?);
            }
            // As the app's lists are: trimmed, lower case, and refused when written wrong (below,
            // once every --network-presets is known).
            "--allow" | "--deny" => {
                let rule = argv.next().with_context(|| format!("{argument} needs a host, an IP, a CIDR block, an IPv4 wildcard or preset:NAME"))?.trim().to_lowercase();
                if argument == "--allow" { allow.push(rule) } else { deny.push(rule) }
            }
            "--network-presets" => preset_files.push(argv.next().context("--network-presets needs a file")?),
            "--no-network" => network = false,
            "--allow-loopback" => policy.allow_loopback = true,
            "--private-networks" => {
                let mode = argv.next().context("--private-networks needs allow, deny or only")?;
                policy.private_networks = http::PrivateNetworks::parse(&mode)
                    .with_context(|| format!("--private-networks {mode}: allow, deny or only"))?;
            }
            "--skip-tls-verify" => policy.skip_tls_verify = true,
            "--secret" => {
                let spec = argv.next().context("--secret needs HOST:HEADER=VALUE")?;
                policy.secrets.push(http::parse_secret(&spec)?);
            }
            "--allow-header" => {
                let spec = argv.next().context("--allow-header needs a header name")?;
                policy.extra_headers.extend(http::parse_header_names(&spec)?);
            }
            "--log-requests" => log_requests = true,
            "--log-network" => log_network = Some(argv.next().context("--log-network needs a file (- for stderr)")?),
            "--log-exec" => log_exec = Some(argv.next().context("--log-exec needs a file (- for stderr)")?),
            "--log-file" => log_file = Some(argv.next().context("--log-file needs a file (- for stderr)")?),
            "--log-exec-kinds" => command_kinds = parse_command_kinds(&argv.next().context("--log-exec-kinds needs run, exec or run,exec")?)?,
            "--log-max-size" => log_limits.max_size = Some(log::parse_size(&argv.next().context("--log-max-size needs a size")?)?),
            "--log-rotate" => {
                let count = argv.next().context("--log-rotate needs a number")?;
                log_limits.rotate = count.parse().with_context(|| format!("--log-rotate {count}: a number of files"))?;
            }
            "--no-raw" => raw = false,
            "--no-preempt" => preempt = false,
            "--no-shared-memory" => share_memory = false,
            "--allow-outside-links" => outside_links = true,
            "--serial" => serial_devices.push(argv.next().context("--serial needs a device (a path, a glob, usb:VID:PID[:SERIAL], or '*')")?),
            "--vpn" => vpn_file = Some(argv.next().context("--vpn needs a configuration file (wg0.conf)")?),
            "--vpn-user" => vpn_user = Some(argv.next().context("--vpn-user needs a user name")?),
            "--vpn-password" => vpn_password = Some(argv.next().context("--vpn-password needs the password")?),
            "--vpn-psk" => vpn_psk = Some(argv.next().context("--vpn-psk needs the pre-shared key")?),
            "--vpn-dns" => {
                let server = argv.next().context("--vpn-dns needs an IP address")?;
                vpn_dns.push(server.parse().with_context(|| format!("--vpn-dns {server}: not an IP address"))?);
            }
            option if option.strip_prefix("--vpn-").is_some_and(|name| vpn::fields::NAMES.contains(&name)) => {
                let value = argv.next().with_context(|| format!("{option} needs a value"))?;
                vpn_fields.set(&option["--vpn-".len()..], &value).map_err(anyhow::Error::msg)?;
            }
            "--cwd" => cwd = argv.next(),
            "--arg" => args.extend(argv.next()),
            "--" => command.extend(argv.by_ref()),
            option if option.starts_with('-') => {
                anyhow::bail!("unknown option {option} (collabo-core-engine --help lists them)")
            }
            other => args.push(other.to_string()),
        }
    }
    if mcp && (exec || stdio || !command.is_empty()) {
        anyhow::bail!("--mcp goes with neither exec nor --stdio, and takes its commands from the MCP client");
    }
    if exec && command.is_empty() {
        anyhow::bail!("exec needs a command after --");
    }

    let kernel_path = kernel_path.context("--kernel is required (collabo-core-engine --help)")?;
    if stdio {
        // The app describes the sandbox in its `start` request; the command line only says
        // where the images are.
        return protocol::Server::new(protocol::Images {
            kernel: kernel_path.into(),
            initramfs: initramfs_paths.iter().map(Into::into).collect(),
            python: python_image.map(Into::into),
            tools: tools_image.map(Into::into),
            addon_dir: addon_dir.map(Into::into),
        })
        .serve();
    }
    let presets = presets::Presets::load(&preset_files).map_err(|why| anyhow::anyhow!("--network-presets {why}"))?;
    let allow = presets.expand(&allow).map_err(|why| anyhow::anyhow!("--allow {why}"))?;
    policy.deny = presets.expand(&deny).map_err(|why| anyhow::anyhow!("--deny {why}"))?;
    let kernel = std::fs::read(&kernel_path).with_context(|| format!("reading {kernel_path}"))?;
    // The first initramfs (the one with /init) is unpacked into the guest's memory; the archives
    // over it are served from here when they can be (image_fs.rs).
    let mut initramfs = Vec::new();
    let mut layers = Vec::new();
    for (index, path) in initramfs_paths.iter().enumerate() {
        match index {
            0 => initramfs = std::fs::read(path).with_context(|| format!("reading {path}"))?,
            _ => layers.push(image_fs::Layer::File(path.into())),
        }
    }
    // The overlays --stdio adds unless the app turns them off, here only when named.
    for path in python_image.iter().chain(&tools_image) {
        layers.push(image_fs::Layer::File(path.into()));
    }
    let mcpb_layers = addons::mcp_bundles(&mcpb_files, &mcpb_configs, &mut addon_settings).map_err(anyhow::Error::msg)?;
    let addons = match addon_settings.is_empty() {
        true => addons::Resolved::default(),
        false => addons::resolve(addon_dir.as_deref().map(std::path::Path::new), Some(&serde_json::Value::Object(addon_settings)))
            .map_err(anyhow::Error::msg)?,
    };
    layers.extend(addons.layers);
    layers.extend(mcpb_layers);
    if let Some(serde_json::Value::Object(settings)) = gui_settings.get("gui") {
        layers.push(image_fs::Layer::Bytes(protocol::gui_settings(settings)));
    }
    let (initcpio, images) = image_fs::arrange(initramfs, layers)?;
    policy.addon_headers = addons.headers;
    policy.addon_secrets = addons.secrets;

    // The guest's own output stays out of stdout, which belongs to the command (or to MCP).
    let console_to_stderr = exec;
    let kept_console = mcp.then(KeptConsole::default);
    let console_writer = || match &kept_console {
        Some(kept) => kept.writer(),
        None => writer(console_to_stderr),
    };
    if exec || mcp {
        args.push("collabo.agent=1".into());
        args.push("collabo.quiet=1".into());
    }

    // --allow replaces the default "anything"; --no-network refuses everything.
    if !allow.is_empty() {
        policy.allow = allow;
    }
    if !network {
        policy.allow.clear();
    }
    if policy.skip_tls_verify {
        eprintln!("collabo-core: --skip-tls-verify: https certificates are not checked (for development only)");
    }

    // What the MCP client's model is told of the machine.
    let about = mcp.then(|| mcp::About {
        cwd: cwd.clone().or_else(|| mounts.first().map(|share| share.guest_path.clone())),
        mounts: mounts.iter().map(|share| (host_path(&share.host_path), share.guest_path.clone(), share.read_only)).collect(),
        network: network.then(|| policy.in_words()),
        python: python_image.is_some(),
        tools: tools_image.is_some(),
        addons: addons.names.clone(),
    });

    // Each log goes where its own option says, else to --log-file; one place is opened once, so
    // two logs in one file share its size limit.
    let network_to = log_network.or(log_file.clone()).or(log_requests.then(|| "-".to_string()));
    let exec_to = log_exec.or(log_file);
    let mut opened: Vec<(String, log::Log)> = Vec::new();
    let mut open = |to: &String| -> Result<log::Log> {
        if let Some((_, log)) = opened.iter().find(|(place, _)| place == to) {
            return Ok(log.clone());
        }
        let log = if to == "-" { log::to_stderr() } else { log::to_file(to, log_limits)? };
        opened.push((to.clone(), log.clone()));
        Ok(log)
    };
    let request_log = network_to.as_ref().map(&mut open).transpose()?;
    let command_log = exec_to.as_ref().map(&mut open).transpose()?;
    let exec_log = command_log.clone().filter(|_| command_kinds.exec).map(|log| -> machine::ExecObserver {
        Arc::new(move |event: machine::ExecEvent| log(&exec_line(&event)))
    });
    let run_log = command_log.filter(|_| command_kinds.run);

    // The VPN comes up before the guest: everything it sends goes through it from the start.
    let vpn_settings = match vpn_file {
        _ if !network => None,
        Some(_) if !vpn_fields.is_empty() => {
            anyhow::bail!("both a VPN configuration file (--vpn, launcher.conf vpn) and the VPN's own settings (--vpn-type, vpn-server, ...): give one of them")
        }
        Some(file) => {
            let settings = vpn::Settings::from_file(std::path::Path::new(&file))?;
            Some(vpn::Settings { dns: vpn_dns, username: vpn_user, password: vpn_password, psk: vpn_psk, ..settings })
        }
        None if vpn_fields.is_empty() => None,
        None => {
            let common = vpn::fields::Common { username: vpn_user, password: vpn_password, psk: vpn_psk, dns: vpn_dns };
            Some(vpn_fields.settings(common).map_err(|error| anyhow::anyhow!("the VPN's settings: {error}"))?)
        }
    };
    let egress = match vpn_settings {
        None => egress::Egress::Host,
        Some(settings) => {
            let log = request_log.clone();
            let label = settings.label();
            let observer: vpn::Observer = Arc::new(move |event: vpn::Event| {
                let vpn::Event::State { status, detail } = event;
                if let Some(log) = &log {
                    log(&format!("[vpn] {label}: {}: {detail}", status.name()));
                }
            });
            let vpn = vpn::Vpn::start(settings, Some(observer))?;
            match vpn.wait_up(Duration::from_secs(10)) {
                (vpn::Status::Up, detail) if !exec && !mcp => eprintln!("collabo-core: VPN {}: up, {detail}", vpn.describe()),
                (vpn::Status::Up, _) => {}
                (status, detail) => eprintln!(
                    "collabo-core: VPN {}: {} ({detail}); the guest's network waits for it, and goes nowhere else",
                    vpn.describe(),
                    if status == vpn::Status::Down { "down" } else { "not up yet" }
                ),
            }
            egress::Egress::Vpn(vpn)
        }
    };

    let vsock = vsock::Vsock::new(3);
    let policy = std::sync::Arc::new(std::sync::RwLock::new(policy));
    let net_limits = limits::NetLimits::new(network_total, download_rate, upload_rate);
    http::serve(
        &vsock,
        http::DEFAULT_PORT,
        policy.clone(),
        request_log.clone().map(|log| -> std::sync::Arc<dyn Fn(http::Event) + Send + Sync> {
            std::sync::Arc::new(move |event: http::Event| {
                // The status or the error after it stays on the line however long the URL is.
                let url = log::shorten(&event.url, URL_LIMIT);
                let unverified = if event.unverified { " (certificate not checked)" } else { "" };
                match (event.status, event.error) {
                    (Some(status), _) => log(&format!("[network] {} {url} -> {status}{unverified}", event.method)),
                    (None, Some(error)) if event.blocked => log(&format!("[network] blocked {} {url}: {error}", event.method)),
                    (None, Some(error)) => log(&format!("[network] {} {url}: {error}", event.method)),
                    _ => {}
                }
            })
        }),
        None,
        egress.clone(),
        net_limits.clone(),
    )?;
    // Host serial ports the command line shares (c-sh's serial: targets). No app to ask here:
    // only what --serial names, or any serial device for '*'.
    serial::serve(
        &vsock,
        Arc::new(std::sync::RwLock::new(serial::Policy {
            mode: if serial_devices.is_empty() { serial::Mode::Off } else { serial::Mode::Allow },
            devices: serial_devices,
        })),
        Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
        Arc::new(|_: &str| None),
        match request_log.clone() {
            Some(log) => Arc::new(move |event: serial::Event| {
                let verdict = if event.allowed { "" } else { " refused" };
                let reason = event.reason.map(|r| format!(": {r}")).unwrap_or_default();
                log(&format!("[serial] {}{verdict} {}{reason}", event.op, event.device));
            }),
            None => Arc::new(|_: serial::Event| {}),
        },
    )?;
    // The guest's shell gets this terminal, raw and at its size (not for one command: its
    // output is this process's output, and Ctrl-C ends it).
    let raw = raw && !exec && !mcp && host_tty::enter();
    let (columns, rows) = if raw { host_tty::size().unwrap_or((100, 30)) } else { (100, 30) };
    if raw {
        // Which terminal program this is (macOS sets TERM_PROGRAM: Apple_Terminal, iTerm.app),
        // for guest programs that draw to suit it (nothing reads it now: `version`'s logo
        // works around the macOS terminals' short block characters by itself).
        if let Ok(program) = std::env::var("TERM_PROGRAM") {
            let program: String = program.chars().filter(|c| c.is_ascii_alphanumeric() || "._-".contains(*c)).take(32).collect();
            if !program.is_empty() {
                args.push(format!("collabo.term={program}"));
            }
        }
        // The guest's agent sets its tty to this terminal's size when the window changes.
        args.push("collabo.agent=1".into());
        let vsock = vsock.clone();
        std::thread::spawn(move || {
            let mut last = (columns, rows);
            loop {
                std::thread::sleep(Duration::from_millis(400));
                if let Some(now) = host_tty::size() {
                    if now != last && agent::resize_console(&vsock, now.0, now.1).is_ok() {
                        last = now;
                    }
                }
            }
        });
    }
    let console = console::Console::new(columns, rows, console_writer());
    let mut devices: Vec<Box<dyn virtio::Device>> = vec![Box::new(console), vsock.device()];

    let disk_writes = limits::DiskWrites::new(disk_write_total, disk_write_rate);

    // The guest's own sockets, through a NIC whose gateway is this process.
    if network {
        let stack = net::Stack::new(
            policy,
            request_log.clone().map(|log| -> std::sync::Arc<dyn Fn(net::Event) + Send + Sync> {
                std::sync::Arc::new(move |event: net::Event| log(&format!("[network] {event:?}")))
            }),
            None,
            None,
            egress.clone(),
            net_limits,
        );
        devices.push(stack.device());
        args.extend(net::Stack::kernel_arguments());
    }
    for mut mount in mounts {
        // The guest's /etc/rc mounts what the kernel command line names.
        let (argument, device) = mount.device(outside_links, disk_writes.as_ref())?;
        args.push(argument);
        devices.push(device);
    }
    // /init lays the images over the initramfs.
    if let Some(images) = images {
        args.push(format!("collabo.images={}", image_fs::TAG));
        devices.push(Box::new(images));
    }

    let mut machine = machine::Machine::boot(machine::BootOptions {
        kernel,
        devices,
        args,
        cpus,
        initcpio,
        boot_console: console_writer(),
        exec_log,
        preempt,
        share_memory,
        memory,
    })
    .context("booting the kernel")?;

    // Whatever is typed here goes to the guest's console (or it is the MCP client's).
    let input = machine.console_input();
    if !mcp {
        let leaving = vsock.clone();
        std::thread::spawn(move || {
            let mut stdin = host_tty::input();
            let mut buffer = [0u8; 1024];
            // Ctrl-] then q leaves; Ctrl-] then anything else sends both on.
            let mut escaped = false;
            while let Ok(read) = stdin.read(&mut buffer) {
                if read == 0 {
                    break;
                }
                let mut bytes = Vec::with_capacity(read + 1);
                let typed = if raw { plain_ctrl_bracket(&buffer[..read]) } else { std::borrow::Cow::Borrowed(&buffer[..read]) };
                for &byte in typed.iter() {
                    match (raw, escaped, byte) {
                        (true, false, 0x1d) => escaped = true,
                        (true, true, b'q' | b'Q' | b'.') => {
                            disk::settle(&leaving);
                            eprint!("\r\n[collabo-core] left the guest\r\n");
                            exit(0);
                        }
                        (true, true, other) => {
                            escaped = false;
                            bytes.extend_from_slice(&[0x1d, other]);
                        }
                        _ => bytes.push(byte),
                    }
                }
                if !bytes.is_empty() && input.send(bytes).is_err() {
                    break;
                }
            }
        });
    }

    // One command: run it on a thread of its own, then stop the machine.
    let result: Arc<Mutex<Option<Result<(agent::Exit, bool)>>>> = Arc::new(Mutex::new(None));
    // MCP: answer the client until it closes stdin, then stop the machine.
    let left = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let server = about.map(|about| {
        use std::io::IsTerminal;
        if std::io::stdin().is_terminal() {
            eprintln!("collabo-core: --mcp: waiting for an MCP client's messages on stdin (Ctrl-C ends it)");
        }
        let server = mcp::Server::new(vsock.clone(), about, run_log.clone());
        let (stopper, left, serving, vsock) = (machine.stopper(), left.clone(), server.clone(), vsock.clone());
        std::thread::spawn(move || {
            serving.serve(std::io::stdin().lock());
            left.store(true, std::sync::atomic::Ordering::SeqCst);
            disk::settle(&vsock);
            stopper.stop();
        });
        server
    });
    if exec {
        let (vsock, stopper, result) = (vsock.clone(), machine.stopper(), result.clone());
        let command = agent::Command { argv: command, env: Vec::new(), cwd, stdin: Vec::new() };
        std::thread::spawn(move || {
            let started = std::time::Instant::now();
            if let Some(log) = &run_log {
                let cwd = command.cwd.as_deref().map(|cwd| format!(" cwd={}", log::quote(cwd))).unwrap_or_default();
                log(&format!("[run]{cwd}: {}", log::quote_all(&command.argv)));
            }
            let outcome = agent::connect(&vsock, Duration::from_secs(30)).and_then(|stream| {
                let (mut out, mut err) = (writer(false), writer(true));
                agent::run(&stream, &command, None, |bytes| out(bytes), |bytes| err(bytes))
            });
            if let Some(log) = &run_log {
                let seconds = started.elapsed().as_secs_f64();
                match &outcome {
                    Ok((status, _)) => log(&format!("[run] exit={} after {seconds:.1}s", status.status())),
                    Err(error) => log(&format!("[run] failed after {seconds:.1}s: {error:#}")),
                }
            }
            *result.lock().unwrap() = Some(outcome);
            disk::settle(&vsock);
            stopper.stop();
        });
    }

    let termination = machine.run();
    if let Some(kept) = kept_console.filter(|_| !matches!(termination, Ok(machine::Termination::Clean | machine::Termination::PowerOff))) {
        kept.say();
    }
    let termination = termination?;
    if let Some(server) = server {
        if left.load(std::sync::atomic::Ordering::SeqCst) {
            exit(0);
        }
        let why = match termination {
            machine::Termination::Panic => "the sandbox's kernel panicked; the server has stopped",
            _ => "the sandbox was shut down; the server has stopped",
        };
        server.machine_stopped(why);
        eprintln!("collabo-core: --mcp: {why}");
        exit((termination == machine::Termination::Panic) as i32);
    }
    let outcome = result.lock().unwrap().take();
    match outcome {
        Some(Ok((status, _))) => exit(status.status()),
        Some(Err(error)) => {
            eprintln!("collabo-core: {error:#}");
            exit(125);
        }
        None => {
            if termination == machine::Termination::Panic {
                eprintln!("[engine] the guest panicked");
                exit(1);
            }
            if termination == machine::Termination::PowerOff && !exec {
                eprint!("\r\n[collabo-core] the guest shut down\r\n");
            }
            host_tty::restore();
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoded_ctrl_bracket_is_the_escape_too() {
        assert_eq!(&*plain_ctrl_bracket(b"\x1b[93;5uq"), b"\x1dq");
        assert_eq!(&*plain_ctrl_bracket(b"a\x1b[27;5;93~.\x1b[93;5u"), b"a\x1d.\x1d");
        // Other keys, encoded or not, go on as typed.
        assert_eq!(&*plain_ctrl_bracket(b"\x1b[13;2u\x1b[93;3u\x1b"), b"\x1b[13;2u\x1b[93;3u\x1b");
    }

    #[test]
    fn exec_records_become_command_lines() {
        let event = machine::ExecEvent::parse(42, 0, 0, b"/work/a b\0/bin/ls\0ls\0-la\0it's\0", 26);
        assert_eq!(exec_line(&event), "[exec] pid=42 uid=0 cwd='/work/a b' file=/bin/ls: ls -la 'it'\\''s'");
        // Cut by the kernel: the last argument is partial, and the line says how much is missing.
        let event = machine::ExecEvent::parse(7, 1000, 0, b"/\0/bin/echo\0echo\0aaa", 5000);
        assert_eq!(event.argv, ["echo", "aaa"]);
        assert_eq!(exec_line(&event), "[exec] pid=7 uid=1000 cwd=/ file=/bin/echo: echo aaa …[+4980 bytes]");
        let event = machine::ExecEvent::parse(9, 0, -7, b"/\0/bin/big\0", 13);
        assert!(exec_line(&event).starts_with("[exec] pid=9 uid=0 cwd=/ file=/bin/big failed: E2BIG (argument list too long)"));
        assert_eq!(parse_command_kinds("run, exec").unwrap(), CommandKinds::default());
        assert_eq!(parse_command_kinds("exec").unwrap(), CommandKinds { run: false, exec: true });
        assert!(parse_command_kinds("shell").is_err());
    }

    #[test]
    fn help_is_an_option_not_a_value_or_the_command() {
        let argv = |words: &[&str]| words.iter().map(|w| w.to_string()).collect::<Vec<_>>();
        assert!(wants_help(&argv(&["--help"])));
        assert!(wants_help(&argv(&["--kernel", "k.wasm", "-h"])));
        assert!(wants_help(&argv(&["exec", "help"])));
        assert!(!wants_help(&argv(&["exec", "--kernel", "k.wasm", "--", "ls", "--help"])));
        assert!(!wants_help(&argv(&["--arg", "help", "--kernel", "k.wasm"])));
        assert!(!wants_help(&argv(&[])));
        // Every option main() matches is in --help, and the ones that read a value are in
        // TAKES_VALUE (they are the arms that call argv.next()).
        for line in include_str!("main.rs").lines().map(str::trim) {
            let Some(rest) = line.strip_prefix("\"--").filter(|_| line.contains("\" => ")) else { continue };
            let option = format!("--{}", &rest[..rest.find('"').unwrap()]);
            if option == "--" {
                continue;
            }
            assert!(USAGE.contains(&format!("{option} ")), "{option} is not in USAGE");
            let takes_value = line.contains("argv.next()") || line.ends_with("=> {");
            assert_eq!(TAKES_VALUE.contains(&option.as_str()), takes_value, "{option} and TAKES_VALUE");
        }
    }

    #[test]
    fn secrets_are_host_header_value() {
        let secret = http::parse_secret("api.example.com:X-Api-Key=sk-123").unwrap();
        assert_eq!((secret.host.as_str(), secret.header.as_str(), secret.value.as_str()),
                   ("api.example.com", "x-api-key", "sk-123"));
        assert!(http::parse_secret("nothing-to-split").is_err());
        assert!(http::parse_secret("host:bad header=value").is_err());
    }
}
