import 'dart:convert';
import 'dart:typed_data';

/// Result of a command run in the sandbox.
class ExecResult {
  ExecResult._(this.exitCode, this.signal, this.stdout, this.stderr, this.duration, this.timedOut, this.truncated);

  factory ExecResult.fromJson(Map<String, Object?> json) => ExecResult._(
        json['exitCode'] as int?,
        json['signal'] as int?,
        base64.decode(json['stdoutBase64'] as String),
        base64.decode(json['stderrBase64'] as String),
        Duration(milliseconds: json['durationMs'] as int? ?? 0),
        json['timedOut'] as bool? ?? false,
        json['truncated'] as bool? ?? false,
      );

  /// Exit status, or null when the command was killed by [signal].
  final int? exitCode;
  final int? signal;
  final Uint8List stdout;
  final Uint8List stderr;
  final Duration duration;
  final bool timedOut;

  /// Output beyond 16 MiB per stream was dropped.
  final bool truncated;

  bool get ok => exitCode == 0;
  String get stdoutText => utf8.decode(stdout, allowMalformed: true);
  String get stderrText => utf8.decode(stderr, allowMalformed: true);

  @override
  String toString() => 'ExecResult(exitCode: $exitCode, signal: $signal, ${stdout.length}+${stderr.length} bytes, $duration)';
}

/// Something the sandbox did on the network. Every attempt is reported, allowed or not.
class NetworkEvent {
  NetworkEvent(this.raw);

  /// The runtime's event as sent (see runtime/src/network.mjs for the fields).
  final Map<String, Object?> raw;

  /// "api" (request level: hfetch, python collabo_core) or "net" (sockets through the NIC).
  String get via => raw['via'] as String? ?? '';

  /// "request", "dns", "connect" or "ping".
  String get kind => raw['kind'] as String? ?? '';

  /// start / response / failed (requests), open / closed / failed (connections), reply / failed (pings).
  String? get phase => raw['phase'] as String?;
  bool get blocked => raw['blocked'] == true || raw['errorKind'] == 'denied';
  String? get url => raw['url'] as String?;
  String? get host => raw['host'] as String?;
  String? get ip => raw['ip'] as String?;
  int? get port => raw['port'] as int?;
  int? get status => raw['status'] as int?;

  /// A ping's round trip, as this computer measured it.
  double? get rttMs => (raw['rttMs'] as num?)?.toDouble();
  String? get reason => (raw['reason'] ?? raw['error']) as String?;

  @override
  String toString() => 'NetworkEvent($via $kind ${phase ?? ''} ${url ?? host ?? '$ip:$port'}${blocked ? ' BLOCKED' : ''})';
}

/// The sandbox asks for something the app decides:
///  * [kind] "exec": run a host program ([argv], [cwd], [gui]); "open": open a file or URL ([target])
///    (both under `hostExec: ask`);
///  * [kind] "network": reach [target] ("host:port"), which the network policy does not name
///    (`NetworkPolicy.ask`);
///  * [kind] "ssh-agent": use the host's ssh-agent ([target] says for what, e.g. "sign with
///    ED25519 SHA256:… (me@laptop)"), under `sshAgent: ask`;
///  * [kind] "serial": open one of this computer's serial ports ([target]: "open the serial port
///    /dev/ttyUSB0 (USB 0403:6001 FTDI FT232R USB UART, serial A50285BI)"), under
///    `SerialPolicy.ask`.
class PermissionRequest {
  PermissionRequest(this.raw);
  final Map<String, Object?> raw;

  int get id => raw['requestId'] as int;
  String get kind => raw['kind'] as String;
  List<String> get argv => [for (final a in (raw['argv'] as List? ?? const [])) a as String];
  String? get cwd => raw['cwd'] as String?;
  bool get gui => raw['gui'] == true;
  String? get target => raw['target'] as String?;

  /// For "network", "ssh-agent" and "serial": whether the answer also covers the next requests for the same
  /// [target] in this session. The handler may set it to false to be asked every time.
  bool remember = true;

  @override
  String toString() => switch (kind) {
        'open' => 'open $target',
        'network' => 'connect to $target',
        'ssh-agent' => 'ssh-agent: $target',
        'serial' => '$target',
        _ => '${gui ? 'start' : 'run'} ${argv.join(' ')}${cwd != null ? ' in $cwd' : ''}',
      };
}

/// The sandbox listed or opened one of this computer's serial ports, or one closed
/// ([CollaboCore.serialEvents]).
class SerialEvent {
  SerialEvent(this.raw);
  final Map<String, Object?> raw;

  /// "list", "open" or "close".
  String get op => raw['op'] as String;

  /// The device's path (for open and close).
  String? get device => raw['device'] as String?;

  /// For open: whether it was opened; false with the [reason] it was not.
  bool get allowed => raw['allowed'] == true;
  String? get reason => raw['reason'] as String?;

  @override
  String toString() => 'SerialEvent($op ${device ?? ''}${allowed ? '' : ' REFUSED: $reason'})';
}

/// The VPN's state changed ([CollaboCore.vpnEvents], [NetworkPolicy.vpn]).
class VpnEvent {
  VpnEvent(this.raw);
  final Map<String, Object?> raw;

  /// "connecting" (not up yet, or a new handshake or reconnect under way), "up", or "down"
  /// (not up, and trying again later; or stopped, as after a refused password).
  String get status => raw['status'] as String;

  /// What happened: the server, the tunnel's address and cipher, or the error.
  String get detail => raw['detail'] as String? ?? '';

  @override
  String toString() => 'VpnEvent($status: $detail)';
}

/// Why the sandbox stopped.
class SandboxExit {
  SandboxExit(this.reason, [this.message]);

  /// "stopped" (normal), "poweroff" (the guest shut itself down: shutdown, poweroff, halt or
  /// reboot), "panicked" (the guest kernel crashed), "failed" (the engine failed: see
  /// [message]), or "runtime-exited".
  final String reason;
  final String? message;

  @override
  String toString() => 'SandboxExit($reason${message != null ? ': $message' : ''})';
}

/// An error reported by the runtime. [kind] is machine-readable, e.g. "bad-request", "failed".
class CollaboException implements Exception {
  CollaboException(this.kind, this.message);
  final String kind;
  final String message;

  @override
  String toString() => 'CollaboException($kind): $message';
}

/// A host function call failed in the app; its [kind] and [message] go back to the sandbox.
class HostCallFailure implements Exception {
  HostCallFailure(this.message, {this.kind = 'failed'});
  final String kind;
  final String message;
}
