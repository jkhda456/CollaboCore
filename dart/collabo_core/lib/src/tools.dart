import 'dart:convert';

import 'sandbox.dart';

/// Tools that let an LLM agent work inside a sandbox: definitions in the Anthropic Messages API
/// tool format (`name`, `description`, `input_schema`) and a dispatcher that runs them.
///
/// ```dart
/// final tools = SandboxTools(sandbox, workdir: '/work');
/// // request body: {"tools": tools.definitions, ...}
/// // for each tool_use block in the response:
/// final text = await tools.call(block['name'], block['input']);  // -> tool_result content
/// ```
class SandboxTools {
  SandboxTools(this.sandbox, {this.workdir = '/work', this.maxOutputChars = 30000, this.commandTimeout = const Duration(minutes: 2)});

  final CollaboCore sandbox;

  /// Default working directory for commands (usually a mounted folder).
  final String workdir;

  /// Longer output is cut in the middle, so the model sees both ends.
  final int maxOutputChars;
  final Duration commandTimeout;

  List<Map<String, Object?>> get definitions => [
        {
          'name': 'run_command',
          'description': 'Run a shell command (/bin/sh) in an isolated Linux sandbox and return its exit code, stdout and '
              'stderr. Python 3.13 (python3, pip), BusyBox tools, curl, git and ssh are available. Network access goes '
              'through the app\'s policy: hosts it does not allow fail (or wait for the user\'s answer). API keys the app '
              'holds are added by the host, so do not look for them: use `hfetch URL`, python `collabo_core`, or plain '
              'curl/git/requests to those hosts. '
              'The working directory $workdir is a folder shared with the user.',
          'input_schema': {
            'type': 'object',
            'properties': {
              'command': {'type': 'string', 'description': 'The command line to run.'},
              'cwd': {'type': 'string', 'description': 'Working directory (default $workdir).'},
              'timeout_seconds': {'type': 'integer', 'description': 'Kill the command after this many seconds (default ${commandTimeout.inSeconds}).'},
            },
            'required': ['command'],
          },
        },
        {
          'name': 'read_file',
          'description': 'Read a text file in the sandbox.',
          'input_schema': {
            'type': 'object',
            'properties': {'path': {'type': 'string', 'description': 'Absolute path, or relative to $workdir.'}},
            'required': ['path'],
          },
        },
        {
          'name': 'write_file',
          'description': 'Create or replace a text file in the sandbox (parent directories are created).',
          'input_schema': {
            'type': 'object',
            'properties': {
              'path': {'type': 'string', 'description': 'Absolute path, or relative to $workdir.'},
              'content': {'type': 'string', 'description': 'The complete new file content.'},
            },
            'required': ['path', 'content'],
          },
        },
        {
          'name': 'list_directory',
          'description': 'List a directory in the sandbox (names, sizes, types).',
          'input_schema': {
            'type': 'object',
            'properties': {'path': {'type': 'string', 'description': 'Directory (default $workdir).'}},
          },
        },
      ];

  /// Runs one tool call and returns the text for the tool_result block. Failures are returned as
  /// text too (starting with "Error:"), so the model can react to them.
  Future<String> call(String name, Map<String, Object?> input) async {
    try {
      switch (name) {
        case 'run_command':
          final seconds = input['timeout_seconds'];
          final r = await sandbox.run(input['command'] as String,
              cwd: (input['cwd'] as String?) ?? workdir,
              timeout: seconds is int ? Duration(seconds: seconds) : commandTimeout);
          final parts = <String>[
            r.timedOut ? 'timed out (killed)' : 'exit code: ${r.exitCode ?? 'signal ${r.signal}'}',
            if (r.stdout.isNotEmpty) 'stdout:\n${_cut(r.stdoutText)}',
            if (r.stderr.isNotEmpty) 'stderr:\n${_cut(r.stderrText)}',
          ];
          return parts.join('\n');
        case 'read_file':
          return _cut(await sandbox.readText(_path(input['path'])));
        case 'write_file':
          final content = input['content'] as String;
          await sandbox.writeText(_path(input['path']), content);
          return 'wrote ${utf8.encode(content).length} bytes to ${_path(input['path'])}';
        case 'list_directory':
          final r = await sandbox.exec(['ls', '-la', _path(input['path'] ?? '.')]);
          return r.ok ? _cut(r.stdoutText) : 'Error: ${r.stderrText.trim()}';
        default:
          return 'Error: unknown tool "$name"';
      }
    } catch (e) {
      return 'Error: $e';
    }
  }

  String _path(Object? p) {
    final path = (p as String?) ?? '.';
    return path.startsWith('/') ? path : '$workdir/$path';
  }

  String _cut(String text) {
    if (text.length <= maxOutputChars) return text;
    final half = maxOutputChars ~/ 2;
    return '${text.substring(0, half)}\n… [${text.length - maxOutputChars} characters omitted] …\n${text.substring(text.length - half)}';
  }
}

/// Tools for GUI programs in the sandbox (the `gui` command of the tools image, [GuiSettings]): start one, look at
/// its window, click, type, use the clipboard. Every window is a whole canvas of its own, named
/// by its program (`demo`, or `demo:2` for its second window), so there is nothing to find or
/// uncover; screenshots come back as image blocks.
///
/// ```dart
/// final gui = GuiTools(sandbox);
/// // request body: {"tools": [...SandboxTools(sandbox).definitions, ...gui.definitions]}
/// // for each tool_use block whose name gui.handles(name):
/// final content = await gui.callContent(block['name'], block['input']);  // tool_result content blocks
/// ```
///
/// Screenshots wider than [maxImageWidth] are scaled down; the coordinates the model then gives
/// [gui_input] are taken in that screenshot's pixels and scaled back for it.
class GuiTools {
  GuiTools(this.sandbox, {this.workdir = '/work', this.maxImageWidth = 1280, this.settle = const Duration(milliseconds: 200)});

  final CollaboCore sandbox;

  /// Where programs started with gui_run run.
  final String workdir;
  final int maxImageWidth;

  /// After input, the screenshot waits until the window has not changed for this long (at most
  /// a few seconds), so it shows what the input did.
  final Duration settle;

  /// Canvas pixels per screenshot pixel, per target, from the last screenshot.
  final _scale = <String, double>{};

  static const _names = {'gui_run', 'gui_list', 'gui_screenshot', 'gui_input', 'gui_clipboard', 'gui_window'};

  bool handles(String name) => _names.contains(name);

  static const _target = {
    'type': 'string',
    'description': 'The program\'s name as gui_list shows it (its first window), or NAME:N for its window N.',
  };

  List<Map<String, Object?>> get definitions => [
        {
          'name': 'gui_run',
          'description': 'Start a GUI program in the sandbox and wait until its window has drawn. Windows are headless: '
              'nothing is visible until you take a screenshot. Each window is a whole canvas of its own (no positions, '
              'nothing overlaps). gui-demo is a small test program.',
          'input_schema': {
            'type': 'object',
            'properties': {
              'command': {'type': 'string', 'description': 'The command line (run by /bin/sh in $workdir).'},
              'name': {'type': 'string', 'description': 'Its name for the other gui tools (default: the program\'s name).'},
              'size': {'type': 'string', 'description': 'Window size WIDTHxHEIGHT (default and maximum: gui settings).'},
            },
            'required': ['command'],
          },
        },
        {
          'name': 'gui_list',
          'description': 'List the GUI programs and their windows: name, pid, state, size, frames drawn, focus (*), title.',
          'input_schema': {'type': 'object', 'properties': <String, Object?>{}},
        },
        {
          'name': 'gui_screenshot',
          'description': 'Look at a window: an image of all of it (never covered). Wide windows come scaled down; give '
              'gui_input coordinates in the pixels of the image you last saw.',
          'input_schema': {
            'type': 'object',
            'properties': {
              'target': _target,
              'region': {'type': 'string', 'description': 'Only this part, X,Y,WIDTH,HEIGHT in window pixels.'},
            },
            'required': ['target'],
          },
        },
        {
          'name': 'gui_input',
          'description': 'Mouse and keyboard input to a window (it gets the focus), then a screenshot of the result. '
              'Coordinates are in the pixels of your last screenshot of that window. key_down/key_up hold keys across '
              'calls (e.g. shift for a range selection); release lets go of everything held; leave moves the pointer '
              'out of the window (hover ends).',
          'input_schema': {
            'type': 'object',
            'properties': {
              'target': _target,
              'action': {
                'type': 'string',
                'enum': [
                  'click', 'double_click', 'right_click', 'middle_click', 'move', 'drag', 'scroll', 'mouse_down', 'mouse_up',
                  'leave', 'key', 'key_down', 'key_up', 'release', 'type',
                ],
              },
              'modifiers': {
                'type': 'string',
                'description': 'Mouse actions: modifier keys held around it, e.g. "ctrl" (ctrl+click), "shift", "ctrl+shift".',
              },
              'x': {'type': 'integer'},
              'y': {'type': 'integer'},
              'to_x': {'type': 'integer', 'description': 'drag: where to'},
              'to_y': {'type': 'integer', 'description': 'drag: where to'},
              'amount': {'type': 'integer', 'description': 'scroll: wheel notches, positive is down (default 3)'},
              'keys': {
                'type': 'string',
                'description': 'key: key combinations in order, separated by spaces, e.g. "ctrl+a Delete", "Return", '
                    '"shift+Tab", "alt+F4", "ctrl+shift+t"',
              },
              'text': {'type': 'string', 'description': 'type: the text to type (any language; \\n is Return)'},
              'ime': {
                'type': 'boolean',
                'description': 'type: compose Hangul as a Korean input method does (the composition, then the commit), for '
                    'text fields that need it; default: each character as a key',
              },
              'screenshot': {'type': 'boolean', 'description': 'Return a screenshot afterwards (default true).'},
            },
            'required': ['target', 'action'],
          },
        },
        {
          'name': 'gui_clipboard',
          'description': 'Read or set the clipboard the GUI programs share (text).',
          'input_schema': {
            'type': 'object',
            'properties': {
              'action': {'type': 'string', 'enum': ['get', 'set']},
              'text': {'type': 'string', 'description': 'set: the text'},
            },
            'required': ['action'],
          },
        },
        {
          'name': 'gui_window',
          'description': 'Manage a program or window: close (as its close button), kill (end the program), focus, '
              'resize (to size WIDTHxHEIGHT), logs (what the program printed).',
          'input_schema': {
            'type': 'object',
            'properties': {
              'target': _target,
              'action': {'type': 'string', 'enum': ['close', 'kill', 'focus', 'resize', 'logs']},
              'size': {'type': 'string', 'description': 'resize: WIDTHxHEIGHT'},
            },
            'required': ['target', 'action'],
          },
        },
      ];

  /// Runs one tool call; returns the tool_result content blocks (text, and images for
  /// screenshots). Failures come back as text starting with "Error:".
  Future<List<Map<String, Object?>>> callContent(String name, Map<String, Object?> input) async {
    try {
      switch (name) {
        case 'gui_run':
          final command = input['command'] as String;
          final given = input['name'] as String?;
          final first = command.trim().split(RegExp(r'\s+')).first.split('/').last;
          final appName = given ?? (first.isEmpty ? 'app' : first);
          return [
            _text(await _gui(['run', '--wait', '--name', _cleanName(appName), if (input['size'] != null) ...['--size', '${input['size']}'],
              '--', '/bin/sh', '-c', 'exec $command'], cwd: workdir, timeout: const Duration(seconds: 60)))
          ];
        case 'gui_list':
          return [_text(await _gui(['list']))];
        case 'gui_screenshot':
          return await _screenshot(input['target'] as String, region: input['region'] as String?);
        case 'gui_input':
          return await _input(input);
        case 'gui_clipboard':
          if (input['action'] == 'set') {
            final r = await sandbox.exec(['gui', 'clipboard', 'set'], stdin: utf8.encode((input['text'] as String?) ?? ''));
            return [_text(r.ok ? 'clipboard set' : 'Error: ${r.stderrText.trim()}')];
          }
          final r = await sandbox.exec(['gui', 'clipboard', 'get']);
          return [_text(r.ok ? r.stdoutText : 'Error: ${r.stderrText.trim()}')];
        case 'gui_window':
          final target = input['target'] as String;
          switch (input['action']) {
            case 'resize':
              return [_text(await _gui(['resize', target, '${input['size']}', '--wait']))];
            case 'logs':
              return [_text(_cut(await _gui(['logs', target.split(':').first, '-n', '200'])))];
            case final String action when ['close', 'kill', 'focus'].contains(action):
              final out = await _gui([action, target]);
              return [_text(out.isEmpty ? 'done' : out)];
            default:
              return [_text('Error: unknown action ${input['action']}')];
          }
        default:
          return [_text('Error: unknown tool "$name"')];
      }
    } on _GuiError catch (e) {
      return [_text('Error: ${e.message}')];
    } catch (e) {
      return [_text('Error: $e')];
    }
  }

  /// [callContent] as text only (an image becomes a line saying it was taken), for clients
  /// that pass tool results as strings.
  Future<String> call(String name, Map<String, Object?> input) async {
    final blocks = await callContent(name, input);
    return blocks.map((b) => b['type'] == 'text' ? b['text'] as String : '[screenshot image]').join('\n');
  }

  Map<String, Object?> _text(String t) => {'type': 'text', 'text': t.isEmpty ? '(no output)' : t};

  static String _cleanName(String raw) {
    var s = raw.replaceAll(RegExp(r'[^A-Za-z0-9._-]'), '');
    if (s.length > 32) s = s.substring(0, 32);
    return RegExp(r'^[A-Za-z]').hasMatch(s) ? s : 'app$s';
  }

  String _cut(String text, [int max = 20000]) =>
      text.length <= max ? text : '… [${text.length - max} characters omitted] …\n${text.substring(text.length - max)}';

  Future<String> _gui(List<String> args, {String? cwd, Duration timeout = const Duration(seconds: 30)}) async {
    final r = await sandbox.exec(['gui', ...args], cwd: cwd, timeout: timeout);
    if (!r.ok) {
      final err = r.stderrText.trim();
      throw _GuiError(err.startsWith('gui: ') ? err.substring(5) : (err.isEmpty ? 'gui ${args.first} failed (${r.exitCode})' : err));
    }
    return r.stdoutText.trimRight();
  }

  Future<List<Map<String, Object?>>> _screenshot(String target, {String? region, Duration? settleFirst}) async {
    final r = await sandbox.exec([
      'gui', 'screenshot', target, '-o', '-', '--max-width', '$maxImageWidth',
      if (region != null) ...['--region', region],
      if (settleFirst != null) ...['--idle', '${settleFirst.inMilliseconds}', '--timeout', '3'],
    ]);
    if (!r.ok) throw _GuiError(r.stderrText.trim().replaceFirst('gui: ', ''));
    // stderr: "NAME:N WxH (BYTES bytes png)"; the full size comes from gui info.
    final m = RegExp(r'^(\S+) (\d+)x(\d+)').firstMatch(r.stderrText.trim());
    var note = r.stderrText.trim();
    if (m != null && region == null) {
      final info = jsonDecode(await _gui(['info', target])) as Map<String, Object?>;
      final canvas = info['canvas'] as Map<String, Object?>?;
      final fullW = (canvas?['width'] as int?) ?? int.parse(m.group(2)!);
      final shownW = int.parse(m.group(2)!);
      final scale = fullW / shownW;
      _scale[target] = scale;
      note = '${m.group(1)}: ${canvas?['width']}x${canvas?['height']}'
          '${scale > 1.001 ? ', shown at ${m.group(2)}x${m.group(3)} (coordinates in this image are scaled back)' : ''}'
          '${canvas?['focused'] == true ? ', focused' : ''}; title: ${canvas?['title']}';
    }
    return [
      {
        'type': 'image',
        'source': {'type': 'base64', 'media_type': 'image/png', 'data': base64.encode(r.stdout)},
      },
      _text(note),
    ];
  }

  Future<List<Map<String, Object?>>> _input(Map<String, Object?> input) async {
    final target = input['target'] as String;
    final scale = _scale[target] ?? 1.0;
    String c(Object? v, String what) {
      if (v is! num) throw _GuiError('$what is needed');
      return '${(v * scale).round()}';
    }

    final at = input['x'] != null ? [c(input['x'], 'x'), c(input['y'], 'y')] : <String>[];
    final args = switch (input['action']) {
      'click' => ['click', target, ...at],
      'double_click' => ['click', target, ...at, '--double'],
      'right_click' => ['click', target, ...at, '--button', 'right'],
      'middle_click' => ['click', target, ...at, '--button', 'middle'],
      'move' => ['move', target, c(input['x'], 'x'), c(input['y'], 'y')],
      'drag' => ['drag', target, c(input['x'], 'x'), c(input['y'], 'y'), c(input['to_x'], 'to_x'), c(input['to_y'], 'to_y')],
      'scroll' => ['scroll', target, if (at.isNotEmpty) ...['--at', at[0], at[1]], '${input['amount'] ?? 3}'],
      'mouse_down' => ['mousedown', target, ...at],
      'mouse_up' => ['mouseup', target, ...at],
      'leave' => ['leave', target],
      'key' || 'key_down' || 'key_up' => [
          (input['action'] as String).replaceAll('_', ''),
          target,
          ...((input['keys'] as String?) ?? '').trim().split(RegExp(r'\s+')).where((k) => k.isNotEmpty)
        ],
      'release' => ['release', target],
      'type' => ['type', target, if (input['ime'] == true) '--ime', '--', (input['text'] as String?) ?? ''],
      _ => throw _GuiError('unknown action ${input['action']}'),
    };
    final mods = input['modifiers'] as String?;
    if (mods != null && mods.isNotEmpty && !['key', 'key_down', 'key_up', 'type', 'release'].contains(input['action'])) {
      args.addAll(['--mods', mods]);
    }
    await _gui(args);
    if (input['screenshot'] == false) return [_text('done')];
    return _screenshot(target, settleFirst: settle);
  }
}

class _GuiError implements Exception {
  _GuiError(this.message);
  final String message;
}

/// Tools for browsing the web from the sandbox with the wpe add-on (WPE WebKit; turn it on with
/// `addons: {'wpe': {}}` and keep [CollaboConfig.tools] on for its display): the `web` command
/// there, as LLM tools. A browser starts by itself on the first call (the first start in a
/// sandbox takes about a minute: the engine compiles it). Pages come back as text with every
/// link, button and field numbered, which the other tools take as targets; screenshots come back
/// as image blocks. [userAgent], [headers] and [languages] are what the browser starts with; the
/// agent changes them with `web_configure` (for sites that turn the browser away or want a header,
/// a language, a cookie).
///
/// ```dart
/// final web = WebTools(sandbox);
/// // request body: {"tools": [...web.definitions, ...]}
/// // for each tool_use block whose name web.handles(name):
/// final content = await web.callContent(block['name'], block['input']);  // tool_result content blocks
/// ```
class WebTools {
  WebTools(this.sandbox,
      {this.browser = 'web',
      this.maxPageChars = 30000,
      this.maxImageWidth = 1280,
      this.userAgent,
      this.headers = const {},
      this.languages = const []});

  final CollaboCore sandbox;

  /// The browser's name (`web -n NAME`; the program in `gui list`). Each name is a browser of its
  /// own, with its own cookies.
  final String browser;

  /// Pages longer than this (as text) are cut; `web_read` with `max` asks for more.
  final int maxPageChars;
  final int maxImageWidth;

  /// What the browser says it is when it starts: a profile (`safari`, `chrome`, `edge`, `firefox`,
  /// `iphone`, `android`, `default`) or a User-Agent string. Null: its own (WebKit on Linux).
  final String? userAgent;

  /// Headers the browser starts putting on every request it makes (name → value).
  final Map<String, String> headers;

  /// The browser's first preferred languages, e.g. `['ko-KR', 'en']` (Accept-Language,
  /// navigator.languages).
  final List<String> languages;

  static const _names = {
    'web_open', 'web_read', 'web_act', 'web_eval', 'web_screenshot', 'web_info', 'web_history', 'web_configure' //
  };

  bool handles(String name) => _names.contains(name);

  static const _target = {
    'type': 'string',
    'description': 'What to act on: the number [N] web_read gave it, a CSS selector, or the visible text of a link or '
        'button.',
  };

  List<Map<String, Object?>> get definitions => [
        {
          'name': 'web_open',
          'description': 'Open a web page in the sandbox\'s browser and wait until it has loaded, then return it as text '
              '(web_read). A URL, or words to search for.',
          'input_schema': {
            'type': 'object',
            'properties': {
              'url': {'type': 'string', 'description': 'The address (https:// is assumed), or search words.'},
              'timeout_seconds': {'type': 'integer', 'description': 'Give up waiting after this long (default 60).'},
            },
            'required': ['url'],
          },
        },
        {
          'name': 'web_read',
          'description': 'The current page as text, in reading order, with every visible link, button and form field '
              'numbered [N] (targets for web_act). Links show their address.',
          'input_schema': {
            'type': 'object',
            'properties': {
              'max': {'type': 'integer', 'description': 'At most this many characters (default $maxPageChars).'},
              'all': {'type': 'boolean', 'description': 'Include hidden parts of the page too.'},
            },
          },
        },
        {
          'name': 'web_act',
          'description': 'Act on the page as a user would (real pointer and key events), then return what happened; '
              'actions that load another page wait for it. Afterwards web_read shows the new state.',
          'input_schema': {
            'type': 'object',
            'properties': {
              'action': {
                'type': 'string',
                'enum': ['click', 'double_click', 'right_click', 'hover', 'type', 'key', 'select', 'scroll', 'back', 'forward', 'reload', 'wait'],
              },
              'target': _target,
              'text': {'type': 'string', 'description': 'type: the text to type (into target, else where the focus is); '
                  'wait: text to wait for on the page'},
              'keys': {'type': 'string', 'description': 'key: keys in order, separated by spaces, e.g. "Enter", "ctrl+a Backspace", "Tab"'},
              'value': {'type': 'string', 'description': 'select: the option (its text or value)'},
              'direction': {'type': 'string', 'enum': ['down', 'up', 'left', 'right', 'top', 'bottom'], 'description': 'scroll'},
              'amount': {'type': 'integer', 'description': 'scroll: wheel notches (default 3)'},
              'x': {'type': 'integer', 'description': 'click/hover at page coordinates instead of a target'},
              'y': {'type': 'integer'},
            },
            'required': ['action'],
          },
        },
        {
          'name': 'web_eval',
          'description': 'Run JavaScript in the page and return its result (JSON): a script, or a JavaScript file in the '
              'sandbox. For reading what web_read does not show, or checking state; prefer web_act for acting.',
          'input_schema': {
            'type': 'object',
            'properties': {
              'script': {'type': 'string', 'description': 'An expression or statements; the last value is returned.'},
              'file': {
                'type': 'string',
                'description': 'Instead of script: a .js file in the sandbox, run as the body of an async function: '
                    '`return` gives the result, `await` works, `args` holds the arguments.',
              },
              'args': {'type': 'array', 'items': {'type': 'string'}, 'description': 'file: its arguments (strings)'},
            },
          },
        },
        {
          'name': 'web_screenshot',
          'description': 'Look at the page: an image of what the browser shows.',
          'input_schema': {'type': 'object', 'properties': <String, Object?>{}},
        },
        {
          'name': 'web_info',
          'description': 'The browser\'s state: address, title, loading, history, size, the last error or dialog.',
          'input_schema': {'type': 'object', 'properties': <String, Object?>{}},
        },
        {
          'name': 'web_history',
          'description': 'The pages the browser visited, oldest first: time, title and address. To find a page seen '
              'before (web_open its address).',
          'input_schema': {
            'type': 'object',
            'properties': {
              'max': {'type': 'integer', 'description': 'The last this many (default 30).'},
              'filter': {'type': 'string', 'description': 'Only those whose address or title has this text.'},
            },
          },
        },
        {
          'name': 'web_configure',
          'description': 'Change how the browser presents itself, for sites that turn it away (an unsupported browser, a '
              'mobile or desktop only site) or want a header, a language or a cookie. Applies from the next request '
              '(reload: the current page again with it). Returns the browser\'s settings.',
          'input_schema': {
            'type': 'object',
            'properties': {
              'user_agent': {
                'type': 'string',
                'description': 'A profile: safari (the same engine: the closest match), chrome, edge, firefox, iphone, '
                    'android, default (WebKit on Linux); or a whole User-Agent string. The page\'s navigator follows it.',
              },
              'headers': {
                'type': 'object',
                'additionalProperties': {'type': 'string'},
                'description': 'Headers to put on every request (name → value; an empty value takes that header off).',
              },
              'header_host': {'type': 'string', 'description': 'headers and remove_headers: only for this host and its subdomains'},
              'remove_headers': {'type': 'array', 'items': {'type': 'string'}, 'description': 'Headers set before to stop adding.'},
              'languages': {'type': 'string', 'description': 'Preferred languages, e.g. "ko-KR,en" (Accept-Language, navigator.languages).'},
              'cookies': {
                'type': 'array',
                'items': {'type': 'string'},
                'description': 'Cookies to set: "name=value; Domain=example.com; Path=/; Secure" or "a=1; b=2"; for the '
                    'current page\'s site unless cookie_url says.',
              },
              'cookie_url': {'type': 'string', 'description': 'The site the cookies are for.'},
              'reload': {'type': 'boolean', 'description': 'Reload the current page afterwards.'},
            },
          },
        },
      ];

  /// Runs one tool call; returns the tool_result content blocks. Failures come back as text
  /// starting with "Error:".
  Future<List<Map<String, Object?>>> callContent(String name, Map<String, Object?> input) async {
    try {
      switch (name) {
        case 'web_open':
          final opened = await _web(['open', input['url'] as String, if (input['timeout_seconds'] != null) '${input['timeout_seconds']}'],
              timeout: Duration(seconds: ((input['timeout_seconds'] as int?) ?? 60) + 600), allowFailure: true);
          final page = await _web(['read', '$maxPageChars'], allowFailure: true);
          return [_text('${opened.trim()}\n\n$page')];
        case 'web_read':
          final all = input['all'] == true;
          return [_text(await _web(['read', '${(input['max'] as int?) ?? maxPageChars}', if (all) '--all']))];
        case 'web_act':
          return [_text(await _web(_actArgs(input), timeout: const Duration(seconds: 120), allowFailure: true))];
        case 'web_eval':
          final file = input['file'] as String?;
          if (file != null) {
            final args = [for (final a in (input['args'] as List?) ?? const []) '$a'];
            return [_text(await _web(['run', file, ...args], timeout: const Duration(minutes: 3), allowFailure: true))];
          }
          final script = input['script'] as String? ?? (throw _GuiError('web_eval needs a script or a file'));
          return [_text(await _web(['eval', script], allowFailure: true))];
        case 'web_info':
          return [_text(await _web(['info']))];
        case 'web_history':
          final filter = input['filter'] as String?;
          return [
            _text(await _web(['history', '${(input['max'] as int?) ?? 30}', if (filter != null && filter.isNotEmpty) filter],
                allowFailure: true))
          ];
        case 'web_configure':
          return [_text(await _configure(input))];
        case 'web_screenshot':
          await _web(['info']); // a browser must be there
          final r = await sandbox.exec(['gui', 'screenshot', browser, '--idle', '300', '-o', '-', '--max-width', '$maxImageWidth']);
          if (!r.ok) return [_text('Error: ${r.stderrText.trim().replaceFirst('gui: ', '')}')];
          return [
            {
              'type': 'image',
              'source': {'type': 'base64', 'media_type': 'image/png', 'data': base64.encode(r.stdout)},
            },
            _text(r.stderrText.trim()),
          ];
        default:
          return [_text('Error: unknown tool "$name"')];
      }
    } on _GuiError catch (e) {
      return [_text('Error: ${e.message}')];
    } catch (e) {
      return [_text('Error: $e')];
    }
  }

  /// [callContent] as text only (an image becomes a line saying it was taken).
  Future<String> call(String name, Map<String, Object?> input) async {
    final blocks = await callContent(name, input);
    return blocks.map((b) => b['type'] == 'text' ? b['text'] as String : '[screenshot image]').join('\n');
  }

  List<String> _actArgs(Map<String, Object?> input) {
    final action = input['action'] as String;
    final target = input['target'] as String?;
    final at = input['x'] != null && input['y'] != null ? ['${input['x']}', '${input['y']}'] : null;
    String need(String? v, String what) => v ?? (throw _GuiError('$action needs $what'));
    return switch (action) {
      'click' || 'double_click' || 'right_click' || 'hover' => [
          {'double_click': 'dblclick', 'right_click': 'rightclick'}[action] ?? action,
          ...(at ?? [need(target, 'a target (or x and y)')]),
        ],
      'type' => ['type', need(input['text'] as String?, 'text'), if (target != null) target],
      'key' => ['key', ...need(input['keys'] as String?, 'keys').trim().split(RegExp(r'\s+'))],
      'select' => ['select', need(target, 'a target'), need(input['value'] as String?, 'a value')],
      'scroll' => ['scroll', (input['direction'] as String?) ?? 'down', if (input['amount'] != null) '${input['amount']}'],
      'back' || 'forward' || 'reload' => [action],
      'wait' => input['text'] != null ? ['wait', 'text', input['text'] as String] : ['wait', 'load'],
      _ => throw _GuiError('unknown action $action'),
    };
  }

  /// web_configure: each change, then the settings (and failures as they come)
  Future<String> _configure(Map<String, Object?> input) async {
    final out = <String>[];
    Future<void> step(List<String> args, {bool always = false, Duration? timeout}) async {
      final r = await _web(args, allowFailure: true, timeout: timeout ?? const Duration(minutes: 1));
      if (always || r.startsWith('Error')) out.add(r);
    }

    final host = input['header_host'] as String?;
    final scope = [if (host != null && host.isNotEmpty) ...['--host', host]];
    if (input['user_agent'] != null) await step(['ua', input['user_agent'] as String]);
    for (final e in ((input['headers'] as Map?) ?? const {}).entries) {
      await step(['header', 'set', '${e.key}', '${e.value}', ...scope]);
    }
    for (final name in (input['remove_headers'] as List?) ?? const []) {
      await step(['header', 'unset', '$name', ...scope]);
    }
    if (input['languages'] != null) await step(['lang', input['languages'] as String]);
    final cookies = [for (final c in (input['cookies'] as List?) ?? const []) '$c'];
    final url = input['cookie_url'] as String?;
    if (cookies.isNotEmpty) await step(['cookie', 'set', ...cookies, if (url != null) ...['--url', url]], always: true);
    if (input['reload'] == true) await step(['reload'], always: true, timeout: const Duration(minutes: 11));
    out.add(await _web(['settings']));
    return out.join('\n');
  }

  Map<String, Object?> _text(String t) => {'type': 'text', 'text': t.isEmpty ? '(no output)' : t};

  /// what the browser starts with (`web` passes its environment on to a browser it starts)
  Map<String, String> get _env => {
        if (userAgent != null) 'WEB_USER_AGENT': userAgent!,
        if (headers.isNotEmpty) 'WEB_HEADERS': headers.entries.map((e) => '${e.key}: ${e.value}').join('\n'),
        if (languages.isNotEmpty) 'WEB_LANG': languages.join(','),
      };

  Future<String> _web(List<String> args, {Duration timeout = const Duration(minutes: 11), bool allowFailure = false}) async {
    final r = await sandbox.exec(['web', '-n', browser, ...args], env: _env, timeout: timeout);
    if (!r.ok && !allowFailure) {
      final err = r.stderrText.trim();
      throw _GuiError(err.startsWith('web: ') ? err.substring(5) : (err.isEmpty ? 'web ${args.first} failed (${r.exitCode})' : err));
    }
    final out = '${r.stdoutText}${r.stderrText}'.trimRight();
    return r.ok ? out : 'Error (exit ${r.exitCode}): $out';
  }
}

/// Tools for terminal sessions that stay connected, with the c-sh add-on (`addons: {'c-sh': {}}`,
/// bundled with the runtime): SSH, telnet, rlogin, raw TCP, serial lines and local programs,
/// opened once and then driven call by call — the remote shell keeps its directory, environment
/// and whatever program it is in. `term_run` returns a command's output and exit status;
/// `term_input` types and presses keys; `term_screen` shows full-screen programs as text.
///
/// ```dart
/// final term = TermTools(sandbox);
/// // request body: {"tools": [...term.definitions, ...]}
/// // for each tool_use block whose name term.handles(name):
/// final text = await term.call(block['name'], block['input']);  // tool_result content
/// ```
///
/// Passwords given to `term_open` reach `c-sh` in its environment (`--password-env`), never on a
/// command line. For SSH with the host's keys, start the sandbox with its ssh-agent lent
/// (`sshAgent`); the keys then stay on this computer.
class TermTools {
  TermTools(this.sandbox, {this.maxOutputChars = 30000, this.idleMs = 400});

  final CollaboCore sandbox;

  /// Longer output is cut in the middle, so the model sees both ends.
  final int maxOutputChars;

  /// After input, wait until the session has been quiet this long before returning what it
  /// printed (at most 10 s).
  final int idleMs;

  static const _names = {
    'term_open', 'term_run', 'term_input', 'term_read', 'term_screen', 'term_wait', 'term_list', 'term_close', 'term_ports' //
  };

  bool handles(String name) => _names.contains(name);

  static const _name = {'type': 'string', 'description': 'The session\'s name (given to term_open).'};

  List<Map<String, Object?>> get definitions => [
        {
          'name': 'term_open',
          'description': 'Open a terminal session that stays connected between calls: SSH, telnet, rlogin, a raw TCP '
              'port, a serial line, or a program in a terminal in the sandbox. Returns the connection details (for SSH '
              'the host key fingerprint and whether it was new) and what the session printed first (banner, prompt).',
          'input_schema': {
            'type': 'object',
            'properties': {
              'name': {'type': 'string', 'description': 'A short name to refer to the session by, e.g. "web1".'},
              'target': {
                'type': 'string',
                'description': 'ssh://user@host[:port] (or user@host), telnet://[user@]host[:port], '
                    'rlogin://user@host, raw://host:port, serial:/dev/ttyUSB0?baud=115200&parity=none (this '
                    'computer\'s serial ports, as term_ports lists them; serial:usb:VID:PID for a USB adapter by '
                    'identity), or "run" (a shell in the sandbox) / "run:COMMAND" (a program in a terminal).',
              },
              'password': {'type': 'string', 'description': 'SSH password, or the login password for telnet/rlogin/serial.'},
              'user': {'type': 'string', 'description': 'The user, when not in the target.'},
              'identity': {'type': 'string', 'description': 'SSH: a private key file in the sandbox.'},
              'command': {'type': 'string', 'description': 'SSH: run this one command instead of a shell.'},
              'size': {'type': 'string', 'description': 'Terminal size COLSxROWS (default 120x40).'},
              'strict_host_key': {
                'type': 'boolean',
                'description': 'SSH: refuse a host key not already known (default: trust a first-seen key, refuse a '
                    'changed one).',
              },
            },
            'required': ['name', 'target'],
          },
        },
        {
          'name': 'term_run',
          'description': 'Run a command in a session and return its output and exit code, waiting for it to finish. '
              'For shells (sh, bash, zsh, ...); state carries over between calls (cd, variables, sudo). For a '
              'router CLI, a REPL or anything else that is not a POSIX shell, give "prompt". A command still running at '
              'the timeout keeps running: use term_read / term_screen / term_input (e.g. keys "ctrl+c").',
          'input_schema': {
            'type': 'object',
            'properties': {
              'name': _name,
              'command': {'type': 'string'},
              'timeout_seconds': {'type': 'integer', 'description': 'Give up waiting after this long (default 60).'},
              'prompt': {
                'type': 'string',
                'description': 'Not a POSIX shell: a regular expression the prompt line matches, e.g. "[>#] ?\$". The '
                    'output then has no exit code.',
              },
            },
            'required': ['name', 'command'],
          },
        },
        {
          'name': 'term_input',
          'description': 'Type into a session and/or press keys, as a person at the terminal would (answer a prompt, '
              'drive a full-screen program, interrupt). Returns what the session printed in response.',
          'input_schema': {
            'type': 'object',
            'properties': {
              'name': _name,
              'text': {'type': 'string', 'description': 'Text to type.'},
              'enter': {'type': 'boolean', 'description': 'Press Enter after the text (default true when text is given).'},
              'keys': {
                'type': 'string',
                'description': 'Keys to press after the text, separated by spaces: Enter Tab Esc Up Down Left Right '
                    'Home End PageUp PageDown Backspace Delete F1..F12, ctrl+c, ctrl+d, alt+x, shift+Tab, ...',
              },
            },
            'required': ['name'],
          },
        },
        {
          'name': 'term_read',
          'description': 'What the session printed since the last term_read / term_run / term_input, as plain text.',
          'input_schema': {
            'type': 'object',
            'properties': {
              'name': _name,
              'wait_ms': {'type': 'integer', 'description': 'If nothing new yet, wait up to this long for output.'},
            },
            'required': ['name'],
          },
        },
        {
          'name': 'term_screen',
          'description': 'The session\'s screen as a person would see it now: for full-screen programs (top, vi, menus).',
          'input_schema': {
            'type': 'object',
            'properties': {'name': _name},
            'required': ['name'],
          },
        },
        {
          'name': 'term_wait',
          'description': 'Wait until the session\'s output shows a text or matches a regular expression, or goes quiet.',
          'input_schema': {
            'type': 'object',
            'properties': {
              'name': _name,
              'text': {'type': 'string'},
              'regex': {'type': 'string'},
              'idle_ms': {'type': 'integer', 'description': 'Until no output for this long.'},
              'timeout_seconds': {'type': 'integer', 'description': 'Default 30.'},
            },
            'required': ['name'],
          },
        },
        {
          'name': 'term_list',
          'description': 'The open sessions: name, target, state, age.',
          'input_schema': {'type': 'object', 'properties': <String, Object?>{}},
        },
        {
          'name': 'term_ports',
          'description': 'The serial ports of the computer the sandbox runs on (USB serial adapters with their '
              'vendor:product IDs and serial numbers, on-board ports), and whether the sandbox may open each.',
          'input_schema': {'type': 'object', 'properties': <String, Object?>{}},
        },
        {
          'name': 'term_close',
          'description': 'Close a session (the connection, or the program).',
          'input_schema': {
            'type': 'object',
            'properties': {'name': _name},
            'required': ['name'],
          },
        },
      ];

  /// Runs one tool call and returns the text for the tool_result block. Failures come back as
  /// text starting with "Error:", so the model can react to them.
  Future<String> call(String name, Map<String, Object?> input) async {
    try {
      final session = input['name'] as String?;
      String need() => session ?? (throw _GuiError('$name needs a name'));
      switch (name) {
        case 'term_open':
          final env = <String, String>{};
          final args = ['open', need(), input['target'] as String? ?? (throw _GuiError('term_open needs a target'))];
          args.addAll(['--size', (input['size'] as String?) ?? '120x40']);
          if (input['user'] != null) args.addAll(['--user', input['user'] as String]);
          if (input['identity'] != null) args.addAll(['--identity', input['identity'] as String]);
          if (input['command'] != null) args.addAll(['--command', input['command'] as String]);
          if (input['strict_host_key'] == true) args.add('--strict');
          if (input['password'] != null) {
            env['CSH_PASSWORD'] = input['password'] as String;
            args.addAll(['--password-env', 'CSH_PASSWORD']);
          }
          final opened = await _csh(args, env: env, timeout: const Duration(minutes: 2));
          if (opened.startsWith('Error')) return opened;
          await _csh(['wait', need(), 'idle', '$idleMs', '--timeout', '10']);
          final first = await _csh(['read', need()]);
          return '$opened\n\n${_cut(first)}'.trimRight();
        case 'term_run':
          final seconds = (input['timeout_seconds'] as int?) ?? 60;
          final args = ['run', need(), input['command'] as String? ?? (throw _GuiError('term_run needs a command')),
            '--timeout', '$seconds'];
          if (input['prompt'] != null) args.addAll(['--prompt', input['prompt'] as String]);
          final r = await sandbox.exec(['c-sh', ...args], timeout: Duration(seconds: seconds + 30));
          final out = '${r.stderrText}${r.stdoutText}'.trimRight();
          if (r.exitCode == 3 && r.stderrText.contains('timed out')) return _cut(out);
          if (r.exitCode == 4 || r.exitCode == 5 || r.exitCode == 2) return 'Error: ${out.replaceFirst('c-sh: ', '')}';
          final status = input['prompt'] != null ? '' : 'exit code: ${r.exitCode}\n';
          return '$status${_cut(out)}'.trimRight();
        case 'term_input':
          final text = input['text'] as String?;
          final keys = (input['keys'] as String?)?.trim();
          if (text == null && (keys == null || keys.isEmpty)) throw _GuiError('term_input needs text or keys');
          if (text != null) {
            final enter = (input['enter'] as bool?) ?? true;
            final r = await _csh([enter ? 'enter' : 'send', need(), _escape(text)]);
            if (r.startsWith('Error')) return r;
          }
          if (keys != null && keys.isNotEmpty) {
            final r = await _csh(['key', need(), ...keys.split(RegExp(r'\s+'))]);
            if (r.startsWith('Error')) return r;
          }
          await _csh(['wait', need(), 'idle', '$idleMs', '--timeout', '10']);
          return _cut(await _csh(['read', need()]));
        case 'term_read':
          return _cut(await _csh(['read', need(), if (input['wait_ms'] != null) ...['--timeout', '${input['wait_ms']}']]));
        case 'term_screen':
          return await _csh(['screen', need()]);
        case 'term_wait':
          final cond = input['text'] != null
              ? ['text', input['text'] as String]
              : input['regex'] != null
                  ? ['regex', input['regex'] as String]
                  : ['idle', '${(input['idle_ms'] as int?) ?? 500}'];
          final seconds = (input['timeout_seconds'] as int?) ?? 30;
          final r = await sandbox.exec(['c-sh', 'wait', need(), ...cond, '--timeout', '$seconds'],
              timeout: Duration(seconds: seconds + 30));
          if (r.ok) return 'ok\n${_cut(await _csh(['read', need()]))}'.trimRight();
          return r.exitCode == 3 ? 'timed out; the output so far:\n${_cut(await _csh(['read', need()]))}' : 'Error: ${r.stderrText.trim()}';
        case 'term_list':
          return await _csh(['list']);
        case 'term_close':
          return await _csh(['close', need()]);
        case 'term_ports':
          return await _csh(['ports']);
        default:
          return 'Error: unknown tool "$name"';
      }
    } on _GuiError catch (e) {
      return 'Error: ${e.message}';
    } catch (e) {
      return 'Error: $e';
    }
  }

  /// `c-sh send/enter` read backslash escapes; text from the model is literal.
  String _escape(String text) => text.replaceAll('\\', '\\\\');

  String _cut(String text) {
    if (text.length <= maxOutputChars) return text;
    final half = maxOutputChars ~/ 2;
    return '${text.substring(0, half)}\n… [${text.length - maxOutputChars} characters omitted] …\n${text.substring(text.length - half)}';
  }

  Future<String> _csh(List<String> args, {Map<String, String>? env, Duration timeout = const Duration(minutes: 2)}) async {
    final r = await sandbox.exec(['c-sh', ...args], env: env, timeout: timeout);
    final out = '${r.stdoutText}${r.stderrText}'.trimRight();
    if (r.ok) return out;
    return 'Error (exit ${r.exitCode}): ${out.replaceFirst('c-sh: ', '')}';
  }
}

/// Tools for verified command-line cheat sheets, with the guided-arrow add-on
/// (`addons: {'guided-arrow': {}}`; not bundled with the runtime: `launcher --addons get
/// guided-arrow` puts it there): tldr pages and the sheets cheat.sh serves, offline, from reviewed
/// upstream repositories at a pinned commit — examples to trust rather than to find with a web
/// search. `cheat_lookup` shows a command's pages (only the
/// examples that mention some words, if given), `cheat_search` finds examples by task across every
/// sheet, `cheat_info` says where a page came from (upstream URL at the commit, license).
///
/// ```dart
/// final cheat = CheatTools(sandbox);
/// // request body: {"tools": [...cheat.definitions, ...]}
/// // for each tool_use block whose name cheat.handles(name):
/// final text = await cheat.call(block['name'], block['input']);  // tool_result content
/// ```
///
/// Commands come back as the sheets write them: in tldr's, `{{...}}` marks a value to fill in.
/// The pages are English (the add-on's archive carries tldr's English pages only).
///
/// With [allowEdits] the model also gets `cheat_add` and `cheat_remove`, to keep examples it
/// found to work as sheets of its own: shown marked `[local]`, before the verified ones. They
/// are files in the add-on's `sheets` folder; to keep them past the sandbox, mount a folder and
/// name it there:
///
/// ```dart
/// mounts: [Mount(hostPath: 'cheat-sheets', guestPath: '/sheets')],
/// addons: {'guided-arrow': {'sheets': '/sheets'}},
/// ```
///
/// Without that they are in the sandbox's home, gone when it stops (`cheat_add` says so).
class CheatTools {
  CheatTools(this.sandbox, {this.allowEdits = false, this.maxOutputChars = 20000});

  final CollaboCore sandbox;

  /// Offer `cheat_add` and `cheat_remove` too.
  final bool allowEdits;

  /// Longer output is cut at the end (pages are in order of relevance).
  final int maxOutputChars;

  static const _names = {'cheat_lookup', 'cheat_search', 'cheat_info'};
  static const _editNames = {'cheat_add', 'cheat_remove'};

  bool handles(String name) => _names.contains(name) || (allowEdits && _editNames.contains(name));

  static const _common = {
    'platform': {
      'type': 'string',
      'description': 'tldr platform looked in first: linux (the default), osx, windows, freebsd, ... (then common).',
    },
    'source': {
      'type': 'string',
      'enum': ['tldr', 'cheat.sheets', 'cheatsheets', 'local'],
      'description': 'Only this source (default: all of them; local: the sheets added with cheat_add, shown first).',
    },
  };

  List<Map<String, Object?>> get definitions => [
        {
          'name': 'cheat_lookup',
          'description': 'Show verified cheat sheets for a command-line tool: its tldr page and cheat.sh\'s sheets '
              '(each headed "=== NAME [SOURCE: PLATFORM] ==="; descriptions are # comments, commands plain lines). '
              'With "words", only the examples that mention them. "git commit" finds git-commit; "python/lambda" is a '
              'programming language sheet ("python/" lists them). An unknown name returns the closest names and '
              'the best matching examples instead.',
          'input_schema': {
            'type': 'object',
            'properties': {
              'name': {'type': 'string', 'description': 'The command, e.g. "tar", "git commit", "python/lambda".'},
              'words': {'type': 'string', 'description': 'Only examples mentioning these words, e.g. "extract gz".'},
              ..._common,
            },
            'required': ['name'],
          },
        },
        {
          'name': 'cheat_search',
          'description': 'Find the best verified command examples for a task across every cheat sheet (tldr, '
              'cheat.sh\'s), e.g. "find files modified in the last day", "convert video to gif". Returns the '
              'examples grouped by page, best first; look a command up with cheat_lookup for all of its page.',
          'input_schema': {
            'type': 'object',
            'properties': {
              'query': {'type': 'string', 'description': 'What to do, in words.'},
              'limit': {'type': 'integer', 'description': 'How many examples (default 10).'},
              ..._common,
            },
            'required': ['query'],
          },
        },
        {
          'name': 'cheat_info',
          'description': 'Where a cheat sheet came from, to cite or check it: for each of the command\'s pages its '
              'upstream repository, path, commit, URL at that commit, license and git blob id. Without a name: the '
              'sources, their commits and licenses, and the archive\'s size.',
          'input_schema': {
            'type': 'object',
            'properties': {
              'name': {'type': 'string', 'description': 'The command (optional).'},
            },
          },
        },
        if (allowEdits) ...[
          {
            'name': 'cheat_add',
            'description': 'Keep a command example that worked as a cheat sheet of your own: from then on it is shown '
                '(marked [local]) before the verified sheets whenever that command is looked up, and found by '
                'cheat_search. Add only what you have run and checked, one example per call; the same command '
                'twice is kept once.',
            'input_schema': {
              'type': 'object',
              'properties': {
                'name': {'type': 'string', 'description': 'The sheet: the command, e.g. "kubectl-secret", "az keyvault", "tar".'},
                'description': {'type': 'string', 'description': 'What the example does, e.g. "Read a secret\'s value:".'},
                'command': {'type': 'string', 'description': 'The command line(s), with {{...}} around values to fill in.'},
              },
              'required': ['name', 'description', 'command'],
            },
          },
          {
            'name': 'cheat_remove',
            'description': 'Remove a cheat sheet of your own (added with cheat_add), or with "words" only its examples '
                'that mention them all (a wrong or outdated one). The verified sheets cannot be removed.',
            'input_schema': {
              'type': 'object',
              'properties': {
                'name': {'type': 'string', 'description': 'The sheet, as given to cheat_add.'},
                'words': {'type': 'string', 'description': 'Only the examples mentioning these words (optional).'},
              },
              'required': ['name'],
            },
          },
        ],
      ];

  /// Runs one tool call and returns the text for the tool_result block. Failures come back as
  /// text starting with "Error:"; a name or task that matched nothing says so, with what came
  /// closest.
  Future<String> call(String name, Map<String, Object?> input) async {
    try {
      final opts = <String>[
        if (input['platform'] case final String p when p.isNotEmpty) ...['--platform', p],
        if (input['source'] case final String s when s.isNotEmpty) ...['--from', s],
      ];
      List<String> words(String? text) => (text ?? '').split(RegExp(r'\s+')).where((w) => w.isNotEmpty).toList();
      switch (name) {
        case 'cheat_lookup':
          final topic = words(input['name'] as String?);
          if (topic.isEmpty) throw _GuiError('cheat_lookup needs a name');
          return await _run([...opts, '--', ...topic, ...words(input['words'] as String?)]);
        case 'cheat_search':
          final query = words(input['query'] as String?);
          if (query.isEmpty) throw _GuiError('cheat_search needs a query');
          final limit = input['limit'] as int?;
          return await _run([...opts, '-n', '${limit ?? 10}', '-s', '--', ...query]);
        case 'cheat_info':
          return await _run([...opts, '--info', '--', ...words(input['name'] as String?)]);
        case 'cheat_add' when allowEdits:
          final fields = [for (final k in ['name', 'description', 'command']) ((input[k] as String?) ?? '').trim()];
          if (fields.any((f) => f.isEmpty)) throw _GuiError('cheat_add needs a name, a description and a command');
          return await _run(['--add', '--', ...fields]);
        case 'cheat_remove' when allowEdits:
          final sheet = ((input['name'] as String?) ?? '').trim();
          if (sheet.isEmpty) throw _GuiError('cheat_remove needs a name');
          return await _run(['--remove', '--', sheet, ...words(input['words'] as String?)]);
        default:
          return 'Error: unknown tool "$name"';
      }
    } on _GuiError catch (e) {
      return 'Error: ${e.message}';
    } catch (e) {
      return 'Error: $e';
    }
  }

  Future<String> _run(List<String> args) async {
    final r = await sandbox.exec(['guided-arrow', '--color', 'never', ...args], timeout: const Duration(minutes: 2));
    final out = r.stdoutText.trimRight();
    final note = r.stderrText.trim().replaceAll('guided-arrow: ', '');
    if (r.ok) return _cut(note.isEmpty ? out : '$note\n\n$out');
    // 1: nothing by that name or for those words; what came closest follows.
    if (r.exitCode == 1) return _cut('Not found: $note${out.isEmpty ? '' : '\n\n$out'}');
    return 'Error (exit ${r.exitCode}): ${note.isEmpty ? out : note}';
  }

  String _cut(String text) {
    if (text.length <= maxOutputChars) return text;
    return '${text.substring(0, maxOutputChars)}\n… [${text.length - maxOutputChars} more characters]';
  }
}
