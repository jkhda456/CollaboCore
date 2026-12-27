// Runs against a real packaged runtime. Point COLLABO_CORE_RUNTIME at dist/runtime (or at a
// collabo-core-<platform> folder):  COLLABO_CORE_RUNTIME=../../dist/runtime dart test
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:collabo_core/collabo_core.dart';
import 'package:test/test.dart';

void main() {
  late Directory tmp;
  late Directory work;
  late CollaboCore sandbox;
  final permissions = <PermissionRequest>[];
  final network = <NetworkEvent>[];

  setUpAll(() async {
    tmp = Directory.systemTemp.createTempSync('collabo-dart-');
    work = Directory('${tmp.path}/work')..createSync();
    File('${work.path}/input.txt').writeAsStringSync('from the host\n');
    sandbox = await CollaboCore.start(CollaboConfig(
      cpus: 2,
      quiet: true,
      mounts: [Mount(hostPath: work.path, guestPath: '/work')],
      network: const NetworkPolicy(allow: ['example.com'], deny: ['evil.example.com']),
      hostExec: HostExecPolicy.ask,
      hostFunctions: ['app.version', 'app.broken'],
    ));
    sandbox.networkEvents.listen(network.add);
    sandbox.onHostCall('app.version', (args) async => {'version': '1.2.3', 'asked': args['who']});
    sandbox.onHostCall('app.broken', (args) async => throw HostCallFailure('not today'));
    // The host program used in the tests is the Dart binary running them: it exists on every
    // platform (there is no `echo` executable on Windows). Allowed only when asked for its
    // version, which is how the two cases below tell themselves apart.
    sandbox.onPermission = (request) async {
      permissions.add(request);
      return request.argv.contains('--version');
    };
  });

  tearDownAll(() async {
    await sandbox.stop();
    tmp.deleteSync(recursive: true);
  });

  test('runtime is located for this platform', () {
    expect(sandbox.runtime.platform, CollaboRuntime.currentPlatform);
    expect(() => CollaboRuntime.locate(directory: '/nonexistent'), throwsA(isA<StateError>()));
  });

  group('exec', () {
    test('run: shell command, exit code, stdout, stderr', () async {
      final r = await sandbox.run('echo hello; echo oops >&2; exit 5');
      expect(r.exitCode, 5);
      expect(r.stdoutText, 'hello\n');
      expect(r.stderrText, 'oops\n');
      expect(r.ok, isFalse);
    });

    test('exec: argv, cwd, env, binary stdin', () async {
      final data = Uint8List.fromList(List.generate(5000, (i) => i % 256));
      final r = await sandbox.exec(['sh', '-c', 'pwd; echo \$GREETING; wc -c'], cwd: '/work', env: {'GREETING': 'hi'}, stdin: data);
      expect(r.stdoutText, '/work\nhi\n5000\n');
    });

    test('streaming output with onOutput', () async {
      final chunks = <String>[];
      final r = await sandbox.run('for i in 1 2 3; do echo tick\$i; sleep 0.2; done',
          onOutput: (stream, data) => chunks.add('$stream:${utf8.decode(data)}'));
      expect(chunks.join(), contains('stdout:tick1'));
      expect(chunks.length, greaterThanOrEqualTo(2));
      expect(r.stdoutText, 'tick1\ntick2\ntick3\n');
    });

    test('timeout kills the command', () async {
      final r = await sandbox.run('sleep 20', timeout: const Duration(milliseconds: 600));
      expect(r.timedOut, isTrue);
      expect(r.exitCode, isNull);
    });

    test('python in the sandbox', () async {
      final r = await sandbox.exec(['python3', '-c', 'import json; print(json.dumps({"n": 6*7}))']);
      expect(jsonDecode(r.stdoutText), {'n': 42});
    });
  });

  group('files', () {
    test('writeFile / readFile / writeText / readText', () async {
      await sandbox.writeText('/tmp/d/notes.txt', 'héllo 한글\n');
      expect(await sandbox.readText('/tmp/d/notes.txt'), 'héllo 한글\n');
      final bin = Uint8List.fromList([0, 255, 7, 10, 13]);
      await sandbox.writeFile('/tmp/d/x.bin', bin, mode: 0x1ed);
      expect(await sandbox.readFile('/tmp/d/x.bin'), bin);
      expect((await sandbox.run('stat -c %a /tmp/d/x.bin')).stdoutText.trim(), '755');
      expect(sandbox.readFile('/missing'), throwsA(isA<CollaboException>()));
    });

    test('the mounted folder is shared both ways', () async {
      expect(await sandbox.readText('/work/input.txt'), 'from the host\n');
      await sandbox.writeText('/work/result/answer.txt', '42\n');
      expect(File('${work.path}/result/answer.txt').readAsStringSync(), '42\n');
    });

    test('exportZip writes the folder as a zip', () async {
      final out = '${tmp.path}/work.zip';
      final entries = await sandbox.exportZip('/work', out);
      expect(entries, greaterThanOrEqualTo(3));
      final bytes = File(out).readAsBytesSync();
      expect(bytes.sublist(0, 4), [0x50, 0x4b, 0x03, 0x04]);
    });
  });

  group('network', () {
    test('refused hosts are reported as events, with the reason', () async {
      final r = await sandbox.run('hfetch https://not-allowed.example.org/');
      expect(r.exitCode, 2);
      expect(r.stderrText, contains('not in the allow list'));
      await Future<void>.delayed(const Duration(milliseconds: 100));
      expect(network.where((e) => e.blocked && e.url == 'https://not-allowed.example.org/'), isNotEmpty);
    });

    test('updatePolicy takes effect for the next request', () async {
      await sandbox.updatePolicy(network: const NetworkPolicy(allow: ['*'], deny: ['not-allowed.example.org']));
      final r = await sandbox.run('hfetch https://not-allowed.example.org/');
      expect(r.stderrText, contains('matches the deny rule'));
      await sandbox.updatePolicy(network: const NetworkPolicy(allow: ['example.com'], deny: ['evil.example.com']));
    });

    test('privateNetworks refuses the private networks, or everything else', () async {
      await sandbox.updatePolicy(network: const NetworkPolicy(privateNetworks: PrivateNetworks.deny));
      var r = await sandbox.run('hfetch http://10.0.0.1/');
      expect(r.exitCode, 2);
      expect(r.stderrText, contains('10.0.0.1 is in a private network (privateNetworks is deny)'));
      await sandbox.updatePolicy(network: const NetworkPolicy(privateNetworks: PrivateNetworks.only));
      r = await sandbox.run('hfetch http://1.1.1.1/');
      expect(r.stderrText, contains('1.1.1.1 is not in a private network (privateNetworks is only)'));
      await sandbox.updatePolicy(network: const NetworkPolicy(allow: ['example.com'], deny: ['evil.example.com']));
    });
  });

  group('host access', () {
    test('app functions: result and failure', () async {
      final ok = await sandbox.run("hostcall app.version '{\"who\":\"agent\"}'");
      expect(jsonDecode(ok.stdoutText), {'version': '1.2.3', 'asked': 'agent'});
      final bad = await sandbox.run('hostcall app.broken');
      expect(bad.exitCode, 1);
      expect(bad.stderrText, contains('failed: not today'));
    });

    test('host programs go through onPermission: allowed and refused', () async {
      final program = Platform.resolvedExecutable;
      final ok = await sandbox.exec(['hostcall', '--exec', '--', program, '--version']);
      expect(ok.exitCode, 0);
      expect('${ok.stdoutText}${ok.stderrText}', contains('Dart SDK version'));
      final no = await sandbox.exec(['hostcall', '--exec', '--', program, 'help']);
      expect(no.exitCode, 1);
      expect(no.stderrText, contains('denied'));
      expect(permissions.map((p) => p.argv.first).toSet(), {program});
      expect(permissions.first.kind, 'exec');
    });
  });

  group('agent tools', () {
    test('definitions are Anthropic tool schemas', () {
      final tools = SandboxTools(sandbox);
      final names = tools.definitions.map((t) => t['name']).toList();
      expect(names, ['run_command', 'read_file', 'write_file', 'list_directory']);
      for (final t in tools.definitions) {
        expect(t['description'], isA<String>());
        expect((t['input_schema'] as Map)['type'], 'object');
      }
    });

    test('a small agent loop: write, run, read, list', () async {
      final tools = SandboxTools(sandbox, workdir: '/work');
      expect(await tools.call('write_file', {'path': 'hello.py', 'content': 'print("hi from", __name__)\n'}), contains('wrote'));
      final run = await tools.call('run_command', {'command': 'python3 hello.py > out.txt; cat out.txt'});
      expect(run, contains('exit code: 0'));
      expect(run, contains('hi from __main__'));
      expect(await tools.call('read_file', {'path': 'out.txt'}), 'hi from __main__\n');
      expect(await tools.call('list_directory', {}), contains('hello.py'));
      expect(File('${work.path}/hello.py').existsSync(), isTrue, reason: 'the agent worked in the shared folder');
      expect(await tools.call('read_file', {'path': 'missing.txt'}), startsWith('Error:'));
      expect(await tools.call('nope', {}), startsWith('Error: unknown tool'));
    });

    test('long output is cut in the middle', () async {
      final tools = SandboxTools(sandbox, maxOutputChars: 200);
      final out = await tools.call('run_command', {'command': 'seq 1 5000', 'cwd': '/'});
      expect(out, contains('characters omitted'));
      expect(out, contains('\n1\n'));
      expect(out.trim(), endsWith('5000'));
    });
  });

  group('gui tools', () {
    late CollaboCore gs;
    setUpAll(() async {
      gs = await CollaboCore.start(CollaboConfig(
        cpus: 2,
        quiet: true,
        python: false,
        networkEnabled: false,
        gui: const GuiSettings(maxSize: '800x600'),
      ));
    });
    tearDownAll(() => gs.stop());

    int pngWidth(Map<String, Object?> block) {
      final png = base64.decode((block['source'] as Map)['data'] as String);
      expect(png.sublist(1, 4), 'PNG'.codeUnits);
      return ByteData.sublistView(png, 16, 20).getUint32(0);
    }

    test('start a program, look at it, click and type, clipboard, resize, close', () async {
      final gui = GuiTools(gs, workdir: '/', maxImageWidth: 320);
      expect(gui.definitions.map((t) => t['name']), ['gui_run', 'gui_list', 'gui_screenshot', 'gui_input', 'gui_clipboard', 'gui_window']);
      expect(gui.handles('gui_run'), isTrue);
      expect(gui.handles('run_command'), isFalse);
      expect(await gui.call('gui_run', {'command': 'gui-demo --title Dart', 'name': 'demo', 'size': '640x400'}), contains('demo is up'));
      expect(await gui.call('gui_list', {}), contains('demo:1'));

      final shot = await gui.callContent('gui_screenshot', {'target': 'demo'});
      expect(shot.first['type'], 'image');
      expect(pngWidth(shot.first), 320, reason: 'scaled to maxImageWidth');
      expect(shot.last['text'], allOf(contains('640x400'), contains('shown at 320x200'), contains('title: Dart')));

      // The button is at (100, 60) on the canvas: (50, 30) in the half-size screenshot.
      final after = await gui.callContent('gui_input', {'target': 'demo', 'action': 'click', 'x': 50, 'y': 30});
      expect(after.first['type'], 'image');
      final logs = await gui.call('gui_window', {'target': 'demo', 'action': 'logs'});
      expect(logs, allOf(contains('button 1 down 100,60'), contains('clicked 1')));

      // ctrl+click (the demo counts it as ten), keys held across calls, letting go of them.
      await gui.call('gui_input', {'target': 'demo', 'action': 'click', 'x': 50, 'y': 30, 'modifiers': 'ctrl', 'screenshot': false});
      await gui.call('gui_input', {'target': 'demo', 'action': 'key_down', 'keys': 'shift', 'screenshot': false});
      await gui.call('gui_input', {'target': 'demo', 'action': 'mouse_down', 'x': 40, 'y': 150, 'screenshot': false});
      expect(await gui.call('gui_window', {'target': 'demo', 'action': 'logs'}), allOf(contains('clicked 11'), contains('button 1 down 80,300 mods=0x1')));
      await gui.call('gui_input', {'target': 'demo', 'action': 'release', 'screenshot': false});
      final info = (await gs.exec(['gui', 'info', 'demo'])).stdoutText;
      expect(info, contains('"buttons":0,"modifiers":0'));
      // Hangul through a Korean input method's composition.
      await gui.call('gui_input', {'target': 'demo', 'action': 'type', 'text': '한', 'ime': true, 'screenshot': false});
      expect(await gui.call('gui_window', {'target': 'demo', 'action': 'logs'}), contains('preedit "하" 3 3\ntext "한"'));
      await gui.call('gui_input', {'target': 'demo', 'action': 'key', 'keys': 'ctrl+l', 'screenshot': false});
      expect(await gui.call('gui_input', {'target': 'demo', 'action': 'type', 'text': 'hi 안녕', 'screenshot': false}), 'done');
      await gui.call('gui_input', {'target': 'demo', 'action': 'key', 'keys': 'ctrl+c', 'screenshot': false});
      expect(await gui.call('gui_clipboard', {'action': 'get'}), 'hi 안녕');
      expect(await gui.call('gui_clipboard', {'action': 'set', 'text': 'from dart'}), 'clipboard set');
      // Pasting asks the clipboard and the answer comes later, as in any toolkit: Return after.
      await gui.call('gui_input', {'target': 'demo', 'action': 'key', 'keys': 'ctrl+l ctrl+v', 'screenshot': false});
      await gui.call('gui_input', {'target': 'demo', 'action': 'key', 'keys': 'Return', 'screenshot': false});
      expect(await gui.call('gui_window', {'target': 'demo', 'action': 'logs'}), contains('enter "from dart"'));

      expect(await gui.call('gui_window', {'target': 'demo', 'action': 'resize', 'size': '9999x9999'}), '800x600', reason: 'held to maxSize');
      expect(await gui.call('gui_screenshot', {'target': 'nosuch'}), startsWith('Error: no program named nosuch'));
      expect(await gui.call('gui_input', {'target': 'demo', 'action': 'drag', 'x': 1}), startsWith('Error: y is needed'));
      await gui.call('gui_window', {'target': 'demo', 'action': 'close'});
      expect((await gs.exec(['gui', 'wait', 'demo', '--exit'])).stdoutText.trim(), 'exited(0)');
    });
  });

  group('console and shutdown', () {
    test('console is the guest shell', () async {
      final text = StringBuffer();
      final sub = sandbox.console.listen((d) => text.write(utf8.decode(d, allowMalformed: true)));
      await sandbox.writeConsole('echo from-console-\$((40+2))\n');
      for (var i = 0; i < 50 && !text.toString().contains('from-console-42'); i++) {
        await Future<void>.delayed(const Duration(milliseconds: 100));
      }
      await sub.cancel();
      expect(text.toString(), contains('from-console-42'));
    });

    test('limits go to the runtime only when they are set', () {
      expect(const CollaboConfig().toJson().keys.where((key) => key == 'memory' || key.startsWith('disk')), isEmpty);
      final disk = const CollaboConfig(diskWriteTotal: 5 << 30, diskWriteRate: 1 << 20).toJson();
      expect((disk['diskWriteTotal'], disk['diskWriteRate']), (5368709120, 1048576));
      expect(const NetworkPolicy().toJson().keys, isNot(anyOf(contains('dataTotal'), contains('downloadRate'), contains('uploadRate'))));
      final network = const NetworkPolicy(dataTotal: 1 << 30, downloadRate: 1 << 20, uploadRate: 20480).toJson();
      expect((network['dataTotal'], network['downloadRate'], network['uploadRate']), (1073741824, 1048576, 20480));
      expect(const CollaboConfig(memory: 2 << 30).toJson()['memory'], 2147483648);
    });

    test('sharedMemory goes to the runtime only when it is off', () {
      expect(const CollaboConfig().toJson().containsKey('sharedMemory'), isFalse);
      expect(const CollaboConfig(sharedMemory: false).toJson()['sharedMemory'], isFalse);
    });

    test('allowOutsideLinks goes to the runtime only when it is on', () {
      expect(const CollaboConfig().toJson().containsKey('allowOutsideLinks'), isFalse);
      expect(const CollaboConfig(allowOutsideLinks: true).toJson()['allowOutsideLinks'], isTrue);
    });

    test('a second sandbox starts and stops independently', () async {
      final other = await CollaboCore.start(const CollaboConfig(cpus: 1, python: false, networkEnabled: false, quiet: true));
      expect((await other.run('uname -n')).stdoutText.trim(), 'collabo');
      expect((await other.run('hfetch https://example.com/')).exitCode, isNot(0), reason: 'no network in this one');
      final exit = await other.stop();
      expect(exit.reason, 'stopped');
      expect(other.run('true'), throwsA(isA<CollaboException>()));
      expect((await sandbox.run('echo still-alive')).stdoutText, 'still-alive\n');
    });

    test('shutdown in the guest ends that sandbox with reason poweroff', () async {
      final other = await CollaboCore.start(const CollaboConfig(cpus: 1, python: false, networkEnabled: false, quiet: true));
      await other.writeConsole('shutdown\n');
      final exit = await other.done.timeout(const Duration(seconds: 30));
      expect(exit.reason, 'poweroff');
      expect(other.run('true'), throwsA(isA<CollaboException>()));
      expect((await sandbox.run('echo still-alive')).stdoutText, 'still-alive\n');
    });
  });

  // The guided-arrow add-on is not bundled: these run with a runtime that has it in
  // app/images/addons, and are skipped otherwise.
  group('cheat tools', () {
    final hasGa = File('${CollaboRuntime.locate().directory}/app/images/addons/guided-arrow.cpio').existsSync();
    late CollaboCore cs;
    late CheatTools cheat;
    setUpAll(() async {
      if (!hasGa) return;
      cs = await CollaboCore.start(CollaboConfig(
          cpus: 2, quiet: true, python: false, networkEnabled: false, addons: const {'guided-arrow': {}}));
      cheat = CheatTools(cs);
    });
    tearDownAll(() async {
      if (hasGa) await cs.stop();
    });

    test('definitions are Anthropic tool schemas', () {
      final t = CheatTools(sandbox);
      expect(t.definitions.map((d) => d['name']), containsAll(['cheat_lookup', 'cheat_search', 'cheat_info']));
      for (final d in t.definitions) {
        expect(d['input_schema'], isA<Map>());
        expect(t.handles(d['name'] as String), isTrue);
      }
    });

    test('lookup, only some examples, a platform, search, provenance, a name that is not there', () async {
      if (!hasGa) {
        markTestSkipped('no guided-arrow add-on in the runtime');
        return;
      }
      final tar = await cheat.call('cheat_lookup', {'name': 'tar'});
      expect(tar, contains('=== tar [tldr: common] ==='));
      expect(tar, contains('tar xvf {{path/to/source.tar.ext}}'));
      expect(tar, contains('=== tar [cheat.sheets] ==='));
      final gz = await cheat.call('cheat_lookup', {'name': 'tar', 'words': 'extract gz'});
      expect(gz, contains('tar -xzvf /path/to/foo.tgz'));
      expect(gz, isNot(contains('tar cf ')));
      final commit = await cheat.call('cheat_lookup', {'name': 'git commit', 'source': 'tldr'});
      expect(commit, startsWith('=== git-commit [tldr: common] ==='));
      expect(await cheat.call('cheat_lookup', {'name': 'cal', 'platform': 'osx'}), contains('=== cal [tldr: osx] ==='));
      final found = await cheat.call('cheat_search', {'query': 'find files modified in the last day', 'limit': 5});
      expect(found, contains('-mtime'));
      final info = await cheat.call('cheat_info', {'name': 'tar'});
      expect(info, contains('path:     pages/common/tar.md'));
      expect(info, contains('license:  CC-BY-4.0'));
      expect(await cheat.call('cheat_info', {}), contains('tldr-pages/tldr at '));
      final none = await cheat.call('cheat_lookup', {'name': 'tarr'});
      expect(none, startsWith('Not found: no page named "tarr"'));
      expect(none, contains('close: tar'));
      expect(await cheat.call('cheat_search', {'query': 'qqqqzzzz'}), startsWith('Not found:'));
      expect(await cheat.call('cheat_lookup', {}), startsWith('Error:'));
    });

    test('allowEdits: an example of its own, shown first, then removed', () async {
      expect(CheatTools(sandbox).handles('cheat_add'), isFalse);
      expect(CheatTools(sandbox).definitions.map((d) => d['name']), isNot(contains('cheat_add')));
      expect(CheatTools(sandbox, allowEdits: true).definitions.map((d) => d['name']), containsAll(['cheat_add', 'cheat_remove']));
      if (!hasGa) {
        markTestSkipped('no guided-arrow add-on in the runtime');
        return;
      }
      final edit = CheatTools(cs, allowEdits: true);
      final add = {
        'name': 'az keyvault',
        'description': "Read a secret's value:",
        'command': 'az keyvault secret show --vault-name {{vault}} --name {{name}} --query value -o tsv',
      };
      expect(await cheat.call('cheat_add', add), startsWith('Error: unknown tool'));
      final added = await edit.call('cheat_add', add);
      expect(added, contains('added 1 example to az-keyvault (a new sheet)'));
      expect(added, contains('is gone when the sandbox stops'));
      expect(await edit.call('cheat_add', add), contains('already in az-keyvault'));
      expect(await edit.call('cheat_lookup', {'name': 'az keyvault'}), startsWith('=== az-keyvault [local] ==='));
      expect(await edit.call('cheat_search', {'query': 'key vault secret value', 'limit': 5}), contains('=== az-keyvault [local] ==='));
      expect(await edit.call('cheat_remove', {'name': 'az keyvault', 'words': 'nothing-like-this'}), startsWith('Not found:'));
      expect(await edit.call('cheat_remove', {'name': 'az keyvault'}), contains('removed the sheet az-keyvault'));
      expect(await edit.call('cheat_lookup', {'name': 'az keyvault'}), startsWith('Not found:'));
      expect(await edit.call('cheat_add', {'name': 'x'}), startsWith('Error:'));
    });
  });

  // The wpe add-on is not bundled: these run with a runtime that has it in app/images/addons
  // (addons/wpe/README.md), and are skipped otherwise.
  group('term tools', () {
    final hasCsh = File('${CollaboRuntime.locate().directory}/app/images/addons/c-sh.cpio').existsSync();
    late CollaboCore ts;
    late TermTools term;
    Process? fake;
    late String device;
    final serialEvents = <SerialEvent>[];
    final asked = <PermissionRequest>[];
    var allowSerial = false;
    setUpAll(() async {
      if (!hasCsh) return;
      // A pretend serial device on this computer: a pty that answers like a modem.
      fake = await Process.start('python3', ['../../addons/c-sh/tests/fakeserial.py']);
      device = (await fake!.stdout.transform(utf8.decoder).transform(const LineSplitter()).first).trim();
      ts = await CollaboCore.start(CollaboConfig(
          cpus: 2, quiet: true, python: false, networkEnabled: false, addons: const {'c-sh': {}}, serial: SerialPolicy.allow([device])));
      ts.serialEvents.listen(serialEvents.add);
      ts.onPermission = (request) async {
        asked.add(request);
        request.remember = false;
        return allowSerial;
      };
      term = TermTools(ts);
    });
    tearDownAll(() async {
      if (hasCsh) await ts.stop();
      fake?.kill();
    });

    test('definitions are Anthropic tool schemas', () {
      final t = TermTools(sandbox);
      expect(t.definitions.map((d) => d['name']), containsAll(['term_open', 'term_run', 'term_input', 'term_screen']));
      for (final d in t.definitions) {
        expect(d['input_schema'], isA<Map>());
        expect(t.handles(d['name'] as String), isTrue);
      }
    });

    test('a session stays open across calls: run, state, input, keys, screen, close', () async {
      if (!hasCsh) {
        markTestSkipped('no c-sh add-on in the runtime');
        return;
      }
      final opened = await term.call('term_open', {'name': 'sh', 'target': 'run', 'size': '80x24'});
      expect(opened, contains('opened sh'));
      final r1 = await term.call('term_run', {'name': 'sh', 'command': 'cd /tmp && X=kept && echo 한글 ok'});
      expect(r1, startsWith('exit code: 0'));
      expect(r1, contains('한글 ok'));
      // A later call (another exec) finds the same shell: its directory and variable.
      final r2 = await term.call('term_run', {'name': 'sh', 'command': r'echo "$X $(pwd)"; false'});
      expect(r2, startsWith('exit code: 1'));
      expect(r2, contains('kept /tmp'));
      // Typing into a program that reads a line, then interrupting a running command.
      final typed = await term.call('term_input', {'name': 'sh', 'text': r'read v; echo "got:$v"'});
      expect(typed, isNot(startsWith('Error')));
      final answered = await term.call('term_input', {'name': 'sh', 'text': 'an answer'});
      expect(answered, contains('got:an answer'));
      final slow = await term.call('term_run', {'name': 'sh', 'command': 'sleep 30', 'timeout_seconds': 1});
      expect(slow, contains('still running'));
      await term.call('term_input', {'name': 'sh', 'keys': 'ctrl+c'});
      expect(await term.call('term_run', {'name': 'sh', 'command': 'echo after'}), contains('after'));
      // A full-screen program's screen.
      await term.call('term_input', {'name': 'sh', 'text': 'clear; echo on-screen'});
      final screen = await term.call('term_screen', {'name': 'sh'});
      expect(screen, contains('on-screen'));
      expect(screen, isNot(contains('CSHDONE')));
      expect(await term.call('term_list', {}), contains('sh'));
      expect(await term.call('term_close', {'name': 'sh'}), contains('closed sh'));
      expect(await term.call('term_run', {'name': 'sh', 'command': 'true'}), startsWith('Error'));
    });

    test('this computer\'s serial port: shared, asked about, refused', () async {
      if (!hasCsh) {
        markTestSkipped('no c-sh add-on in the runtime');
        return;
      }
      expect(await term.call('term_ports', {}), contains('the host shares serial ports: allow'));
      final opened = await term.call('term_open', {'name': 'modem', 'target': 'serial:host:$device?baud=9600'});
      expect(opened, contains('opened modem'));
      final answer = await term.call('term_input', {'name': 'modem', 'text': 'ATI'});
      expect(answer, contains('c-sh test modem'));
      expect(await term.call('term_close', {'name': 'modem'}), contains('closed modem'));
      expect(serialEvents.where((e) => e.op == 'open' && e.allowed && e.device == device), isNotEmpty);
      // Under ask, with nothing listed: the app is asked each time (remember: false).
      await ts.updatePolicy(serial: const SerialPolicy.ask());
      allowSerial = false;
      final refused = await term.call('term_open', {'name': 'm2', 'target': 'serial:host:$device'});
      expect(refused, startsWith('Error'));
      expect(refused, contains('did not allow'));
      expect(asked.last.kind, 'serial');
      expect(asked.last.target, contains(device));
      allowSerial = true;
      expect(await term.call('term_open', {'name': 'm3', 'target': 'serial:host:$device'}), contains('opened m3'));
      await term.call('term_close', {'name': 'm3'});
      await ts.updatePolicy(serial: const SerialPolicy());
      expect(await term.call('term_open', {'name': 'm4', 'target': 'serial:host:$device'}), contains('serial: off'));
      expect(serialEvents.where((e) => e.op == 'open' && !e.allowed), hasLength(2));
    });
  });

  group('web tools', () {
    final hasWpe = File('${CollaboRuntime.locate().directory}/app/images/addons/wpe.cpio').existsSync();
    late CollaboCore ws;
    setUpAll(() async {
      if (!hasWpe) return;
      ws = await CollaboCore.start(const CollaboConfig(cpus: 2, quiet: true, python: false, networkEnabled: false, addons: {'wpe': {}}));
      await ws.writeText('/tmp/web/index.html', '<!doctype html><meta charset="utf-8"><title>Dart 시험</title>'
          '<h1>Web tools</h1><input id="name" placeholder="name"> '
          '<button onclick="out.textContent = \'hi \' + document.getElementById(\'name\').value">Greet</button>'
          '<p id="out"></p><a href="second.html">Second page</a>');
      await ws.writeText('/tmp/web/second.html', '<!doctype html><title>Second</title><p>second page</p>');
      await ws.writeText('/tmp/web/probe.js', 'await null;\nreturn args.join("+") + " " + document.title;');
    });
    tearDownAll(() async {
      if (hasWpe) await ws.stop();
    });

    test('open, read, act, eval, info, screenshot, history, configure', () async {
      final web = WebTools(ws, maxImageWidth: 512, userAgent: 'safari', languages: ['ko-KR', 'en']);
      expect(web.definitions.map((t) => t['name']),
          ['web_open', 'web_read', 'web_act', 'web_eval', 'web_screenshot', 'web_info', 'web_history', 'web_configure']);
      expect(web.handles('web_act'), isTrue);
      final opened = await web.call('web_open', {'url': '/tmp/web/index.html', 'timeout_seconds': 120});
      expect(opened, allOf(contains('Dart 시험'), contains('# Web tools'), contains('button: Greet'), contains('Second page')));
      expect(await web.call('web_act', {'action': 'type', 'text': 'Claude 한글', 'target': '#name'}), contains('typed 9 characters'));
      expect(await web.call('web_act', {'action': 'click', 'target': 'Greet'}), contains('clicked'));
      expect(await web.call('web_eval', {'script': 'document.getElementById("out").textContent'}), contains('hi Claude 한글'));
      expect(await web.call('web_act', {'action': 'click', 'target': 'Second page'}), contains('second.html'));
      expect(await web.call('web_info', {}), allOf(contains('title: Second'), contains('back: yes')));
      final shot = await web.callContent('web_screenshot', {});
      expect(shot.first['type'], 'image');
      final png = base64.decode((shot.first['source'] as Map)['data'] as String);
      expect(png.sublist(1, 4), 'PNG'.codeUnits);
      expect(await web.call('web_act', {'action': 'fly'}), startsWith('Error:'));
      // a JavaScript file, the history, the settings it started with and changes to them
      expect(await web.call('web_eval', {'file': '/tmp/web/probe.js', 'args': ['a', 'b']}), contains('a+b Second'));
      expect(await web.call('web_eval', {}), startsWith('Error:'));
      expect(await web.call('web_history', {}), allOf(contains('Dart 시험'), contains('<file:///tmp/web/second.html>')));
      expect(await web.call('web_history', {'filter': 'second'}), isNot(contains('index.html')));
      expect(await web.call('web_eval', {'script': 'navigator.userAgent + " " + navigator.language'}),
          allOf(contains('Macintosh'), contains('ko-KR')));
      final settings = await web.call('web_configure', {
        'user_agent': 'chrome',
        'headers': {'X-Probe': '1'},
        'cookies': ['flavor=choco; Domain=example.com'],
        'reload': true,
      });
      expect(settings, allOf(contains('user agent: chrome'), contains('X-Probe: 1'), contains('set 1 cookie'), contains('ko-KR')));
      expect(await web.call('web_eval', {'script': 'navigator.userAgent + " " + navigator.platform'}),
          allOf(contains('Chrome/'), contains('Win32')));
      expect(await web.call('web_configure', {'user_agent': 'nonsense\nua'}), contains('Error'));
    }, skip: hasWpe ? false : 'the runtime has no wpe add-on', timeout: const Timeout(Duration(minutes: 5)));
  });
}
