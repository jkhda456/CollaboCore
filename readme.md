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

<p align="center"><b>English</b> | <a href="readme.ko.md">한국어</a></p>

Easy on the admin, easy on the agent — an all-in-one sandbox machine.

 * 📦 **Download:** [CollaboCore Releases](https://github.com/jkhda456/CollaboCore/releases)

If you need more features
 * 📦 **Download:** [CollaboAddons Releases](https://github.com/jkhda456/CollaboAddons/releases)
 * 📦 **Download:** [CollaboIDE Releases](https://github.com/jkhda456/CollaboIDE/releases)

## ⚡ Easy to use

Just run the launcher, and you're done!

<p align="center">
  <img src="screenshot.png" width="600">

<br>

When you're done, just close it! Or type shutdown / poweroff! It's a computer, after all!

## 🌀 Comfort

 * A WASM build of the Linux kernel ([tombl/linux](https://github.com/tombl/linux), 7.1) runs as a native process.
 * Network, logging and sharing your files, all in one place.
 * Handing your agent a root shell is safe.

## 🚀 Easy(?) management with launcher.conf

On the first run, a wizard helps you set things up (`./launcher --wizard` brings it back).
Want to do it by hand? Just edit `launcher.conf` in the runtime folder. Or keep separate setups and pick one with `--config`!

```ini
# My project as /work, reference data read-only
mount = ~/projects/my-app:/work
mount = ~/datasets:/data:ro

# Only these hosts are reachable (without any allow line, every host is)
allow = api.anthropic.com
allow = preset:github
allow = preset:pypi

# Log every connection and every program that runs, with its time
log-file = logs/sandbox.log

# The agent in the sandbox — the key stays on the host, the sandbox never sees it
addon = agent
addon-config = agent:apiKey=${LLM_API_KEY}
```

## 🤖 Using an agent

**The built-in agent** — `agent`. Connects to the Anthropic API or any OpenAI-compatible server (Ollama, LM Studio, llama.cpp, …).

**The agent you already use, over MCP** — only the work happens inside the sandbox. With Claude Code, it goes like this!:

```sh
claude mcp add sandbox -- /path/to/launcher --mcp
```

**Claude Code, inside the sandbox**

```sh
claude-code-install latest /work/.claude-code     # about 340 MB, allow downloads.claude.ai
/work/.claude-code/bin/claude                     # allow api.anthropic.com
```

## 🧰 Tools on board

| | |
|---|---|
| **Languages** | Python 3.13 with pip, Perl 5.44, bash |
| **Tools** | git, git-lfs, svn, curl, ssh, scp, rsync, smbclient, dig, screen, ripgrep, jq, openssl, 7z, zip, zstd, and more |
| **Network** | allow and deny lists, presets, keys the host adds for you, logs |

Services on your own computer (localhost) stay out of reach until you set `allow-loopback = yes`.

## 🧩 Add-ons

`agent` and `c-sh` come in the box. Grab the rest when you need them.

```sh
./launcher --addons list
./launcher --addons get c-docu wpe
./launcher --addons enable c-docu wpe
```

But who needs any of that? It runs Doom.

```sh
./launcher --addons get doom
./launcher --addons enable doom
./launcher                      # then type doom!
```

## 💻 Platforms and updates

Runs on Windows (x64, arm64), macOS (Apple Silicon) and Linux (x64, arm64). It's about 70 MB to download and
about 210 MB unpacked. Okay, that's a bit big!?

```sh
./launcher --update --apply     # launcher.conf, work/ and your add-ons stay as they are
```

## 📄 License

[GPL-3.0](LICENSE). The components it ships keep their own licenses; their texts are in `app/licenses`.
Built on [tombl/linux](https://github.com/tombl/linux), Wasmtime, BusyBox, musl, CPython, unkernel and
many other open-source projects.
