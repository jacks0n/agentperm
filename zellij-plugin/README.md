# agentperm-indicator (zellij plugin)

A small zellij WASM plugin that lets you toggle agentperm "bypass everything"
mode for the currently focused pane, with a visible indicator. The flag file is
keyed by `(ZELLIJ_SESSION_NAME, ZELLIJ_PANE_ID)` so each pane is independent.

When the flag is on, agentperm coerces every `Ask` and `NoOpinion` verdict to
`Allow` for that pane only. `Deny` rules are unaffected.

## Build

```sh
cd zellij-plugin
make install
```

This builds the WASM binary and copies it to `~/.config/zellij/plugins/`.
The Makefile resolves `rustc` through `rustup` so the build works even when
Homebrew's `rust` formula shadows rustup's proxies on PATH.

<details>
<summary>Manual build (without Make)</summary>

```sh
rustup target add wasm32-wasip1
RUSTC="$(rustup which rustc)" cargo build --release --target wasm32-wasip1 --manifest-path zellij-plugin/Cargo.toml
mkdir -p ~/.config/zellij/plugins
cp zellij-plugin/target/wasm32-wasip1/release/agentperm-indicator.wasm ~/.config/zellij/plugins/
```

</details>

## Configure

Merge the snippets in [`example-config.kdl`](./example-config.kdl) into your
`~/.config/zellij/config.kdl`. The plugin needs a 1-row slot in
`default_tab_template`, and a global keybind to message it.

To toggle without the indicator row, leave out the layout block and let the keybind launch the
plugin hidden. This also works in sessions that are already running, because Zellij reloads its
keybinds when the config changes:

```kdl
bind "Alt y" {
    MessagePlugin "file:~/.config/zellij/plugins/agentperm-indicator.wasm" {
        name "toggle"
        floating true
        headless "true"
        cwd "/absolute/path/to/home/.cache"
        cache_dir "agentperm/bypass"
    }
}
```

On the first session start, accept the **FullHdAccess** permission prompt — the
plugin needs it to read and write `~/.cache/agentperm/bypass/<session>/`.

## Smoke test

1. Start a fresh zellij session. The slot at the top of the tab renders dim
   `agentperm`.
2. Press `Ctrl-Shift-b`. It flips to red `BYPASS`.
3. `ls ~/.cache/agentperm/bypass/$ZELLIJ_SESSION_NAME/` shows a file named
   `$ZELLIJ_PANE_ID`. (Permissions follow your umask — typically `-rw-r--r--`.
   agentperm only refuses group/world-*writable* directories, so the default
   umask of 022 is safe; tighten with `chmod -R go-rwx ~/.cache/agentperm` if
   you want to hide the bypass state from other local users.)
4. Press `Ctrl-Shift-b` again. Indicator dims, file disappears.
5. Open a second pane in the same tab, focus it. Indicator reflects the new
   pane's state (off, by default). Toggle independently.
6. Close the second pane. The next focus / pane change triggers cleanup of any
   stale flag files for panes that no longer exist.

## How it talks to agentperm

Both sides resolve the cache dir the same way:
`$XDG_CACHE_HOME/agentperm/bypass/<session>/<pane_id>` (falling back to
`$HOME/.cache/...` if `XDG_CACHE_HOME` is unset).

agentperm reads the flag file inside `coerce_for_pane_bypass`. The plugin owns
all writes. agentperm refuses to honor the flag if the bypass directory is
group/world-writable or not owned by the current uid. The plugin cannot set
mode bits explicitly (WASI has no `std::os::unix`), so files and directories
inherit the user's umask — typical defaults (`umask 022`, dir mode 0755) pass
the safety check.

## TOCTOU caveat

Bypass applies to *future* permission decisions. A command already approved by
agentperm cannot be retroactively unapproved by toggling bypass off mid-flight.
