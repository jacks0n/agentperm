use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use zellij_tile::prelude::*;

#[derive(Default)]
struct State {
    bypass_on: HashMap<u32, bool>,
    active_tab: Option<usize>,
    floating_visible_by_tab: HashMap<usize, bool>,
    focused_tiled_by_tab: HashMap<usize, u32>,
    focused_floating_by_tab: HashMap<usize, u32>,
    live_panes: HashSet<u32>,
    session_name: Option<String>,
    cache_root: Option<PathBuf>,
    needs_host_root: bool,
    permission_granted: bool,
    host_root_requested: bool,
    headless: bool,
    pending_toggle: bool,
}

register_plugin!(State);

impl ZellijPlugin for State {
    fn load(&mut self, config: BTreeMap<String, String>) {
        self.headless = config.get("headless").is_some_and(|v| v == "true");
        let (cache_root, needs_host_root) = resolve_cache_root(&config);
        self.cache_root = cache_root;
        self.needs_host_root = needs_host_root;
        request_permission(&[
            PermissionType::ReadApplicationState,
            PermissionType::ChangeApplicationState,
            PermissionType::FullHdAccess,
        ]);
        subscribe(&[
            EventType::PermissionRequestResult,
            EventType::TabUpdate,
            EventType::PaneUpdate,
            EventType::SessionUpdate,
            EventType::Timer,
        ]);
    }

    fn update(&mut self, event: Event) -> bool {
        match event {
            Event::PermissionRequestResult(PermissionStatus::Granted) => {
                self.on_permissions_ready();
                self.try_pending_toggle();
                true
            }
            Event::TabUpdate(tabs) => {
                self.on_permissions_ready();
                self.floating_visible_by_tab.clear();
                self.active_tab = None;
                for tab in tabs {
                    self.floating_visible_by_tab
                        .insert(tab.position, tab.are_floating_panes_visible);
                    if tab.active {
                        self.active_tab = Some(tab.position);
                    }
                }
                self.try_pending_toggle();
                true
            }
            Event::SessionUpdate(sessions, _) => {
                self.on_permissions_ready();
                if let Some(current) = sessions.into_iter().find(|s| s.is_current_session) {
                    if valid_session_name(&current.name) {
                        self.session_name = Some(current.name);
                        self.refresh_from_disk();
                    }
                }
                self.try_pending_toggle();
                true
            }
            Event::PaneUpdate(manifest) => {
                self.on_permissions_ready();
                let mut live = HashSet::new();
                for (tab_pos, panes) in manifest.panes {
                    let mut tiled_focused = None;
                    let mut floating_focused = None;
                    for pane in panes {
                        if !pane.is_plugin {
                            live.insert(pane.id);
                            if pane.is_focused {
                                if pane.is_floating {
                                    floating_focused = Some(pane.id);
                                } else {
                                    tiled_focused = Some(pane.id);
                                }
                            }
                        }
                    }
                    if let Some(pid) = tiled_focused {
                        self.focused_tiled_by_tab.insert(tab_pos, pid);
                    }
                    if let Some(pid) = floating_focused {
                        self.focused_floating_by_tab.insert(tab_pos, pid);
                    } else {
                        self.focused_floating_by_tab.remove(&tab_pos);
                    }
                }
                self.live_panes = live;
                self.cleanup_stale();
                self.refresh_from_disk();
                self.try_pending_toggle();
                true
            }
            Event::Timer(_) => {
                self.refresh_from_disk();
                self.try_pending_toggle();
                true
            }
            _ => false,
        }
    }

    fn pipe(&mut self, msg: PipeMessage) -> bool {
        if msg.name != "toggle" {
            return false;
        }
        if self.headless && self.permission_granted {
            hide_self();
        }
        self.pending_toggle = true;
        self.try_pending_toggle();
        true
    }

    fn render(&mut self, _rows: usize, _cols: usize) {
        let on = self
            .focused_pane()
            .and_then(|p| self.bypass_on.get(&p).copied())
            .unwrap_or(false);
        if on {
            print!("\u{1b}[41;97;1m BYPASS \u{1b}[0m");
        } else {
            print!("\u{1b}[2m agentperm \u{1b}[0m");
        }
    }
}

impl State {
    fn focused_pane(&self) -> Option<u32> {
        let tab = self.active_tab?;
        if self.floating_visible_by_tab.get(&tab).copied().unwrap_or(false) {
            self.focused_floating_by_tab
                .get(&tab)
                .or_else(|| self.focused_tiled_by_tab.get(&tab))
                .copied()
        } else {
            self.focused_tiled_by_tab.get(&tab).copied()
        }
    }

    fn on_permissions_ready(&mut self) {
        self.permission_granted = true;
        if self.needs_host_root && !self.host_root_requested {
            self.host_root_requested = true;
            change_host_folder(PathBuf::from("/"));
        }
        if self.headless {
            hide_self();
        }
    }

    fn host_fs_ready(&self) -> bool {
        !self.needs_host_root || Path::new("/host/tmp").is_dir()
    }

    fn session_dir(&self) -> Option<PathBuf> {
        let root = self.cache_root.as_ref()?;
        let session = self.session_name.as_deref()?;
        Some(root.join(session))
    }

    fn try_pending_toggle(&mut self) {
        if !self.pending_toggle || !self.permission_granted {
            return;
        }
        if !self.host_fs_ready() {
            set_timeout(0.05);
            return;
        }
        let (Some(dir), Some(pid)) = (self.session_dir(), self.focused_pane()) else {
            return;
        };
        self.pending_toggle = false;
        if let Err(err) = fs::create_dir_all(&dir) {
            eprintln!("agentperm-indicator: create_dir_all({}): {err}", dir.display());
            return;
        }
        let path = dir.join(pid.to_string());
        if path.exists() {
            if let Err(err) = fs::remove_file(&path) {
                eprintln!("agentperm-indicator: remove_file({}): {err}", path.display());
            }
        } else if let Err(err) = fs::OpenOptions::new().write(true).create_new(true).open(&path) {
            eprintln!("agentperm-indicator: create({}): {err}", path.display());
        }
        self.refresh_from_disk();
    }

    fn refresh_from_disk(&mut self) {
        self.bypass_on.clear();
        if !self.host_fs_ready() {
            return;
        }
        let Some(dir) = self.session_dir() else {
            return;
        };
        let Ok(entries) = fs::read_dir(&dir) else {
            return;
        };
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str() {
                if let Ok(pid) = name.parse::<u32>() {
                    self.bypass_on.insert(pid, true);
                }
            }
        }
    }

    fn cleanup_stale(&self) {
        if !self.host_fs_ready() {
            return;
        }
        let Some(dir) = self.session_dir() else {
            return;
        };
        let Ok(entries) = fs::read_dir(&dir) else {
            return;
        };
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str() {
                if let Ok(pid) = name.parse::<u32>() {
                    if !self.live_panes.contains(&pid) {
                        let _ = fs::remove_file(entry.path());
                    }
                }
            }
        }
    }
}

fn resolve_cache_root(config: &BTreeMap<String, String>) -> (Option<PathBuf>, bool) {
    if let Some(configured) = config.get("cache_dir").filter(|s| !s.is_empty()) {
        let path = PathBuf::from(configured);
        if path.is_relative() {
            // Relative to the plugin's cwd (mounted at /host immediately with no change_host_folder delay).
            return (Some(Path::new("/host").join(path)), false);
        }
        if path.starts_with("/host") {
            return (Some(path), true);
        }
        let stripped = path.strip_prefix("/").unwrap_or(&path);
        return (Some(Path::new("/host").join(stripped)), true);
    }
    let raw = if let Some(xdg) = std::env::var("XDG_CACHE_HOME").ok().filter(|s| !s.is_empty()) {
        PathBuf::from(xdg).join("agentperm").join("bypass")
    } else if let Some(home) = std::env::var("HOME").ok().filter(|s| !s.is_empty()) {
        PathBuf::from(home).join(".cache").join("agentperm").join("bypass")
    } else {
        eprintln!("agentperm-indicator: set cache_dir in plugin config (HOME is unavailable in WASI)");
        return (None, false);
    };
    let stripped = raw.strip_prefix("/").unwrap_or(&raw);
    (Some(Path::new("/host").join(stripped)), true)
}

fn valid_session_name(name: &str) -> bool {
    !name.is_empty()
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
        && !name.contains("..")
}
