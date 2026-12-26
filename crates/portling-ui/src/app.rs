use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use portling_core::{
    detect_workspace_conflicts, diagnose_port, is_dev_mode_visible, slugify_service_id,
    workspace_service_runner_id, BridgeStopOutcome, ExcludedPortRange, HttpPeekResult, KillOutcome,
    KillPolicy, LogEntry, ManagedServiceConfig, ManagedServiceStatus, ManagedServiceView,
    PortEntry, ProcessCategory, ProcessKey, RelaunchHistory, ScanSnapshot, StoppedProcessRecord,
    TrustStatus, TrustStore, WinNatDiagnostic, WorkspaceConflict, WorkspaceSpec,
};

use crate::settings::{is_autostart_enabled, Settings};

// Strict 4 px logical (DIP) grid constants
pub const POPOVER_WIDTH: f32 = 480.0;
pub const POPOVER_HEIGHT: f32 = 512.0;
pub const EXPANDED_DEFAULT_WIDTH: f32 = 960.0;
pub const EXPANDED_DEFAULT_HEIGHT: f32 = 600.0;
pub const EXPANDED_MIN_WIDTH: f32 = 780.0;
pub const EXPANDED_MIN_HEIGHT: f32 = 480.0;
pub const TITLEBAR_HEIGHT: f32 = 40.0;

pub const HEADER_HEIGHT: f32 = 56.0;
pub const FOOTER_HEIGHT: f32 = 40.0;

pub const SCROLLBAR_GUTTER: f32 = 12.0;
pub const ROW_MARGIN_X: f32 = 8.0;
pub const ROW_LEFT: f32 = ROW_MARGIN_X;
pub const ROW_RIGHT: f32 = POPOVER_WIDTH - SCROLLBAR_GUTTER;
pub const ROW_PAD_X: f32 = 12.0;
pub const ROW_PAD_Y: f32 = 8.0;
pub const ROW_HEIGHT: f32 = 60.0;
pub const ROW_GAP: f32 = 4.0;
pub const ROW_STRIDE: f32 = ROW_HEIGHT + ROW_GAP;

pub const COL_GAP: f32 = 8.0;
pub const BADGE_COL_WIDTH: f32 = 80.0;
pub const ACTION_SIZE: f32 = 28.0;
pub const ACTION_GAP: f32 = 4.0;
pub const DEFAULT_PORT_COL_WIDTH: f32 = 56.0;

pub const DETAIL_ADDR_WIDTH: f32 = 108.0;
pub const DETAIL_PID_WIDTH: f32 = 72.0;

pub const LOG_LINE_HEIGHT: f32 = 20.0;
pub const SERVICES_PANEL_HEIGHT: f32 = 216.0;

pub const CONFIRM_DURATION: Duration = Duration::from_secs(3);
pub const TOAST_DURATION: Duration = Duration::from_secs(3);

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RightTab {
    Services,
    Workspace,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ActiveInput {
    None,
    MainSearch,
    LogFilter,
}

#[derive(Copy, Clone, Debug, PartialEq)]
pub struct RectF {
    pub left: f32,
    pub top: f32,
    pub right: f32,
    pub bottom: f32,
}

impl RectF {
    pub const fn new(left: f32, top: f32, right: f32, bottom: f32) -> Self {
        Self {
            left,
            top,
            right,
            bottom,
        }
    }

    pub fn contains(self, x: f32, y: f32) -> bool {
        x >= self.left && x <= self.right && y >= self.top && y <= self.bottom
    }

    pub fn width(self) -> f32 {
        self.right - self.left
    }

    pub fn height(self) -> f32 {
        self.bottom - self.top
    }
}

/// Fixed column geometry for every port row, identical across Dev and All tabs.
#[derive(Copy, Clone, Debug)]
pub struct RowColumns {
    pub port: RectF,
    pub name: RectF,
    pub badge: RectF,
    pub detail_addr: RectF,
    pub detail_pid: RectF,
    pub detail_user: RectF,
    pub slot_open: RectF,
    pub slot_copy: RectF,
    pub slot_folder: RectF,
    pub slot_end: RectF,
    pub confirm: RectF,
}

#[derive(Clone, Debug)]
pub enum ListRow {
    Live(Box<PortEntry>),
    PinnedOffline {
        port: u16,
        relaunch: Option<Box<StoppedProcessRecord>>,
    },
}

#[derive(Clone, Debug)]
pub enum PeekState {
    Idle,
    Loading(u16),
    Ready(u16, HttpPeekResult),
    Error(u16, String),
}

pub fn display_process_name(raw: &str) -> &str {
    if raw.len() > 4 && raw[raw.len() - 4..].eq_ignore_ascii_case(".exe") {
        &raw[..raw.len() - 4]
    } else {
        raw
    }
}

pub fn display_row_title(entry: &PortEntry) -> String {
    if let Some(ref wsl) = entry.wsl_info {
        return format!("{} (WSL)", wsl.process_name);
    }
    let short = display_process_name(&entry.process_name);
    let base = match entry.framework.as_deref() {
        Some(fw)
            if !fw.eq_ignore_ascii_case(short)
                && !matches!(entry.protocol, portling_core::PortProtocol::Database(_)) =>
        {
            fw
        }
        _ => short,
    };
    if let Some(ref project) = entry.project_label {
        format!("{} ({})", base, project)
    } else {
        base.to_string()
    }
}

pub fn display_bind_label(entry: &PortEntry) -> String {
    let raw = entry.bind_label();
    if raw == "0.0.0.0 + ::" {
        "All interfaces".to_string()
    } else {
        raw
    }
}

pub fn is_elevated_entry(entry: &PortEntry) -> bool {
    matches!(entry.kill_policy, KillPolicy::RequiresElevation)
        || entry.category == ProcessCategory::ElevatedUnknown
}

pub fn row_badge(entry: &PortEntry) -> Option<(&'static str, bool)> {
    if entry.is_orphan {
        return Some(("Orphaned", true));
    }
    match entry.category {
        ProcessCategory::BridgeWsl => Some(("WSL2 Bridge", true)),
        ProcessCategory::BridgeDocker => Some(("Docker Proxy", true)),
        ProcessCategory::System => Some(("System", false)),
        ProcessCategory::Dev | ProcessCategory::ElevatedUnknown => {
            entry.protocol.badge_label().map(|label| (label, false))
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HitTarget {
    None,
    // Expanded window titlebar controls
    TitlebarCompact,
    TitlebarClose,
    // Left pane header
    SearchBox,
    ClearSearch,
    ModeDev,
    ModeAll,
    // Left pane list
    Row(usize),
    RowName(usize),
    RowOpen(usize),
    RowCopy(usize),
    RowFolder(usize),
    RowKill(usize),
    RowElevate(usize),
    RowProtected(usize),
    RowRelaunchOffline(u16),
    RowUnpinOffline(u16),
    WinNatCopyReset,
    WinNatUseSuggested(u16),
    // Left pane footer
    FooterExpand,
    FooterHistory,
    FooterPin,
    FooterRefresh,
    FooterSettings,
    ScrollbarThumb,
    ScrollbarTrack,
    // Right pane (Expanded mode): Managed services + Workspace + Live Virtualized Logs
    RightTabServices,
    RightTabWorkspace,
    ServicePromoteSelected,
    ServiceRow(usize),
    ServiceStartStop(usize),
    ServiceRestart(usize),
    ServiceRemove(usize),
    WorkspaceOpenFile,
    WorkspaceApproveTrust,
    WorkspaceRevokeTrust,
    WorkspaceStartStack,
    WorkspaceStopStack,
    WorkspaceResolveConflict(usize),
    WorkspaceSelectService(usize),
    LogFilterBox,
    LogClearFilter,
    LogToggleFollow,
    LogCopyAll,
    LogClear,
    // Detail Inspector overlay
    InspectorClose,
    InspectorPinPort,
    InspectorPeek,
    InspectorOpenFolder,
    InspectorCopyCmd,
    InspectorBridgeStop,
    InspectorManageService,
    // Recent / Relaunch overlay
    HistoryClose,
    HistoryRelaunch(usize),
    HistoryRemove(usize),
    // Settings overlay
    SettingsClose,
    SettingsHotkeyToggle,
    SettingsHotkeyRecord,
    SettingsHotkeyReset,
    SettingsAutostart,
    SettingsThemeCycle,
    SettingsDefaultDev,
    SettingsDefaultAll,
    SettingsRestartAdmin,
}

#[derive(Clone, Debug)]
pub enum WinCmd {
    ShowPopover,
    HidePopover,
    SetExpanded(bool),
    Invalidate,
    StartTimers,
    StopTimers,
    SyncCaretTimer(bool),
    ScheduleConfirmCheck,
    TriggerScan {
        include_winnat: bool,
        force_wsl: bool,
    },
    ExecuteKill {
        entry: Box<PortEntry>,
    },
    ExecuteBridgeStop {
        entry: Box<PortEntry>,
    },
    ExecuteHttpPeek {
        port: u16,
    },
    ExecuteRelaunch {
        record: Box<StoppedProcessRecord>,
    },
    RunnerAddService {
        config: Box<ManagedServiceConfig>,
        auto_start: bool,
    },
    RunnerStart(String),
    RunnerStop(String),
    RunnerRestart(String),
    RunnerRemove(String),
    RunnerClearLogs(String),
    OpenWorkspacePicker,
    WorkspaceStartStack {
        spec: Box<WorkspaceSpec>,
    },
    WorkspaceStopStack {
        spec: Box<WorkspaceSpec>,
    },
    OpenUrl(String),
    CopyText {
        text: String,
        toast: String,
    },
    OpenFolder(PathBuf),
    RestartAsAdmin,
    ApplyHotkey {
        enabled: bool,
        modifiers: u32,
        vk: u32,
    },
    ApplyTheme,
    SetAutostart(bool),
    Quit,
}

pub struct AppState {
    pub visible: bool,
    pub expanded: bool,
    pub window_w: f32,
    pub window_h: f32,
    pub active_input: ActiveInput,
    pub caret_visible: bool,
    pub settings_open: bool,
    pub history_open: bool,
    pub inspector_target: Option<(ProcessKey, u16)>,
    pub peek_state: PeekState,
    pub recording_hotkey: bool,
    pub hotkey_error: Option<String>,
    pub show_all: bool,
    pub search_query: String,
    pub entries: Vec<PortEntry>,
    pub relaunch_history: RelaunchHistory,
    pub excluded_ranges: Vec<ExcludedPortRange>,
    pub winnat_loaded: bool,
    pub last_scan_at: Option<Instant>,
    pub last_scan_ms: u64,
    pub is_elevated: bool,
    pub selected_index: usize,
    pub hovered: HitTarget,
    pub scroll_y: f32,
    pub dragging_scrollbar: bool,
    pub drag_start_mouse_y: f32,
    pub drag_start_scroll_y: f32,
    pub pending_kill: Option<(ProcessKey, u16, Instant)>,
    pub toast: Option<(String, bool, Instant)>,
    pub settings: Settings,
    pub autostart: bool,
    pub acrylic_active: bool,
    pub port_col_width: f32,
    // v0.3 Managed Service Runner & Virtualized Log state
    pub right_tab: RightTab,
    pub services: Vec<ManagedServiceView>,
    pub selected_service_id: Option<String>,
    pub active_logs: Vec<LogEntry>,
    pub log_filter: String,
    pub log_follow: bool,
    pub log_scroll_y: f32,
    // v1.0 Team Workspace & SHA-256 Trust Gate state
    pub workspace_spec: Option<WorkspaceSpec>,
    pub workspace_trust: Option<TrustStatus>,
    pub workspace_conflicts: Vec<WorkspaceConflict>,
    pub workspace_busy: bool,
    pub workspace_status: Option<String>,
    pub workspace_error: Option<String>,
}

impl AppState {
    pub fn new(is_elevated: bool) -> Self {
        let settings = Settings::load();
        let show_all = settings.default_show_all;
        let autostart = is_autostart_enabled();
        let mut state = Self {
            visible: false,
            expanded: false,
            window_w: POPOVER_WIDTH,
            window_h: POPOVER_HEIGHT,
            active_input: ActiveInput::None,
            caret_visible: true,
            settings_open: false,
            history_open: false,
            inspector_target: None,
            peek_state: PeekState::Idle,
            recording_hotkey: false,
            hotkey_error: None,
            show_all,
            search_query: String::new(),
            entries: Vec::new(),
            relaunch_history: RelaunchHistory::default(),
            excluded_ranges: Vec::new(),
            winnat_loaded: false,
            last_scan_at: None,
            last_scan_ms: 0,
            is_elevated,
            selected_index: 0,
            hovered: HitTarget::None,
            scroll_y: 0.0,
            dragging_scrollbar: false,
            drag_start_mouse_y: 0.0,
            drag_start_scroll_y: 0.0,
            pending_kill: None,
            toast: None,
            settings,
            autostart,
            acrylic_active: false,
            port_col_width: DEFAULT_PORT_COL_WIDTH,
            right_tab: RightTab::Services,
            services: Vec::new(),
            selected_service_id: None,
            active_logs: Vec::new(),
            log_filter: String::new(),
            log_follow: true,
            log_scroll_y: 0.0,
            workspace_spec: None,
            workspace_trust: None,
            workspace_conflicts: Vec::new(),
            workspace_busy: false,
            workspace_status: None,
            workspace_error: None,
        };
        // Read-only preload of the last opened portling.toml (NEVER executes anything!)
        if let Some(path) = state.settings.last_workspace.clone() {
            if path.is_file() {
                state.preload_workspace_readonly(&path);
            }
        }
        state
    }

    fn preload_workspace_readonly(&mut self, path: &Path) {
        if let Ok(spec) = WorkspaceSpec::load(path) {
            let trust = TrustStore::load_default().check(&spec.file_path, &spec.raw_content);
            let conflicts = detect_workspace_conflicts(&spec, &self.entries, &self.excluded_ranges);
            self.workspace_spec = Some(spec);
            self.workspace_trust = Some(trust);
            self.workspace_conflicts = conflicts;
            self.workspace_error = None;
        }
    }

    pub fn load_workspace_file(&mut self, path: &Path, cmds: &mut Vec<WinCmd>) {
        self.right_tab = RightTab::Workspace;
        match WorkspaceSpec::load(path) {
            Ok(spec) => {
                let trust = TrustStore::load_default().check(&spec.file_path, &spec.raw_content);
                let conflicts =
                    detect_workspace_conflicts(&spec, &self.entries, &self.excluded_ranges);
                let is_trusted = trust.is_trusted();
                let ws_name = spec.name.clone();
                self.settings.last_workspace = Some(spec.file_path.clone());
                self.settings.save();
                self.workspace_spec = Some(spec);
                self.workspace_trust = Some(trust);
                self.workspace_conflicts = conflicts;
                self.workspace_error = None;
                self.workspace_status = None;
                let msg = if is_trusted {
                    format!("Loaded trusted workspace '{}'", ws_name)
                } else {
                    format!("Loaded '{}' (approval required before running)", ws_name)
                };
                self.set_toast(msg, false, cmds);
            }
            Err(err) => {
                self.workspace_spec = None;
                self.workspace_trust = None;
                self.workspace_conflicts.clear();
                self.workspace_error = Some(err.clone());
                self.set_toast(err, true, cmds);
            }
        }
    }

    pub fn refresh_workspace_state(&mut self) {
        let Some(ref spec) = self.workspace_spec else {
            return;
        };
        let trust = TrustStore::load_default().check(&spec.file_path, &spec.raw_content);
        let conflicts = detect_workspace_conflicts(spec, &self.entries, &self.excluded_ranges);
        self.workspace_trust = Some(trust);
        self.workspace_conflicts = conflicts;
    }

    pub fn workspace_service_conflict(&self, service_id: &str) -> Option<&WorkspaceConflict> {
        self.workspace_conflicts
            .iter()
            .find(|c| c.service_id() == service_id)
    }

    pub fn workspace_service_status(&self, service_id: &str) -> ManagedServiceStatus {
        let Some(ref spec) = self.workspace_spec else {
            return ManagedServiceStatus::Stopped;
        };
        let rid = workspace_service_runner_id(&spec.name, service_id);
        self.services
            .iter()
            .find(|s| s.config.id == rid)
            .map(|s| s.status)
            .unwrap_or(ManagedServiceStatus::Stopped)
    }

    pub fn on_workspace_progress(&mut self, msg: String, cmds: &mut Vec<WinCmd>) {
        self.workspace_status = Some(msg);
        cmds.push(WinCmd::Invalidate);
    }

    pub fn on_workspace_finished(
        &mut self,
        result: Result<String, String>,
        cmds: &mut Vec<WinCmd>,
    ) {
        self.workspace_busy = false;
        match result {
            Ok(msg) => {
                self.workspace_status = Some(msg.clone());
                self.set_toast(msg, false, cmds);
                cmds.push(WinCmd::TriggerScan {
                    include_winnat: false,
                    force_wsl: false,
                });
            }
            Err(err) => {
                self.workspace_status = None;
                self.set_toast(err, true, cmds);
            }
        }
    }

    pub fn top_offset(&self) -> f32 {
        if self.expanded {
            TITLEBAR_HEIGHT
        } else {
            0.0
        }
    }

    pub fn list_top(&self) -> f32 {
        self.top_offset() + HEADER_HEIGHT
    }

    pub fn list_bottom(&self) -> f32 {
        self.window_h - FOOTER_HEIGHT
    }

    pub fn list_height(&self) -> f32 {
        (self.list_bottom() - self.list_top()).max(64.0)
    }

    pub fn has_left_overlay(&self) -> bool {
        self.settings_open || self.history_open || self.inspector_target.is_some()
    }

    pub fn set_active_input(&mut self, input: ActiveInput, cmds: &mut Vec<WinCmd>) {
        if self.active_input != input {
            self.active_input = input;
            self.caret_visible = true;
            cmds.push(WinCmd::SyncCaretTimer(input != ActiveInput::None));
            cmds.push(WinCmd::Invalidate);
        } else if input != ActiveInput::None {
            self.caret_visible = true;
            cmds.push(WinCmd::SyncCaretTimer(true));
            cmds.push(WinCmd::Invalidate);
        }
    }

    pub fn on_caret_blink(&mut self, cmds: &mut Vec<WinCmd>) {
        if self.active_input != ActiveInput::None && self.visible {
            self.caret_visible = !self.caret_visible;
            cmds.push(WinCmd::Invalidate);
        }
    }

    pub fn inspected_entry(&self) -> Option<&PortEntry> {
        let (key, port) = self.inspector_target?;
        self.entries
            .iter()
            .find(|e| e.process == key && e.port == port)
            .or_else(|| self.entries.iter().find(|e| e.port == port))
    }

    pub fn visible_rows(&self) -> Vec<ListRow> {
        let mut pinned_live = Vec::new();
        let mut other_live = Vec::new();
        let mut live_ports = Vec::new();

        for entry in &self.entries {
            live_ports.push(entry.port);
            let is_pinned = self.settings.is_port_pinned(entry.port);
            if !(self.show_all || is_pinned || is_dev_mode_visible(entry)) {
                continue;
            }
            if !entry.matches_query(&self.search_query) {
                continue;
            }
            if is_pinned {
                pinned_live.push(ListRow::Live(Box::new(entry.clone())));
            } else {
                other_live.push(ListRow::Live(Box::new(entry.clone())));
            }
        }

        let mut pinned_offline = Vec::new();
        let q = self.search_query.trim().to_ascii_lowercase();
        let q_stripped = q.strip_prefix(':').unwrap_or(&q);
        for &port in &self.settings.pinned_ports {
            if !live_ports.contains(&port) {
                let matches = q.is_empty()
                    || port.to_string().contains(q_stripped)
                    || "offline".contains(&q)
                    || "pinned".contains(&q);
                if matches {
                    pinned_offline.push(ListRow::PinnedOffline {
                        port,
                        relaunch: self
                            .relaunch_history
                            .find_by_port(port)
                            .cloned()
                            .map(Box::new),
                    });
                }
            }
        }

        let mut rows =
            Vec::with_capacity(pinned_live.len() + pinned_offline.len() + other_live.len());
        rows.extend(pinned_live);
        rows.extend(pinned_offline);
        rows.extend(other_live);
        rows
    }

    pub fn live_visible_count(&self) -> usize {
        self.visible_rows()
            .iter()
            .filter(|r| matches!(r, ListRow::Live(_)))
            .count()
    }

    pub fn parsed_queried_port(&self) -> Option<u16> {
        let trimmed = self.search_query.trim();
        let raw = trimmed.strip_prefix(':').unwrap_or(trimmed);
        if raw.is_empty() || !raw.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        raw.parse::<u16>().ok().filter(|&p| p > 0)
    }

    pub fn active_winnat_diagnostic(&self) -> Option<WinNatDiagnostic> {
        if self.live_visible_count() > 0 {
            return None;
        }
        let queried = self.parsed_queried_port()?;
        let occupied: Vec<u16> = self.entries.iter().map(|e| e.port).collect();
        diagnose_port(queried, &self.excluded_ranges, &occupied)
    }

    pub fn is_pending_kill(&self, entry: &PortEntry) -> bool {
        if let Some((key, port, started)) = self.pending_kill {
            key == entry.process && port == entry.port && started.elapsed() < CONFIRM_DURATION
        } else {
            false
        }
    }

    pub fn active_toast(&self) -> Option<(&str, bool)> {
        if let Some((ref msg, is_err, started)) = self.toast {
            if started.elapsed() < TOAST_DURATION {
                return Some((msg.as_str(), is_err));
            }
        }
        None
    }

    pub fn set_toast(&mut self, msg: impl Into<String>, is_err: bool, cmds: &mut Vec<WinCmd>) {
        self.toast = Some((msg.into(), is_err, Instant::now()));
        cmds.push(WinCmd::ScheduleConfirmCheck);
        cmds.push(WinCmd::Invalidate);
    }

    pub fn max_scroll(&self) -> f32 {
        let count = self.visible_rows().len();
        if count == 0 {
            return 0.0;
        }
        let total = ROW_PAD_Y + count as f32 * ROW_STRIDE + (ROW_PAD_Y - ROW_GAP);
        (total - self.list_height()).max(0.0)
    }

    pub fn max_log_scroll(&self) -> f32 {
        let area = self.log_viewport_rect();
        let total = self.active_logs.len() as f32 * LOG_LINE_HEIGHT + 8.0;
        (total - area.height()).max(0.0)
    }

    pub fn clamp_scroll(&mut self) {
        self.scroll_y = self.scroll_y.clamp(0.0, self.max_scroll());
        if self.log_follow {
            self.log_scroll_y = self.max_log_scroll();
        } else {
            self.log_scroll_y = self.log_scroll_y.clamp(0.0, self.max_log_scroll());
        }
    }

    pub fn clamp_selection(&mut self) {
        let len = self.visible_rows().len();
        if len == 0 {
            self.selected_index = 0;
        } else if self.selected_index >= len {
            self.selected_index = len - 1;
        }
        self.clamp_scroll();
    }

    pub fn ensure_selected_visible(&mut self) {
        let top = ROW_PAD_Y + self.selected_index as f32 * ROW_STRIDE;
        let bottom = top + ROW_HEIGHT;
        if top < self.scroll_y + ROW_PAD_Y {
            self.scroll_y = top - ROW_PAD_Y;
        } else if bottom > self.scroll_y + self.list_height() - ROW_PAD_Y {
            self.scroll_y = bottom - self.list_height() + ROW_PAD_Y;
        }
        self.clamp_scroll();
    }

    pub fn sync_runner_snapshot(&mut self, views: Vec<ManagedServiceView>, logs: Vec<LogEntry>) {
        self.services = views;
        if let Some(ref sel) = self.selected_service_id {
            if !self.services.iter().any(|s| &s.config.id == sel) {
                self.selected_service_id = self.services.first().map(|s| s.config.id.clone());
            }
        } else {
            self.selected_service_id = self.services.first().map(|s| s.config.id.clone());
        }
        self.active_logs = logs;
        self.clamp_scroll();
    }

    pub fn open_inspector_for_selected(&mut self, cmds: &mut Vec<WinCmd>) {
        if let Some(ListRow::Live(entry)) = self.visible_rows().get(self.selected_index) {
            self.inspector_target = Some((entry.process, entry.port));
            self.peek_state = PeekState::Idle;
            self.settings_open = false;
            self.history_open = false;
            self.hovered = HitTarget::None;
            self.set_active_input(ActiveInput::None, cmds);
        }
    }

    pub fn toggle_expanded(&mut self, cmds: &mut Vec<WinCmd>) {
        let next = !self.expanded;
        self.expanded = next;
        self.hovered = HitTarget::None;
        if !next {
            if self.active_input == ActiveInput::LogFilter {
                self.set_active_input(ActiveInput::None, cmds);
            }
            self.window_w = POPOVER_WIDTH;
            self.window_h = POPOVER_HEIGHT;
        }
        cmds.push(WinCmd::SetExpanded(next));
        cmds.push(WinCmd::Invalidate);
    }

    pub fn on_show(&mut self, cmds: &mut Vec<WinCmd>) {
        self.visible = true;
        self.settings_open = false;
        self.history_open = false;
        self.inspector_target = None;
        self.recording_hotkey = false;
        self.pending_kill = None;
        self.hovered = HitTarget::None;
        cmds.push(WinCmd::ShowPopover);
        cmds.push(WinCmd::StartTimers);
        cmds.push(WinCmd::SyncCaretTimer(
            self.active_input != ActiveInput::None,
        ));
        cmds.push(WinCmd::TriggerScan {
            include_winnat: !self.winnat_loaded,
            force_wsl: false,
        });
        cmds.push(WinCmd::Invalidate);
    }

    pub fn on_hide(&mut self, cmds: &mut Vec<WinCmd>) {
        self.visible = false;
        self.recording_hotkey = false;
        self.pending_kill = None;
        self.dragging_scrollbar = false;
        self.hovered = HitTarget::None;
        self.active_input = ActiveInput::None;
        cmds.push(WinCmd::SyncCaretTimer(false));
        cmds.push(WinCmd::StopTimers);
        cmds.push(WinCmd::HidePopover);
    }

    pub fn on_toggle(&mut self, cmds: &mut Vec<WinCmd>) {
        if self.visible {
            self.on_hide(cmds);
        } else {
            self.on_show(cmds);
        }
    }

    pub fn on_focus_lost(&mut self, cmds: &mut Vec<WinCmd>) {
        if self.visible && !self.expanded && !self.settings.pinned && !self.recording_hotkey {
            self.on_hide(cmds);
        }
    }

    pub fn on_scan_done(
        &mut self,
        snapshot: ScanSnapshot,
        winnat: Option<Vec<ExcludedPortRange>>,
        cmds: &mut Vec<WinCmd>,
    ) {
        self.entries = snapshot.entries;
        self.last_scan_at = Some(snapshot.scanned_at);
        self.last_scan_ms = snapshot.scan_duration_ms;
        self.is_elevated = snapshot.is_elevated;
        if let Some(ranges) = winnat {
            self.excluded_ranges = ranges;
            self.winnat_loaded = true;
        }
        if self.inspector_target.is_some() && self.inspected_entry().is_none() {
            self.inspector_target = None;
        }
        self.refresh_workspace_state();
        self.clamp_selection();
        cmds.push(WinCmd::Invalidate);
    }

    pub fn on_peek_done(
        &mut self,
        port: u16,
        result: Result<HttpPeekResult, String>,
        cmds: &mut Vec<WinCmd>,
    ) {
        self.peek_state = match result {
            Ok(peek) => PeekState::Ready(port, peek),
            Err(err) => PeekState::Error(port, err),
        };
        cmds.push(WinCmd::Invalidate);
    }

    pub fn on_bridge_stop_done(&mut self, outcome: BridgeStopOutcome, cmds: &mut Vec<WinCmd>) {
        match outcome {
            BridgeStopOutcome::Stopped(msg) => {
                self.set_toast(msg, false, cmds);
                cmds.push(WinCmd::TriggerScan {
                    include_winnat: false,
                    force_wsl: true,
                });
            }
            BridgeStopOutcome::NotFound(msg)
            | BridgeStopOutcome::Unsupported(msg)
            | BridgeStopOutcome::Failed(msg) => {
                self.set_toast(msg, true, cmds);
            }
        }
    }

    pub fn on_kill_done(&mut self, entry: PortEntry, outcome: KillOutcome, cmds: &mut Vec<WinCmd>) {
        self.pending_kill = None;
        let short_name = display_process_name(&entry.process_name);
        match outcome {
            KillOutcome::Terminated { terminated_pids } => {
                self.relaunch_history.record_stopped(&entry);
                let msg = if terminated_pids > 1 {
                    format!("Stopped {} ({} processes)", short_name, terminated_pids)
                } else {
                    format!("Stopped {}", short_name)
                };
                self.set_toast(msg, false, cmds);
                cmds.push(WinCmd::TriggerScan {
                    include_winnat: false,
                    force_wsl: false,
                });
            }
            KillOutcome::PidReused => {
                self.set_toast("Aborted kill because PID was reused", true, cmds);
                cmds.push(WinCmd::TriggerScan {
                    include_winnat: false,
                    force_wsl: false,
                });
            }
            KillOutcome::BlockedByPolicy(KillPolicy::BridgeProtected { reason }) => {
                self.set_toast(reason, true, cmds);
            }
            KillOutcome::BlockedByPolicy(KillPolicy::SystemProtected) => {
                self.set_toast("Protected Windows system process", true, cmds);
            }
            KillOutcome::BlockedByPolicy(KillPolicy::RequiresElevation)
            | KillOutcome::AccessDenied => {
                self.set_toast("Admin required to stop this process", true, cmds);
            }
            KillOutcome::BlockedByPolicy(KillPolicy::Allowed) => {}
            KillOutcome::NotFound => {
                self.set_toast("Process already exited", false, cmds);
                cmds.push(WinCmd::TriggerScan {
                    include_winnat: false,
                    force_wsl: false,
                });
            }
            KillOutcome::Failed(err) => {
                self.set_toast(err, true, cmds);
            }
        }
    }

    pub fn on_expire_check(&mut self, cmds: &mut Vec<WinCmd>) {
        let mut changed = false;
        if let Some((_, _, started)) = self.pending_kill {
            if started.elapsed() >= CONFIRM_DURATION {
                self.pending_kill = None;
                changed = true;
            }
        }
        if let Some((_, _, started)) = self.toast {
            if started.elapsed() >= TOAST_DURATION {
                self.toast = None;
                changed = true;
            }
        }
        if changed {
            cmds.push(WinCmd::Invalidate);
        }
    }

    pub fn on_scroll(&mut self, mouse_x: f32, delta_lines: f32, cmds: &mut Vec<WinCmd>) {
        if self.expanded && mouse_x > POPOVER_WIDTH {
            let max = self.max_log_scroll();
            if max <= 0.0 {
                return;
            }
            let next = (self.log_scroll_y - delta_lines * 48.0).clamp(0.0, max);
            self.log_scroll_y = next;
            self.log_follow = (max - next) <= 4.0;
            cmds.push(WinCmd::Invalidate);
            return;
        }
        if self.has_left_overlay() {
            return;
        }
        let max = self.max_scroll();
        if max <= 0.0 {
            return;
        }
        let next = (self.scroll_y - delta_lines * 40.0).clamp(0.0, max);
        if (next - self.scroll_y).abs() > 0.1 {
            self.scroll_y = next;
            cmds.push(WinCmd::Invalidate);
        }
    }

    pub fn on_char(&mut self, ch: char, cmds: &mut Vec<WinCmd>) {
        if self.recording_hotkey || ch.is_control() {
            return;
        }

        if self.expanded && self.active_input == ActiveInput::LogFilter {
            if self.log_filter.len() < 64 {
                self.log_filter.push(ch);
                self.caret_visible = true;
                cmds.push(WinCmd::Invalidate);
            }
            return;
        }

        if self.has_left_overlay() {
            return;
        }
        if ch == ' ' && self.search_query.is_empty() && self.active_input != ActiveInput::MainSearch
        {
            return;
        }
        if self.search_query.len() < 48 {
            self.search_query.push(ch);
            self.selected_index = 0;
            self.scroll_y = 0.0;
            self.pending_kill = None;
            self.set_active_input(ActiveInput::MainSearch, cmds);
            if !self.winnat_loaded && self.parsed_queried_port().is_some() {
                cmds.push(WinCmd::TriggerScan {
                    include_winnat: true,
                    force_wsl: false,
                });
            }
            cmds.push(WinCmd::Invalidate);
        }
    }

    pub fn on_key_down(
        &mut self,
        vk: u32,
        ctrl: bool,
        alt: bool,
        shift: bool,
        cmds: &mut Vec<WinCmd>,
    ) {
        if self.settings_open && self.recording_hotkey {
            if vk == 0x1B {
                self.recording_hotkey = false;
                cmds.push(WinCmd::Invalidate);
                return;
            }
            if matches!(vk, 0x10..=0x12 | 0x5B | 0x5C | 0xA0..=0xA5) {
                return;
            }
            let mut mods: u32 = 0;
            if alt {
                mods |= 0x0001;
            }
            if ctrl {
                mods |= 0x0002;
            }
            if shift {
                mods |= 0x0004;
            }
            if mods == 0 {
                self.hotkey_error = Some("Include Ctrl, Alt, or Shift with the key".to_string());
                cmds.push(WinCmd::Invalidate);
                return;
            }
            self.recording_hotkey = false;
            self.hotkey_error = None;
            self.settings.hotkey_enabled = true;
            self.settings.hotkey_modifiers = mods;
            self.settings.hotkey_vk = vk;
            self.settings.save();
            cmds.push(WinCmd::ApplyHotkey {
                enabled: true,
                modifiers: mods,
                vk,
            });
            cmds.push(WinCmd::Invalidate);
            return;
        }

        // Ctrl+E toggles Expanded Desktop Window <-> Compact Flyout
        if ctrl && vk == 0x45 {
            self.toggle_expanded(cmds);
            return;
        }

        // Log Filter input handling in Expanded mode
        if self.expanded && self.active_input == ActiveInput::LogFilter {
            match vk {
                0x1B => {
                    if !self.log_filter.is_empty() {
                        self.log_filter.clear();
                    } else {
                        self.set_active_input(ActiveInput::None, cmds);
                    }
                    cmds.push(WinCmd::Invalidate);
                    return;
                }
                0x08 => {
                    if ctrl {
                        self.log_filter.clear();
                    } else {
                        self.log_filter.pop();
                    }
                    self.caret_visible = true;
                    cmds.push(WinCmd::Invalidate);
                    return;
                }
                _ => {}
            }
        }

        match vk {
            0x1B => {
                if self.inspector_target.is_some() {
                    self.inspector_target = None;
                    self.hovered = HitTarget::None;
                    cmds.push(WinCmd::Invalidate);
                } else if self.history_open {
                    self.history_open = false;
                    self.hovered = HitTarget::None;
                    cmds.push(WinCmd::Invalidate);
                } else if self.settings_open {
                    self.settings_open = false;
                    self.hovered = HitTarget::None;
                    cmds.push(WinCmd::Invalidate);
                } else if self.pending_kill.is_some() {
                    self.pending_kill = None;
                    cmds.push(WinCmd::Invalidate);
                } else if !self.search_query.is_empty() {
                    self.search_query.clear();
                    self.selected_index = 0;
                    self.scroll_y = 0.0;
                    cmds.push(WinCmd::Invalidate);
                } else if self.active_input != ActiveInput::None {
                    self.set_active_input(ActiveInput::None, cmds);
                } else if !self.expanded {
                    self.on_hide(cmds);
                }
            }
            0x20 if !self.has_left_overlay()
                && self.search_query.is_empty()
                && self.active_input != ActiveInput::MainSearch =>
            {
                self.open_inspector_for_selected(cmds);
            }
            0x48 if ctrl && !self.settings_open => {
                self.history_open = !self.history_open;
                self.inspector_target = None;
                self.hovered = HitTarget::None;
                self.set_active_input(ActiveInput::None, cmds);
                cmds.push(WinCmd::Invalidate);
            }
            0x50 if ctrl && !self.has_left_overlay() => {
                let port = match self.visible_rows().get(self.selected_index) {
                    Some(ListRow::Live(e)) => Some(e.port),
                    Some(ListRow::PinnedOffline { port, .. }) => Some(*port),
                    None => None,
                };
                if let Some(p) = port {
                    let pinned = self.settings.toggle_pinned_port(p);
                    self.settings.save();
                    let msg = if pinned {
                        format!("Pinned port :{}", p)
                    } else {
                        format!("Unpinned port :{}", p)
                    };
                    self.set_toast(msg, false, cmds);
                }
            }
            0x08 if !self.has_left_overlay() => {
                if ctrl {
                    self.search_query.clear();
                } else {
                    self.search_query.pop();
                }
                self.selected_index = 0;
                self.scroll_y = 0.0;
                self.pending_kill = None;
                self.caret_visible = true;
                cmds.push(WinCmd::Invalidate);
            }
            0x26 if !self.has_left_overlay() => {
                let len = self.visible_rows().len();
                if len > 0 {
                    self.selected_index = self.selected_index.saturating_sub(1);
                    self.pending_kill = None;
                    self.ensure_selected_visible();
                    cmds.push(WinCmd::Invalidate);
                }
            }
            0x28 if !self.has_left_overlay() => {
                let len = self.visible_rows().len();
                if len > 0 && self.selected_index + 1 < len {
                    self.selected_index += 1;
                    self.pending_kill = None;
                    self.ensure_selected_visible();
                    cmds.push(WinCmd::Invalidate);
                }
            }
            0x0D if !self.has_left_overlay() => {
                if let Some(row) = self.visible_rows().get(self.selected_index).cloned() {
                    match row {
                        ListRow::Live(entry) => {
                            if entry.can_open_in_browser() {
                                cmds.push(WinCmd::OpenUrl(format!(
                                    "http://localhost:{}",
                                    entry.port
                                )));
                            } else {
                                let target = entry.copy_target();
                                cmds.push(WinCmd::CopyText {
                                    toast: format!("Copied {}", target),
                                    text: target,
                                });
                            }
                        }
                        ListRow::PinnedOffline {
                            relaunch: Some(rec),
                            ..
                        } => {
                            cmds.push(WinCmd::ExecuteRelaunch { record: rec });
                        }
                        ListRow::PinnedOffline {
                            port,
                            relaunch: None,
                        } => {
                            self.set_toast(format!("Port :{} is offline", port), false, cmds);
                        }
                    }
                } else if let Some(diag) = self.active_winnat_diagnostic() {
                    cmds.push(WinCmd::CopyText {
                        text: diag.reset_command.to_string(),
                        toast: "Copied WinNAT reset command".to_string(),
                    });
                }
            }
            0x43 if ctrl && !self.has_left_overlay() => {
                if let Some(ListRow::Live(entry)) =
                    self.visible_rows().get(self.selected_index).cloned()
                {
                    let target = entry.copy_target();
                    cmds.push(WinCmd::CopyText {
                        toast: format!("Copied {}", target),
                        text: target,
                    });
                } else if let Some(diag) = self.active_winnat_diagnostic() {
                    cmds.push(WinCmd::CopyText {
                        text: diag.reset_command.to_string(),
                        toast: "Copied WinNAT reset command".to_string(),
                    });
                }
            }
            0x52 if ctrl && !self.has_left_overlay() => {
                cmds.push(WinCmd::TriggerScan {
                    include_winnat: true,
                    force_wsl: true,
                });
                self.set_toast("Rescanning ports...", false, cmds);
            }
            0x2E if !self.has_left_overlay() => {
                if let Some(ListRow::Live(entry)) =
                    self.visible_rows().get(self.selected_index).cloned()
                {
                    self.request_or_confirm_kill(&entry, cmds);
                }
            }
            _ => {}
        }
    }

    pub fn on_double_click(&mut self, x: f32, y: f32, cmds: &mut Vec<WinCmd>) {
        if self.has_left_overlay() {
            return;
        }
        match self.hit_test(x, y) {
            HitTarget::Row(idx) | HitTarget::RowName(idx) => {
                self.selected_index = idx;
                self.open_inspector_for_selected(cmds);
            }
            _ => {}
        }
    }

    pub fn on_mouse_move(&mut self, x: f32, y: f32, cmds: &mut Vec<WinCmd>) {
        if self.dragging_scrollbar {
            let max = self.max_scroll();
            if max > 0.0 {
                if let Some(thumb) = self.scrollbar_thumb_rect() {
                    let track_travel = (self.list_height() - 16.0 - thumb.height()).max(1.0);
                    let dy = y - self.drag_start_mouse_y;
                    self.scroll_y =
                        (self.drag_start_scroll_y + (dy / track_travel) * max).clamp(0.0, max);
                    cmds.push(WinCmd::Invalidate);
                }
            }
            return;
        }

        let hit = self.hit_test(x, y);
        if hit != self.hovered {
            self.hovered = hit;
            cmds.push(WinCmd::Invalidate);
        }
    }

    pub fn on_mouse_down(&mut self, x: f32, y: f32, cmds: &mut Vec<WinCmd>) {
        let hit = self.hit_test(x, y);
        self.hovered = hit;

        if hit == HitTarget::ScrollbarThumb {
            self.dragging_scrollbar = true;
            self.drag_start_mouse_y = y;
            self.drag_start_scroll_y = self.scroll_y;
            return;
        }
        if hit == HitTarget::ScrollbarTrack {
            let max = self.max_scroll();
            if max > 0.0 {
                let ratio =
                    ((y - self.list_top() - 8.0) / (self.list_height() - 16.0)).clamp(0.0, 1.0);
                self.scroll_y = ratio * max;
                cmds.push(WinCmd::Invalidate);
            }
            return;
        }

        self.activate_hit(hit, cmds);
    }

    pub fn on_mouse_up(&mut self) {
        self.dragging_scrollbar = false;
    }

    fn promote_entry_to_managed(&mut self, entry: &PortEntry, cmds: &mut Vec<WinCmd>) {
        let Some(ref cmd) = entry.command_line else {
            self.set_toast("Command line unavailable for this process", true, cmds);
            return;
        };
        let name = entry
            .project_label
            .clone()
            .unwrap_or_else(|| display_process_name(&entry.process_name).to_string());
        let id = slugify_service_id(&name, Some(entry.port));
        let cwd = entry
            .cwd
            .clone()
            .or_else(|| entry.folder_path())
            .unwrap_or_else(|| PathBuf::from("."));
        let config = ManagedServiceConfig {
            id: id.clone(),
            name: name.clone(),
            command: cmd.clone(),
            cwd,
            port: Some(entry.port),
        };
        self.selected_service_id = Some(id);
        self.inspector_target = None;
        if !self.expanded {
            self.expanded = true;
            cmds.push(WinCmd::SetExpanded(true));
        }
        cmds.push(WinCmd::RunnerAddService {
            config: Box::new(config),
            auto_start: false,
        });
        self.set_toast(format!("Added '{}' to Managed Services", name), false, cmds);
    }

    fn request_or_confirm_kill(&mut self, entry: &PortEntry, cmds: &mut Vec<WinCmd>) {
        match entry.kill_policy {
            KillPolicy::Allowed => {
                if self.is_pending_kill(entry) {
                    self.pending_kill = None;
                    cmds.push(WinCmd::ExecuteKill {
                        entry: Box::new(entry.clone()),
                    });
                    cmds.push(WinCmd::Invalidate);
                } else {
                    self.pending_kill = Some((entry.process, entry.port, Instant::now()));
                    cmds.push(WinCmd::ScheduleConfirmCheck);
                    cmds.push(WinCmd::Invalidate);
                }
            }
            KillPolicy::RequiresElevation => {
                self.set_toast(
                    "Admin required. Open Settings to Restart as Admin",
                    true,
                    cmds,
                );
            }
            KillPolicy::BridgeProtected { reason } => {
                self.set_toast(
                    format!("{} Open Inspector (Space) for targeted stop", reason),
                    true,
                    cmds,
                );
            }
            KillPolicy::SystemProtected => {
                self.set_toast("Protected Windows system process", true, cmds);
            }
        }
    }

    fn activate_hit(&mut self, hit: HitTarget, cmds: &mut Vec<WinCmd>) {
        // Explicit text-input focus tracking (shows blinking caret immediately on click!)
        match hit {
            HitTarget::SearchBox | HitTarget::ClearSearch => {
                self.set_active_input(ActiveInput::MainSearch, cmds);
            }
            HitTarget::LogFilterBox | HitTarget::LogClearFilter => {
                self.set_active_input(ActiveInput::LogFilter, cmds);
            }
            _ => {
                if self.active_input != ActiveInput::None {
                    self.set_active_input(ActiveInput::None, cmds);
                }
            }
        }

        match hit {
            HitTarget::None
            | HitTarget::SearchBox
            | HitTarget::LogFilterBox
            | HitTarget::ScrollbarThumb
            | HitTarget::ScrollbarTrack => {
                if self.pending_kill.is_some() {
                    self.pending_kill = None;
                    cmds.push(WinCmd::Invalidate);
                }
            }
            HitTarget::TitlebarCompact | HitTarget::FooterExpand => {
                self.toggle_expanded(cmds);
            }
            HitTarget::TitlebarClose => {
                self.on_hide(cmds);
            }
            HitTarget::ClearSearch => {
                self.search_query.clear();
                self.selected_index = 0;
                self.scroll_y = 0.0;
                self.pending_kill = None;
                cmds.push(WinCmd::Invalidate);
            }
            HitTarget::LogClearFilter => {
                self.log_filter.clear();
                cmds.push(WinCmd::Invalidate);
            }
            HitTarget::ModeDev => {
                if self.show_all {
                    self.show_all = false;
                    self.selected_index = 0;
                    self.scroll_y = 0.0;
                    self.pending_kill = None;
                    cmds.push(WinCmd::Invalidate);
                }
            }
            HitTarget::ModeAll => {
                if !self.show_all {
                    self.show_all = true;
                    self.selected_index = 0;
                    self.scroll_y = 0.0;
                    self.pending_kill = None;
                    cmds.push(WinCmd::Invalidate);
                }
            }
            HitTarget::Row(idx) | HitTarget::RowName(idx) => {
                self.selected_index = idx;
                if self.pending_kill.is_some() {
                    self.pending_kill = None;
                }
                cmds.push(WinCmd::Invalidate);
            }
            HitTarget::RowOpen(idx) => {
                self.selected_index = idx;
                if let Some(ListRow::Live(entry)) = self.visible_rows().get(idx).cloned() {
                    cmds.push(WinCmd::OpenUrl(format!("http://localhost:{}", entry.port)));
                }
            }
            HitTarget::RowCopy(idx) => {
                self.selected_index = idx;
                if let Some(ListRow::Live(entry)) = self.visible_rows().get(idx).cloned() {
                    let target = entry.copy_target();
                    cmds.push(WinCmd::CopyText {
                        toast: format!("Copied {}", target),
                        text: target,
                    });
                }
            }
            HitTarget::RowFolder(idx) => {
                self.selected_index = idx;
                if let Some(ListRow::Live(entry)) = self.visible_rows().get(idx) {
                    if let Some(folder) = entry.folder_path() {
                        cmds.push(WinCmd::OpenFolder(folder));
                    }
                }
            }
            HitTarget::RowKill(idx) => {
                self.selected_index = idx;
                if let Some(ListRow::Live(entry)) = self.visible_rows().get(idx).cloned() {
                    self.request_or_confirm_kill(&entry, cmds);
                }
            }
            HitTarget::RowElevate(idx) => {
                self.selected_index = idx;
                cmds.push(WinCmd::RestartAsAdmin);
            }
            HitTarget::RowProtected(idx) => {
                self.selected_index = idx;
                if let Some(ListRow::Live(entry)) = self.visible_rows().get(idx).cloned() {
                    self.request_or_confirm_kill(&entry, cmds);
                }
            }
            HitTarget::RowRelaunchOffline(port) => {
                if let Some(rec) = self.relaunch_history.find_by_port(port).cloned() {
                    cmds.push(WinCmd::ExecuteRelaunch {
                        record: Box::new(rec),
                    });
                }
            }
            HitTarget::RowUnpinOffline(port) => {
                self.settings.toggle_pinned_port(port);
                self.settings.save();
                self.set_toast(format!("Unpinned port :{}", port), false, cmds);
            }
            HitTarget::WinNatCopyReset => {
                if let Some(diag) = self.active_winnat_diagnostic() {
                    cmds.push(WinCmd::CopyText {
                        text: diag.reset_command.to_string(),
                        toast: "Copied WinNAT reset command".to_string(),
                    });
                }
            }
            HitTarget::WinNatUseSuggested(port) => {
                cmds.push(WinCmd::CopyText {
                    text: port.to_string(),
                    toast: format!("Copied free port {}", port),
                });
            }
            HitTarget::FooterHistory => {
                self.history_open = !self.history_open;
                self.settings_open = false;
                self.inspector_target = None;
                self.hovered = HitTarget::None;
                cmds.push(WinCmd::Invalidate);
            }
            HitTarget::FooterPin => {
                self.settings.pinned = !self.settings.pinned;
                self.settings.save();
                let msg = if self.settings.pinned {
                    "Popover pinned"
                } else {
                    "Popover unpinned"
                };
                self.set_toast(msg, false, cmds);
            }
            HitTarget::FooterRefresh => {
                cmds.push(WinCmd::TriggerScan {
                    include_winnat: true,
                    force_wsl: true,
                });
                self.set_toast("Rescanning ports...", false, cmds);
            }
            HitTarget::FooterSettings => {
                self.settings_open = !self.settings_open;
                self.history_open = false;
                self.inspector_target = None;
                self.recording_hotkey = false;
                self.pending_kill = None;
                self.hovered = HitTarget::None;
                cmds.push(WinCmd::Invalidate);
            }
            // Right pane tabs & managed services & workspace & logs
            HitTarget::RightTabServices => {
                self.right_tab = RightTab::Services;
                self.hovered = HitTarget::None;
                cmds.push(WinCmd::Invalidate);
            }
            HitTarget::RightTabWorkspace => {
                self.right_tab = RightTab::Workspace;
                self.refresh_workspace_state();
                self.hovered = HitTarget::None;
                cmds.push(WinCmd::Invalidate);
            }
            HitTarget::WorkspaceOpenFile => {
                cmds.push(WinCmd::OpenWorkspacePicker);
            }
            HitTarget::WorkspaceApproveTrust => {
                if let Some((path, raw, name)) = self
                    .workspace_spec
                    .as_ref()
                    .map(|s| (s.file_path.clone(), s.raw_content.clone(), s.name.clone()))
                {
                    let mut store = TrustStore::load_default();
                    match store.approve(&path, &raw) {
                        Ok(_) => {
                            self.refresh_workspace_state();
                            self.set_toast(format!("Trusted workspace '{}'", name), false, cmds);
                        }
                        Err(err) => {
                            self.set_toast(err, true, cmds);
                        }
                    }
                }
            }
            HitTarget::WorkspaceRevokeTrust => {
                if let Some((path, name)) = self
                    .workspace_spec
                    .as_ref()
                    .map(|s| (s.file_path.clone(), s.name.clone()))
                {
                    let mut store = TrustStore::load_default();
                    match store.revoke(&path) {
                        Ok(_) => {
                            self.refresh_workspace_state();
                            self.set_toast(format!("Revoked trust for '{}'", name), false, cmds);
                        }
                        Err(err) => {
                            self.set_toast(err, true, cmds);
                        }
                    }
                }
            }
            HitTarget::WorkspaceStartStack => {
                if self.workspace_busy {
                    return;
                }
                let trusted = self
                    .workspace_trust
                    .as_ref()
                    .is_some_and(TrustStatus::is_trusted);
                if !trusted {
                    self.set_toast("Approve and trust portling.toml first", true, cmds);
                    return;
                }
                if let Some(spec) = self.workspace_spec.clone() {
                    self.workspace_busy = true;
                    self.workspace_status = Some("Starting workspace stack...".to_string());
                    if let Ok(ordered) = spec.topological_order() {
                        if let Some(first) = ordered.first() {
                            self.selected_service_id =
                                Some(workspace_service_runner_id(&spec.name, &first.id));
                            self.log_follow = true;
                        }
                    }
                    cmds.push(WinCmd::WorkspaceStartStack {
                        spec: Box::new(spec),
                    });
                    cmds.push(WinCmd::Invalidate);
                }
            }
            HitTarget::WorkspaceStopStack => {
                if self.workspace_busy {
                    return;
                }
                if let Some(spec) = self.workspace_spec.clone() {
                    self.workspace_busy = true;
                    self.workspace_status = Some("Stopping workspace stack...".to_string());
                    cmds.push(WinCmd::WorkspaceStopStack {
                        spec: Box::new(spec),
                    });
                    cmds.push(WinCmd::Invalidate);
                }
            }
            HitTarget::WorkspaceResolveConflict(idx) => {
                let target_conflict = self
                    .workspace_spec
                    .as_ref()
                    .and_then(|spec| spec.topological_order().ok())
                    .and_then(|ordered| ordered.get(idx).map(|s| s.id.clone()))
                    .and_then(|id| self.workspace_service_conflict(&id).cloned());
                if let Some(conflict) = target_conflict {
                    match conflict {
                        WorkspaceConflict::PortOccupied { occupant, .. } => {
                            match occupant.kill_policy {
                                KillPolicy::Allowed => {
                                    cmds.push(WinCmd::ExecuteKill { entry: occupant });
                                    self.set_toast("Stopping conflicting process...", false, cmds);
                                }
                                KillPolicy::RequiresElevation => {
                                    self.set_toast(
                                        "Admin required to stop conflicting process",
                                        true,
                                        cmds,
                                    );
                                }
                                KillPolicy::BridgeProtected { reason } => {
                                    self.set_toast(reason, true, cmds);
                                }
                                KillPolicy::SystemProtected => {
                                    self.set_toast(
                                        "Port occupied by protected system process",
                                        true,
                                        cmds,
                                    );
                                }
                            }
                        }
                        WorkspaceConflict::WinNatBlocked { diagnostic, .. } => {
                            cmds.push(WinCmd::CopyText {
                                text: diagnostic.reset_command.to_string(),
                                toast: "Copied WinNAT reset command".to_string(),
                            });
                        }
                    }
                }
            }
            HitTarget::WorkspaceSelectService(idx) => {
                if let Some(ref spec) = self.workspace_spec {
                    if let Ok(ordered) = spec.topological_order() {
                        if let Some(svc) = ordered.get(idx) {
                            self.selected_service_id =
                                Some(workspace_service_runner_id(&spec.name, &svc.id));
                            self.log_follow = true;
                            cmds.push(WinCmd::Invalidate);
                        }
                    }
                }
            }
            HitTarget::ServicePromoteSelected => {
                if let Some(ListRow::Live(entry)) =
                    self.visible_rows().get(self.selected_index).cloned()
                {
                    self.promote_entry_to_managed(&entry, cmds);
                } else if let Some(rec) = self.relaunch_history.items().first().cloned() {
                    let name = rec
                        .project_label
                        .clone()
                        .unwrap_or_else(|| display_process_name(&rec.process_name).to_string());
                    let id = slugify_service_id(&name, Some(rec.port));
                    let config = ManagedServiceConfig {
                        id: id.clone(),
                        name: name.clone(),
                        command: rec.command_line,
                        cwd: rec.cwd.unwrap_or_else(|| PathBuf::from(".")),
                        port: Some(rec.port),
                    };
                    self.selected_service_id = Some(id);
                    cmds.push(WinCmd::RunnerAddService {
                        config: Box::new(config),
                        auto_start: false,
                    });
                    self.set_toast(format!("Added '{}' to Managed Services", name), false, cmds);
                } else {
                    self.set_toast("Select a dev server with a command line first", true, cmds);
                }
            }
            HitTarget::ServiceRow(idx) => {
                if let Some(svc) = self.services.get(idx) {
                    self.selected_service_id = Some(svc.config.id.clone());
                    self.log_follow = true;
                    cmds.push(WinCmd::Invalidate);
                }
            }
            HitTarget::ServiceStartStop(idx) => {
                if let Some(svc) = self.services.get(idx).cloned() {
                    self.selected_service_id = Some(svc.config.id.clone());
                    if matches!(svc.status, ManagedServiceStatus::Running { .. }) {
                        cmds.push(WinCmd::RunnerStop(svc.config.id));
                    } else {
                        self.log_follow = true;
                        cmds.push(WinCmd::RunnerStart(svc.config.id));
                    }
                }
            }
            HitTarget::ServiceRestart(idx) => {
                if let Some(svc) = self.services.get(idx).cloned() {
                    self.selected_service_id = Some(svc.config.id.clone());
                    self.log_follow = true;
                    cmds.push(WinCmd::RunnerRestart(svc.config.id));
                }
            }
            HitTarget::ServiceRemove(idx) => {
                if let Some(svc) = self.services.get(idx).cloned() {
                    cmds.push(WinCmd::RunnerRemove(svc.config.id));
                }
            }
            HitTarget::LogToggleFollow => {
                self.log_follow = !self.log_follow;
                if self.log_follow {
                    self.log_scroll_y = self.max_log_scroll();
                }
                cmds.push(WinCmd::Invalidate);
            }
            HitTarget::LogCopyAll => {
                let text = self
                    .active_logs
                    .iter()
                    .map(|l| l.text.as_str())
                    .collect::<Vec<_>>()
                    .join("\n");
                if text.is_empty() {
                    self.set_toast("No log lines to copy", false, cmds);
                } else {
                    cmds.push(WinCmd::CopyText {
                        text,
                        toast: format!("Copied {} log lines", self.active_logs.len()),
                    });
                }
            }
            HitTarget::LogClear => {
                if let Some(id) = self.selected_service_id.clone() {
                    cmds.push(WinCmd::RunnerClearLogs(id));
                }
            }
            // Inspector overlay
            HitTarget::InspectorClose => {
                self.inspector_target = None;
                self.hovered = HitTarget::None;
                cmds.push(WinCmd::Invalidate);
            }
            HitTarget::InspectorPinPort => {
                if let Some(entry) = self.inspected_entry().cloned() {
                    let pinned = self.settings.toggle_pinned_port(entry.port);
                    self.settings.save();
                    let msg = if pinned {
                        format!("Pinned port :{}", entry.port)
                    } else {
                        format!("Unpinned port :{}", entry.port)
                    };
                    self.set_toast(msg, false, cmds);
                }
            }
            HitTarget::InspectorPeek => {
                if let Some(entry) = self.inspected_entry().cloned() {
                    self.peek_state = PeekState::Loading(entry.port);
                    cmds.push(WinCmd::ExecuteHttpPeek { port: entry.port });
                    cmds.push(WinCmd::Invalidate);
                }
            }
            HitTarget::InspectorOpenFolder => {
                if let Some(folder) = self.inspected_entry().and_then(|e| e.folder_path()) {
                    cmds.push(WinCmd::OpenFolder(folder));
                }
            }
            HitTarget::InspectorCopyCmd => {
                if let Some(cmd) = self.inspected_entry().and_then(|e| e.command_line.clone()) {
                    cmds.push(WinCmd::CopyText {
                        text: cmd,
                        toast: "Copied command line".to_string(),
                    });
                }
            }
            HitTarget::InspectorBridgeStop => {
                if let Some(entry) = self.inspected_entry().cloned() {
                    self.set_toast("Stopping bridge target...", false, cmds);
                    cmds.push(WinCmd::ExecuteBridgeStop {
                        entry: Box::new(entry),
                    });
                }
            }
            HitTarget::InspectorManageService => {
                if let Some(entry) = self.inspected_entry().cloned() {
                    self.promote_entry_to_managed(&entry, cmds);
                }
            }
            HitTarget::HistoryClose => {
                self.history_open = false;
                self.hovered = HitTarget::None;
                cmds.push(WinCmd::Invalidate);
            }
            HitTarget::HistoryRelaunch(idx) => {
                if let Some(rec) = self.relaunch_history.items().get(idx).cloned() {
                    cmds.push(WinCmd::ExecuteRelaunch {
                        record: Box::new(rec),
                    });
                }
            }
            HitTarget::HistoryRemove(idx) => {
                self.relaunch_history.remove_at(idx);
                cmds.push(WinCmd::Invalidate);
            }
            HitTarget::SettingsClose => {
                self.settings_open = false;
                self.recording_hotkey = false;
                self.hovered = HitTarget::None;
                cmds.push(WinCmd::Invalidate);
            }
            HitTarget::SettingsHotkeyToggle => {
                self.recording_hotkey = false;
                self.hotkey_error = None;
                self.settings.hotkey_enabled = !self.settings.hotkey_enabled;
                self.settings.save();
                cmds.push(WinCmd::ApplyHotkey {
                    enabled: self.settings.hotkey_enabled,
                    modifiers: self.settings.hotkey_modifiers,
                    vk: self.settings.hotkey_vk,
                });
                cmds.push(WinCmd::Invalidate);
            }
            HitTarget::SettingsHotkeyRecord => {
                self.recording_hotkey = !self.recording_hotkey;
                self.hotkey_error = None;
                cmds.push(WinCmd::Invalidate);
            }
            HitTarget::SettingsHotkeyReset => {
                self.recording_hotkey = false;
                self.hotkey_error = None;
                self.settings.reset_hotkey();
                self.settings.save();
                cmds.push(WinCmd::ApplyHotkey {
                    enabled: self.settings.hotkey_enabled,
                    modifiers: self.settings.hotkey_modifiers,
                    vk: self.settings.hotkey_vk,
                });
                cmds.push(WinCmd::Invalidate);
            }
            HitTarget::SettingsAutostart => {
                let target = !self.autostart;
                cmds.push(WinCmd::SetAutostart(target));
            }
            HitTarget::SettingsThemeCycle => {
                self.settings.theme_mode = self.settings.theme_mode.cycle();
                self.settings.save();
                cmds.push(WinCmd::ApplyTheme);
                cmds.push(WinCmd::Invalidate);
            }
            HitTarget::SettingsDefaultDev => {
                self.settings.default_show_all = false;
                self.show_all = false;
                self.settings.save();
                cmds.push(WinCmd::Invalidate);
            }
            HitTarget::SettingsDefaultAll => {
                self.settings.default_show_all = true;
                self.show_all = true;
                self.settings.save();
                cmds.push(WinCmd::Invalidate);
            }
            HitTarget::SettingsRestartAdmin => {
                if !self.is_elevated {
                    cmds.push(WinCmd::RestartAsAdmin);
                }
            }
        }
    }

    // ---- Layout Geometry (4 px grid, supports both Compact 480x512 and Expanded split-view) ----

    pub fn titlebar_compact_rect(&self) -> RectF {
        RectF::new(self.window_w - 116.0, 6.0, self.window_w - 44.0, 34.0)
    }

    pub fn titlebar_close_rect(&self) -> RectF {
        RectF::new(self.window_w - 36.0, 6.0, self.window_w - 8.0, 34.0)
    }

    pub fn search_box_rect(&self) -> RectF {
        let top = self.top_offset() + 12.0;
        RectF::new(12.0, top, 360.0, top + 32.0)
    }

    pub fn clear_search_rect(&self) -> RectF {
        let top = self.top_offset() + 14.0;
        RectF::new(328.0, top, 356.0, top + 28.0)
    }

    pub fn mode_container_rect(&self) -> RectF {
        let top = self.top_offset() + 12.0;
        RectF::new(368.0, top, 468.0, top + 32.0)
    }

    pub fn mode_dev_rect(&self) -> RectF {
        let top = self.top_offset() + 16.0;
        RectF::new(372.0, top, 418.0, top + 24.0)
    }

    pub fn mode_all_rect(&self) -> RectF {
        let top = self.top_offset() + 16.0;
        RectF::new(418.0, top, 464.0, top + 24.0)
    }

    pub fn footer_expand_rect(&self) -> RectF {
        let b = self.list_bottom();
        RectF::new(312.0, b + 6.0, 340.0, b + 34.0)
    }

    pub fn footer_history_rect(&self) -> RectF {
        let b = self.list_bottom();
        RectF::new(344.0, b + 6.0, 372.0, b + 34.0)
    }

    pub fn footer_pin_rect(&self) -> RectF {
        let b = self.list_bottom();
        RectF::new(376.0, b + 6.0, 404.0, b + 34.0)
    }

    pub fn footer_refresh_rect(&self) -> RectF {
        let b = self.list_bottom();
        RectF::new(408.0, b + 6.0, 436.0, b + 34.0)
    }

    pub fn footer_settings_rect(&self) -> RectF {
        let b = self.list_bottom();
        RectF::new(440.0, b + 6.0, 468.0, b + 34.0)
    }

    pub fn row_rect(&self, idx: usize) -> RectF {
        let top = self.list_top() + ROW_PAD_Y + idx as f32 * ROW_STRIDE - self.scroll_y;
        RectF::new(ROW_LEFT, top, ROW_RIGHT, top + ROW_HEIGHT)
    }

    pub fn row_columns(&self, row: RectF) -> RowColumns {
        let content_left = row.left + ROW_PAD_X;
        let content_right = row.right - ROW_PAD_X;

        let action_top = row.top + (ROW_HEIGHT - ACTION_SIZE) * 0.5;
        let action_bottom = action_top + ACTION_SIZE;

        let slot_end_left = content_right - ACTION_SIZE;
        let slot_folder_left = slot_end_left - ACTION_GAP - ACTION_SIZE;
        let slot_copy_left = slot_folder_left - ACTION_GAP - ACTION_SIZE;
        let slot_open_left = slot_copy_left - ACTION_GAP - ACTION_SIZE;

        let slot_open = RectF::new(
            slot_open_left,
            action_top,
            slot_open_left + ACTION_SIZE,
            action_bottom,
        );
        let slot_copy = RectF::new(
            slot_copy_left,
            action_top,
            slot_copy_left + ACTION_SIZE,
            action_bottom,
        );
        let slot_folder = RectF::new(
            slot_folder_left,
            action_top,
            slot_folder_left + ACTION_SIZE,
            action_bottom,
        );
        let slot_end = RectF::new(slot_end_left, action_top, content_right, action_bottom);
        let confirm = RectF::new(
            content_right - 88.0,
            action_top,
            content_right,
            action_bottom,
        );

        let line1_top = row.top + ROW_PAD_Y;
        let line1_bottom = line1_top + 20.0;
        let line2_top = line1_bottom + 4.0;
        let line2_bottom = line2_top + 20.0;

        let port_right = content_left + self.port_col_width;
        let port = RectF::new(content_left, line1_top, port_right, line1_bottom);

        let badge_right = slot_open_left - COL_GAP;
        let badge_left = badge_right - BADGE_COL_WIDTH;
        let badge = RectF::new(badge_left, line1_top, badge_right, line1_bottom);

        let info_left = port_right + COL_GAP;
        let name_right = (badge_left - COL_GAP).max(info_left + 40.0);
        let name = RectF::new(info_left, line1_top, name_right, line1_bottom);

        let detail_addr_right = info_left + DETAIL_ADDR_WIDTH;
        let detail_pid_left = detail_addr_right + COL_GAP;
        let detail_pid_right = detail_pid_left + DETAIL_PID_WIDTH;
        let detail_user_left = detail_pid_right + COL_GAP;
        let detail_user_right = badge_right;

        let detail_addr = RectF::new(info_left, line2_top, detail_addr_right, line2_bottom);
        let detail_pid = RectF::new(detail_pid_left, line2_top, detail_pid_right, line2_bottom);
        let detail_user = RectF::new(detail_user_left, line2_top, detail_user_right, line2_bottom);

        RowColumns {
            port,
            name,
            badge,
            detail_addr,
            detail_pid,
            detail_user,
            slot_open,
            slot_copy,
            slot_folder,
            slot_end,
            confirm,
        }
    }

    pub fn winnat_copy_rect(&self) -> RectF {
        let base = self.list_top();
        RectF::new(28.0, base + 184.0, 224.0, base + 216.0)
    }

    pub fn winnat_suggested_rect(&self) -> RectF {
        let base = self.list_top();
        RectF::new(236.0, base + 184.0, 452.0, base + 216.0)
    }

    pub fn scrollbar_track_rect(&self) -> Option<RectF> {
        if self.max_scroll() <= 0.0 {
            return None;
        }
        Some(RectF::new(
            POPOVER_WIDTH - SCROLLBAR_GUTTER + 2.0,
            self.list_top() + 8.0,
            POPOVER_WIDTH - 2.0,
            self.list_bottom() - 8.0,
        ))
    }

    pub fn scrollbar_thumb_rect(&self) -> Option<RectF> {
        let track = self.scrollbar_track_rect()?;
        let total = ROW_PAD_Y + self.visible_rows().len() as f32 * ROW_STRIDE + ROW_PAD_Y;
        let visible_ratio = (self.list_height() / total).clamp(0.12, 1.0);
        let thumb_h = (track.height() * visible_ratio).max(28.0);
        let travel = (track.height() - thumb_h).max(1.0);
        let progress = (self.scroll_y / self.max_scroll()).clamp(0.0, 1.0);
        let top = track.top + progress * travel;
        Some(RectF::new(
            track.left + 1.5,
            top,
            track.right - 1.5,
            top + thumb_h,
        ))
    }

    // ---- Right Pane Geometry (Expanded Split-View) ----

    pub fn right_pane_left(&self) -> f32 {
        POPOVER_WIDTH + 1.0
    }

    pub fn right_tab_container_rect(&self) -> RectF {
        let left = self.right_pane_left() + 12.0;
        RectF::new(
            left,
            TITLEBAR_HEIGHT + 12.0,
            left + 196.0,
            TITLEBAR_HEIGHT + 40.0,
        )
    }

    pub fn right_tab_services_rect(&self) -> RectF {
        let c = self.right_tab_container_rect();
        RectF::new(c.left + 3.0, c.top + 3.0, c.left + 104.0, c.bottom - 3.0)
    }

    pub fn right_tab_workspace_rect(&self) -> RectF {
        let c = self.right_tab_container_rect();
        RectF::new(c.left + 104.0, c.top + 3.0, c.right - 3.0, c.bottom - 3.0)
    }

    pub fn service_promote_btn_rect(&self) -> RectF {
        let right = self.window_w - 12.0;
        RectF::new(
            right - 116.0,
            TITLEBAR_HEIGHT + 12.0,
            right,
            TITLEBAR_HEIGHT + 40.0,
        )
    }

    pub fn workspace_open_btn_rect(&self) -> RectF {
        let right = self.window_w - 12.0;
        RectF::new(
            right - 88.0,
            TITLEBAR_HEIGHT + 12.0,
            right,
            TITLEBAR_HEIGHT + 40.0,
        )
    }

    pub fn workspace_empty_open_btn_rect(&self) -> RectF {
        let left = self.right_pane_left() + 16.0;
        RectF::new(
            left,
            TITLEBAR_HEIGHT + 124.0,
            left + 148.0,
            TITLEBAR_HEIGHT + 152.0,
        )
    }

    pub fn workspace_trust_card_rect(&self) -> RectF {
        RectF::new(
            self.right_pane_left() + 12.0,
            TITLEBAR_HEIGHT + 48.0,
            self.window_w - 12.0,
            TITLEBAR_HEIGHT + SERVICES_PANEL_HEIGHT - 8.0,
        )
    }

    pub fn workspace_approve_btn_rect(&self) -> RectF {
        let card = self.workspace_trust_card_rect();
        RectF::new(
            card.right - 140.0,
            card.bottom - 36.0,
            card.right - 12.0,
            card.bottom - 8.0,
        )
    }

    pub fn workspace_start_btn_rect(&self) -> RectF {
        let right = self.window_w - 12.0;
        let left = right - ACTION_SIZE * 3.0 - ACTION_GAP * 2.0;
        RectF::new(
            left,
            TITLEBAR_HEIGHT + 48.0,
            left + ACTION_SIZE,
            TITLEBAR_HEIGHT + 48.0 + ACTION_SIZE,
        )
    }

    pub fn workspace_stop_btn_rect(&self) -> RectF {
        let right = self.window_w - 12.0;
        let left = right - ACTION_SIZE * 2.0 - ACTION_GAP;
        RectF::new(
            left,
            TITLEBAR_HEIGHT + 48.0,
            left + ACTION_SIZE,
            TITLEBAR_HEIGHT + 48.0 + ACTION_SIZE,
        )
    }

    pub fn workspace_revoke_btn_rect(&self) -> RectF {
        let right = self.window_w - 12.0;
        let left = right - ACTION_SIZE;
        RectF::new(
            left,
            TITLEBAR_HEIGHT + 48.0,
            right,
            TITLEBAR_HEIGHT + 48.0 + ACTION_SIZE,
        )
    }

    pub fn workspace_service_row_rect(&self, idx: usize) -> RectF {
        let left = self.right_pane_left() + 12.0;
        let right = self.window_w - 12.0;
        let top = TITLEBAR_HEIGHT + 84.0 + idx as f32 * 40.0;
        RectF::new(left, top, right, top + 36.0)
    }

    pub fn workspace_resolve_btn_rect(&self, row: RectF) -> RectF {
        RectF::new(
            row.right - 92.0,
            row.top + 4.0,
            row.right - 4.0,
            row.top + 32.0,
        )
    }

    pub fn service_row_rect(&self, idx: usize) -> RectF {
        let left = self.right_pane_left() + 12.0;
        let right = self.window_w - 12.0;
        let top = TITLEBAR_HEIGHT + 48.0 + idx as f32 * 40.0;
        RectF::new(left, top, right, top + 36.0)
    }

    pub fn service_start_stop_rect(&self, row: RectF) -> RectF {
        RectF::new(
            row.right - 96.0,
            row.top + 4.0,
            row.right - 68.0,
            row.top + 32.0,
        )
    }

    pub fn service_restart_rect(&self, row: RectF) -> RectF {
        RectF::new(
            row.right - 64.0,
            row.top + 4.0,
            row.right - 36.0,
            row.top + 32.0,
        )
    }

    pub fn service_remove_rect(&self, row: RectF) -> RectF {
        RectF::new(
            row.right - 32.0,
            row.top + 4.0,
            row.right - 4.0,
            row.top + 32.0,
        )
    }

    pub fn log_toolbar_top(&self) -> f32 {
        TITLEBAR_HEIGHT + SERVICES_PANEL_HEIGHT
    }

    pub fn log_filter_rect(&self) -> RectF {
        let left = self.right_pane_left() + 12.0;
        let top = self.log_toolbar_top() + 8.0;
        let right = (self.window_w - 196.0).max(left + 100.0);
        RectF::new(left, top, right, top + 28.0)
    }

    pub fn log_clear_filter_rect(&self) -> RectF {
        let r = self.log_filter_rect();
        RectF::new(r.right - 28.0, r.top, r.right, r.bottom)
    }

    pub fn log_follow_rect(&self) -> RectF {
        let top = self.log_toolbar_top() + 8.0;
        let right = self.window_w - 128.0;
        RectF::new(right - 60.0, top, right, top + 28.0)
    }

    pub fn log_copy_rect(&self) -> RectF {
        let top = self.log_toolbar_top() + 8.0;
        let right = self.window_w - 68.0;
        RectF::new(right - 56.0, top, right, top + 28.0)
    }

    pub fn log_clear_rect(&self) -> RectF {
        let top = self.log_toolbar_top() + 8.0;
        let right = self.window_w - 12.0;
        RectF::new(right - 52.0, top, right, top + 28.0)
    }

    pub fn log_viewport_rect(&self) -> RectF {
        let top = self.log_toolbar_top() + 44.0;
        RectF::new(
            self.right_pane_left() + 12.0,
            top,
            self.window_w - 12.0,
            (self.window_h - 12.0).max(top + 40.0),
        )
    }

    // ---- Left Overlay Rects (offset by top_offset() so overlays align in both modes) ----

    pub fn inspector_close_rect(&self) -> RectF {
        let t = self.top_offset();
        RectF::new(404.0, t + 12.0, 464.0, t + 40.0)
    }
    pub fn inspector_pin_rect(&self) -> RectF {
        let t = self.top_offset();
        RectF::new(304.0, t + 12.0, 396.0, t + 40.0)
    }
    pub fn inspector_peek_btn_rect(&self) -> RectF {
        let b = self.window_h - 68.0;
        RectF::new(16.0, b, 132.0, b + 32.0)
    }
    pub fn inspector_folder_btn_rect(&self) -> RectF {
        let b = self.window_h - 68.0;
        RectF::new(140.0, b, 248.0, b + 32.0)
    }
    pub fn inspector_copy_cmd_btn_rect(&self) -> RectF {
        let b = self.window_h - 68.0;
        RectF::new(256.0, b, 356.0, b + 32.0)
    }
    pub fn inspector_extra_action_rect(&self) -> RectF {
        let b = self.window_h - 68.0;
        RectF::new(364.0, b, 464.0, b + 32.0)
    }

    pub fn history_close_rect(&self) -> RectF {
        let t = self.top_offset();
        RectF::new(404.0, t + 12.0, 464.0, t + 40.0)
    }
    pub fn history_row_rect(&self, idx: usize) -> RectF {
        let top = self.top_offset() + 68.0 + idx as f32 * 64.0;
        RectF::new(12.0, top, POPOVER_WIDTH - 12.0, top + 60.0)
    }
    pub fn history_relaunch_rect(&self, row: RectF) -> RectF {
        RectF::new(
            row.right - 116.0,
            row.top + 16.0,
            row.right - 40.0,
            row.top + 44.0,
        )
    }
    pub fn history_remove_rect(&self, row: RectF) -> RectF {
        RectF::new(
            row.right - 36.0,
            row.top + 16.0,
            row.right - 8.0,
            row.top + 44.0,
        )
    }

    pub fn settings_close_rect(&self) -> RectF {
        let t = self.top_offset();
        RectF::new(404.0, t + 12.0, 464.0, t + 40.0)
    }
    pub fn settings_hotkey_toggle_rect(&self) -> RectF {
        let t = self.top_offset();
        RectF::new(424.0, t + 72.0, 464.0, t + 96.0)
    }
    pub fn settings_hotkey_record_rect(&self) -> RectF {
        let t = self.top_offset();
        RectF::new(16.0, t + 104.0, 384.0, t + 136.0)
    }
    pub fn settings_hotkey_reset_rect(&self) -> RectF {
        let t = self.top_offset();
        RectF::new(392.0, t + 104.0, 464.0, t + 136.0)
    }
    pub fn settings_autostart_rect(&self) -> RectF {
        let t = self.top_offset();
        RectF::new(424.0, t + 172.0, 464.0, t + 196.0)
    }
    pub fn settings_theme_rect(&self) -> RectF {
        let t = self.top_offset();
        RectF::new(324.0, t + 216.0, 464.0, t + 244.0)
    }
    pub fn settings_default_dev_rect(&self) -> RectF {
        let t = self.top_offset();
        RectF::new(364.0, t + 264.0, 414.0, t + 288.0)
    }
    pub fn settings_default_all_rect(&self) -> RectF {
        let t = self.top_offset();
        RectF::new(414.0, t + 264.0, 464.0, t + 288.0)
    }
    pub fn settings_admin_rect(&self) -> RectF {
        let t = self.top_offset();
        RectF::new(324.0, t + 308.0, 464.0, t + 336.0)
    }

    pub fn is_over_text_input(&self, x: f32, y: f32) -> bool {
        if !self.has_left_overlay() && self.search_box_rect().contains(x, y) {
            if !self.search_query.is_empty() && self.clear_search_rect().contains(x, y) {
                return false;
            }
            return true;
        }
        if self.expanded && self.log_filter_rect().contains(x, y) {
            if !self.log_filter.is_empty() && self.log_clear_filter_rect().contains(x, y) {
                return false;
            }
            return true;
        }
        false
    }

    pub fn hit_test(&self, x: f32, y: f32) -> HitTarget {
        if self.expanded && y < TITLEBAR_HEIGHT {
            if self.titlebar_compact_rect().contains(x, y) {
                return HitTarget::TitlebarCompact;
            }
            if self.titlebar_close_rect().contains(x, y) {
                return HitTarget::TitlebarClose;
            }
            return HitTarget::None;
        }

        // Right pane in Expanded mode
        if self.expanded && x > POPOVER_WIDTH {
            if self.right_tab_services_rect().contains(x, y) {
                return HitTarget::RightTabServices;
            }
            if self.right_tab_workspace_rect().contains(x, y) {
                return HitTarget::RightTabWorkspace;
            }

            match self.right_tab {
                RightTab::Services => {
                    if self.service_promote_btn_rect().contains(x, y) {
                        return HitTarget::ServicePromoteSelected;
                    }
                    for idx in 0..self.services.len().min(4) {
                        let row = self.service_row_rect(idx);
                        if row.contains(x, y) {
                            if self.service_start_stop_rect(row).contains(x, y) {
                                return HitTarget::ServiceStartStop(idx);
                            }
                            if self.service_restart_rect(row).contains(x, y) {
                                return HitTarget::ServiceRestart(idx);
                            }
                            if self.service_remove_rect(row).contains(x, y) {
                                return HitTarget::ServiceRemove(idx);
                            }
                            return HitTarget::ServiceRow(idx);
                        }
                    }
                }
                RightTab::Workspace => {
                    if self.workspace_open_btn_rect().contains(x, y) {
                        return HitTarget::WorkspaceOpenFile;
                    }
                    if let Some(ref spec) = self.workspace_spec {
                        let is_trusted = self
                            .workspace_trust
                            .as_ref()
                            .is_some_and(TrustStatus::is_trusted);
                        if !is_trusted {
                            if self.workspace_approve_btn_rect().contains(x, y) {
                                return HitTarget::WorkspaceApproveTrust;
                            }
                        } else {
                            if self.workspace_start_btn_rect().contains(x, y) {
                                return HitTarget::WorkspaceStartStack;
                            }
                            if self.workspace_stop_btn_rect().contains(x, y) {
                                return HitTarget::WorkspaceStopStack;
                            }
                            if self.workspace_revoke_btn_rect().contains(x, y) {
                                return HitTarget::WorkspaceRevokeTrust;
                            }
                            if let Ok(ordered) = spec.topological_order() {
                                for (idx, svc) in ordered.iter().take(3).enumerate() {
                                    let row = self.workspace_service_row_rect(idx);
                                    if row.contains(x, y) {
                                        if self.workspace_service_conflict(&svc.id).is_some()
                                            && self.workspace_resolve_btn_rect(row).contains(x, y)
                                        {
                                            return HitTarget::WorkspaceResolveConflict(idx);
                                        }
                                        return HitTarget::WorkspaceSelectService(idx);
                                    }
                                }
                            }
                        }
                    } else if self.workspace_empty_open_btn_rect().contains(x, y) {
                        return HitTarget::WorkspaceOpenFile;
                    }
                }
            }

            if !self.log_filter.is_empty() && self.log_clear_filter_rect().contains(x, y) {
                return HitTarget::LogClearFilter;
            }
            if self.log_filter_rect().contains(x, y) {
                return HitTarget::LogFilterBox;
            }
            if self.log_follow_rect().contains(x, y) {
                return HitTarget::LogToggleFollow;
            }
            if self.log_copy_rect().contains(x, y) {
                return HitTarget::LogCopyAll;
            }
            if self.log_clear_rect().contains(x, y) {
                return HitTarget::LogClear;
            }
            return HitTarget::None;
        }

        // Left pane overlays
        if self.inspector_target.is_some() {
            if self.inspector_close_rect().contains(x, y) {
                return HitTarget::InspectorClose;
            }
            if self.inspector_pin_rect().contains(x, y) {
                return HitTarget::InspectorPinPort;
            }
            if let Some(entry) = self.inspected_entry() {
                if entry.can_open_in_browser() && self.inspector_peek_btn_rect().contains(x, y) {
                    return HitTarget::InspectorPeek;
                }
                if entry.folder_path().is_some() && self.inspector_folder_btn_rect().contains(x, y)
                {
                    return HitTarget::InspectorOpenFolder;
                }
                if entry.command_line.is_some() && self.inspector_copy_cmd_btn_rect().contains(x, y)
                {
                    return HitTarget::InspectorCopyCmd;
                }
                if self.inspector_extra_action_rect().contains(x, y) {
                    if matches!(
                        entry.category,
                        ProcessCategory::BridgeWsl | ProcessCategory::BridgeDocker
                    ) {
                        return HitTarget::InspectorBridgeStop;
                    }
                    if entry.command_line.is_some() {
                        return HitTarget::InspectorManageService;
                    }
                }
            }
            return HitTarget::None;
        }

        if self.history_open {
            if self.history_close_rect().contains(x, y) {
                return HitTarget::HistoryClose;
            }
            for idx in 0..self.relaunch_history.items().len().min(6) {
                let row = self.history_row_rect(idx);
                if self.history_relaunch_rect(row).contains(x, y) {
                    return HitTarget::HistoryRelaunch(idx);
                }
                if self.history_remove_rect(row).contains(x, y) {
                    return HitTarget::HistoryRemove(idx);
                }
            }
            return HitTarget::None;
        }

        if self.settings_open {
            if self.settings_close_rect().contains(x, y) {
                return HitTarget::SettingsClose;
            }
            if self.settings_hotkey_toggle_rect().contains(x, y) {
                return HitTarget::SettingsHotkeyToggle;
            }
            if self.settings_hotkey_record_rect().contains(x, y) {
                return HitTarget::SettingsHotkeyRecord;
            }
            if self.settings_hotkey_reset_rect().contains(x, y) {
                return HitTarget::SettingsHotkeyReset;
            }
            if self.settings_autostart_rect().contains(x, y) {
                return HitTarget::SettingsAutostart;
            }
            if self.settings_theme_rect().contains(x, y) {
                return HitTarget::SettingsThemeCycle;
            }
            if self.settings_default_dev_rect().contains(x, y) {
                return HitTarget::SettingsDefaultDev;
            }
            if self.settings_default_all_rect().contains(x, y) {
                return HitTarget::SettingsDefaultAll;
            }
            if !self.is_elevated && self.settings_admin_rect().contains(x, y) {
                return HitTarget::SettingsRestartAdmin;
            }
            return HitTarget::None;
        }

        if !self.search_query.is_empty() && self.clear_search_rect().contains(x, y) {
            return HitTarget::ClearSearch;
        }
        if self.search_box_rect().contains(x, y) {
            return HitTarget::SearchBox;
        }
        if self.mode_dev_rect().contains(x, y) {
            return HitTarget::ModeDev;
        }
        if self.mode_all_rect().contains(x, y) {
            return HitTarget::ModeAll;
        }

        if self.footer_expand_rect().contains(x, y) {
            return HitTarget::FooterExpand;
        }
        if self.footer_history_rect().contains(x, y) {
            return HitTarget::FooterHistory;
        }
        if self.footer_pin_rect().contains(x, y) {
            return HitTarget::FooterPin;
        }
        if self.footer_refresh_rect().contains(x, y) {
            return HitTarget::FooterRefresh;
        }
        if self.footer_settings_rect().contains(x, y) {
            return HitTarget::FooterSettings;
        }

        if let Some(thumb) = self.scrollbar_thumb_rect() {
            if thumb.contains(x, y) {
                return HitTarget::ScrollbarThumb;
            }
        }
        if let Some(track) = self.scrollbar_track_rect() {
            if track.contains(x, y) {
                return HitTarget::ScrollbarTrack;
            }
        }

        let ltop = self.list_top();
        let lbot = self.list_bottom();
        if (ltop..=lbot).contains(&y) {
            let rows = self.visible_rows();
            if rows.is_empty() {
                if let Some(diag) = self.active_winnat_diagnostic() {
                    if self.winnat_copy_rect().contains(x, y) {
                        return HitTarget::WinNatCopyReset;
                    }
                    if let Some(port) = diag.suggested_free_port {
                        if self.winnat_suggested_rect().contains(x, y) {
                            return HitTarget::WinNatUseSuggested(port);
                        }
                    }
                }
                return HitTarget::None;
            }

            for (idx, item) in rows.iter().enumerate() {
                let row = self.row_rect(idx);
                if row.bottom < ltop || row.top > lbot || !row.contains(x, y) {
                    continue;
                }
                let cols = self.row_columns(row);
                match item {
                    ListRow::Live(entry) => {
                        if self.is_pending_kill(entry) {
                            if cols.confirm.contains(x, y) {
                                return HitTarget::RowKill(idx);
                            }
                            if cols.name.contains(x, y) {
                                return HitTarget::RowName(idx);
                            }
                            return HitTarget::Row(idx);
                        }
                        if entry.can_open_in_browser() && cols.slot_open.contains(x, y) {
                            return HitTarget::RowOpen(idx);
                        }
                        if cols.slot_copy.contains(x, y) {
                            return HitTarget::RowCopy(idx);
                        }
                        if entry.folder_path().is_some() && cols.slot_folder.contains(x, y) {
                            return HitTarget::RowFolder(idx);
                        }
                        if cols.slot_end.contains(x, y) {
                            return match entry.kill_policy {
                                KillPolicy::Allowed => HitTarget::RowKill(idx),
                                KillPolicy::RequiresElevation => HitTarget::RowElevate(idx),
                                KillPolicy::BridgeProtected { .. }
                                | KillPolicy::SystemProtected => HitTarget::RowProtected(idx),
                            };
                        }
                        if cols.name.contains(x, y) {
                            return HitTarget::RowName(idx);
                        }
                        return HitTarget::Row(idx);
                    }
                    ListRow::PinnedOffline { port, relaunch } => {
                        if relaunch.is_some() && cols.slot_folder.contains(x, y) {
                            return HitTarget::RowRelaunchOffline(*port);
                        }
                        if cols.slot_end.contains(x, y) {
                            return HitTarget::RowUnpinOffline(*port);
                        }
                        return HitTarget::Row(idx);
                    }
                }
            }
        }

        HitTarget::None
    }

    pub fn active_tooltip(&self) -> Option<(RectF, String)> {
        if self.has_left_overlay() || self.dragging_scrollbar {
            return None;
        }
        let rows = self.visible_rows();
        match self.hovered {
            HitTarget::ClearSearch => {
                Some((self.clear_search_rect(), "Clear filter (Esc)".to_string()))
            }
            HitTarget::FooterExpand => Some((
                self.footer_expand_rect(),
                if self.expanded {
                    "Switch to compact tray flyout (Ctrl+E)".to_string()
                } else {
                    "Expand desktop window and logs (Ctrl+E)".to_string()
                },
            )),
            HitTarget::FooterHistory => Some((
                self.footer_history_rect(),
                format!(
                    "Recent stopped servers ({}) (Ctrl+H)",
                    self.relaunch_history.items().len()
                ),
            )),
            HitTarget::FooterPin => Some((
                self.footer_pin_rect(),
                if self.settings.pinned {
                    "Unpin popover".to_string()
                } else {
                    "Pin popover open".to_string()
                },
            )),
            HitTarget::FooterRefresh => Some((
                self.footer_refresh_rect(),
                "Refresh ports (Ctrl+R)".to_string(),
            )),
            HitTarget::FooterSettings => {
                Some((self.footer_settings_rect(), "Settings".to_string()))
            }
            HitTarget::ServiceStartStop(idx) => {
                let svc = self.services.get(idx)?;
                let rect = self.service_start_stop_rect(self.service_row_rect(idx));
                let text = if matches!(svc.status, ManagedServiceStatus::Running { .. }) {
                    "Stop managed service"
                } else {
                    "Start managed service"
                };
                Some((rect, text.to_string()))
            }
            HitTarget::ServiceRestart(idx) => {
                let rect = self.service_restart_rect(self.service_row_rect(idx));
                Some((rect, "Restart managed service".to_string()))
            }
            HitTarget::ServiceRemove(idx) => {
                let rect = self.service_remove_rect(self.service_row_rect(idx));
                Some((rect, "Remove managed service".to_string()))
            }
            HitTarget::WorkspaceOpenFile => Some((
                self.workspace_open_btn_rect(),
                "Open a portling.toml workspace file".to_string(),
            )),
            HitTarget::WorkspaceApproveTrust => Some((
                self.workspace_approve_btn_rect(),
                "Record SHA-256 hash in trusted_workspaces.json".to_string(),
            )),
            HitTarget::WorkspaceRevokeTrust => Some((
                self.workspace_revoke_btn_rect(),
                "Revoke trust and require approval again".to_string(),
            )),
            HitTarget::WorkspaceStartStack => Some((
                self.workspace_start_btn_rect(),
                "Start all services in dependency order".to_string(),
            )),
            HitTarget::WorkspaceStopStack => Some((
                self.workspace_stop_btn_rect(),
                "Stop all workspace services in reverse order".to_string(),
            )),
            HitTarget::WorkspaceResolveConflict(idx) => {
                let row = self.workspace_service_row_rect(idx);
                let rect = self.workspace_resolve_btn_rect(row);
                let spec = self.workspace_spec.as_ref()?;
                let ordered = spec.topological_order().ok()?;
                let svc = ordered.get(idx)?;
                let conflict = self.workspace_service_conflict(&svc.id)?;
                Some((rect, conflict.summary()))
            }
            HitTarget::RowName(idx) => {
                let ListRow::Live(entry) = rows.get(idx)? else {
                    return None;
                };
                let cols = self.row_columns(self.row_rect(idx));
                let mut tip = entry.process_name.clone();
                if let Some(mem) = entry.memory_mb {
                    tip.push_str(&format!("  {:.1} MB", mem));
                }
                if let Some(ref parent) = entry.parent_label {
                    tip.push_str(&format!("  {}", parent));
                }
                Some((cols.name, tip))
            }
            HitTarget::RowOpen(idx) => {
                let ListRow::Live(entry) = rows.get(idx)? else {
                    return None;
                };
                let cols = self.row_columns(self.row_rect(idx));
                Some((
                    cols.slot_open,
                    format!("Open http://localhost:{} (Enter)", entry.port),
                ))
            }
            HitTarget::RowCopy(idx) => {
                let ListRow::Live(entry) = rows.get(idx)? else {
                    return None;
                };
                let cols = self.row_columns(self.row_rect(idx));
                Some((
                    cols.slot_copy,
                    format!("Copy {} (Ctrl+C)", entry.copy_target()),
                ))
            }
            HitTarget::RowFolder(idx) => {
                let cols = self.row_columns(self.row_rect(idx));
                Some((cols.slot_folder, "Open folder in Explorer".to_string()))
            }
            HitTarget::RowKill(idx) => {
                let ListRow::Live(entry) = rows.get(idx)? else {
                    return None;
                };
                let cols = self.row_columns(self.row_rect(idx));
                if self.is_pending_kill(entry) {
                    Some((cols.confirm, "Click again to stop process tree".to_string()))
                } else {
                    Some((cols.slot_end, "Stop process tree (Delete)".to_string()))
                }
            }
            HitTarget::RowElevate(idx) => {
                let cols = self.row_columns(self.row_rect(idx));
                Some((
                    cols.slot_end,
                    "Admin required. Click to restart as Admin".to_string(),
                ))
            }
            HitTarget::RowProtected(idx) => {
                let ListRow::Live(entry) = rows.get(idx)? else {
                    return None;
                };
                let cols = self.row_columns(self.row_rect(idx));
                let text = match entry.kill_policy {
                    KillPolicy::BridgeProtected { reason } => {
                        format!("{} (Space for targeted stop)", reason)
                    }
                    KillPolicy::SystemProtected => "Protected Windows system process".to_string(),
                    _ => "Protected process".to_string(),
                };
                Some((cols.slot_end, text))
            }
            HitTarget::RowRelaunchOffline(port) => {
                let idx = rows.iter().position(
                    |r| matches!(r, ListRow::PinnedOffline { port: p, .. } if *p == port),
                )?;
                let cols = self.row_columns(self.row_rect(idx));
                Some((cols.slot_folder, format!("Relaunch :{} in terminal", port)))
            }
            HitTarget::RowUnpinOffline(port) => {
                let idx = rows.iter().position(
                    |r| matches!(r, ListRow::PinnedOffline { port: p, .. } if *p == port),
                )?;
                let cols = self.row_columns(self.row_rect(idx));
                Some((cols.slot_end, format!("Unpin port :{}", port)))
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    fn sample_entry(
        port: u16,
        name: &str,
        bind_addrs: Vec<IpAddr>,
        category: ProcessCategory,
        kill_policy: KillPolicy,
    ) -> PortEntry {
        PortEntry {
            port,
            bind_addr: bind_addrs[0],
            bind_addrs,
            process: ProcessKey {
                pid: 4788,
                creation_time_100ns: 1,
            },
            process_name: name.to_string(),
            exe_path: None,
            cwd: None,
            command_line: None,
            project_label: None,
            framework: None,
            parent_label: None,
            is_orphan: false,
            memory_mb: Some(32.0),
            cpu_percent: None,
            uptime_secs: Some(120),
            wsl_info: None,
            is_known_dev_runtime: false,
            category,
            protocol: portling_core::PortProtocol::HttpLike,
            kill_policy,
        }
    }

    #[test]
    fn spacing_constants_are_multiples_of_four() {
        for value in [
            POPOVER_WIDTH,
            POPOVER_HEIGHT,
            HEADER_HEIGHT,
            FOOTER_HEIGHT,
            TITLEBAR_HEIGHT,
            SCROLLBAR_GUTTER,
            ROW_MARGIN_X,
            ROW_PAD_X,
            ROW_PAD_Y,
            ROW_HEIGHT,
            ROW_GAP,
            ROW_STRIDE,
            COL_GAP,
            BADGE_COL_WIDTH,
            ACTION_SIZE,
            ACTION_GAP,
            DEFAULT_PORT_COL_WIDTH,
            DETAIL_ADDR_WIDTH,
            DETAIL_PID_WIDTH,
            LOG_LINE_HEIGHT,
            SERVICES_PANEL_HEIGHT,
        ] {
            assert_eq!(
                value % 4.0,
                0.0,
                "constant {} must be a multiple of 4",
                value
            );
        }
    }

    #[test]
    fn row_columns_are_identical_across_dev_and_all_and_meet_min_hit_area() {
        let mut state = AppState::new(false);
        state.show_all = false;
        let dev_cols = state.row_columns(state.row_rect(0));

        state.show_all = true;
        let all_cols = state.row_columns(state.row_rect(0));

        assert_eq!(dev_cols.port, all_cols.port);
        assert_eq!(dev_cols.name, all_cols.name);
        assert_eq!(dev_cols.badge, all_cols.badge);
        assert_eq!(dev_cols.detail_addr, all_cols.detail_addr);
        assert_eq!(dev_cols.detail_pid, all_cols.detail_pid);
        assert_eq!(dev_cols.detail_user, all_cols.detail_user);
        assert_eq!(dev_cols.slot_open, all_cols.slot_open);
        assert_eq!(dev_cols.slot_copy, all_cols.slot_copy);
        assert_eq!(dev_cols.slot_folder, all_cols.slot_folder);
        assert_eq!(dev_cols.slot_end, all_cols.slot_end);

        for r in [
            dev_cols.slot_open,
            dev_cols.slot_copy,
            dev_cols.slot_folder,
            dev_cols.slot_end,
            state.clear_search_rect(),
            state.footer_expand_rect(),
            state.footer_history_rect(),
            state.footer_pin_rect(),
            state.footer_refresh_rect(),
            state.footer_settings_rect(),
        ] {
            assert!(r.width() >= 28.0 && r.height() >= 28.0);
        }
    }

    #[test]
    fn clicking_search_box_focuses_input_and_enables_caret() {
        let mut state = AppState::new(false);
        let mut cmds = Vec::new();
        let sb = state.search_box_rect();
        state.on_mouse_down(sb.left + 20.0, sb.top + 16.0, &mut cmds);
        assert_eq!(state.active_input, ActiveInput::MainSearch);
        assert!(state.caret_visible);
    }

    #[test]
    fn text_and_status_rules_match_spec() {
        assert_eq!(display_process_name("postgres.exe"), "postgres");
        assert_eq!(
            display_process_name("OneDrive.Sync.Service.EXE"),
            "OneDrive.Sync.Service"
        );
        assert_eq!(display_process_name("System"), "System");

        let dual_any = sample_entry(
            5432,
            "postgres.exe",
            vec![
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            ],
            ProcessCategory::Dev,
            KillPolicy::RequiresElevation,
        );
        assert_eq!(display_bind_label(&dual_any), "All interfaces");
        assert!(is_elevated_entry(&dual_any));

        let elevated_unknown = sample_entry(
            24830,
            "AsusSoftwareManager.exe",
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            ProcessCategory::ElevatedUnknown,
            KillPolicy::RequiresElevation,
        );
        assert!(is_elevated_entry(&elevated_unknown));
        assert_eq!(row_badge(&elevated_unknown), None);
    }

    #[test]
    fn workspace_start_is_blocked_when_untrusted() {
        let mut state = AppState::new(false);
        let spec = portling_core::parse_portling_toml(
            "[workspace]\nname = \"demo\"\n[services.api]\ncmd = \"echo hi\"\nport = 8080\n",
            Path::new(r"D:\demo\portling.toml"),
            Path::new(r"D:\demo"),
        )
        .unwrap();
        state.workspace_spec = Some(spec);
        state.workspace_trust = Some(TrustStatus::UntrustedNew {
            sha256: "0".repeat(64),
        });
        let mut cmds = Vec::new();
        state.activate_hit(HitTarget::WorkspaceStartStack, &mut cmds);
        assert!(!state.workspace_busy);
        assert!(!cmds
            .iter()
            .any(|c| matches!(c, WinCmd::WorkspaceStartStack { .. })));
    }
}
