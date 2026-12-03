use std::collections::{HashMap, HashSet};
use std::time::Instant;

/// Zero-allocation fixed ring buffer for 60s sparklines.
#[derive(Clone, Debug)]
pub struct RingBuffer<T: Copy, const N: usize> {
    buf: [T; N],
    head: usize,
    len: usize,
}

impl<T: Copy + Default, const N: usize> Default for RingBuffer<T, N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Copy + Default, const N: usize> RingBuffer<T, N> {
    pub fn new() -> Self {
        Self {
            buf: [T::default(); N],
            head: 0,
            len: 0,
        }
    }

    pub fn push(&mut self, val: T) {
        self.buf[self.head] = val;
        self.head = (self.head + 1) % N;
        self.len = (self.len + 1).min(N);
    }

    pub fn iter_chrono(&self) -> impl Iterator<Item = T> + '_ {
        let start = if self.len < N { 0 } else { self.head };
        (0..self.len).map(move |i| self.buf[(start + i) % N])
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// Unique process identity preventing PID-reuse aliasing on selection and kill.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct ProcessKey {
    pub pid: u32,
    pub create_time_100ns: u64,
}

#[derive(Copy, Clone, Eq, PartialEq, Default, Debug)]
pub struct CulpritFlags(pub u8);

impl CulpritFlags {
    pub const HUNG_UI: u8 = 1 << 0;
    pub const DISK_SPIKE: u8 = 1 << 1;
    pub const RAM_PRESSURE: u8 = 1 << 2;
    pub const SUSTAINED_CPU: u8 = 1 << 3;
    pub const PRIORITY_INVERSION: u8 = 1 << 4;
    pub const ECO_MODE: u8 = 1 << 5;
    pub const HIGH_GPU: u8 = 1 << 6;

    pub fn contains(self, flag: u8) -> bool {
        (self.0 & flag) != 0
    }

    pub fn set(&mut self, flag: u8, enabled: bool) {
        if enabled {
            self.0 |= flag;
        } else {
            self.0 &= !flag;
        }
    }

    pub fn any_culprit(self) -> bool {
        (self.0
            & (Self::HUNG_UI
                | Self::DISK_SPIKE
                | Self::RAM_PRESSURE
                | Self::SUSTAINED_CPU
                | Self::PRIORITY_INVERSION
                | Self::HIGH_GPU))
            != 0
    }
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum TerminationPolicy {
    Blocked,
    WarnStrong,
    Allowed,
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum AccessState {
    Accessible,
    NeedsElevation,
    ProtectedPpl,
}

#[derive(Clone, Debug)]
pub struct ProcessEntry {
    pub key: ProcessKey,
    pub ppid: u32,
    pub session_id: u32,
    pub name: Box<str>,
    pub exe_path: Option<Box<str>>,
    pub cpu_pct: f32,
    pub single_core_pct: f32,
    pub cpu_sustained_streak: u8,
    pub private_ws_bytes: u64,
    pub working_set_bytes: u64,
    pub commit_bytes: u64,
    pub hard_faults_per_sec: f32,
    pub io_read_bps: u64,
    pub io_write_bps: u64,
    pub gpu_pct: f32,
    pub gpu_vram_bytes: u64,
    pub has_visible_window: bool,
    pub close_hwnd: Option<isize>,
    pub window_title: Option<Box<str>>,
    pub is_hung: bool,
    pub eco_mode: Option<bool>,
    pub priority_class: Option<u32>,
    pub is_critical: Option<bool>,
    pub policy: TerminationPolicy,
    pub access: AccessState,
    pub flags: CulpritFlags,
    pub sluggish_score: f32,
    pub reasons: Vec<String>,
    pub alive: bool,
}

#[derive(Clone, Debug)]
pub struct ProcessGroup {
    pub group_id: u64,
    pub display_name: Box<str>,
    pub root_key: Option<ProcessKey>,
    pub children: Vec<ProcessKey>,
    pub total_cpu_pct: f32,
    pub total_private_ws: u64,
    pub total_io_bps: u64,
    pub total_gpu_pct: f32,
    pub total_gpu_vram: u64,
    pub max_score: f32,
    pub any_hung: bool,
    pub combined_flags: CulpritFlags,
}

#[derive(Clone, Debug, Default)]
pub struct SystemVitals {
    pub cpu_pct: f32,
    pub dpc_irq_pct: f32,
    pub logical_cpus: u32,
    pub phys_used_bytes: u64,
    pub phys_total_bytes: u64,
    pub phys_used_pct: f32,
    pub commit_used_bytes: u64,
    pub commit_limit_bytes: u64,
    pub commit_pct: f32,
    pub pages_per_sec: Option<f32>,
    pub disk_active_pct: Option<f32>,
    pub disk_avg_ms: Option<f32>,
    pub disk_queue_len: Option<f32>,
    pub disk_read_bps: Option<u64>,
    pub disk_write_bps: Option<u64>,
    pub net_rx_bps: u64,
    pub net_tx_bps: u64,
    pub gpu_pct: Option<f32>,
    pub gpu_vram_used_bytes: Option<u64>,
    pub gpu_shared_used_bytes: Option<u64>,
    pub top_gpu_name: Option<Box<str>>,
    pub top_gpu_pct: f32,
    pub hung_window_count: usize,
    pub top_cpu_name: Option<Box<str>>,
    pub top_cpu_pct: f32,
    pub top_disk_name: Option<Box<str>>,
    pub top_disk_bps: u64,
    pub cpu_history: RingBuffer<f32, 60>,
    pub mem_history: RingBuffer<f32, 60>,
    pub disk_history: RingBuffer<f32, 60>,
    pub gpu_history: RingBuffer<f32, 60>,
    pub net_history: RingBuffer<f32, 60>,
    pub hung_ticks: RingBuffer<bool, 60>,
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum PulseSeverity {
    Healthy,
    Elevated,
    Sluggish,
}

#[derive(Clone, Debug)]
pub struct PulseDiagnosis {
    pub severity: PulseSeverity,
    pub headline: String,
    pub jump_filter: Option<CulpritFilter>,
}

#[derive(Clone, Debug)]
pub struct TelemetrySnapshot {
    pub vitals: SystemVitals,
    pub pulse: PulseDiagnosis,
    pub processes: Vec<ProcessEntry>,
    pub groups: Vec<ProcessGroup>,
    pub is_elevated: bool,
    pub pdh_available: bool,
}

#[derive(Clone, Debug)]
pub enum ProcessAction {
    ToggleEcoMode { key: ProcessKey, enable: bool },
    GracefulClose { key: ProcessKey, hwnd: isize },
    ForceKill { key: ProcessKey },
    EndTree { key: ProcessKey },
    OpenFolder { path: String },
    RestartExplorer { key: ProcessKey },
}

#[derive(Clone, Debug)]
pub enum SamplerCmd {
    ForceRefresh,
    SetIntervalMs(u64),
    SetPaused(bool),
    SetMinimized(bool),
    SelectProcess(Option<ProcessKey>),
    ExecuteAction(ProcessAction),
    RestartAsAdmin(isize),
    Shutdown,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ActionOutcome {
    Success(String),
    RequiresAdmin(String),
    ProtectedPpl(String),
    PartialEcoModeError(String),
    PidMismatch(String),
    NoVisibleWindow(String),
    ElevationLaunched,
    ElevationCanceledOrFailed(String),
    Error(String),
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum ViewMode {
    Culprits,
    AllProcesses,
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum GroupMode {
    AppTree,
    Flat,
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum CulpritFilter {
    All,
    Hung,
    Disk,
    Ram,
    Cpu,
    Gpu,
    Eco,
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum SortColumn {
    Score,
    Name,
    Cpu,
    Ram,
    Disk,
    Gpu,
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum RowId {
    Group(u64),
    Process(ProcessKey),
}

#[derive(Copy, Clone, Eq, PartialEq, Debug, Default)]
pub struct FreezeState {
    pub hover_frozen: bool,
    pub modal_or_select_until: Option<Instant>,
    pub manual_pinned: bool,
}

impl FreezeState {
    pub fn is_frozen(&self, now: Instant) -> bool {
        self.manual_pinned
            || self.hover_frozen
            || self.modal_or_select_until.is_some_and(|t| now < t)
    }
}

#[derive(Clone, Debug)]
pub enum ConfirmKind {
    ForceKill,
    EndTree,
    RestartExplorer,
}

#[derive(Clone, Debug)]
pub struct ConfirmEndDialog {
    pub key: ProcessKey,
    pub name: String,
    pub window_title: Option<String>,
    pub policy: TerminationPolicy,
    pub kind: ConfirmKind,
}

#[derive(Clone, Debug)]
pub struct ActionToast {
    pub message: String,
    pub is_error: bool,
    pub is_warning: bool,
    pub show_admin_btn: bool,
    pub expires_at: Instant,
}

pub struct AppState {
    pub is_elevated: bool,
    pub pdh_available: bool,
    pub vitals: SystemVitals,
    pub pulse: PulseDiagnosis,
    pub processes: HashMap<ProcessKey, ProcessEntry>,
    pub groups: HashMap<u64, ProcessGroup>,
    pub display_order: Vec<RowId>,
    pub pending_new_count: usize,
    pub exited_count: usize,
    pub expanded_groups: HashSet<u64>,
    pub view_mode: ViewMode,
    pub group_mode: GroupMode,
    pub filter: CulpritFilter,
    pub search_query: String,
    pub sort_col: SortColumn,
    pub sort_desc: bool,
    pub freeze: FreezeState,
    pub selected: Option<ProcessKey>,
    pub pending_confirm: Option<ConfirmEndDialog>,
    pub graceful_wait: Option<(ProcessKey, String, Instant)>,
    pub toast: Option<ActionToast>,
    pub interval_ms: u64,
    pub paused: bool,
    pub was_minimized: bool,
}

impl Default for AppState {
    fn default() -> Self {
        Self {
            is_elevated: false,
            pdh_available: true,
            vitals: SystemVitals::default(),
            pulse: PulseDiagnosis {
                severity: PulseSeverity::Healthy,
                headline: "Collecting initial system telemetry...".to_owned(),
                jump_filter: None,
            },
            processes: HashMap::new(),
            groups: HashMap::new(),
            display_order: Vec::new(),
            pending_new_count: 0,
            exited_count: 0,
            expanded_groups: HashSet::new(),
            view_mode: ViewMode::Culprits,
            group_mode: GroupMode::AppTree,
            filter: CulpritFilter::All,
            search_query: String::new(),
            sort_col: SortColumn::Score,
            sort_desc: true,
            freeze: FreezeState::default(),
            selected: None,
            pending_confirm: None,
            graceful_wait: None,
            toast: None,
            interval_ms: 1000,
            paused: false,
            was_minimized: false,
        }
    }
}
