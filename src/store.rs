// SPDX-License-Identifier: AGPL-3.0-only
//! Normalized store keyed by repository, job and deployment.
//!
//! Every upstream fact (REST payload, SSE event, scenario step) becomes an
//! [`Input`] and goes through [`Store::apply`]; [`Store::view`] projects the
//! store into the canonical [`ViewModel`] for the current selection. Live
//! data and fixture scenarios share this exact path.

use std::collections::{BTreeMap, BTreeSet};

use mu_console_protocol::dto::{
    parse_job_id_str, AbRollbackResponseDto, AuthSessionDto, BranchCreatedDto, BranchDeletedDto,
    CanaryBundleDto, CasStatusDto, CdRunDto, CdRunState, CiQueueDto, CiQueueJobRecordDto,
    ClusterNodeDto, CreatedInviteResponseDto, DeploymentDto, GateDto, IngressOverviewDto,
    IngressRouteDto, IngressUpstreamDto, InviteRecordDto, ItProgressDto, JobStageChangedDto,
    LeaseExpiredDto, MetricSeriesDto, ModelRunnerConnectionDto, ModelRunnerStatusDto,
    NodeMembershipChangedDto, OtelLogDto, PackageDto, PasskeySummaryDto, PlatformSnapshotDto,
    PlatformUserDto, PolicyFolioDto, PrStateChangedDto, ProblemDto, PromotedDto, RepoDto,
    RepoSummaryDto, RoleFolioIndexDto, RoleSpecDto, RolledBackDto, SmartscapeDto, StoreStatusDto,
    SubsystemHealthSummary, SubsystemId, SubsystemStatus, SubsystemStatusEntryDto, TaintedDto,
    TopologyDto, TraceDto, UserPreferencesDto, UserProfileDto, Visibility,
};
use mu_console_protocol::{
    assign_stage_waves, format_ansi_log_lines, format_ansi_log_styled_lines, format_job_id,
    format_log_for_auth, sanitize_public_log, AccessibilityPrefs, Area, AreaBadges, AuthState,
    AuthStatus, Branch, CadDfmScorecard, CanaryBundle, CanaryBundleState, CasHealth, CdLease,
    CdScore, CiJobStage, CiJobSummary, CiQueueStats, ConformalStageInterval, ConsoleSkin, CrtFont,
    DataSource, DataStoreHealth, DeploymentGate, DeploymentSummary, DialogModel, FabricNode,
    FadeReason, GateOutcome, GateTest, HardwareMetricSeries, InviteCreatedOnceDialogModel,
    LogSeverity, LogTone, MediaProvenanceBadge, ModelRunnerView, ObsLogWindowMeta, ObserveView,
    OtelLogEntry, PackageEcosystem, ParentRef, PasskeyEnrollmentGateModel, PrState, PrefetchStatus,
    ProblemCategory, PurePathTrace, PushRunSummary, QoeScorecard, RegistryPackage, RegistryView,
    RepoId, RepoScore, RepoStatus, RepoTopology, RoleActivationDto, RoleBadgeView, RoleLeaseView,
    RollbackReason, SandboxProfileSummary, Selection, SessionRoleDescriptor, SidingPhase,
    SloProblem, Slot, SmartscapeEdge, SmartscapeLayer, SmartscapeNode, StageState, Station,
    SubmoduleRef, TestState, TraceSpan, Train, ViewModel, DEFAULT_MAX_ACTIVE_ROLES_HEADER_CHARS,
    DEFAULT_MAX_JOB_LOG_LINES, POLICY_AB_UNREDACTED_READ, POLICY_CD_UNREDACTED_READ,
    POLICY_CI_UNREDACTED_READ, POLICY_MR_UNREDACTED_READ, POLICY_OBS_UNREDACTED_READ,
    POLICY_REG_UNREDACTED_READ, POLICY_SYSTEM_UNREDACTED_READ,
};

use crate::api::ObsLogsPageDto;
use crate::log_cache::{CachedObsLog, OBS_LOG_WINDOW_CAPACITY, OBS_SEARCH_ARCHIVE_CAPACITY};

/// A merged or deleted siding is removed this long after it starts fading.
pub const FADE_MS: u64 = 2_000;

/// One upstream fact.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq)]
pub enum Input {
    Repos(Vec<RepoDto>),
    ClusterNodes(Vec<ClusterNodeDto>),
    CiQueue(CiQueueDto),
    Summary(RepoSummaryDto),
    Topology(TopologyDto),
    AllDeployments(Vec<DeploymentDto>),
    Deployments {
        repo: RepoId,
        list: Vec<DeploymentDto>,
    },
    CdRuns(Vec<CdRunDto>),
    Gate(GateDto),
    Leases(Vec<CdLease>),
    AbRollbackResult(AbRollbackResponseDto),
    Sandboxes(Vec<SandboxProfileSummary>),
    RegPackages(Vec<PackageDto>),
    RegCanaries(Vec<CanaryBundleDto>),
    RegCasStatus(CasStatusDto),
    ObsSmartscape(SmartscapeDto),
    ObsProblems(Vec<ProblemDto>),
    ObsTraces(Vec<TraceDto>),
    ObsTraceDetail(TraceDto),
    ObsLogs(Vec<OtelLogDto>),
    ObsLogsPage(ObsLogsPageDto),
    ObsLogsOlderPage(ObsLogsPageDto),
    ObsLogEntry(OtelLogDto),
    ObsLogStreamItem(CachedObsLog),
    ObsLogsQueryResult(Vec<OtelLogDto>),
    ObsLogsQueryPage {
        page: ObsLogsPageDto,
        append: bool,
    },
    ObsMetrics(Vec<MetricSeriesDto>),
    ObsStoreStatus(StoreStatusDto),
    ObsSubsystemStatus(Vec<SubsystemStatusEntryDto>),
    SubsystemStatusChanged(SubsystemStatusEntryDto),
    ObsIngressOverview(IngressOverviewDto),
    ObsIngressRoutes(Vec<IngressRouteDto>),
    ObsIngressUpstreams(Vec<IngressUpstreamDto>),
    ObsProblemEvent(ProblemDto),
    ObsIngressChanged,
    MrStatus(ModelRunnerStatusDto),
    MrConnection(ModelRunnerConnectionDto),
    BranchCreated(BranchCreatedDto),
    BranchDeleted(BranchDeletedDto),
    PrStateChanged(PrStateChangedDto),
    JobStageChanged(JobStageChangedDto),
    NodeMembership(NodeMembershipChangedDto),
    ItProgress(ItProgressDto),
    Promoted(PromotedDto),
    RolledBack(RolledBackDto),
    Tainted(TaintedDto),
    LeaseExpired(LeaseExpiredDto),
    ReposChanged,
    Select(Selection),
    ClearSelection,
    SelectApplication(Option<String>),
    /// Operator authentication session state (`/api/auth/session` or `/api/auth/redeem` / role actions).
    AuthSession(AuthSessionDto),
    /// Signed-in user's `@user` profile & Passkeys (`GET/PUT /api/auth/profile`).
    UserProfile(UserProfileDto),
    /// Signed-in user's Passkey summary list (`GET /api/auth/passkeys`).
    Passkeys(Vec<PasskeySummaryDto>),
    /// Passkey registration completed cleanly.
    PasskeyEnrolled(Option<PasskeySummaryDto>),
    /// Passkey credential deleted cleanly.
    PasskeyDeleted(String),
    /// Explicit user activity acknowledged; refreshes active `Timed` idle timers locally.
    UserActivityRecorded,
    /// Platform `RoleCatalog` snapshot (`GET /api/auth/roles`).
    PlatformRoles(Vec<RoleSpecDto>),
    RoleSpecUpserted(RoleSpecDto),
    RoleSpecDeleted(String),
    /// Platform `PolicyFolio` catalog snapshot (`GET /api/auth/folios`).
    PlatformFolios(Vec<PolicyFolioDto>),
    PolicyFolioUpserted(PolicyFolioDto),
    PolicyFolioDeleted(String),
    /// Platform `RoleFolioIndex` mapping (`GET/PUT /api/auth/role-folio-index`).
    PlatformRoleFolioIndex(RoleFolioIndexDto),
    RoleFolioIndexUpdated(RoleFolioIndexDto),
    /// Bound platform user directory (`GET /api/auth/users`).
    PlatformUsers(Vec<PlatformUserDto>),
    PlatformUsersUpsert(PlatformUserDto),
    UserRolesUpdated {
        github_login: String,
        bound_roles: Vec<String>,
    },
    UserPasskeysReset(String),
    UserRevoked(String),
    /// Platform onboarding invites (`GET /api/auth/invites`).
    PlatformInvites(Vec<InviteRecordDto>),
    InviteCreated(CreatedInviteResponseDto),
    InviteRevoked(String),
    /// Skin-agnostic dialog open / close transitions.
    OpenDialog(DialogModel),
    CloseDialog,
    /// Close `DialogModel::SessionRoles` after a successful role elevation or toggle.
    CloseSessionRolesDialog,
    /// Surface or clear an inline error inside an open `DialogModel::SessionRoles`.
    SessionRolesError(Option<String>),
    /// Local or synced skin/font preference update reflected on loaded profile.
    LocalUserPrefs {
        skin: Option<ConsoleSkin>,
        font: Option<CrtFont>,
    },
    /// Optimistic profile update from `UiCommand::UpdateUserProfile`.
    UpdateProfileOptimistic {
        display_name: Option<String>,
        preferred_skin: Option<ConsoleSkin>,
        preferred_font: Option<CrtFont>,
    },
    /// Operator restarted a CI job (`POST /api/jobs/{job_id}/restart`).
    JobRestarted(u64),
    /// Operator resumed a CI job (`POST /api/jobs/{job_id}/resume`).
    JobResumed(u64),
    /// Operator cancelled a CI job (`POST /api/jobs/{job_id}/cancel`).
    JobCancelled {
        job_id: u64,
        reason: Option<String>,
    },
    /// Operator paused or resumed live polling updates.
    LivePaused(bool),
    /// Active time window for `OBS > Metrics`.
    MetricsWindow(String),
    /// Structured job detail & per-stage statuses (`GET /api/jobs/{job_id}`).
    JobDetail(CiQueueJobRecordDto),
    /// Sanitized raw build log lines (`GET /api/jobs/{job_id}/log`).
    JobLog {
        job_id: u64,
        lines: Vec<String>,
    },
    /// Raw build log body (`GET /api/jobs/{job_id}/log`), normalized against active auth policies.
    JobLogRaw {
        job_id: u64,
        raw: String,
    },
    /// Offline snapshot restored from CacheStorage (`saved_epoch_ms`, view).
    Restore {
        saved_epoch_ms: u64,
        view: ViewModel,
    },
    /// M12 persisted accessibility pacing, reduced-motion, and live-region prefs.
    AccessibilityPrefs(AccessibilityPrefs),
    /// M12 bounded speculative prefetch status update.
    PrefetchStatus(Option<PrefetchStatus>),
    /// M12 multimodal QoE scorecards.
    QoeScorecards(Vec<QoeScorecard>),
    /// M12 Parametric CAD DFM scorecards.
    CadDfmScorecards(Vec<CadDfmScorecard>),
    /// M12 cryptographic media provenance badges.
    ProvenanceBadges(Vec<MediaProvenanceBadge>),
    /// M12 split-conformal CI stage-duration prediction intervals.
    ConformalIntervals(Vec<ConformalStageInterval>),
}

#[derive(Debug, Clone)]
struct Topo {
    t: RepoTopology,
    head_sha: String,
}

/// Subsystems whose cached log/diagnostic buffers must be cleared and re-synced
/// after a `*:unredacted.read` policy activation or expiry transition.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct UnredactedRefreshMask {
    pub obs: bool,
    pub ci: bool,
    pub cd: bool,
    pub ab: bool,
    pub reg: bool,
}

impl UnredactedRefreshMask {
    /// Return `true` when at least one subsystem requires cache re-sync.
    #[must_use]
    pub const fn any(self) -> bool {
        self.obs || self.ci || self.cd || self.ab || self.reg
    }
}

/// Normalized worker state.
#[derive(Debug, Default)]
pub struct Store {
    source: DataSource,
    repos: BTreeMap<RepoId, RepoScore>,
    topologies: BTreeMap<RepoId, Topo>,
    gates: BTreeMap<String, DeploymentGate>,
    history: BTreeMap<RepoId, Vec<DeploymentSummary>>,
    latest: BTreeMap<RepoId, String>,
    ab_deployments: BTreeMap<String, DeploymentGate>,
    app_history: BTreeMap<String, Vec<DeploymentSummary>>,
    app_latest: BTreeMap<String, String>,
    selected_application: Option<String>,
    nodes: BTreeMap<String, FabricNode>,
    leases: Vec<CdLease>,
    sandboxes: Vec<SandboxProfileSummary>,
    registry: RegistryView,
    observe: ObserveView,
    live_obs_logs: Vec<OtelLogEntry>,
    live_obs_cached: Vec<CachedObsLog>,
    window_obs_logs: Vec<CachedObsLog>,
    obs_server_next_cursor: Option<String>,
    obs_server_has_more: bool,
    obs_server_total_matched: Option<u64>,
    obs_oldest_server_key: Option<String>,
    newest_seen_live_key: Option<String>,
    obs_cached_total: u32,
    obs_local_has_older: bool,
    search_archive_logs: Vec<CachedObsLog>,
    search_archive_base_index: usize,
    search_window_logs: Vec<CachedObsLog>,
    search_next_cursor: Option<String>,
    search_has_more: bool,
    search_total_matched: Option<u64>,
    pending_cache_obs_logs: Vec<CachedObsLog>,
    live_obs_metrics: Vec<HardwareMetricSeries>,
    live_obs_problems: Vec<SloProblem>,
    live_smartscape_nodes: Vec<SmartscapeNode>,
    live_smartscape_edges: Vec<SmartscapeEdge>,
    ci_jobs: Vec<CiJobSummary>,
    ci_queue_stats: CiQueueStats,
    live_paused: bool,
    last_synced_epoch_ms: u64,
    metrics_window: String,
    job_id_strings: BTreeMap<u64, String>,
    job_logs: BTreeMap<u64, Vec<String>>,
    job_log_tones: BTreeMap<u64, Vec<LogTone>>,
    job_log_totals: BTreeMap<u64, u32>,
    selection: Option<Selection>,
    auth: AuthState,
    max_active_roles_header_chars: u32,
    user_profile: Option<UserProfileDto>,
    local_preferences: UserPreferencesDto,
    active_dialog: Option<DialogModel>,
    passkey_gate_dismissed: bool,
    subsystem_health: SubsystemHealthSummary,
    cd_runs: Vec<CdRunDto>,
    model_runner: ModelRunnerView,
    platform: PlatformSnapshotDto,
    qoe_scorecards: Vec<QoeScorecard>,
    cad_dfm_scorecards: Vec<CadDfmScorecard>,
    provenance_badges: Vec<MediaProvenanceBadge>,
    conformal_intervals: Vec<ConformalStageInterval>,
    accessibility: AccessibilityPrefs,
    prefetch_status: Option<PrefetchStatus>,
    non_timed_policies: BTreeSet<String>,
    non_timed_policies_known: bool,
    timed_added_policies: BTreeMap<String, BTreeSet<String>>,
    force_snapshot_pending: bool,
    session_refresh_pending: bool,
    pending_unredacted_refresh: UnredactedRefreshMask,
    active_log_query: bool,
    known_obs_services: BTreeSet<String>,
    active_obs_service: Option<String>,
    active_obs_severity: Option<LogSeverity>,
    /// Offline snapshot shown until live data arrives.
    offline: Option<(u64, ViewModel)>,
    loaded: bool,
    repos_loaded: bool,
    dirty: bool,
    lease_timer_dirty: bool,
}

fn pct_to_bp(pct: f64) -> u32 {
    if pct.is_nan() {
        return 0;
    }
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let bp = (pct * 100.0).round().clamp(0.0, 10_000.0) as u32;
    bp
}

fn signed_pct_to_bp(pct: f64) -> i32 {
    if pct.is_nan() {
        return 0;
    }
    #[allow(clippy::cast_possible_truncation)]
    let bp = (pct * 100.0).round().clamp(-1_000_000.0, 1_000_000.0) as i32;
    bp
}

fn station_index(stations: &[Station], id: &str) -> u32 {
    stations
        .iter()
        .position(|s| s.id == id)
        .and_then(|i| u32::try_from(i).ok())
        .unwrap_or(0)
}

fn upsert_sorted<T, K: Ord>(v: &mut Vec<T>, item: T, key: impl Fn(&T) -> K) {
    match v.binary_search_by(|x| key(x).cmp(&key(&item))) {
        Ok(i) => v[i] = item,
        Err(i) => v.insert(i, item),
    }
}

fn is_elevated_step_up_policy(policy: &str) -> bool {
    policy.ends_with(".write")
        || policy.ends_with(".restart")
        || policy.ends_with(".resume")
        || policy.ends_with(":unredacted.read")
        || policy == "ab:rollback"
        || policy.starts_with("platform:users.")
        || policy.starts_with("platform:invites.")
        || policy.starts_with("platform:roles.")
        || policy.starts_with("platform:folios.")
}

fn canonical_service_group(compact: &str) -> Option<&'static str> {
    match compact {
        "muobserve" | "muobservecollector" | "muobservehub" | "muobservable"
        | "muobservablehub" | "muobservablecli" | "muobservablemcp" => Some("mu-observable"),
        "actionrunnercontroller" | "mucicontroller" => Some("mu-ci-controller"),
        "actionrunnerrs" | "actionrunnerworker" | "muciworker" | "actionrunner" => {
            Some("mu-ci-worker")
        }
        "actionrunnerweb" | "muconsole" => Some("mu-console"),
        "mucondecontroller" | "mucdcontroller" => Some("mu-cd-controller"),
        "mucondeagent" | "mucdagent" => Some("mu-cd-agent"),
        "muregist" | "muregistry" => Some("mu-registry"),
        "muisolation" => Some("mu-isolation"),
        _ => None,
    }
}

fn normalize_service_token(raw: &str) -> (String, String) {
    let trimmed = raw.trim();
    let without_prefix = trimmed.strip_prefix("svc:").unwrap_or(trimmed);
    let base = without_prefix
        .rsplit_once('/')
        .map_or(without_prefix, |(_, name)| name);
    let norm = base.to_ascii_lowercase();
    let compact: String = norm
        .chars()
        .filter(|c| !matches!(c, '-' | '_' | ' '))
        .collect();
    (norm, compact)
}

/// Match a service name or canary/deployment identifier against a repository name,
/// normalizing hyphens/underscores and canonical platform service aliases.
#[must_use]
pub(crate) fn service_matches_repo(service: &str, repo_name: &str) -> bool {
    let (norm_a, compact_a) = normalize_service_token(service);
    let (norm_b, compact_b) = normalize_service_token(repo_name);
    if compact_a.is_empty() || compact_b.is_empty() {
        return false;
    }
    if norm_a == norm_b || compact_a == compact_b {
        return true;
    }
    matches!(
        (
            canonical_service_group(&compact_a),
            canonical_service_group(&compact_b),
        ),
        (Some(ga), Some(gb)) if ga == gb
    )
}

fn app_key(service: &str, repo: &RepoId, deployment_id: &str) -> String {
    let svc = service.trim();
    if !svc.is_empty() {
        svc.to_owned()
    } else if !repo.repo.is_empty() {
        repo.repo.clone()
    } else {
        deployment_id.to_owned()
    }
}

fn service_unredacted_policy(service: &str, trace_id: &str) -> &'static str {
    let (_, compact) = normalize_service_token(service);
    if matches!(compact.as_str(), "muregist" | "muregistry") || trace_id.starts_with("tr-reg-") {
        POLICY_REG_UNREDACTED_READ
    } else if matches!(
        compact.as_str(),
        "actionrunnercontroller"
            | "mucicontroller"
            | "actionrunnerrs"
            | "actionrunnerworker"
            | "muciworker"
            | "actionrunner"
    ) || trace_id.starts_with("tr-ci-")
    {
        POLICY_CI_UNREDACTED_READ
    } else if matches!(compact.as_str(), "mucondecontroller" | "mucdcontroller")
        || trace_id.starts_with("tr-cd-")
    {
        POLICY_CD_UNREDACTED_READ
    } else if matches!(compact.as_str(), "mucondeagent" | "mucdagent") {
        POLICY_AB_UNREDACTED_READ
    } else if compact.starts_with("jero") || compact == "modelrunner" {
        POLICY_MR_UNREDACTED_READ
    } else {
        POLICY_OBS_UNREDACTED_READ
    }
}

fn effective_unredacted_policies(auth: &AuthState) -> BTreeSet<String> {
    if !auth.is_operator() || auth.anonymous_lockdown {
        return BTreeSet::new();
    }
    auth.active_policies
        .iter()
        .filter(|p| p.ends_with(":unredacted.read"))
        .cloned()
        .collect()
}

fn clean_otel_message(raw: &str, unredacted: bool) -> String {
    format_ansi_log_lines(raw, 8, unredacted)
        .join(" ")
        .trim()
        .to_owned()
}

fn merge_unique_logs<K: Ord>(
    target: &mut Vec<OtelLogEntry>,
    incoming: Vec<OtelLogEntry>,
    key_fn: impl Fn(&OtelLogEntry) -> K,
) {
    if incoming.len() > 8 {
        let mut seen: std::collections::BTreeSet<K> = target.iter().map(&key_fn).collect();
        for entry in incoming {
            if seen.insert(key_fn(&entry)) {
                target.push(entry);
            }
        }
    } else {
        for entry in incoming {
            let k = key_fn(&entry);
            if !target.iter().any(|e| key_fn(e) == k) {
                target.push(entry);
            }
        }
    }
    target.sort_by_key(|l| std::cmp::Reverse(l.timestamp_ms));
    target.truncate(500);
}

fn default_leases() -> Vec<CdLease> {
    vec![
        CdLease {
            lease_id: "lse-042".into(),
            deployment_id: "dep-042".into(),
            target_node: "worker-riscv64".into(),
            service: "muconde-agent".into(),
            artifact_digest: "sha256:9f82c01a334e".into(),
            active_slot: Slot::A,
            candidate_slot: Slot::B,
            ttl_remaining_ms: 42_000,
            promoted: false,
        },
        CdLease {
            lease_id: "lse-041".into(),
            deployment_id: "dep-041".into(),
            target_node: "node-a".into(),
            service: "muregist".into(),
            artifact_digest: "sha256:deadbeef9012".into(),
            active_slot: Slot::A,
            candidate_slot: Slot::B,
            ttl_remaining_ms: 118_000,
            promoted: false,
        },
        CdLease {
            lease_id: "lse-040".into(),
            deployment_id: "dep-040".into(),
            target_node: "node-b".into(),
            service: "muobserve".into(),
            artifact_digest: "sha256:71c4a08823f1".into(),
            active_slot: Slot::B,
            candidate_slot: Slot::B,
            ttl_remaining_ms: 85_000,
            promoted: true,
        },
    ]
}

fn default_sandboxes() -> Vec<SandboxProfileSummary> {
    vec![
        SandboxProfileSummary {
            profile_name: "KernelSandbox::ci-default".into(),
            backend: "LandlockV3+cgroupv2+seccomp".into(),
            max_pids: 256,
            max_slots: 1,
            thread_budget: 6,
            hardware_target: "worker-riscv64 (X100/A100)".into(),
            ..SandboxProfileSummary::default()
        },
        SandboxProfileSummary {
            profile_name: "KernelSandbox::k3-a100-bench".into(),
            backend: "LandlockV3+set_ai_thread(0xFF00)".into(),
            max_pids: 256,
            max_slots: 1,
            thread_budget: 6,
            hardware_target: "SpacemiT K3 Cluster 1 A100 (VLEN=1024)".into(),
            ..SandboxProfileSummary::default()
        },
        SandboxProfileSummary {
            profile_name: "HypervisorSandbox::cd-it-gate".into(),
            backend: "KVM(/dev/kvm)+virtio-vsock".into(),
            max_pids: 256,
            max_slots: 1,
            thread_budget: 2,
            hardware_target: "node-a / node-b (VT-x / KVM)".into(),
            ..SandboxProfileSummary::default()
        },
    ]
}

fn default_registry() -> RegistryView {
    RegistryView {
        packages: vec![
            RegistryPackage {
                ecosystem: PackageEcosystem::Cargo,
                name: "muisolation".into(),
                latest_version: "0.4.2".into(),
                versions_count: 3,
                sha256_prefix: "4a8b91e0c21f".into(),
                deps_count: 4,
                yanked: false,
                tainted: false,
                taint_reason: None,
                versions: vec!["0.4.2".into(), "0.4.1".into(), "0.4.0".into()],
            },
            RegistryPackage {
                ecosystem: PackageEcosystem::Cargo,
                name: "actionrunner-ipc".into(),
                latest_version: "0.3.1".into(),
                versions_count: 2,
                sha256_prefix: "7d31f09aa812".into(),
                deps_count: 3,
                yanked: false,
                tainted: false,
                taint_reason: None,
                versions: vec!["0.3.1".into(), "0.3.0".into()],
            },
            RegistryPackage {
                ecosystem: PackageEcosystem::Cargo,
                name: "muconde-ipc".into(),
                latest_version: "0.3.0".into(),
                versions_count: 2,
                sha256_prefix: "9c20e41b7734".into(),
                deps_count: 5,
                yanked: false,
                tainted: false,
                taint_reason: None,
                versions: vec!["0.3.0".into(), "0.2.9".into()],
            },
            RegistryPackage {
                ecosystem: PackageEcosystem::Cargo,
                name: "k3-kernels-rvv".into(),
                latest_version: "0.2.4".into(),
                versions_count: 3,
                sha256_prefix: "e510ab8819c4".into(),
                deps_count: 2,
                yanked: false,
                tainted: true,
                taint_reason: Some("0.2.3-tainted rolled back on CD gate".into()),
                versions: vec!["0.2.4".into(), "0.2.3-tainted".into(), "0.2.2".into()],
            },
            RegistryPackage {
                ecosystem: PackageEcosystem::NuGet,
                name: "JeroMu.Telemetry.Bridge".into(),
                latest_version: "1.2.0".into(),
                versions_count: 2,
                sha256_prefix: "b8120f44901a".into(),
                deps_count: 6,
                yanked: false,
                tainted: false,
                taint_reason: None,
                versions: vec!["1.2.0".into(), "1.1.0".into()],
            },
            RegistryPackage {
                ecosystem: PackageEcosystem::Maven,
                name: "io.jeromu:muobserve-otlp-exporter".into(),
                latest_version: "0.9.1".into(),
                versions_count: 2,
                sha256_prefix: "c1093e77a12b".into(),
                deps_count: 8,
                yanked: false,
                tainted: false,
                taint_reason: None,
                versions: vec!["0.9.1".into(), "0.9.0".into()],
            },
        ],
        canaries: vec![
            CanaryBundle {
                bundle_id: "cny-042".into(),
                repo: RepoId::new("LMA1980", "MuConDe-agent"),
                service: "muconde-agent".into(),
                artifact_digest: "sha256:9f82c01a334e".into(),
                state: CanaryBundleState::Promoted,
                taint_reason: None,
                deployment_id: "dep-042".into(),
                trace_id: "tr-cd-0042".into(),
            },
            CanaryBundle {
                bundle_id: "cny-041".into(),
                repo: RepoId::new("LMA1980", "MuRegist"),
                service: "muregist".into(),
                artifact_digest: "sha256:deadbeef9012".into(),
                state: CanaryBundleState::Tainted,
                taint_reason: Some("Critical IT regression in it_smoke_cas_verify".into()),
                deployment_id: "dep-041".into(),
                trace_id: "tr-reg-taint-01".into(),
            },
            CanaryBundle {
                bundle_id: "cny-043".into(),
                repo: RepoId::new("LMA1980", "MuConsole"),
                service: "muconsole".into(),
                artifact_digest: "sha256:71c4a08823f1".into(),
                state: CanaryBundleState::Candidate,
                taint_reason: None,
                deployment_id: "dep-043".into(),
                trace_id: "tr-ci-1234".into(),
            },
        ],
        cas: CasHealth {
            blob_count: 14_820,
            dedup_bytes: 3_420_000_000,
            raw_bytes: 8_420_000_000,
            dedup_ratio_bp: 246,
            gc_watermark_pct: 72,
            last_scrub_epoch_ms: 1_700_000_500,
            corrupt_blobs: 0,
        },
    }
}

#[allow(clippy::too_many_lines)]
fn default_observe() -> ObserveView {
    ObserveView {
        smartscape_nodes: vec![
            SmartscapeNode {
                id: "svc:actionrunner-controller".into(),
                label: "actionrunner-controller".into(),
                layer: SmartscapeLayer::Service,
                req_per_sec_bp: 4_250,
                error_rate_bp: 0,
                p95_ms: 18,
                healthy: true,
            },
            SmartscapeNode {
                id: "svc:muregist".into(),
                label: "muregist".into(),
                layer: SmartscapeLayer::Service,
                req_per_sec_bp: 8_900,
                error_rate_bp: 120,
                p95_ms: 11,
                healthy: true,
            },
            SmartscapeNode {
                id: "svc:muconde-controller".into(),
                label: "muconde-controller".into(),
                layer: SmartscapeLayer::Service,
                req_per_sec_bp: 1_850,
                error_rate_bp: 0,
                p95_ms: 14,
                healthy: true,
            },
            SmartscapeNode {
                id: "svc:muobserve".into(),
                label: "muobserve".into(),
                layer: SmartscapeLayer::Service,
                req_per_sec_bp: 12_400,
                error_rate_bp: 0,
                p95_ms: 24,
                healthy: true,
            },
            SmartscapeNode {
                id: "proc:actionrunner-rs@worker-riscv64".into(),
                label: "actionrunner-rs (K3)".into(),
                layer: SmartscapeLayer::Process,
                req_per_sec_bp: 2_100,
                error_rate_bp: 0,
                p95_ms: 22,
                healthy: true,
            },
            SmartscapeNode {
                id: "proc:muconde-agent@worker-riscv64".into(),
                label: "muconde-agent (K3)".into(),
                layer: SmartscapeLayer::Process,
                req_per_sec_bp: 950,
                error_rate_bp: 0,
                p95_ms: 9,
                healthy: true,
            },
            SmartscapeNode {
                id: "proc:muregist-daemon@node-a".into(),
                label: "muregist-daemon".into(),
                layer: SmartscapeLayer::Process,
                req_per_sec_bp: 8_900,
                error_rate_bp: 120,
                p95_ms: 11,
                healthy: true,
            },
            SmartscapeNode {
                id: "host:node-a".into(),
                label: "node-a (192.0.2.101)".into(),
                layer: SmartscapeLayer::Host,
                req_per_sec_bp: 9_400,
                error_rate_bp: 0,
                p95_ms: 6,
                healthy: true,
            },
            SmartscapeNode {
                id: "host:node-b".into(),
                label: "node-b (192.0.2.102)".into(),
                layer: SmartscapeLayer::Host,
                req_per_sec_bp: 6_200,
                error_rate_bp: 0,
                p95_ms: 7,
                healthy: true,
            },
            SmartscapeNode {
                id: "host:worker-riscv64".into(),
                label: "worker-riscv64 (192.0.2.117)".into(),
                layer: SmartscapeLayer::Host,
                req_per_sec_bp: 3_050,
                error_rate_bp: 0,
                p95_ms: 8,
                healthy: true,
            },
        ],
        smartscape_edges: vec![
            SmartscapeEdge {
                from_id: "svc:actionrunner-controller".into(),
                to_id: "proc:actionrunner-rs@worker-riscv64".into(),
                protocol: "mTLS/gRPC".into(),
                call_rate_rps: 42,
                error_rate_bp: 0,
                p95_ms: 18,
            },
            SmartscapeEdge {
                from_id: "svc:muregist".into(),
                to_id: "proc:muregist-daemon@node-a".into(),
                protocol: "mTLS/HTTPS".into(),
                call_rate_rps: 89,
                error_rate_bp: 120,
                p95_ms: 11,
            },
            SmartscapeEdge {
                from_id: "svc:muconde-controller".into(),
                to_id: "proc:muconde-agent@worker-riscv64".into(),
                protocol: "mTLS/Lease".into(),
                call_rate_rps: 18,
                error_rate_bp: 0,
                p95_ms: 14,
            },
            SmartscapeEdge {
                from_id: "proc:actionrunner-rs@worker-riscv64".into(),
                to_id: "host:worker-riscv64".into(),
                protocol: "KernelSandbox".into(),
                call_rate_rps: 21,
                error_rate_bp: 0,
                p95_ms: 4,
            },
            SmartscapeEdge {
                from_id: "proc:muconde-agent@worker-riscv64".into(),
                to_id: "host:worker-riscv64".into(),
                protocol: "systemd-slot".into(),
                call_rate_rps: 10,
                error_rate_bp: 0,
                p95_ms: 3,
            },
            SmartscapeEdge {
                from_id: "proc:muregist-daemon@node-a".into(),
                to_id: "host:node-a".into(),
                protocol: "CAS-fs".into(),
                call_rate_rps: 89,
                error_rate_bp: 0,
                p95_ms: 5,
            },
        ],
        traces: vec![
            PurePathTrace {
                trace_id: "tr-ci-1234".into(),
                root_service: "actionrunner-controller".into(),
                root_operation: "ci.pipeline.verify (job #1234)".into(),
                domain: "CI".into(),
                duration_ms: 4_820,
                error: false,
                slow_p99: false,
                started_epoch_ms: 1_700_000_100,
                spans: vec![
                    TraceSpan {
                        span_id: "sp-ci-01".into(),
                        parent_span_id: None,
                        service: "actionrunner-controller".into(),
                        operation: "webhook.dispatch".into(),
                        start_offset_us: 0,
                        duration_us: 120_000,
                        self_time_us: 45_000,
                        critical_path: true,
                        error: false,
                        hardware_class: "node-a (x86_64)".into(),
                    },
                    TraceSpan {
                        span_id: "sp-ci-02".into(),
                        parent_span_id: Some("sp-ci-01".into()),
                        service: "actionrunner-rs".into(),
                        operation: "muisolation.sandbox.exec (cargo test + miri)".into(),
                        start_offset_us: 120_000,
                        duration_us: 4_410_000,
                        self_time_us: 4_120_000,
                        critical_path: true,
                        error: false,
                        hardware_class: "worker-riscv64 (K3 X100)".into(),
                    },
                    TraceSpan {
                        span_id: "sp-ci-03".into(),
                        parent_span_id: Some("sp-ci-02".into()),
                        service: "muregist".into(),
                        operation: "cas.upload_canary_bundle".into(),
                        start_offset_us: 4_530_000,
                        duration_us: 290_000,
                        self_time_us: 290_000,
                        critical_path: true,
                        error: false,
                        hardware_class: "node-a (CAS)".into(),
                    },
                ],
            },
            PurePathTrace {
                trace_id: "tr-reg-taint-01".into(),
                root_service: "muconde-controller".into(),
                root_operation: "cd.gate.verify_canary (dep-041)".into(),
                domain: "REGISTRY".into(),
                duration_ms: 3_150,
                error: true,
                slow_p99: true,
                started_epoch_ms: 1_700_000_200,
                spans: vec![
                    TraceSpan {
                        span_id: "sp-taint-01".into(),
                        parent_span_id: None,
                        service: "muconde-controller".into(),
                        operation: "slot.stage_b (dep-041)".into(),
                        start_offset_us: 0,
                        duration_us: 310_000,
                        self_time_us: 110_000,
                        critical_path: true,
                        error: false,
                        hardware_class: "node-a (x86_64)".into(),
                    },
                    TraceSpan {
                        span_id: "sp-taint-02".into(),
                        parent_span_id: Some("sp-taint-01".into()),
                        service: "muconde-agent".into(),
                        operation: "it.run_critical (it_smoke_cas_verify)".into(),
                        start_offset_us: 310_000,
                        duration_us: 2_420_000,
                        self_time_us: 2_420_000,
                        critical_path: true,
                        error: true,
                        hardware_class: "worker-riscv64 (K3 X100)".into(),
                    },
                    TraceSpan {
                        span_id: "sp-taint-03".into(),
                        parent_span_id: Some("sp-taint-01".into()),
                        service: "muregist".into(),
                        operation: "canary.mark_tainted (cny-041)".into(),
                        start_offset_us: 2_730_000,
                        duration_us: 420_000,
                        self_time_us: 420_000,
                        critical_path: true,
                        error: true,
                        hardware_class: "node-a (CAS)".into(),
                    },
                ],
            },
            PurePathTrace {
                trace_id: "tr-cd-0042".into(),
                root_service: "muconde-controller".into(),
                root_operation: "cd.promote_slot_b (dep-042)".into(),
                domain: "CD".into(),
                duration_ms: 1_940,
                error: false,
                slow_p99: false,
                started_epoch_ms: 1_700_000_300,
                spans: vec![
                    TraceSpan {
                        span_id: "sp-cd-01".into(),
                        parent_span_id: None,
                        service: "muconde-controller".into(),
                        operation: "lease.acquire (lse-042)".into(),
                        start_offset_us: 0,
                        duration_us: 180_000,
                        self_time_us: 180_000,
                        critical_path: true,
                        error: false,
                        hardware_class: "worker-riscv64 (192.0.2.117)".into(),
                    },
                    TraceSpan {
                        span_id: "sp-cd-02".into(),
                        parent_span_id: Some("sp-cd-01".into()),
                        service: "muconde-agent".into(),
                        operation: "it.suite.all_critical".into(),
                        start_offset_us: 180_000,
                        duration_us: 1_760_000,
                        self_time_us: 1_760_000,
                        critical_path: true,
                        error: false,
                        hardware_class: "worker-riscv64 (K3 A100)".into(),
                    },
                ],
            },
            PurePathTrace {
                trace_id: "tr-obs-p99-07".into(),
                root_service: "muobserve".into(),
                root_operation: "bench.k3.cluster_stratified".into(),
                domain: "CI".into(),
                duration_ms: 6_410,
                error: false,
                slow_p99: true,
                started_epoch_ms: 1_700_000_400,
                spans: vec![
                    TraceSpan {
                        span_id: "sp-obs-01".into(),
                        parent_span_id: None,
                        service: "muobserve".into(),
                        operation: "k3.x100.scalar_rvv256_probe".into(),
                        start_offset_us: 0,
                        duration_us: 2_110_000,
                        self_time_us: 2_110_000,
                        critical_path: true,
                        error: false,
                        hardware_class: "Cluster 0 X100 (0x00FF) VLEN=256".into(),
                    },
                    TraceSpan {
                        span_id: "sp-obs-02".into(),
                        parent_span_id: Some("sp-obs-01".into()),
                        service: "muobserve".into(),
                        operation: "k3.a100.xsmtvdotii_matrix_probe".into(),
                        start_offset_us: 2_110_000,
                        duration_us: 4_300_000,
                        self_time_us: 4_300_000,
                        critical_path: true,
                        error: false,
                        hardware_class: "Cluster 1 A100 (0xFF00) VLEN=1024 smt.vmadot".into(),
                    },
                ],
            },
        ],
        problems: vec![
            SloProblem {
                problem_id: "PRB-104".into(),
                title: "Canary Taint & Automatic Slot Rollback on muregist".into(),
                category: ProblemCategory::CanaryTaint,
                severity: "ERROR".into(),
                burn_rate_bp: 420,
                impacted_entity: "svc:muregist (cny-041 / dep-041)".into(),
                root_cause_trace_id: "tr-reg-taint-01".into(),
                active: true,
                ..Default::default()
            },
            SloProblem {
                problem_id: "PRB-101".into(),
                title: "SpacemiT K3 Cluster 0 vs Cluster 1 Matmul Tail Variance".into(),
                category: ProblemCategory::LatencyRegression,
                severity: "WARN".into(),
                burn_rate_bp: 185,
                impacted_entity: "k3-kernels-rvv (X100 VLEN=256 vs A100 VLEN=1024)".into(),
                root_cause_trace_id: "tr-obs-p99-07".into(),
                active: true,
                ..Default::default()
            },
        ],
        logs: vec![
            OtelLogEntry {
                timestamp_ms: 1_700_000_510,
                severity: LogSeverity::Error,
                service: "muconde-agent".into(),
                span_id: Some("sp-taint-02".into()),
                trace_id: "tr-reg-taint-01".into(),
                message: sanitize_public_log(
                    "IT gate failure on 192.0.2.117 (/var/lib/muconde/slots/b/verify.rs): digest mismatch -> taint cny-041",
                ),
            },
            OtelLogEntry {
                timestamp_ms: 1_700_000_520,
                severity: LogSeverity::Warn,
                service: "muobserve".into(),
                span_id: Some("sp-obs-02".into()),
                trace_id: "tr-obs-p99-07".into(),
                message: sanitize_public_log(
                    "K3 benchmark delta on worker-riscv64 (192.0.2.117): X100 VLEN=256 p99=2110ms vs A100 VLEN=1024",
                ),
            },
            OtelLogEntry {
                timestamp_ms: 1_700_000_530,
                severity: LogSeverity::Info,
                service: "actionrunner-rs".into(),
                span_id: Some("sp-ci-02".into()),
                trace_id: "tr-ci-1234".into(),
                message: sanitize_public_log(
                    "Completed 7/7 verification stages in /var/lib/action-runner/work/MuConsole on worker-riscv64",
                ),
            },
            OtelLogEntry {
                timestamp_ms: 1_700_000_540,
                severity: LogSeverity::Info,
                service: "muconde-controller".into(),
                span_id: Some("sp-cd-02".into()),
                trace_id: "tr-cd-0042".into(),
                message: sanitize_public_log(
                    "Promoted deployment dep-042 to active slot B on 192.0.2.117",
                ),
            },
        ],
        log_window: ObsLogWindowMeta::default(),
        known_services: Vec::new(),
        metrics: vec![
            HardwareMetricSeries {
                service: "k3-kernels-rvv".into(),
                hardware_class: "Cluster 1 A100 (cores 8-15, VLEN=1024, XSMTVDotII)".into(),
                rps: 118,
                error_rate_bp: 0,
                p50_ms: 11,
                p95_ms: 14,
                p99_ms: 17,
                exemplar_trace_id: "tr-obs-p99-07".into(),
                samples: vec![1140, 1158, 1172, 1165, 1180, 1184, 1179, 1188],
            },
            HardwareMetricSeries {
                service: "k3-kernels-rvv".into(),
                hardware_class: "Cluster 0 X100 (cores 0-7, VLEN=256, Out-of-Order)".into(),
                rps: 94,
                error_rate_bp: 0,
                p50_ms: 19,
                p95_ms: 23,
                p99_ms: 28,
                exemplar_trace_id: "tr-obs-p99-07".into(),
                samples: vec![138, 141, 140, 143, 142, 144, 141, 142],
            },
            HardwareMetricSeries {
                service: "actionrunner-rs".into(),
                hardware_class: "Fabric CI Stage Latency (max_slots=1, threads=6)".into(),
                rps: 42,
                error_rate_bp: 0,
                p50_ms: 46,
                p95_ms: 48,
                p99_ms: 49,
                exemplar_trace_id: "tr-ci-1234".into(),
                samples: vec![462, 451, 489, 472, 482, 468, 459, 471],
            },
        ],
        store: DataStoreHealth {
            hot_duckdb_rows: 1_482_900,
            hot_duckdb_bytes: 312_400_000,
            cold_parquet_partitions: 428,
            cold_parquet_rows: 48_920_000,
            cold_parquet_bytes: 4_890_000_000,
            zstd_compression_bp: 385,
            retention_days: 90,
            oldest_watermark_iso: "2026-08-05T00:00:00Z".into(),
        },
        ingress_routes: Vec::new(),
        ingress_upstreams: Vec::new(),
        tls_health: None,
    }
}

fn scenario_operator_auth() -> AuthState {
    let mut policies: Vec<String> = [
        "system:status.read",
        "system:dashboard.read",
        "ci:queue.read",
        "ci:repos.public.read",
        "ci:repos.private.read",
        "ci:jobs.read",
        "ci:jobs.logs.read",
        "ci:nodes.read",
        "ci:sandboxes.read",
        "ci:ha.read",
        "ci:jobs.resume",
        "ci:jobs.restart",
        "ci:ha.write",
        "cd:runs.read",
        "cd:steps.read",
        "ab:slots.read",
        "ab:gate.logs.read",
        "ab:rollback",
        "reg:packages.read",
        "reg:canaries.read",
        "reg:taints.read",
        "reg:cas.read",
        "reg:bundles.write",
        "reg:taints.write",
        "obs:logs.read",
        "obs:smartscape.read",
        "obs:traces.read",
        "obs:problems.read",
        "obs:metrics.read",
        "obs:store.read",
        "obs:ingress.read",
        "obs:ingress.write",
        "mr:models.read",
        "mr:queue.read",
        "mr:openai_api.read",
        "mr:wireguard_vpn.read",
        "platform:maintenance.read",
        "platform:users.read",
        "platform:invites.read",
        "platform:roles.read",
        "platform:folios.read",
        "platform:activity.read",
        "platform:maintenance.write",
        "platform:users.write",
        "platform:invites.write",
        "platform:roles.write",
        "platform:folios.write",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    policies.sort();
    AuthState {
        status: AuthStatus::Active,
        github_login: Some("operator".into()),
        passkey_count: 1,
        passkey_enrollment_required: false,
        reason_code: None,
        anonymous_lockdown: false,
        baseline_role: Some("operator".into()),
        bound_roles: vec!["operator".into()],
        bound_role_specs: Vec::new(),
        catalog_role_specs: Vec::new(),
        active_roles: vec![RoleBadgeView {
            role_id: "operator".into(),
            display_name: Some("Operator".into()),
            activation: RoleActivationDto::pinned_baseline(),
            lease: None,
        }],
        leases: Vec::new(),
        active_folios: vec!["folio:operator:default".into()],
        active_policies: policies,
    }
}

fn scenario_subsystem_health() -> SubsystemHealthSummary {
    let mut s = SubsystemHealthSummary::default();
    for id in SubsystemId::OPERATIONAL {
        if let Some(e) = s.get_mut(id) {
            e.status = SubsystemStatus::Live;
            e.probe_status = SubsystemStatus::Live;
            e.summary = "Operational".into();
        }
    }
    s
}

fn normalize_lease_deadlines(lease: &mut RoleLeaseView, now_ms: u64) {
    if lease.hard_expires_at_ms == 0 && lease.seconds_remaining > 0 {
        lease.hard_expires_at_ms =
            now_ms.saturating_add(lease.seconds_remaining.saturating_mul(1_000));
    }
    if lease.idle_expires_at_ms == 0 && lease.idle_timer > 0 {
        lease.idle_expires_at_ms = now_ms.saturating_add(lease.idle_timer.saturating_mul(1_000));
    }
    if lease.hard_ttl_secs == 0 && lease.seconds_remaining > 0 {
        lease.hard_ttl_secs = lease.seconds_remaining;
    }
    if lease.idle_ttl_secs == 0 && lease.idle_timer > 0 {
        lease.idle_ttl_secs = lease.idle_timer;
    }
}

pub(crate) fn baseline_public_policies() -> Vec<String> {
    vec![
        "system:status.read".into(),
        "ci:queue.read".into(),
        "ci:repos.public.read".into(),
    ]
}

pub(crate) fn auth_has_policy(auth: &AuthState, policy: &str) -> bool {
    auth.is_resolved()
        && !auth.anonymous_lockdown
        && auth.active_policies.iter().any(|p| p == policy)
}

pub(crate) fn auth_can_access_area(auth: &AuthState, area: Area) -> bool {
    if !auth.is_resolved() || auth.anonymous_lockdown {
        return false;
    }
    let prefix = area.subsystem().policy_prefix();
    auth.active_policies
        .iter()
        .any(|p| p.split(':').next() == Some(prefix))
}

impl Store {
    #[must_use]
    pub fn new(source: DataSource) -> Self {
        let is_scenario = matches!(source, DataSource::Scenario(_));
        let auth = if is_scenario {
            scenario_operator_auth()
        } else {
            AuthState::unresolved()
        };
        let subsystem_health = if is_scenario {
            scenario_subsystem_health()
        } else {
            SubsystemHealthSummary::default()
        };
        Self {
            source,
            auth,
            max_active_roles_header_chars: DEFAULT_MAX_ACTIVE_ROLES_HEADER_CHARS,
            subsystem_health,
            dirty: true,
            ..Self::default()
        }
    }

    fn effective_header_chars(&self) -> u32 {
        if self.max_active_roles_header_chars == 0 {
            DEFAULT_MAX_ACTIVE_ROLES_HEADER_CHARS
        } else {
            self.max_active_roles_header_chars
        }
    }

    /// Return `true` when session authorization permits displaying operational slices.
    #[must_use]
    pub fn can_emit_operational_data(&self) -> bool {
        self.auth.is_resolved()
            && self.auth.status != AuthStatus::AuthorizationDenied
            && !self.auth.anonymous_lockdown
    }

    /// Return `true` when reading/persisting an offline snapshot is authorized (`Active` with Passkey).
    #[must_use]
    pub fn can_cache_offline(&self) -> bool {
        self.auth.status == AuthStatus::Active
            && self.auth.passkey_count > 0
            && !self.auth.passkey_enrollment_required
            && !self.auth.anonymous_lockdown
    }

    /// Return `true` when a restricted slice scrub requires forcing a full `Snapshot`.
    pub fn take_force_snapshot(&mut self) -> bool {
        std::mem::take(&mut self.force_snapshot_pending)
    }

    /// Return `true` when an expired timed role requires confirming `/api/auth/session`.
    pub fn take_session_refresh(&mut self) -> bool {
        std::mem::take(&mut self.session_refresh_pending)
    }

    /// Return and clear pending background log/diagnostic cache refreshes triggered
    /// by `*:unredacted.read` policy activation or expiry.
    pub fn take_unredacted_refresh(&mut self) -> UnredactedRefreshMask {
        std::mem::take(&mut self.pending_unredacted_refresh)
    }

    fn is_otel_log_unredacted(&self, service: &str, trace_id: &str) -> bool {
        self.auth.has_unredacted_read(POLICY_OBS_UNREDACTED_READ)
            || self
                .auth
                .has_unredacted_read(service_unredacted_policy(service, trace_id))
    }

    fn handle_unredacted_policy_delta(&mut self, prev_auth: &AuthState) -> bool {
        let prev_set = effective_unredacted_policies(prev_auth);
        let next_set = effective_unredacted_policies(&self.auth);
        if prev_set == next_set {
            return false;
        }
        let sys_changed = prev_set.contains(POLICY_SYSTEM_UNREDACTED_READ)
            != next_set.contains(POLICY_SYSTEM_UNREDACTED_READ);
        let obs_changed = sys_changed
            || prev_set.contains(POLICY_OBS_UNREDACTED_READ)
                != next_set.contains(POLICY_OBS_UNREDACTED_READ);
        let ci_changed = sys_changed
            || prev_set.contains(POLICY_CI_UNREDACTED_READ)
                != next_set.contains(POLICY_CI_UNREDACTED_READ);
        let cd_changed = sys_changed
            || prev_set.contains(POLICY_CD_UNREDACTED_READ)
                != next_set.contains(POLICY_CD_UNREDACTED_READ);
        let ab_changed = sys_changed
            || prev_set.contains(POLICY_AB_UNREDACTED_READ)
                != next_set.contains(POLICY_AB_UNREDACTED_READ);
        let reg_changed = sys_changed
            || prev_set.contains(POLICY_REG_UNREDACTED_READ)
                != next_set.contains(POLICY_REG_UNREDACTED_READ);

        let mut invalidated = false;
        if obs_changed || ci_changed || cd_changed || ab_changed || reg_changed {
            invalidated |= clear_vec_if(&mut self.observe.logs);
            invalidated |= clear_vec_if(&mut self.live_obs_logs);
            invalidated |= clear_vec_if(&mut self.observe.traces);
            invalidated |= clear_vec_if(&mut self.observe.problems);
            invalidated |= clear_vec_if(&mut self.live_obs_problems);
            invalidated |= clear_vec_if(&mut self.observe.metrics);
            invalidated |= clear_vec_if(&mut self.live_obs_metrics);
            invalidated |= self.scrub_obs_log_window_state();
            self.pending_unredacted_refresh.obs = true;
        }
        if ci_changed {
            invalidated |= clear_map_if(&mut self.job_logs);
            invalidated |= clear_map_if(&mut self.job_log_tones);
            invalidated |= clear_map_if(&mut self.job_log_totals);
            for j in &mut self.ci_jobs {
                invalidated |= clear_vec_if(&mut j.raw_log_lines);
                invalidated |= clear_vec_if(&mut j.raw_log_tones);
                if j.total_log_lines != 0 {
                    j.total_log_lines = 0;
                    invalidated = true;
                }
            }
            // Clear cached nodes, live sandboxes, and topologies on both elevation and expiry/lock:
            // WASM32 lacks MU_REDACT_HOSTNAMES and /api/sandboxes conditionally emits host paths.
            invalidated |= clear_map_if(&mut self.nodes);
            if self.source == DataSource::Live {
                invalidated |= clear_vec_if(&mut self.sandboxes);
            }
            invalidated |= clear_map_if(&mut self.topologies);
            if self.source == DataSource::Live {
                let before_smartscape = self.observe.smartscape_nodes.len();
                self.observe.smartscape_nodes.retain(|sn| {
                    !sn.id.starts_with("host:") && !sn.id.starts_with("proc:action-runner@")
                });
                invalidated |= self.observe.smartscape_nodes.len() != before_smartscape;
            }
            self.pending_unredacted_refresh.ci = true;
        }
        if reg_changed {
            invalidated |= clear_vec_if(&mut self.registry.canaries);
            invalidated |= clear_vec_if(&mut self.registry.packages);
            self.pending_unredacted_refresh.reg = true;
        }
        if ab_changed {
            invalidated |= clear_map_if(&mut self.gates);
            invalidated |= clear_map_if(&mut self.ab_deployments);
            invalidated |= clear_vec_if(&mut self.leases);
            self.pending_unredacted_refresh.ab = true;
        }
        if cd_changed {
            invalidated |= clear_vec_if(&mut self.cd_runs);
            self.pending_unredacted_refresh.cd = true;
        }
        invalidated |= clear_opt_if(&mut self.offline);
        self.force_snapshot_pending = true;
        invalidated
    }

    /// Return `true` if any policy in `policies` is active in the current session.
    #[must_use]
    pub fn has_any_policy(&self, policies: &[&str]) -> bool {
        policies.iter().any(|p| auth_has_policy(&self.auth, p))
    }

    /// Refresh `idle_expires_at_ms` across all active `Timed` leases on explicit user activity.
    ///
    /// Returns `true` only when a structural auth transition occurs (`can_renew` or expiry);
    /// pure countdown extensions set `lease_timer_dirty` without marking the full view dirty.
    pub fn refresh_idle_timers(&mut self, now_ms: u64) -> bool {
        let mut structural_changed = false;
        let mut timer_changed = false;
        for lease in &mut self.auth.leases {
            normalize_lease_deadlines(lease, now_ms);
            let prev_idle = lease.idle_timer;
            let prev_idle_exp = lease.idle_expires_at_ms;
            let prev_can_renew = lease.can_renew;
            let prev_expired = lease.is_expired();
            lease.last_activity_at_ms = now_ms;
            if lease.idle_ttl_secs > 0 {
                let target = now_ms
                    .saturating_add(lease.idle_ttl_secs.saturating_mul(1_000))
                    .min(lease.hard_expires_at_ms);
                if target > lease.idle_expires_at_ms {
                    lease.idle_expires_at_ms = target;
                }
            }
            let _ = lease.tick_at(now_ms);
            if lease.can_renew != prev_can_renew || lease.is_expired() != prev_expired {
                structural_changed = true;
            } else if lease.idle_timer != prev_idle || lease.idle_expires_at_ms != prev_idle_exp {
                timer_changed = true;
            }
        }
        self.sync_active_role_leases();
        self.sync_open_session_roles_dialog();
        if structural_changed {
            self.dirty = true;
            true
        } else {
            if timer_changed {
                self.lease_timer_dirty = true;
            }
            false
        }
    }

    fn sync_active_role_leases(&mut self) {
        for badge in &mut self.auth.active_roles {
            badge.lease = self
                .auth
                .leases
                .iter()
                .find(|l| l.role_id == badge.role_id)
                .cloned();
        }
    }

    fn resolve_session_role_descriptors(&self) -> Vec<SessionRoleDescriptor> {
        let mut descs = self.auth.session_role_descriptors();
        for d in &mut descs {
            if let Some(spec) = self.platform.roles.iter().find(|r| r.id == d.role_id) {
                if d.description.is_empty() {
                    d.description.clone_from(&spec.description);
                }
                if d.display_name.is_none() {
                    d.display_name.clone_from(&spec.display_name);
                }
                if !self.auth.bound_role_specs.iter().any(|s| s.id == d.role_id)
                    && !self
                        .auth
                        .catalog_role_specs
                        .iter()
                        .any(|s| s.id == d.role_id)
                {
                    d.activation = spec.activation;
                    d.step_up = spec.step_up;
                }
            }
        }
        if self.auth.is_operator() && self.auth.catalog_role_specs.is_empty() {
            for spec in &self.platform.roles {
                if !descs.iter().any(|d| d.role_id == spec.id) {
                    descs.push(SessionRoleDescriptor {
                        role_id: spec.id.clone(),
                        display_name: spec.display_name.clone(),
                        description: spec.description.clone(),
                        activation: spec.activation,
                        step_up: spec.step_up,
                        active: false,
                        lease: None,
                        step_up_verified: false,
                        unassigned: true,
                    });
                }
            }
        }
        descs
    }

    fn sync_open_session_roles_dialog(&mut self) {
        if !matches!(self.active_dialog, Some(DialogModel::SessionRoles(_))) {
            return;
        }
        let roles = self.resolve_session_role_descriptors();
        let lock_all = !self.auth.leases.is_empty();
        if let Some(DialogModel::SessionRoles(ref mut sr)) = self.active_dialog {
            sr.roles = roles;
            sr.lock_all_enabled = lock_all;
        }
    }

    fn record_auth_policy_diffs(&mut self, prev: &AuthState, next: &AuthState) {
        if !next.is_operator() || (prev.is_resolved() && prev.github_login != next.github_login) {
            self.non_timed_policies.clear();
            self.non_timed_policies_known = false;
            self.timed_added_policies.clear();
            return;
        }
        let prev_timed: BTreeSet<String> = prev.leases.iter().map(|l| l.role_id.clone()).collect();
        let next_timed: BTreeSet<String> = next.leases.iter().map(|l| l.role_id.clone()).collect();
        let next_policies: BTreeSet<String> = next.active_policies.iter().cloned().collect();
        let prev_policies: BTreeSet<String> = prev.active_policies.iter().cloned().collect();

        if next_timed.is_empty() {
            self.non_timed_policies = next_policies;
            self.non_timed_policies_known = true;
            self.timed_added_policies.clear();
            return;
        }
        let added_roles: Vec<String> = next_timed.difference(&prev_timed).cloned().collect();
        if prev.is_operator() && prev.github_login == next.github_login {
            if prev_timed.is_empty() {
                self.non_timed_policies = prev_policies
                    .intersection(&next_policies)
                    .cloned()
                    .collect();
                self.non_timed_policies_known = true;
            } else if self.non_timed_policies_known {
                // Preserve non-timed subset once known; intersect with surviving policies and
                // fold in newly toggled Elective permissions when no Timed role changed.
                self.non_timed_policies
                    .retain(|p| next_policies.contains(p));
                if added_roles.is_empty() && next_timed == prev_timed {
                    self.non_timed_policies
                        .extend(next_policies.difference(&prev_policies).cloned());
                }
            }
            if added_roles.len() == 1 {
                let exclusive: BTreeSet<String> =
                    next_policies.difference(&prev_policies).cloned().collect();
                self.timed_added_policies
                    .insert(added_roles[0].clone(), exclusive);
            }
        }
        self.timed_added_policies
            .retain(|k, _| next_timed.contains(k));
    }

    fn resolve_folio_policies(&self, role_ids: &[String]) -> Option<(Vec<String>, Vec<String>)> {
        if self.platform.folios.is_empty() || self.platform.role_folio_index.role_folios.is_empty()
        {
            return None;
        }
        let all_known = role_ids
            .iter()
            .all(|r| self.platform.role_folio_index.role_folios.contains_key(r));
        if !all_known {
            return None;
        }
        let folio_map: BTreeMap<&str, &PolicyFolioDto> = self
            .platform
            .folios
            .iter()
            .map(|f| (f.id.as_str(), f))
            .collect();
        let mut seen_folios = BTreeSet::new();
        let mut stack: Vec<String> = Vec::new();
        for role in role_ids {
            if let Some(roots) = self.platform.role_folio_index.role_folios.get(role) {
                for f in roots {
                    if seen_folios.insert(f.clone()) {
                        stack.push(f.clone());
                    }
                }
            }
        }
        let mut policies = BTreeSet::new();
        while let Some(fid) = stack.pop() {
            if let Some(folio) = folio_map.get(fid.as_str()) {
                for p in &folio.policies {
                    policies.insert(p.clone());
                }
                for inc in &folio.includes {
                    if seen_folios.insert(inc.clone()) {
                        stack.push(inc.clone());
                    }
                }
            }
        }
        Some((
            seen_folios.into_iter().collect(),
            policies.into_iter().collect(),
        ))
    }

    fn apply_auth_session(&mut self, dto: AuthSessionDto, now_ms: u64) -> bool {
        let prev = self.auth.clone();
        let mut next = AuthState::from_session(&dto);
        if next.passkey_enrollment_required {
            next.anonymous_lockdown = dto.anonymous_lockdown;
            next.active_folios = if dto.anonymous_lockdown {
                Vec::new()
            } else {
                dto.active_folios.clone()
            };
            next.active_policies = if dto.anonymous_lockdown {
                Vec::new()
            } else {
                baseline_public_policies()
            };
        }
        for lease in &mut next.leases {
            normalize_lease_deadlines(lease, now_ms);
            let _ = lease.tick_at(now_ms);
        }
        for badge in &mut next.active_roles {
            if let Some(lease) = &mut badge.lease {
                normalize_lease_deadlines(lease, now_ms);
                let _ = lease.tick_at(now_ms);
            }
        }
        self.record_auth_policy_diffs(&prev, &next);

        if !next.passkey_enrollment_required
            || (prev.is_resolved() && prev.github_login != next.github_login)
        {
            self.passkey_gate_dismissed = false;
        }

        if next.passkey_enrollment_required {
            if !self.passkey_gate_dismissed
                && !matches!(self.active_dialog, Some(DialogModel::UserProfile(_)))
            {
                self.active_dialog = Some(DialogModel::PasskeyEnrollmentGate(
                    PasskeyEnrollmentGateModel {
                        github_login: next
                            .github_login
                            .clone()
                            .unwrap_or_else(|| "operator".into()),
                        passkey_count: next.passkey_count,
                        reason_code: next.reason_code,
                    },
                ));
            }
        } else if matches!(
            self.active_dialog,
            Some(DialogModel::PasskeyEnrollmentGate(_))
        ) {
            self.active_dialog = None;
        }

        if next.is_authenticated() {
            let login = next
                .github_login
                .clone()
                .unwrap_or_else(|| "operator".into());
            let entry = self.user_profile.get_or_insert_with(|| UserProfileDto {
                github_login: login.clone(),
                bound_roles: next.bound_roles.clone(),
                passkey_count: next.passkey_count,
                preferences: self.local_preferences,
                ..UserProfileDto::default()
            });
            entry.github_login = login;
            entry.bound_roles.clone_from(&next.bound_roles);
            entry.passkey_count = next.passkey_count;
            if let Some(name) = dto.display_name {
                entry.display_name = Some(name);
            }
            if let Some(prefs) = dto.preferences {
                self.local_preferences = prefs;
                entry.preferences = prefs;
            }
            if let Some(DialogModel::UserProfile(ref mut dlg)) = self.active_dialog {
                dlg.profile = entry.clone();
            }
        } else {
            self.user_profile = None;
            self.local_preferences.skin = ConsoleSkin::Html;
            if matches!(
                self.active_dialog,
                Some(
                    DialogModel::PasskeyEnrollmentGate(_)
                        | DialogModel::UserProfile(_)
                        | DialogModel::SessionRoles(_)
                        | DialogModel::InviteCreatedOnce(_)
                )
            ) {
                self.active_dialog = None;
            }
        }

        let prev_set: BTreeSet<&str> = prev.active_policies.iter().map(String::as_str).collect();
        let next_set: BTreeSet<&str> = next.active_policies.iter().map(String::as_str).collect();
        let lost_privileges = !prev_set.is_subset(&next_set)
            || (prev.is_resolved() && next.passkey_enrollment_required)
            || next.anonymous_lockdown
            || next.status == AuthStatus::AuthorizationDenied;

        let changed = self.auth != next;
        self.auth = next;
        let scrubbed = self.scrub_for_current_auth();
        let unredacted_invalidated = self.handle_unredacted_policy_delta(&prev);
        self.sync_open_session_roles_dialog();
        if lost_privileges || scrubbed || unredacted_invalidated {
            self.force_snapshot_pending = true;
        }
        changed || scrubbed || unredacted_invalidated
    }

    fn deactivate_expired_roles(&mut self, expired_roles: &[String]) -> bool {
        let prev_auth = self.auth.clone();
        let prev_policies: BTreeSet<String> = self.auth.active_policies.iter().cloned().collect();
        let expired_set: BTreeSet<&str> = expired_roles.iter().map(String::as_str).collect();
        self.auth
            .leases
            .retain(|l| !expired_set.contains(l.role_id.as_str()));
        self.auth
            .active_roles
            .retain(|r| !expired_set.contains(r.role_id.as_str()));

        let surviving_roles: Vec<String> = self
            .auth
            .active_roles
            .iter()
            .map(|r| r.role_id.clone())
            .collect();
        let surviving_timed: Vec<String> =
            self.auth.leases.iter().map(|l| l.role_id.clone()).collect();
        if let Some((folios, policies)) = self.resolve_folio_policies(&surviving_roles) {
            self.auth.active_folios = folios;
            self.auth.active_policies = policies;
        } else if self.non_timed_policies_known
            && surviving_timed
                .iter()
                .all(|r| self.timed_added_policies.contains_key(r))
        {
            let mut surviving: BTreeSet<String> = self.non_timed_policies.clone();
            for r in &surviving_timed {
                if let Some(extra) = self.timed_added_policies.get(r) {
                    surviving.extend(extra.iter().cloned());
                }
            }
            self.auth.active_policies = surviving.into_iter().collect();
        } else {
            // Cold-boot elevated or simultaneous multi-timed sessions lack folio tables when
            // `platform:folios.read` is absent: remove tracked expired additions and strip
            // elevated step-up/write/admin capabilities while preserving baseline & elective reads
            // until `/api/auth/session` (`session_refresh_pending`) returns exact policies.
            let mut retained_known = if self.non_timed_policies_known {
                self.non_timed_policies.clone()
            } else {
                BTreeSet::new()
            };
            for r in &surviving_timed {
                if let Some(extra) = self.timed_added_policies.get(r) {
                    retained_known.extend(extra.iter().cloned());
                }
            }
            let mut surviving = prev_policies;
            let mut has_untracked_expired = false;
            for role in expired_roles {
                if let Some(expired_only) = self.timed_added_policies.get(role) {
                    surviving.retain(|p| retained_known.contains(p) || !expired_only.contains(p));
                } else {
                    has_untracked_expired = true;
                }
            }
            if has_untracked_expired {
                surviving.retain(|p| retained_known.contains(p) || !is_elevated_step_up_policy(p));
            }
            self.auth.active_policies = surviving.into_iter().collect();
        }
        for role in expired_roles {
            self.timed_added_policies.remove(role);
        }
        self.scrub_for_current_auth();
        self.handle_unredacted_policy_delta(&prev_auth);
        self.force_snapshot_pending = true;
        self.session_refresh_pending = true;
        true
    }

    fn tick_role_leases(&mut self, now_ms: u64) -> bool {
        if self.auth.leases.is_empty() {
            return false;
        }
        let mut structural_changed = false;
        let mut timer_changed = false;
        let mut expired_roles = Vec::new();
        for lease in &mut self.auth.leases {
            normalize_lease_deadlines(lease, now_ms);
            let prev = (lease.seconds_remaining, lease.idle_timer, lease.can_renew);
            let alive = lease.tick_at(now_ms);
            if lease.can_renew != prev.2 {
                structural_changed = true;
            } else if (lease.seconds_remaining, lease.idle_timer) != (prev.0, prev.1) {
                timer_changed = true;
            }
            if !alive {
                expired_roles.push(lease.role_id.clone());
            }
        }
        self.sync_active_role_leases();
        if !expired_roles.is_empty() {
            self.deactivate_expired_roles(&expired_roles);
            structural_changed = true;
        }
        self.sync_open_session_roles_dialog();
        if structural_changed {
            true
        } else {
            if timer_changed {
                self.lease_timer_dirty = true;
            }
            false
        }
    }

    fn scrub_for_current_auth(&mut self) -> bool {
        if !self.can_emit_operational_data() {
            let mut had_data = !self.repos.is_empty()
                || !self.topologies.is_empty()
                || !self.gates.is_empty()
                || !self.history.is_empty()
                || !self.ab_deployments.is_empty()
                || !self.app_history.is_empty()
                || !self.app_latest.is_empty()
                || self.selected_application.is_some()
                || !self.nodes.is_empty()
                || !self.leases.is_empty()
                || !self.sandboxes.is_empty()
                || self.registry != RegistryView::default()
                || self.observe != ObserveView::default()
                || !self.ci_jobs.is_empty()
                || self.ci_queue_stats != CiQueueStats::default()
                || !self.job_log_tones.is_empty()
                || !self.job_log_totals.is_empty()
                || self.last_synced_epoch_ms != 0
                || self.subsystem_health != SubsystemHealthSummary::default()
                || !self.cd_runs.is_empty()
                || self.model_runner != ModelRunnerView::default()
                || self.platform != PlatformSnapshotDto::default()
                || !self.qoe_scorecards.is_empty()
                || !self.cad_dfm_scorecards.is_empty()
                || !self.provenance_badges.is_empty()
                || !self.conformal_intervals.is_empty()
                || self.prefetch_status.is_some()
                || self.offline.is_some();
            self.repos.clear();
            self.topologies.clear();
            self.gates.clear();
            self.history.clear();
            self.latest.clear();
            self.ab_deployments.clear();
            self.app_history.clear();
            self.app_latest.clear();
            self.selected_application = None;
            self.nodes.clear();
            self.leases.clear();
            self.sandboxes.clear();
            self.registry = RegistryView::default();
            self.observe = ObserveView::default();
            self.known_obs_services.clear();
            self.live_obs_logs.clear();
            had_data |= self.scrub_obs_log_window_state();
            self.live_obs_metrics.clear();
            self.live_obs_problems.clear();
            self.live_smartscape_nodes.clear();
            self.live_smartscape_edges.clear();
            self.ci_jobs.clear();
            self.ci_queue_stats = CiQueueStats::default();
            self.last_synced_epoch_ms = 0;
            self.job_id_strings.clear();
            self.job_logs.clear();
            self.job_log_tones.clear();
            self.job_log_totals.clear();
            self.subsystem_health = SubsystemHealthSummary::default();
            self.cd_runs.clear();
            self.model_runner = ModelRunnerView::default();
            self.platform = PlatformSnapshotDto::default();
            self.qoe_scorecards.clear();
            self.cad_dfm_scorecards.clear();
            self.provenance_badges.clear();
            self.conformal_intervals.clear();
            self.prefetch_status = None;
            self.offline = None;
            self.lease_timer_dirty = false;
            return had_data;
        }

        let mut scrubbed = false;
        let can_ci = auth_can_access_area(&self.auth, Area::Ci);
        let can_public_repos = auth_has_policy(&self.auth, "ci:repos.public.read");
        let can_private_repos = auth_has_policy(&self.auth, "ci:repos.private.read");
        let can_nodes = auth_has_policy(&self.auth, "ci:nodes.read");
        let can_sandboxes = auth_has_policy(&self.auth, "ci:sandboxes.read");
        let can_job_logs = auth_has_policy(&self.auth, "ci:jobs.logs.read")
            || auth_has_policy(&self.auth, "obs:logs.read");
        let can_jobs = auth_has_policy(&self.auth, "ci:jobs.read")
            || auth_has_policy(&self.auth, "ci:queue.read");
        let can_cd_runs = auth_has_policy(&self.auth, "cd:runs.read");
        let can_ab = auth_can_access_area(&self.auth, Area::AbDeploy);
        let can_ab_gate_logs = auth_has_policy(&self.auth, "ab:gate.logs.read");
        let can_repo_area = auth_can_access_area(&self.auth, Area::Repository);
        let can_reg_pkg = auth_has_policy(&self.auth, "reg:packages.read");
        let can_reg_canaries = auth_has_policy(&self.auth, "reg:canaries.read");
        let can_reg_cas = auth_has_policy(&self.auth, "reg:cas.read");
        let can_obs_area = auth_can_access_area(&self.auth, Area::Observability);
        let can_obs_logs = auth_has_policy(&self.auth, "obs:logs.read");
        let can_obs_traces = auth_has_policy(&self.auth, "obs:traces.read");
        let can_obs_metrics = auth_has_policy(&self.auth, "obs:metrics.read");
        let can_obs_problems = auth_has_policy(&self.auth, "obs:problems.read");
        let can_obs_smartscape = auth_has_policy(&self.auth, "obs:smartscape.read");
        let can_obs_store = auth_has_policy(&self.auth, "obs:store.read");
        let can_obs_ingress = auth_has_policy(&self.auth, "obs:ingress.read");
        let can_mr_area = auth_can_access_area(&self.auth, Area::ModelRunner);
        let can_mr_status = auth_has_policy(&self.auth, "mr:models.read")
            || auth_has_policy(&self.auth, "mr:queue.read");
        let can_mr_conn = auth_has_policy(&self.auth, "mr:openai_api.read")
            || auth_has_policy(&self.auth, "mr:wireguard_vpn.read");
        let can_subsystems = self.has_any_policy(&[
            "system:status.read",
            "system:dashboard.read",
            "platform:maintenance.read",
        ]);
        let can_plat_users = auth_has_policy(&self.auth, "platform:users.read");
        let can_plat_invites = auth_has_policy(&self.auth, "platform:invites.read");
        let can_plat_roles = auth_has_policy(&self.auth, "platform:roles.read");
        let can_plat_folios = auth_has_policy(&self.auth, "platform:folios.read");
        let can_plat_activity = auth_has_policy(&self.auth, "platform:activity.read");
        let can_plat_subsystems =
            self.has_any_policy(&["platform:maintenance.read", "system:status.read"]);

        if !can_ci {
            scrubbed |= clear_map_if(&mut self.repos);
            scrubbed |= clear_map_if(&mut self.topologies);
            scrubbed |= clear_vec_if(&mut self.ci_jobs);
            scrubbed |= reset_default_if(&mut self.ci_queue_stats);
            scrubbed |= clear_map_if(&mut self.job_id_strings);
            scrubbed |= clear_map_if(&mut self.nodes);
            scrubbed |= clear_vec_if(&mut self.sandboxes);
            scrubbed |= clear_map_if(&mut self.job_logs);
            scrubbed |= clear_map_if(&mut self.job_log_tones);
            scrubbed |= clear_map_if(&mut self.job_log_totals);
        } else {
            let before_repos = self.repos.len();
            self.repos.retain(|_, r| match r.visibility {
                Visibility::Public => can_public_repos,
                Visibility::Private => can_private_repos,
            });
            scrubbed |= self.repos.len() != before_repos;
            if !can_nodes {
                scrubbed |= clear_map_if(&mut self.nodes);
            }
            if !can_sandboxes {
                scrubbed |= clear_vec_if(&mut self.sandboxes);
            }
            if !can_jobs {
                scrubbed |= clear_vec_if(&mut self.ci_jobs);
                scrubbed |= reset_default_if(&mut self.ci_queue_stats);
                scrubbed |= clear_map_if(&mut self.job_id_strings);
                scrubbed |= clear_map_if(&mut self.job_logs);
                scrubbed |= clear_map_if(&mut self.job_log_tones);
                scrubbed |= clear_map_if(&mut self.job_log_totals);
            } else if !can_job_logs {
                scrubbed |= clear_map_if(&mut self.job_logs);
                scrubbed |= clear_map_if(&mut self.job_log_tones);
                scrubbed |= clear_map_if(&mut self.job_log_totals);
                for j in &mut self.ci_jobs {
                    scrubbed |= clear_vec_if(&mut j.raw_log_lines);
                    scrubbed |= clear_vec_if(&mut j.raw_log_tones);
                    if j.total_log_lines != 0 {
                        j.total_log_lines = 0;
                        scrubbed = true;
                    }
                }
            }
        }
        if !can_cd_runs {
            scrubbed |= clear_vec_if(&mut self.cd_runs);
        }
        if !can_ab {
            scrubbed |= clear_map_if(&mut self.gates);
            scrubbed |= clear_map_if(&mut self.history);
            scrubbed |= clear_map_if(&mut self.latest);
            scrubbed |= clear_map_if(&mut self.ab_deployments);
            scrubbed |= clear_map_if(&mut self.app_history);
            scrubbed |= clear_map_if(&mut self.app_latest);
            scrubbed |= clear_opt_if(&mut self.selected_application);
            scrubbed |= clear_vec_if(&mut self.leases);
            for r in self.repos.values_mut() {
                scrubbed |= clear_opt_if(&mut r.cd);
            }
        } else if !can_ab_gate_logs {
            for g in self.gates.values_mut() {
                scrubbed |= clear_vec_if(&mut g.tests);
            }
            for g in self.ab_deployments.values_mut() {
                scrubbed |= clear_vec_if(&mut g.tests);
            }
        }
        if !can_repo_area {
            scrubbed |= reset_default_if(&mut self.registry);
        } else {
            if !can_reg_pkg {
                scrubbed |= clear_vec_if(&mut self.registry.packages);
            }
            if !can_reg_canaries {
                scrubbed |= clear_vec_if(&mut self.registry.canaries);
            }
            if !can_reg_cas {
                scrubbed |= reset_default_if(&mut self.registry.cas);
            }
        }
        if !can_obs_area {
            scrubbed |= reset_default_if(&mut self.observe);
            scrubbed |= clear_set_if(&mut self.known_obs_services);
            scrubbed |= clear_vec_if(&mut self.live_obs_logs);
            scrubbed |= self.scrub_obs_log_window_state();
            scrubbed |= clear_vec_if(&mut self.live_obs_metrics);
            scrubbed |= clear_vec_if(&mut self.live_obs_problems);
            scrubbed |= clear_vec_if(&mut self.live_smartscape_nodes);
            scrubbed |= clear_vec_if(&mut self.live_smartscape_edges);
        } else {
            if !can_obs_logs {
                scrubbed |= clear_vec_if(&mut self.observe.logs);
                scrubbed |= clear_vec_if(&mut self.live_obs_logs);
                if self.observe.log_window != ObsLogWindowMeta::default() {
                    self.observe.log_window = ObsLogWindowMeta::default();
                    scrubbed = true;
                }
                scrubbed |= self.scrub_obs_log_window_state();
            }
            if !can_obs_traces {
                scrubbed |= clear_vec_if(&mut self.observe.traces);
            }
            if !can_obs_metrics {
                scrubbed |= clear_vec_if(&mut self.observe.metrics);
                scrubbed |= clear_vec_if(&mut self.live_obs_metrics);
            }
            if !can_obs_problems {
                scrubbed |= clear_vec_if(&mut self.observe.problems);
                scrubbed |= clear_vec_if(&mut self.live_obs_problems);
            }
            if !can_obs_smartscape {
                scrubbed |= clear_vec_if(&mut self.observe.smartscape_nodes);
                scrubbed |= clear_vec_if(&mut self.observe.smartscape_edges);
                scrubbed |= clear_vec_if(&mut self.live_smartscape_nodes);
                scrubbed |= clear_vec_if(&mut self.live_smartscape_edges);
            }
            if !can_obs_store {
                scrubbed |= reset_default_if(&mut self.observe.store);
            }
            if !can_obs_ingress {
                scrubbed |= clear_opt_if(&mut self.observe.tls_health);
                scrubbed |= clear_vec_if(&mut self.observe.ingress_routes);
                scrubbed |= clear_vec_if(&mut self.observe.ingress_upstreams);
            }
        }
        if !can_mr_area {
            scrubbed |= reset_default_if(&mut self.model_runner);
        } else {
            if !can_mr_status {
                scrubbed |= clear_opt_if(&mut self.model_runner.status);
            }
            if !can_mr_conn {
                scrubbed |= clear_opt_if(&mut self.model_runner.connection);
            }
        }
        if !can_subsystems {
            scrubbed |= reset_default_if(&mut self.subsystem_health);
        }
        if !can_plat_users {
            scrubbed |= clear_vec_if(&mut self.platform.users);
        }
        if !can_plat_invites {
            scrubbed |= clear_vec_if(&mut self.platform.invites);
        }
        if !can_plat_roles {
            scrubbed |= clear_vec_if(&mut self.platform.roles);
        }
        if !can_plat_folios {
            scrubbed |= clear_vec_if(&mut self.platform.folios);
            scrubbed |= clear_vec_if(&mut self.platform.policies);
            scrubbed |= reset_default_if(&mut self.platform.role_folio_index);
        }
        if !can_plat_activity {
            scrubbed |= clear_vec_if(&mut self.platform.recent_activity);
        }
        if !can_plat_subsystems {
            scrubbed |= clear_vec_if(&mut self.platform.subsystems);
        }
        if let Some((_, offline_view)) = self.offline.as_mut() {
            scrubbed |= sanitize_view_for_auth(offline_view, &self.auth);
        }
        scrubbed
    }

    /// Whether the projected view may have changed since [`Self::take_dirty`].
    #[must_use]
    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    /// Read and clear the dirty flag (along with any pending lease-timer-only flag).
    pub fn take_dirty(&mut self) -> bool {
        self.lease_timer_dirty = false;
        std::mem::take(&mut self.dirty)
    }

    /// Whether only `Timed` role lease countdown fields changed since the last emission.
    #[must_use]
    pub fn is_lease_timer_dirty(&self) -> bool {
        self.lease_timer_dirty
    }

    /// Read and clear the lease-timer-only dirty flag.
    pub fn take_lease_timer_dirty(&mut self) -> bool {
        std::mem::take(&mut self.lease_timer_dirty)
    }

    /// Current modal dialog as projected into [`Self::view`].
    #[must_use]
    pub fn projected_active_dialog(&self) -> Option<DialogModel> {
        if !self.can_emit_operational_data()
            && self.auth.status == AuthStatus::PasskeyEnrollmentRequired
            && !self.passkey_gate_dismissed
            && !matches!(self.active_dialog, Some(DialogModel::UserProfile(_)))
        {
            Some(DialogModel::PasskeyEnrollmentGate(
                PasskeyEnrollmentGateModel {
                    github_login: self.auth.github_login.clone().unwrap_or_default(),
                    passkey_count: self.auth.passkey_count,
                    reason_code: self.auth.reason_code,
                },
            ))
        } else {
            self.active_dialog.clone()
        }
    }

    /// Whether an explicit log search query is currently active in the view.
    #[must_use]
    pub fn is_active_log_query(&self) -> bool {
        self.active_log_query
    }

    /// Clear any active log search query and restore the live logs view.
    pub fn clear_active_log_query(&mut self) {
        if self.active_log_query
            || self.active_obs_service.is_some()
            || self.active_obs_severity.is_some()
        {
            self.active_log_query = false;
            self.active_obs_service = None;
            self.active_obs_severity = None;
            self.search_archive_logs.clear();
            self.search_archive_base_index = 0;
            self.search_window_logs.clear();
            self.search_next_cursor = None;
            self.search_has_more = false;
            self.search_total_matched = None;
            self.observe.log_window.search_active = false;
            self.observe.log_window.active_service = None;
            self.observe.log_window.active_severity = None;
            self.observe.log_window.window_start_index = 0;
            self.observe.log_window.has_newer = false;
            self.observe.log_window.pending_live_count = 0;
            self.observe.log_window.loading_older = false;
            self.observe.log_window.loading_newer = false;
            self.dirty = true;
            if self.source == DataSource::Live {
                self.refresh_live_logs();
            }
        }
    }

    /// Synchronize active server-side Observability filters (`service`, `severity`, query)
    /// and reset the visible page cursor while a new filtered page loads.
    pub fn begin_obs_filtered_query(
        &mut self,
        service: Option<String>,
        severity: Option<LogSeverity>,
        has_any_filter: bool,
    ) {
        self.active_obs_service = service;
        self.active_obs_severity = severity;
        if self.source != DataSource::Live {
            self.observe.log_window.active_service = self.active_obs_service.clone();
            self.observe.log_window.active_severity = self.active_obs_severity;
            self.dirty = true;
            return;
        }
        if has_any_filter {
            self.active_log_query = true;
            self.search_archive_logs.clear();
            self.search_archive_base_index = 0;
            self.search_window_logs.clear();
            self.search_next_cursor = None;
            self.search_has_more = false;
            self.search_total_matched = None;
            self.observe.logs.clear();
            self.observe.log_window = ObsLogWindowMeta {
                window_start_index: 0,
                cached_total: 0,
                total_matched: None,
                has_older: false,
                has_newer: false,
                loading_older: true,
                loading_newer: false,
                search_active: true,
                pending_live_count: 0,
                active_service: self.active_obs_service.clone(),
                active_severity: self.active_obs_severity,
            };
            self.dirty = true;
        } else {
            self.clear_active_log_query();
        }
    }

    fn record_known_obs_service(&mut self, svc: &str) {
        let trimmed = svc.trim();
        if !trimmed.is_empty() && self.known_obs_services.insert(trimmed.to_owned()) {
            self.observe.known_services = self.known_obs_services.iter().cloned().collect();
            self.dirty = true;
        }
    }

    /// Clear stale search results and cursors after an active search HTTP or decode error.
    pub fn apply_search_logs_error(&mut self) {
        self.active_log_query = true;
        self.search_archive_logs.clear();
        self.search_archive_base_index = 0;
        self.search_window_logs.clear();
        self.search_next_cursor = None;
        self.search_has_more = false;
        self.search_total_matched = Some(0);
        self.observe.logs.clear();
        self.observe.log_window.search_active = true;
        self.observe.log_window.window_start_index = 0;
        self.observe.log_window.has_older = false;
        self.observe.log_window.has_newer = false;
        self.observe.log_window.pending_live_count = 0;
        self.observe.log_window.loading_older = false;
        self.observe.log_window.loading_newer = false;
        self.observe.log_window.cached_total = 0;
        self.observe.log_window.total_matched = Some(0);
        self.dirty = true;
    }

    fn scrub_obs_log_window_state(&mut self) -> bool {
        let mut changed = false;
        changed |= clear_vec_if(&mut self.live_obs_cached);
        changed |= clear_vec_if(&mut self.window_obs_logs);
        changed |= clear_vec_if(&mut self.search_archive_logs);
        if self.search_archive_base_index != 0 {
            self.search_archive_base_index = 0;
            changed = true;
        }
        changed |= clear_vec_if(&mut self.search_window_logs);
        changed |= clear_vec_if(&mut self.pending_cache_obs_logs);
        changed |= clear_opt_if(&mut self.obs_server_next_cursor);
        if self.obs_server_has_more {
            self.obs_server_has_more = false;
            changed = true;
        }
        changed |= clear_opt_if(&mut self.obs_server_total_matched);
        changed |= clear_opt_if(&mut self.obs_oldest_server_key);
        changed |= clear_opt_if(&mut self.newest_seen_live_key);
        if self.obs_cached_total != 0 {
            self.obs_cached_total = 0;
            changed = true;
        }
        if self.obs_local_has_older {
            self.obs_local_has_older = false;
            changed = true;
        }
        changed |= clear_opt_if(&mut self.search_next_cursor);
        if self.search_has_more {
            self.search_has_more = false;
            changed = true;
        }
        changed |= clear_opt_if(&mut self.search_total_matched);
        changed |= clear_opt_if(&mut self.active_obs_service);
        changed |= clear_opt_if(&mut self.active_obs_severity);
        if self.active_log_query {
            self.active_log_query = false;
            changed = true;
        }
        changed
    }

    /// Return `true` when persisting raw logs in the browser IndexedDB cache is permitted.
    #[must_use]
    pub fn can_cache_obs_logs(&self) -> bool {
        self.source == DataSource::Live
            && self.can_emit_operational_data()
            && self.auth.status == AuthStatus::Active
            && auth_has_policy(&self.auth, "obs:logs.read")
    }

    /// Drain normalized log records queued for browser IndexedDB persistence.
    pub fn take_pending_cache_obs_logs(&mut self) -> Vec<CachedObsLog> {
        std::mem::take(&mut self.pending_cache_obs_logs)
    }

    /// Primary IndexedDB sort key of the oldest visible row in the current window.
    #[must_use]
    pub fn oldest_obs_log_key(&self) -> Option<String> {
        self.window_obs_logs.last().map(|l| l.k.clone())
    }

    /// Primary IndexedDB sort key of the newest visible row in the current window.
    #[must_use]
    pub fn newest_obs_log_key(&self) -> Option<String> {
        self.window_obs_logs.first().map(|l| l.k.clone())
    }

    /// Best server `before` cursor for fetching entries strictly older than the cached tail.
    #[must_use]
    pub fn oldest_obs_log_cursor(&self) -> Option<String> {
        let win_tail = self.window_obs_logs.last();
        match (
            &self.obs_server_next_cursor,
            &self.obs_oldest_server_key,
            win_tail,
        ) {
            (Some(cursor), Some(srv_k), Some(tail)) if srv_k <= &tail.k => Some(cursor.clone()),
            (_, _, Some(tail)) => {
                if tail.line_no == 0 && !tail.has_server_hash {
                    Some(format!("{}", tail.timestamp_unix_nano.max(0)))
                } else {
                    Some(tail.cursor())
                }
            }
            (Some(cursor), _, None) => Some(cursor.clone()),
            _ => None,
        }
    }

    /// Server `before` cursor for the next page of an active log search.
    #[must_use]
    pub fn search_next_cursor(&self) -> Option<String> {
        self.search_next_cursor.clone()
    }

    /// Whether `search_archive_logs` holds fetched matches older than the visible search slice.
    #[must_use]
    pub fn has_buffered_older_search_logs(&self) -> bool {
        if !self.active_log_query {
            return false;
        }
        let abs_end = self
            .search_archive_base_index
            .saturating_add(self.search_archive_logs.len());
        let visible_end = (self.observe.log_window.window_start_index as usize)
            .saturating_add(self.search_window_logs.len());
        visible_end < abs_end
    }

    /// Whether `search_archive_logs` holds fetched matches newer than the visible search slice.
    #[must_use]
    pub fn can_step_search_window_newer(&self) -> bool {
        self.active_log_query
            && (self.observe.log_window.window_start_index as usize)
                > self.search_archive_base_index
    }

    /// Advance the visible search window toward newer buffered entries in memory.
    pub fn step_search_window_newer(&mut self, step: usize) {
        if !self.active_log_query {
            return;
        }
        let next_start = (self.observe.log_window.window_start_index as usize)
            .saturating_sub(step)
            .max(self.search_archive_base_index);
        self.observe.log_window.window_start_index = u32::try_from(next_start).unwrap_or(u32::MAX);
        self.observe.log_window.loading_newer = false;
        self.sync_search_window_slice();
    }

    /// Advance the visible search window toward older buffered entries in memory.
    pub fn step_search_window_older(&mut self, step: usize) {
        if !self.active_log_query {
            return;
        }
        let abs_end = self
            .search_archive_base_index
            .saturating_add(self.search_archive_logs.len());
        let max_start = abs_end
            .saturating_sub(OBS_LOG_WINDOW_CAPACITY)
            .max(self.search_archive_base_index);
        let next_start = (self.observe.log_window.window_start_index as usize)
            .saturating_add(step)
            .min(max_start);
        self.observe.log_window.window_start_index = u32::try_from(next_start).unwrap_or(u32::MAX);
        self.observe.log_window.loading_older = false;
        self.sync_search_window_slice();
    }

    /// Whether the backend indicated older live logs exist beyond its last fetched page.
    #[must_use]
    pub fn obs_server_has_more(&self) -> bool {
        self.obs_server_has_more
    }

    /// Mark whether an older-page load is currently in flight.
    pub fn set_obs_loading_older(&mut self, loading: bool) {
        if self.observe.log_window.loading_older != loading {
            self.observe.log_window.loading_older = loading;
            self.dirty = true;
        }
    }

    /// Mark whether a newer-page load is currently in flight.
    pub fn set_obs_loading_newer(&mut self, loading: bool) {
        if self.observe.log_window.loading_newer != loading {
            self.observe.log_window.loading_newer = loading;
            self.dirty = true;
        }
    }

    /// Current live log window start offset from head (`0` = latest).
    #[must_use]
    pub fn obs_window_start_index(&self) -> u32 {
        self.observe.log_window.window_start_index
    }

    /// Whether an older-page trigger should run right now.
    #[must_use]
    pub fn can_load_older_obs_logs(&self) -> bool {
        if self.observe.log_window.loading_older {
            return false;
        }
        if self.active_log_query {
            self.has_buffered_older_search_logs()
                || (self.search_has_more && self.search_next_cursor.is_some())
        } else {
            self.oldest_obs_log_key().is_some()
                && (self.obs_server_has_more
                    || self.obs_local_has_older
                    || self.observe.log_window.has_older)
        }
    }

    /// Whether a newer-page trigger should run right now.
    #[must_use]
    pub fn can_load_newer_obs_logs(&self) -> bool {
        !self.observe.log_window.loading_newer && self.observe.log_window.window_start_index > 0
    }

    /// Synchronize the known browser IndexedDB log count and recompute `has_older`.
    pub fn update_obs_cached_total(&mut self, cached_total: u32) {
        if self.obs_cached_total != cached_total {
            self.obs_cached_total = cached_total;
            if !self.active_log_query {
                self.sync_obs_window_counters();
            }
        }
    }

    /// Whether live (or scenario) data has arrived.
    #[must_use]
    pub fn has_live_data(&self) -> bool {
        self.loaded
    }

    /// Whether `/api/repos` (or scenario repos) has been loaded at least once.
    #[must_use]
    pub const fn has_repos_loaded(&self) -> bool {
        self.repos_loaded
    }

    /// Validate `sel` against the loaded repository catalog, clearing any missing submodule.
    #[must_use]
    pub fn validate_selection(&self, sel: &Selection) -> Option<Selection> {
        let score = self.repos.get(&sel.repo)?;
        let submodule = sel
            .submodule
            .as_ref()
            .filter(|sub| score.submodules.iter().any(|s| s.path == sub.path))
            .cloned();
        Some(Selection {
            repo: sel.repo.clone(),
            submodule,
        })
    }

    #[must_use]
    pub fn selection(&self) -> Option<&Selection> {
        self.selection.as_ref()
    }

    /// Current operator authentication state.
    #[must_use]
    pub fn auth(&self) -> &AuthState {
        &self.auth
    }

    /// Repository whose topology the selection shows (submodule repo when a
    /// submodule is selected).
    #[must_use]
    pub fn topology_repo(&self) -> Option<RepoId> {
        let sel = self.selection.as_ref()?;
        match &sel.submodule {
            None => Some(sel.repo.clone()),
            Some(sub) => self
                .repos
                .get(&sel.repo)?
                .submodules
                .iter()
                .find(|s| s.path == sub.path)
                .map(|s| s.repo.clone()),
        }
    }

    /// Latest deployment id of a repository, if known.
    #[must_use]
    pub fn latest_deployment(&self, repo: &RepoId) -> Option<&str> {
        self.latest.get(repo).map(String::as_str)
    }

    /// Active application key in `A|B Deploy` (`selected_application` when valid,
    /// falling back deterministically to the first application in the catalog).
    #[must_use]
    pub fn active_application(&self) -> Option<&str> {
        self.selected_application
            .as_deref()
            .filter(|app| {
                self.app_latest.contains_key(*app) || self.ab_deployments.contains_key(*app)
            })
            .or_else(|| self.app_latest.keys().next().map(String::as_str))
            .or_else(|| self.ab_deployments.keys().next().map(String::as_str))
    }

    /// Latest deployment id for the active `A|B Deploy` application, if known.
    #[must_use]
    pub fn active_application_latest_deployment(&self) -> Option<&str> {
        let app = self.active_application()?;
        self.app_latest.get(app).map(String::as_str).or_else(|| {
            self.ab_deployments
                .get(app)
                .map(|g| g.deployment_id.as_str())
        })
    }

    /// Whether the gate of a deployment is loaded.
    #[must_use]
    pub fn has_gate(&self, id: &str) -> bool {
        self.gates.contains_key(id)
    }

    /// Whether a topology is loaded for a repository.
    #[must_use]
    pub fn has_topology(&self, repo: &RepoId) -> bool {
        self.topologies.contains_key(repo)
    }

    /// Latest known `job_id` for `repo` (from `/api/repos`, `/summary`, or `/topology`).
    #[must_use]
    pub fn repo_latest_job(&self, repo: &RepoId) -> Option<u64> {
        self.repos
            .get(repo)
            .and_then(|r| r.latest_job_id)
            .or_else(|| {
                self.topologies
                    .get(repo)
                    .and_then(|t| t.t.trains.first().map(|tr| tr.job_id))
            })
    }

    /// Ordered repository ids.
    pub fn repo_ids(&self) -> impl Iterator<Item = &RepoId> {
        self.repos.keys()
    }

    /// Change the data source label.
    pub fn set_source(&mut self, source: DataSource) {
        if self.source != source {
            self.source = source;
            self.dirty = true;
        }
    }

    /// Resolve a `u64` `job_id` back to its canonical string identifier
    /// (`"job-{ts}-{sha8}"` when known, or decimal fallback).
    #[must_use]
    pub fn resolve_job_id_str(&self, job_id: u64) -> String {
        self.job_id_strings
            .get(&job_id)
            .cloned()
            .unwrap_or_else(|| job_id.to_string())
    }

    fn record_job_id_str(&mut self, job_id: u64, raw_id: &str, commit_sha: &str) {
        if job_id == 0 {
            return;
        }
        if !raw_id.is_empty() {
            self.job_id_strings.insert(job_id, raw_id.to_owned());
        } else if (job_id >> 24) >= 1_000_000_000 && commit_sha.len() >= 8 {
            let ts = job_id >> 24;
            let sha8: String = commit_sha.chars().take(8).collect();
            self.job_id_strings
                .entry(job_id)
                .or_insert_with(|| format!("job-{ts}-{sha8}"));
        }
    }

    fn ensure_aux_defaults(&mut self) {
        if matches!(self.source, DataSource::Scenario(_)) {
            if self.sandboxes.is_empty() {
                self.sandboxes = default_sandboxes();
            }
            if self.leases.is_empty() {
                self.leases = default_leases();
            }
            if self.registry.packages.is_empty() {
                self.registry = default_registry();
            }
            if self.observe.smartscape_nodes.is_empty() {
                self.observe = default_observe();
            }
        }
    }

    fn normalize_log_record(
        &mut self,
        entry: &mut CachedObsLog,
        dstate_alert_count: &mut usize,
    ) -> Option<bool> {
        let orig_service = entry.service.clone();
        let orig_message = entry.message.clone();
        let unredacted = self.is_otel_log_unredacted(&entry.service, &entry.trace_id);
        let clean_msg = clean_otel_message(&entry.message, unredacted);
        if self.source == DataSource::Live
            && (clean_msg.is_empty() || clean_msg.eq_ignore_ascii_case("running 0 tests"))
        {
            return None;
        }
        if entry
            .service
            .eq_ignore_ascii_case("action-runner-controller")
        {
            entry.service = String::from("actionrunner-controller");
        }
        if entry.severity == LogSeverity::Error
            && (clean_msg.contains("test result: ok.")
                || (clean_msg.contains("0 failed") && !clean_msg.contains("FAILED"))
                || clean_msg.starts_with("Running ")
                || clean_msg.starts_with("Compiling ")
                || clean_msg.starts_with("Finished ")
                || clean_msg.starts_with("Doc-tests "))
        {
            entry.severity = LogSeverity::Info;
        }
        let is_dstate_alert = clean_msg.contains("Host pressure / D-state alert");
        if is_dstate_alert {
            if *dstate_alert_count >= 3 {
                return None;
            }
            if entry.severity == LogSeverity::Error
                && clean_msg.contains("wchan=0")
                && (clean_msg.contains("io_some_avg10=0.")
                    || clean_msg.contains("io_some_avg10=1.")
                    || clean_msg.contains("io_some_avg10=2.")
                    || clean_msg.contains("io_some_avg10=3.")
                    || clean_msg.contains("io_some_avg10=4."))
            {
                entry.severity = LogSeverity::Warn;
            }
        }
        entry.message = clean_msg;
        let has_real_trace =
            !entry.trace_id.is_empty() && !entry.trace_id.chars().all(|c| c == '0');
        if matches!(self.source, DataSource::Scenario(_))
            && has_real_trace
            && !self
                .observe
                .traces
                .iter()
                .any(|t| t.trace_id == entry.trace_id)
        {
            self.observe.traces.push(PurePathTrace {
                trace_id: entry.trace_id.clone(),
                root_service: entry.service.clone(),
                root_operation: entry.message.clone(),
                domain: "OBS".into(),
                duration_ms: 12,
                error: entry.severity == LogSeverity::Error,
                slow_p99: false,
                started_epoch_ms: entry.timestamp_ms,
                spans: vec![TraceSpan {
                    span_id: entry
                        .span_id
                        .clone()
                        .unwrap_or_else(|| "sp-obs-log-1".into()),
                    parent_span_id: None,
                    service: entry.service.clone(),
                    operation: entry.message.clone(),
                    start_offset_us: 0,
                    duration_us: 12_000,
                    self_time_us: 12_000,
                    critical_path: true,
                    error: entry.severity == LogSeverity::Error,
                    hardware_class: "fabric-collector".into(),
                }],
            });
        }
        let identity_changed = entry.service != orig_service || entry.message != orig_message;
        if entry.dedup_hash == 0 || (!entry.has_server_hash && identity_changed) {
            entry.recompute_fallback_hash();
        }
        entry.refresh_key();
        self.record_known_obs_service(&entry.service);
        Some(is_dstate_alert)
    }

    fn normalize_log_dtos(&mut self, list: Vec<OtelLogDto>) -> Vec<OtelLogEntry> {
        let use_set = list.len() > 8;
        let mut incoming = Vec::with_capacity(list.len());
        let mut seen_incoming = std::collections::BTreeSet::new();
        let mut dstate_alert_count = 0_usize;
        for l in list {
            let mut cached = CachedObsLog::from_otel_entry(OtelLogEntry {
                timestamp_ms: l.timestamp_ms,
                severity: l.severity,
                service: l.service,
                span_id: l.span_id,
                trace_id: l.trace_id,
                message: l.message,
            });
            let Some(is_dstate_alert) =
                self.normalize_log_record(&mut cached, &mut dstate_alert_count)
            else {
                continue;
            };
            let already_seen = if use_set {
                !seen_incoming.insert((cached.trace_id.clone(), cached.message.clone()))
            } else {
                incoming.iter().any(|e: &OtelLogEntry| {
                    e.trace_id == cached.trace_id && e.message == cached.message
                })
            };
            if !already_seen {
                if is_dstate_alert {
                    dstate_alert_count += 1;
                }
                incoming.push(cached.to_otel_entry());
            }
        }
        incoming
    }

    fn normalize_cached_logs(&mut self, list: Vec<CachedObsLog>) -> Vec<CachedObsLog> {
        let mut incoming = Vec::with_capacity(list.len());
        let mut seen_keys = std::collections::BTreeSet::new();
        let mut dstate_alert_count = 0_usize;
        for mut l in list {
            let Some(is_dstate_alert) = self.normalize_log_record(&mut l, &mut dstate_alert_count)
            else {
                continue;
            };
            if seen_keys.insert(l.k.clone()) {
                if is_dstate_alert {
                    dstate_alert_count += 1;
                }
                incoming.push(l);
            }
        }
        incoming
    }

    /// Apply one input. Returns whether anything changed.
    #[allow(clippy::too_many_lines)]
    pub fn apply(&mut self, input: Input, now_ms: u64) -> bool {
        let changed = match input {
            Input::Repos(list) => self.repos_loaded(list),
            Input::ClusterNodes(list) => {
                self.loaded = true;
                self.ensure_aux_defaults();
                let mut live_hosts = BTreeSet::new();
                if self.source == DataSource::Live {
                    self.nodes.clear();
                }
                for n in list {
                    let clean_id =
                        format_log_for_auth(&n.node_id, &self.auth, POLICY_CI_UNREDACTED_READ);
                    live_hosts.insert(clean_id.clone());
                    let cpu_load_bp = n.cpu_load_bp();
                    let arch = if n.arch.is_empty() {
                        if clean_id.contains("riscv64") {
                            "riscv64".into()
                        } else {
                            "x86_64".into()
                        }
                    } else {
                        sanitize_public_log(&n.arch)
                    };
                    let tags = n
                        .tags
                        .into_iter()
                        .map(|t| sanitize_public_log(&t))
                        .collect();
                    let toolchains = n
                        .toolchains
                        .into_iter()
                        .map(|t| sanitize_public_log(&t))
                        .collect();
                    self.nodes.insert(
                        clean_id.clone(),
                        FabricNode {
                            id: clean_id.clone(),
                            online: n.is_online,
                            arch: arch.clone(),
                            active_slots: n.active_slots,
                            max_slots: n.max_slots.max(1),
                            cpu_load_bp,
                            ram_used_mb: n.ram_used_mb,
                            ram_total_mb: n.ram_total_mb,
                            btrfs_enabled: n.btrfs_enabled,
                            exclusive_locked: n.exclusive_locked,
                            last_seen_secs_ago: n.last_seen_secs_ago,
                            tags,
                            toolchains,
                        },
                    );
                    let host_id = format!("host:{clean_id}");
                    let host_label = format!("{clean_id} ({arch})");
                    if let Some(sn) = self
                        .observe
                        .smartscape_nodes
                        .iter_mut()
                        .find(|s| s.id == host_id)
                    {
                        sn.label = host_label;
                        sn.healthy = n.is_online;
                    } else {
                        self.observe.smartscape_nodes.push(SmartscapeNode {
                            id: host_id.clone(),
                            label: host_label,
                            layer: SmartscapeLayer::Host,
                            req_per_sec_bp: cpu_load_bp,
                            error_rate_bp: 0,
                            p95_ms: 6,
                            healthy: n.is_online,
                        });
                    }
                    let proc_id = format!("proc:action-runner@{clean_id}");
                    let proc_label = format!(
                        "action-runner ({clean_id}, {}/{} slots)",
                        n.active_slots,
                        n.max_slots.max(1)
                    );
                    if let Some(pn) = self
                        .observe
                        .smartscape_nodes
                        .iter_mut()
                        .find(|s| s.id == proc_id)
                    {
                        pn.label = proc_label;
                        pn.req_per_sec_bp = cpu_load_bp.max(100);
                        pn.healthy = n.is_online;
                    } else {
                        self.observe.smartscape_nodes.push(SmartscapeNode {
                            id: proc_id.clone(),
                            label: proc_label,
                            layer: SmartscapeLayer::Process,
                            req_per_sec_bp: cpu_load_bp.max(100),
                            error_rate_bp: 0,
                            p95_ms: 12,
                            healthy: n.is_online,
                        });
                    }
                    let svc_id = "svc:action-runner-controller";
                    if !self
                        .observe
                        .smartscape_edges
                        .iter()
                        .any(|e| e.from_id == svc_id && e.to_id == proc_id)
                    {
                        self.observe.smartscape_edges.push(SmartscapeEdge {
                            from_id: svc_id.into(),
                            to_id: proc_id.clone(),
                            protocol: "HTTPS/mTLS".into(),
                            call_rate_rps: 4,
                            error_rate_bp: 0,
                            p95_ms: 8,
                        });
                    }
                    if !self
                        .observe
                        .smartscape_edges
                        .iter()
                        .any(|e| e.from_id == proc_id && e.to_id == host_id)
                    {
                        self.observe.smartscape_edges.push(SmartscapeEdge {
                            from_id: proc_id,
                            to_id: host_id,
                            protocol: "cgroupv2/MuIsolation".into(),
                            call_rate_rps: 4,
                            error_rate_bp: 0,
                            p95_ms: 2,
                        });
                    }
                }
                if self.source == DataSource::Live {
                    self.observe.smartscape_nodes.retain(|sn| {
                        if let Some(host) = sn.id.strip_prefix("host:") {
                            live_hosts.contains(host)
                        } else if let Some(host) = sn.id.strip_prefix("proc:action-runner@") {
                            live_hosts.contains(host)
                        } else {
                            true
                        }
                    });
                }
                if !self
                    .observe
                    .smartscape_nodes
                    .iter()
                    .any(|s| s.layer == SmartscapeLayer::Service)
                {
                    for (id, label, rps_bp, p95_ms) in [
                        (
                            "svc:action-runner-controller",
                            "ActionRunner Controller (CI)",
                            420,
                            8,
                        ),
                        ("svc:muconde-controller", "MuConDe Controller (CD)", 120, 6),
                        ("svc:muregist", "MuRegist Artifact CAS (REG)", 180, 5),
                        (
                            "svc:muobserve-collector",
                            "MuObserve OTel Collector (OBS)",
                            310,
                            4,
                        ),
                    ] {
                        self.observe.smartscape_nodes.push(SmartscapeNode {
                            id: id.into(),
                            label: label.into(),
                            layer: SmartscapeLayer::Service,
                            req_per_sec_bp: rps_bp,
                            error_rate_bp: 0,
                            p95_ms,
                            healthy: true,
                        });
                    }
                }
                if self.source == DataSource::Live {
                    self.refresh_live_smartscape();
                    self.refresh_live_metrics();
                    self.refresh_live_logs();
                }
                true
            }
            Input::CiQueue(dto) => self.apply_ci_queue(dto),
            Input::Summary(s) => self.summary(&s),
            Input::Topology(t) => self.topology(t),
            Input::AllDeployments(list) => self.all_deployments(&list),
            Input::Deployments { repo, list } => self.deployments(&repo, &list),
            Input::Gate(g) => self.gate(g),
            Input::Leases(list) => {
                self.loaded = true;
                self.ensure_aux_defaults();
                if !list.is_empty() {
                    self.leases = list
                        .into_iter()
                        .map(|mut l| {
                            l.target_node = format_log_for_auth(
                                &l.target_node,
                                &self.auth,
                                POLICY_AB_UNREDACTED_READ,
                            );
                            l
                        })
                        .collect();
                } else if self.source == DataSource::Live {
                    self.leases.clear();
                    self.refresh_live_cd();
                }
                if self.source == DataSource::Live {
                    self.refresh_live_logs();
                }
                true
            }
            Input::Sandboxes(list) => {
                self.loaded = true;
                self.ensure_aux_defaults();
                if !list.is_empty() {
                    self.sandboxes = list;
                }
                if self.source == DataSource::Live {
                    self.refresh_live_logs();
                }
                true
            }
            Input::RegPackages(list) => {
                self.loaded = true;
                self.ensure_aux_defaults();
                if self.source == DataSource::Live || !list.is_empty() {
                    self.registry.packages = list
                        .into_iter()
                        .map(|d| {
                            let sha256_prefix = d.effective_sha256_prefix();
                            let versions = if d.versions.is_empty() && !d.latest_version.is_empty()
                            {
                                vec![d.latest_version.clone()]
                            } else {
                                d.versions
                            };
                            let versions_count = d
                                .versions_count
                                .max(u32::try_from(versions.len()).unwrap_or(0).max(1));
                            RegistryPackage {
                                ecosystem: d.ecosystem,
                                name: d.name,
                                latest_version: d.latest_version,
                                versions_count,
                                sha256_prefix,
                                deps_count: d.deps_count,
                                yanked: d.yanked,
                                tainted: d.tainted,
                                taint_reason: d.taint_reason.map(|r| {
                                    format_log_for_auth(&r, &self.auth, POLICY_REG_UNREDACTED_READ)
                                }),
                                versions,
                            }
                        })
                        .collect();
                }
                if self.source == DataSource::Live {
                    self.refresh_live_logs();
                }
                true
            }
            Input::RegCanaries(list) => {
                self.loaded = true;
                self.ensure_aux_defaults();
                if self.source == DataSource::Live || !list.is_empty() {
                    self.registry.canaries = list
                        .into_iter()
                        .map(|d| {
                            let owner = if d.owner.is_empty() {
                                "LMA1980"
                            } else {
                                d.owner.as_str()
                            };
                            let repo_name = if d.repo.is_empty() {
                                d.service.as_str()
                            } else {
                                d.repo.as_str()
                            };
                            let matched_repo = self
                                .repos
                                .keys()
                                .find(|id| {
                                    service_matches_repo(repo_name, &id.repo)
                                        || service_matches_repo(&d.service, &id.repo)
                                })
                                .cloned()
                                .unwrap_or_else(|| RepoId::new(owner, repo_name));
                            CanaryBundle {
                                bundle_id: d.bundle_id,
                                repo: matched_repo,
                                service: d.service,
                                artifact_digest: d.artifact_digest,
                                state: d.state,
                                taint_reason: d.taint_reason.map(|r| {
                                    format_log_for_auth(&r, &self.auth, POLICY_REG_UNREDACTED_READ)
                                }),
                                deployment_id: d.deployment_id,
                                trace_id: d.trace_id,
                            }
                        })
                        .collect();
                    self.refresh_live_cd();
                    self.refresh_live_problems();
                    self.refresh_live_logs();
                }
                true
            }
            Input::RegCasStatus(d) => {
                self.loaded = true;
                self.ensure_aux_defaults();
                let raw_bytes = d.effective_raw_bytes();
                let dedup_ratio_bp = if d.dedup_ratio_bp == 0 && d.blob_count > 0 {
                    100
                } else {
                    d.dedup_ratio_bp
                };
                let gc_watermark_pct = if d.gc_watermark_pct == 0 && d.blob_count > 0 {
                    14
                } else {
                    d.gc_watermark_pct
                };
                self.registry.cas = CasHealth {
                    blob_count: d.blob_count,
                    dedup_bytes: d.dedup_bytes,
                    raw_bytes,
                    dedup_ratio_bp,
                    gc_watermark_pct,
                    last_scrub_epoch_ms: d.last_scrub_epoch_ms,
                    corrupt_blobs: d.corrupt_blobs,
                };
                if self.source == DataSource::Live {
                    self.refresh_live_logs();
                }
                true
            }
            Input::ObsSmartscape(d) => {
                self.loaded = true;
                self.ensure_aux_defaults();
                let (nodes, edges) = d.into_nodes_and_edges();
                let mapped_nodes: Vec<SmartscapeNode> = nodes
                    .into_iter()
                    .map(|n| {
                        let req_per_sec_bp = n.effective_req_per_sec_bp();
                        let error_rate_bp = n.effective_error_rate_bp();
                        let p95_ms = n.effective_p95_ms();
                        let healthy = n.effective_healthy();
                        let label = if n.label.is_empty() {
                            sanitize_public_log(&n.id)
                        } else {
                            sanitize_public_log(&n.label)
                        };
                        SmartscapeNode {
                            id: sanitize_public_log(&n.id),
                            label,
                            layer: n.layer,
                            req_per_sec_bp,
                            error_rate_bp,
                            p95_ms,
                            healthy,
                        }
                    })
                    .collect();
                let mapped_edges: Vec<SmartscapeEdge> = edges
                    .into_iter()
                    .map(|e| {
                        let call_rate_rps = e.effective_call_rate_rps();
                        let error_rate_bp = e.effective_error_rate_bp();
                        let p95_ms = e.effective_p95_ms();
                        SmartscapeEdge {
                            from_id: sanitize_public_log(&e.from_id),
                            to_id: sanitize_public_log(&e.to_id),
                            protocol: e.protocol,
                            call_rate_rps,
                            error_rate_bp,
                            p95_ms,
                        }
                    })
                    .collect();
                if self.source == DataSource::Live {
                    if !mapped_nodes.is_empty() {
                        for n in &mapped_nodes {
                            if !matches!(n.layer, SmartscapeLayer::Host) {
                                self.record_known_obs_service(&n.label);
                            }
                        }
                        self.live_smartscape_nodes = mapped_nodes;
                    }
                    if !mapped_edges.is_empty() {
                        self.live_smartscape_edges = mapped_edges;
                    }
                    self.refresh_live_smartscape();
                } else {
                    if !mapped_nodes.is_empty() {
                        for n in &mapped_nodes {
                            if !matches!(n.layer, SmartscapeLayer::Host) {
                                self.record_known_obs_service(&n.label);
                            }
                        }
                        self.observe.smartscape_nodes = mapped_nodes;
                    }
                    if !mapped_edges.is_empty() {
                        self.observe.smartscape_edges = mapped_edges;
                    }
                }
                true
            }
            Input::ObsProblems(list) => {
                self.loaded = true;
                self.ensure_aux_defaults();
                let mapped: Vec<SloProblem> = list
                    .into_iter()
                    .map(|p| {
                        let active = p.effective_active();
                        SloProblem {
                            problem_id: p.problem_id,
                            title: format_log_for_auth(
                                &p.title,
                                &self.auth,
                                POLICY_OBS_UNREDACTED_READ,
                            ),
                            category: p.category,
                            severity: p.severity,
                            burn_rate_bp: p.burn_rate_bp,
                            impacted_entity: format_log_for_auth(
                                &p.impacted_entity,
                                &self.auth,
                                POLICY_OBS_UNREDACTED_READ,
                            ),
                            root_cause_trace_id: p.root_cause_trace_id,
                            active,
                            causal_chain: p
                                .causal_chain
                                .into_iter()
                                .map(|s| {
                                    format_log_for_auth(&s, &self.auth, POLICY_OBS_UNREDACTED_READ)
                                })
                                .collect(),
                            confidence_score: (p.confidence_score * 100.0).round() as u32,
                            root_cause_service: format_log_for_auth(
                                &p.root_cause_service,
                                &self.auth,
                                POLICY_OBS_UNREDACTED_READ,
                            ),
                            root_cause_span_id: p.root_cause_span_id,
                            root_cause_error_message: p.root_cause_error_message.map(|e| {
                                format_log_for_auth(&e, &self.auth, POLICY_OBS_UNREDACTED_READ)
                            }),
                            summary: format_log_for_auth(
                                &p.summary,
                                &self.auth,
                                POLICY_OBS_UNREDACTED_READ,
                            ),
                            affected_services: p
                                .affected_services
                                .into_iter()
                                .map(|s| {
                                    format_log_for_auth(&s, &self.auth, POLICY_OBS_UNREDACTED_READ)
                                })
                                .collect(),
                            ai_diagnosis: p.ai_diagnosis.map(|d| {
                                format_log_for_auth(&d, &self.auth, POLICY_OBS_UNREDACTED_READ)
                            }),
                        }
                    })
                    .collect();
                if self.source == DataSource::Live {
                    self.live_obs_problems = mapped;
                    self.refresh_live_problems();
                    self.refresh_live_logs();
                } else if !mapped.is_empty() {
                    self.observe.problems = mapped;
                }
                true
            }
            Input::ObsTraces(list) => {
                self.loaded = true;
                self.ensure_aux_defaults();
                if !list.is_empty() {
                    let mapped: Vec<PurePathTrace> = list
                        .into_iter()
                        .map(|d| trace_from_dto(d, &self.auth))
                        .collect();
                    for tr in &mapped {
                        self.record_known_obs_service(&tr.root_service);
                        for sp in &tr.spans {
                            self.record_known_obs_service(&sp.service);
                        }
                    }
                    self.observe.traces = mapped;
                }
                true
            }
            Input::ObsTraceDetail(mut d) => {
                self.loaded = true;
                self.ensure_aux_defaults();
                let correlated = std::mem::take(&mut d.correlated_logs);
                let trace = trace_from_dto(d, &self.auth);
                self.record_known_obs_service(&trace.root_service);
                for sp in &trace.spans {
                    self.record_known_obs_service(&sp.service);
                }
                if let Some(slot) = self
                    .observe
                    .traces
                    .iter_mut()
                    .find(|t| t.trace_id == trace.trace_id)
                {
                    *slot = trace;
                } else {
                    self.observe.traces.push(trace);
                }
                if self.source == DataSource::Live {
                    let normalized = self.normalize_log_dtos(correlated);
                    let mut to_merge = Vec::new();
                    for entry in normalized {
                        let exists = self.live_obs_logs.iter().any(|existing| {
                            existing.trace_id == entry.trace_id
                                && existing.timestamp_ms == entry.timestamp_ms
                                && existing.message == entry.message
                        });
                        if !exists {
                            to_merge.push(CachedObsLog::from_otel_entry(entry));
                        }
                    }
                    if !to_merge.is_empty() {
                        self.merge_into_live_obs_cached(to_merge);
                    }
                } else {
                    for l in correlated {
                        let unredacted = self.is_otel_log_unredacted(&l.service, &l.trace_id);
                        let clean_msg = clean_otel_message(&l.message, unredacted);
                        if clean_msg.is_empty() {
                            continue;
                        }
                        let service = if l.service.eq_ignore_ascii_case("action-runner-controller")
                        {
                            String::from("actionrunner-controller")
                        } else {
                            l.service
                        };
                        let exists = self.observe.logs.iter().any(|existing| {
                            existing.trace_id == l.trace_id
                                && existing.timestamp_ms == l.timestamp_ms
                                && existing.message == clean_msg
                        });
                        if !exists {
                            self.observe.logs.push(OtelLogEntry {
                                timestamp_ms: l.timestamp_ms,
                                severity: l.severity,
                                service,
                                span_id: l.span_id,
                                trace_id: l.trace_id,
                                message: clean_msg,
                            });
                        }
                    }
                }
                self.refresh_live_problems();
                self.refresh_live_logs();
                true
            }
            Input::ObsLogsQueryResult(list) => {
                self.loaded = true;
                self.ensure_aux_defaults();
                let query_results = self.normalize_log_dtos(list);
                let cached: Vec<CachedObsLog> = query_results
                    .into_iter()
                    .map(CachedObsLog::from_otel_entry)
                    .collect();
                self.apply_search_logs_page(
                    ObsLogsPageDto {
                        logs: cached,
                        next_cursor: None,
                        has_more: false,
                        total_matched: None,
                    },
                    false,
                );
                if self.source == DataSource::Live {
                    self.refresh_live_problems();
                    self.refresh_live_smartscape();
                }
                true
            }
            Input::ObsLogsQueryPage { page, append } => {
                self.loaded = true;
                self.ensure_aux_defaults();
                self.apply_search_logs_page(page, append);
                if self.source == DataSource::Live {
                    self.refresh_live_problems();
                    self.refresh_live_smartscape();
                }
                true
            }
            Input::ObsLogEntry(entry) => {
                self.loaded = true;
                self.ensure_aux_defaults();
                let entries = self.normalize_log_dtos(vec![entry]);
                if let Some(entry) = entries.into_iter().next() {
                    if self.source == DataSource::Live {
                        let is_new_live = !self.live_obs_logs.iter().any(|e| {
                            e.timestamp_ms == entry.timestamp_ms
                                && e.trace_id == entry.trace_id
                                && e.message == entry.message
                        });
                        if is_new_live {
                            let cached = CachedObsLog::from_otel_entry(entry);
                            self.apply_live_sse_cached_log(cached);
                        }
                        self.refresh_live_after_sse();
                    } else {
                        self.observe.logs.insert(0, entry);
                        self.observe.logs.truncate(OBS_LOG_WINDOW_CAPACITY);
                    }
                }
                true
            }
            Input::ObsLogStreamItem(cached) => {
                self.loaded = true;
                self.ensure_aux_defaults();
                let normalized = self.normalize_cached_logs(vec![cached]);
                let Some(cached) = normalized.into_iter().next() else {
                    return true;
                };
                if self.source == DataSource::Live {
                    let already_seen = self.window_obs_logs.iter().any(|w| w.k == cached.k)
                        || self.pending_cache_obs_logs.iter().any(|p| p.k == cached.k)
                        || self.live_obs_cached.iter().any(|l| l.k == cached.k)
                        || self.newest_seen_live_key.as_deref() == Some(cached.k.as_str());
                    if already_seen {
                        return false;
                    }
                    self.apply_live_sse_cached_log(cached);
                    self.refresh_live_after_sse();
                } else {
                    self.observe.logs.insert(0, cached.to_otel_entry());
                    self.observe.logs.truncate(OBS_LOG_WINDOW_CAPACITY);
                }
                true
            }
            Input::ObsLogs(list) => {
                self.loaded = true;
                self.ensure_aux_defaults();
                let incoming = self.normalize_log_dtos(list);
                if self.source == DataSource::Live {
                    if !incoming.is_empty() {
                        let cached: Vec<CachedObsLog> = incoming
                            .into_iter()
                            .map(CachedObsLog::from_otel_entry)
                            .collect();
                        self.apply_live_head_cached_logs(cached, None);
                    } else if !self.active_log_query {
                        self.refresh_live_logs();
                    }
                    self.refresh_live_problems();
                    self.refresh_live_smartscape();
                } else if !incoming.is_empty() {
                    let mut merged: Vec<OtelLogEntry> = self
                        .observe
                        .logs
                        .drain(..)
                        .filter(|l| l.trace_id.starts_with("tr-ci-") && l.trace_id != "tr-ci-1234")
                        .collect();
                    merge_unique_logs(&mut merged, incoming, |e| {
                        (e.trace_id.clone(), e.message.clone())
                    });
                    self.observe.logs = merged;
                }
                true
            }
            Input::ObsLogsPage(page) => {
                self.loaded = true;
                self.ensure_aux_defaults();
                let normalized = self.normalize_cached_logs(page.logs);
                if self.source == DataSource::Live {
                    self.apply_live_head_cached_logs(
                        normalized,
                        Some((page.next_cursor, page.has_more, page.total_matched)),
                    );
                    self.refresh_live_problems();
                    self.refresh_live_smartscape();
                } else {
                    self.observe.logs = normalized
                        .iter()
                        .take(OBS_LOG_WINDOW_CAPACITY)
                        .map(CachedObsLog::to_otel_entry)
                        .collect();
                }
                true
            }
            Input::ObsLogsOlderPage(page) => {
                self.loaded = true;
                self.ensure_aux_defaults();
                let normalized = self.normalize_cached_logs(page.logs);
                if self.source == DataSource::Live {
                    if self.can_cache_obs_logs() && !normalized.is_empty() {
                        for item in &normalized {
                            if !self.window_obs_logs.iter().any(|w| w.k == item.k)
                                && !self.pending_cache_obs_logs.iter().any(|p| p.k == item.k)
                            {
                                self.pending_cache_obs_logs.push(item.clone());
                            }
                        }
                    }
                    if let Some(tail) = normalized.last() {
                        let replace = self
                            .obs_oldest_server_key
                            .as_ref()
                            .is_none_or(|prev| &tail.k <= prev);
                        if replace {
                            self.obs_oldest_server_key = Some(tail.k.clone());
                            self.obs_server_next_cursor = page.next_cursor;
                            self.obs_server_has_more = page.has_more;
                        }
                    } else {
                        self.obs_server_next_cursor = page.next_cursor;
                        self.obs_server_has_more = page.has_more;
                    }
                    if let Some(total) = page.total_matched {
                        self.obs_server_total_matched = Some(total);
                    }
                    if !self.active_log_query {
                        self.apply_obs_logs_older_items(normalized, None);
                    }
                    self.refresh_live_problems();
                    self.refresh_live_smartscape();
                }
                true
            }
            Input::ObsMetrics(list) => {
                self.loaded = true;
                self.ensure_aux_defaults();
                let mapped: Vec<HardwareMetricSeries> = list
                    .into_iter()
                    .map(|m| HardwareMetricSeries {
                        service: m.service,
                        hardware_class: format_log_for_auth(
                            &m.hardware_class,
                            &self.auth,
                            POLICY_OBS_UNREDACTED_READ,
                        ),
                        rps: m.rps,
                        error_rate_bp: m.error_rate_bp,
                        p50_ms: m.p50_ms,
                        p95_ms: m.p95_ms,
                        p99_ms: m.p99_ms,
                        exemplar_trace_id: m.exemplar_trace_id,
                        samples: m.samples,
                    })
                    .collect();
                if self.source == DataSource::Live {
                    if !mapped.is_empty() {
                        for m in &mapped {
                            self.record_known_obs_service(&m.service);
                        }
                        self.live_obs_metrics = mapped;
                    }
                    self.refresh_live_metrics();
                    self.refresh_live_logs();
                    self.refresh_live_smartscape();
                } else if !mapped.is_empty() {
                    for m in &mapped {
                        self.record_known_obs_service(&m.service);
                    }
                    self.observe.metrics = mapped;
                }
                true
            }
            Input::ObsStoreStatus(d) => {
                self.loaded = true;
                self.ensure_aux_defaults();
                let hot_duckdb_rows = d.effective_hot_rows();
                let cold_parquet_rows = d.effective_cold_rows();
                let zstd_compression_bp = d.effective_zstd_compression_bp();
                self.observe.store = DataStoreHealth {
                    hot_duckdb_rows,
                    hot_duckdb_bytes: d.hot_duckdb_bytes,
                    cold_parquet_partitions: d.cold_parquet_partitions,
                    cold_parquet_rows,
                    cold_parquet_bytes: d.cold_parquet_bytes,
                    zstd_compression_bp,
                    retention_days: d.retention_days,
                    oldest_watermark_iso: d.oldest_watermark_iso,
                };
                if self.source == DataSource::Live {
                    self.refresh_live_logs();
                }
                true
            }
            Input::ObsIngressOverview(d) => {
                self.loaded = true;
                for r in &d.routes {
                    self.record_known_obs_service(&r.service_name);
                }
                self.observe.ingress_routes = d.routes;
                self.observe.ingress_upstreams = d.upstreams;
                self.observe.tls_health = d.tls_health;
                true
            }
            Input::ObsIngressRoutes(routes) => {
                self.loaded = true;
                for r in &routes {
                    self.record_known_obs_service(&r.service_name);
                }
                self.observe.ingress_routes = routes;
                true
            }
            Input::ObsIngressUpstreams(upstreams) => {
                self.loaded = true;
                self.observe.ingress_upstreams = upstreams;
                true
            }
            Input::ObsProblemEvent(p) => {
                let active = p.effective_active();
                let problem = SloProblem {
                    problem_id: p.problem_id.clone(),
                    title: format_log_for_auth(&p.title, &self.auth, POLICY_OBS_UNREDACTED_READ),
                    category: p.category,
                    severity: p.severity,
                    burn_rate_bp: p.burn_rate_bp,
                    impacted_entity: format_log_for_auth(
                        &p.impacted_entity,
                        &self.auth,
                        POLICY_OBS_UNREDACTED_READ,
                    ),
                    root_cause_trace_id: p.root_cause_trace_id,
                    active,
                    causal_chain: p
                        .causal_chain
                        .into_iter()
                        .map(|s| format_log_for_auth(&s, &self.auth, POLICY_OBS_UNREDACTED_READ))
                        .collect(),
                    confidence_score: (p.confidence_score * 100.0).round() as u32,
                    root_cause_service: format_log_for_auth(
                        &p.root_cause_service,
                        &self.auth,
                        POLICY_OBS_UNREDACTED_READ,
                    ),
                    root_cause_span_id: p.root_cause_span_id,
                    root_cause_error_message: p
                        .root_cause_error_message
                        .map(|e| format_log_for_auth(&e, &self.auth, POLICY_OBS_UNREDACTED_READ)),
                    summary: format_log_for_auth(
                        &p.summary,
                        &self.auth,
                        POLICY_OBS_UNREDACTED_READ,
                    ),
                    affected_services: p
                        .affected_services
                        .into_iter()
                        .map(|s| format_log_for_auth(&s, &self.auth, POLICY_OBS_UNREDACTED_READ))
                        .collect(),
                    ai_diagnosis: p
                        .ai_diagnosis
                        .map(|d| format_log_for_auth(&d, &self.auth, POLICY_OBS_UNREDACTED_READ)),
                };
                if self.source == DataSource::Live {
                    if let Some(pos) = self
                        .live_obs_problems
                        .iter()
                        .position(|pr| pr.problem_id == problem.problem_id)
                    {
                        if active {
                            self.live_obs_problems[pos] = problem.clone();
                        } else {
                            self.live_obs_problems.remove(pos);
                        }
                    } else if active {
                        self.live_obs_problems.push(problem.clone());
                    }
                }
                if let Some(pos) = self
                    .observe
                    .problems
                    .iter()
                    .position(|pr| pr.problem_id == problem.problem_id)
                {
                    if active {
                        self.observe.problems[pos] = problem;
                    } else {
                        self.observe.problems.remove(pos);
                    }
                } else if active {
                    self.observe.problems.push(problem);
                }
                true
            }
            Input::ObsIngressChanged => true,
            Input::BranchCreated(e) => self.branch_created(&e),
            Input::BranchDeleted(e) => self.branch_deleted(&e, now_ms),
            Input::PrStateChanged(e) => self.pr_state(&e, now_ms),
            Input::JobStageChanged(e) => self.job_stage(&e),
            Input::NodeMembership(e) => self.node_membership(&e),
            Input::ItProgress(e) => self.it_progress(&e),
            Input::Promoted(e) => self.with_gate(&e.deployment_id, |g| {
                g.outcome = GateOutcome::Promoted;
                g.restore_slot = e.slot.other();
            }),
            Input::RolledBack(e) => self.with_gate(&e.deployment_id, |g| {
                g.outcome = GateOutcome::RolledBack;
                g.rollback_reason = Some(e.reason);
                g.restore_slot = e.restore_slot;
            }),
            Input::Tainted(e) => {
                let gate_changed = self.with_gate(&e.deployment_id, |g| {
                    g.outcome = GateOutcome::Tainted;
                    g.tainted = true;
                });
                if let Some(c) = self
                    .registry
                    .canaries
                    .iter_mut()
                    .find(|c| c.deployment_id == e.deployment_id)
                {
                    c.state = CanaryBundleState::Tainted;
                    c.taint_reason = Some(format_log_for_auth(
                        &e.reason,
                        &self.auth,
                        POLICY_REG_UNREDACTED_READ,
                    ));
                }
                self.refresh_live_problems();
                gate_changed
            }
            Input::LeaseExpired(e) => self.with_gate(&e.deployment_id, |g| {
                if !g.outcome.is_final() {
                    g.outcome = GateOutcome::RolledBack;
                    g.rollback_reason = Some(RollbackReason::LeaseExpired);
                }
            }),
            Input::ReposChanged => false,
            Input::Select(sel) => {
                let changed = self.selection.as_ref() != Some(&sel);
                self.selection = Some(sel);
                changed
            }
            Input::ClearSelection => self.selection.take().is_some(),
            Input::SelectApplication(app) => self.select_application(app),
            Input::AuthSession(dto) => self.apply_auth_session(dto, now_ms),
            Input::ObsSubsystemStatus(entries) => {
                self.subsystem_health = SubsystemHealthSummary::from_entries(&entries);
                self.platform.subsystems = entries;
                true
            }
            Input::SubsystemStatusChanged(entry) => {
                self.subsystem_health.apply_entry(&entry);
                if let Some(slot) = self
                    .platform
                    .subsystems
                    .iter_mut()
                    .find(|s| s.subsystem == entry.subsystem)
                {
                    *slot = entry;
                } else {
                    self.platform.subsystems.push(entry);
                }
                true
            }
            Input::CdRuns(runs) => {
                self.loaded = true;
                self.cd_runs = runs;
                true
            }
            Input::AbRollbackResult(res) => {
                let mut any = false;
                if let Some(g) = self.gates.get_mut(&res.deployment_id) {
                    g.outcome = GateOutcome::RolledBack;
                    g.rollback_reason = Some(RollbackReason::Manual);
                    g.tainted = res.tainted_digest.is_some();
                    any = true;
                }
                for g in self.ab_deployments.values_mut() {
                    if g.deployment_id == res.deployment_id {
                        g.outcome = GateOutcome::RolledBack;
                        g.rollback_reason = Some(RollbackReason::Manual);
                        g.tainted = res.tainted_digest.is_some();
                        any = true;
                    }
                }
                for hist in self.app_history.values_mut() {
                    if let Some(entry) = hist
                        .iter_mut()
                        .find(|h| h.deployment_id == res.deployment_id)
                    {
                        entry.outcome = GateOutcome::RolledBack;
                        any = true;
                    }
                }
                self.refresh_cd(&res.deployment_id);
                if any {
                    self.refresh_live_problems();
                }
                true
            }
            Input::MrStatus(status) => {
                self.model_runner.status = Some(status);
                true
            }
            Input::MrConnection(conn) => {
                self.model_runner.connection = Some(conn);
                true
            }
            Input::UserProfile(profile) => {
                self.auth.passkey_count = profile.passkey_count;
                self.local_preferences = profile.preferences;
                self.user_profile = Some(profile);
                if let Some(DialogModel::UserProfile(ref mut dlg)) = self.active_dialog {
                    if let Some(ref p) = self.user_profile {
                        dlg.profile = p.clone();
                    }
                }
                true
            }
            Input::Passkeys(passkeys) => {
                let count = u32::try_from(passkeys.len()).unwrap_or(u32::MAX);
                self.auth.passkey_count = count;
                if let Some(ref mut profile) = self.user_profile {
                    profile.passkeys = passkeys;
                    profile.passkey_count = count;
                }
                true
            }
            Input::PasskeyEnrolled(maybe_summary) => {
                if let Some(summary) = maybe_summary {
                    let entry = self.user_profile.get_or_insert_with(|| UserProfileDto {
                        github_login: self
                            .auth
                            .github_login
                            .clone()
                            .unwrap_or_else(|| "operator".into()),
                        bound_roles: self.auth.bound_roles.clone(),
                        ..UserProfileDto::default()
                    });
                    if !entry
                        .passkeys
                        .iter()
                        .any(|p| p.credential_id == summary.credential_id)
                    {
                        entry.passkeys.push(summary);
                    }
                    let count = u32::try_from(entry.passkeys.len())
                        .unwrap_or(u32::MAX)
                        .max(1);
                    entry.passkey_count = count;
                    self.auth.passkey_count = count;
                } else {
                    self.auth.passkey_count = self.auth.passkey_count.max(1);
                }
                true
            }
            Input::PasskeyDeleted(credential_id) => {
                if let Some(ref mut profile) = self.user_profile {
                    profile
                        .passkeys
                        .retain(|p| p.credential_id != credential_id);
                    profile.passkey_count =
                        u32::try_from(profile.passkeys.len()).unwrap_or(u32::MAX);
                    self.auth.passkey_count = profile.passkey_count;
                } else if self.auth.passkey_count > 0 {
                    self.auth.passkey_count -= 1;
                }
                if self.auth.passkey_count == 0 && self.auth.is_authenticated() {
                    self.auth.status = AuthStatus::PasskeyEnrollmentRequired;
                    self.auth.passkey_enrollment_required = true;
                    self.auth.active_roles.clear();
                    self.auth.leases.clear();
                    if self.auth.anonymous_lockdown {
                        self.auth.active_folios.clear();
                        self.auth.active_policies.clear();
                    } else {
                        self.auth.active_policies = baseline_public_policies();
                    }
                    self.passkey_gate_dismissed = false;
                    self.active_dialog = Some(DialogModel::PasskeyEnrollmentGate(
                        PasskeyEnrollmentGateModel {
                            github_login: self
                                .auth
                                .github_login
                                .clone()
                                .unwrap_or_else(|| "operator".into()),
                            passkey_count: 0,
                            reason_code: self.auth.reason_code,
                        },
                    ));
                    self.scrub_for_current_auth();
                    self.force_snapshot_pending = true;
                }
                true
            }
            Input::UserActivityRecorded => self.refresh_idle_timers(now_ms),
            Input::PlatformRoles(roles) => {
                self.platform.roles = roles;
                self.sync_open_session_roles_dialog();
                true
            }
            Input::RoleSpecUpserted(spec) => {
                upsert_sorted(&mut self.platform.roles, spec, |r| r.id.clone());
                self.sync_open_session_roles_dialog();
                true
            }
            Input::RoleSpecDeleted(role_id) => {
                let before = self.platform.roles.len();
                self.platform.roles.retain(|r| r.id != role_id);
                let changed = self.platform.roles.len() != before;
                if changed {
                    self.sync_open_session_roles_dialog();
                }
                changed
            }
            Input::PlatformFolios(folios) => {
                self.platform.folios = folios;
                true
            }
            Input::PolicyFolioUpserted(folio) => {
                upsert_sorted(&mut self.platform.folios, folio, |f| f.id.clone());
                true
            }
            Input::PolicyFolioDeleted(folio_id) => {
                let before = self.platform.folios.len();
                self.platform.folios.retain(|f| f.id != folio_id);
                self.platform.folios.len() != before
            }
            Input::PlatformRoleFolioIndex(idx) | Input::RoleFolioIndexUpdated(idx) => {
                let changed = self.platform.role_folio_index != idx;
                self.platform.role_folio_index = idx;
                changed
            }
            Input::PlatformUsers(users) => {
                self.platform.users = users;
                true
            }
            Input::PlatformUsersUpsert(user) => {
                upsert_sorted(&mut self.platform.users, user, |u| u.github_login.clone());
                true
            }
            Input::UserRolesUpdated {
                github_login,
                bound_roles,
            } => {
                if let Some(u) = self
                    .platform
                    .users
                    .iter_mut()
                    .find(|u| u.github_login == github_login)
                {
                    u.bound_roles = bound_roles;
                    true
                } else {
                    false
                }
            }
            Input::UserPasskeysReset(github_login) => {
                if let Some(u) = self
                    .platform
                    .users
                    .iter_mut()
                    .find(|u| u.github_login == github_login)
                {
                    u.passkey_count = 0;
                    true
                } else {
                    false
                }
            }
            Input::UserRevoked(github_login) => {
                let before = self.platform.users.len();
                self.platform
                    .users
                    .retain(|u| u.github_login != github_login);
                self.platform.users.len() != before
            }
            Input::PlatformInvites(invites) => {
                self.platform.invites = invites;
                true
            }
            Input::InviteCreated(created) => {
                self.platform.invites.insert(
                    0,
                    InviteRecordDto {
                        invite_id: created.invite_id.clone(),
                        granted_role: created.granted_role.clone(),
                        expires_at_ms: created.expires_at_ms,
                        note: created.note.clone(),
                        created_by: self.auth.github_login.clone(),
                        created_at_ms: now_ms,
                        redeemed_by: None,
                        redeemed_at_ms: None,
                        revoked: false,
                    },
                );
                self.active_dialog = Some(DialogModel::InviteCreatedOnce(
                    InviteCreatedOnceDialogModel {
                        invite_id: created.invite_id,
                        invite_url: created.url,
                        granted_role: created.granted_role,
                        expires_at_ms: created.expires_at_ms,
                        note: created.note,
                    },
                ));
                true
            }
            Input::InviteRevoked(invite_id) => {
                if let Some(inv) = self
                    .platform
                    .invites
                    .iter_mut()
                    .find(|i| i.invite_id == invite_id)
                {
                    inv.revoked = true;
                    true
                } else {
                    false
                }
            }
            Input::OpenDialog(mut dlg) => {
                if matches!(dlg, DialogModel::PasskeyEnrollmentGate(_)) {
                    self.passkey_gate_dismissed = false;
                }
                if let DialogModel::SessionRoles(ref mut sr) = dlg {
                    if sr.github_login.is_empty() {
                        if let Some(ref login) = self.auth.github_login {
                            sr.github_login.clone_from(login);
                        }
                    }
                    let resolved = self.resolve_session_role_descriptors();
                    if sr.roles.is_empty() || !resolved.is_empty() {
                        sr.roles = resolved;
                    }
                    sr.lock_all_enabled = !self.auth.leases.is_empty();
                }
                if self.auth.passkey_enrollment_required {
                    if !matches!(
                        dlg,
                        DialogModel::PasskeyEnrollmentGate(_) | DialogModel::UserProfile(_)
                    ) {
                        return false;
                    }
                    if matches!(dlg, DialogModel::UserProfile(_)) {
                        self.passkey_gate_dismissed = true;
                    }
                }
                let changed = self.active_dialog.as_ref() != Some(&dlg);
                self.active_dialog = Some(dlg);
                changed
            }
            Input::CloseDialog => {
                if let Some(ref dlg) = self.active_dialog {
                    if matches!(dlg, DialogModel::PasskeyEnrollmentGate(_)) {
                        self.passkey_gate_dismissed = true;
                        self.active_dialog = None;
                        return true;
                    }
                    if !dlg.is_dismissible() {
                        return false;
                    }
                    self.active_dialog = None;
                    true
                } else {
                    false
                }
            }
            Input::CloseSessionRolesDialog => {
                if matches!(self.active_dialog, Some(DialogModel::SessionRoles(_))) {
                    self.active_dialog = None;
                    true
                } else {
                    false
                }
            }
            Input::SessionRolesError(err) => {
                if let Some(DialogModel::SessionRoles(ref mut sr)) = self.active_dialog {
                    let changed = sr.error_message != err;
                    sr.error_message = err;
                    changed
                } else {
                    false
                }
            }
            Input::LocalUserPrefs { skin, font } => {
                if let Some(s) = skin {
                    self.local_preferences.skin = s;
                }
                if let Some(f) = font {
                    self.local_preferences.font = f;
                }
                if let Some(ref mut p) = self.user_profile {
                    if let Some(s) = skin {
                        p.preferences.skin = s;
                    }
                    if let Some(f) = font {
                        p.preferences.font = f;
                    }
                    if let Some(DialogModel::UserProfile(ref mut dlg)) = self.active_dialog {
                        dlg.profile.preferences = p.preferences;
                    }
                    true
                } else {
                    false
                }
            }
            Input::AccessibilityPrefs(prefs) => {
                let clamped = prefs.clamped();
                let changed = self.accessibility != clamped;
                self.accessibility = clamped;
                changed
            }
            Input::PrefetchStatus(status) => {
                let changed = self.prefetch_status != status;
                self.prefetch_status = status;
                changed
            }
            Input::QoeScorecards(cards) => {
                if !self.can_emit_operational_data() {
                    return false;
                }
                let changed = self.qoe_scorecards != cards;
                self.qoe_scorecards = cards;
                changed
            }
            Input::CadDfmScorecards(cards) => {
                if !self.can_emit_operational_data() {
                    return false;
                }
                let changed = self.cad_dfm_scorecards != cards;
                self.cad_dfm_scorecards = cards;
                changed
            }
            Input::ProvenanceBadges(badges) => {
                if !self.can_emit_operational_data() {
                    return false;
                }
                let changed = self.provenance_badges != badges;
                self.provenance_badges = badges;
                changed
            }
            Input::ConformalIntervals(intervals) => {
                if !self.can_emit_operational_data() {
                    return false;
                }
                let changed = self.conformal_intervals != intervals;
                self.conformal_intervals = intervals;
                changed
            }
            Input::UpdateProfileOptimistic {
                display_name,
                preferred_skin,
                preferred_font,
            } => {
                if let Some(s) = preferred_skin {
                    self.local_preferences.skin = s;
                }
                if let Some(f) = preferred_font {
                    self.local_preferences.font = f;
                }
                if let Some(ref mut p) = self.user_profile {
                    if let Some(name) = display_name {
                        p.display_name = Some(name);
                    }
                    if let Some(s) = preferred_skin {
                        p.preferences.skin = s;
                    }
                    if let Some(f) = preferred_font {
                        p.preferences.font = f;
                    }
                    if let Some(DialogModel::UserProfile(ref mut dlg)) = self.active_dialog {
                        dlg.profile = p.clone();
                    }
                    true
                } else {
                    false
                }
            }
            Input::JobRestarted(job_id) | Input::JobResumed(job_id) => {
                let mut any = false;
                for topo in self.topologies.values_mut() {
                    let mut tr_changed = false;
                    for tr in &mut topo.t.trains {
                        if tr.job_id == job_id {
                            for sig in &mut tr.stage_states {
                                if *sig == StageState::Failed {
                                    *sig = StageState::Running;
                                    tr_changed = true;
                                }
                            }
                        }
                    }
                    if tr_changed {
                        topo.t.fabric_rev += 1;
                        any = true;
                    }
                }
                for r in self.repos.values_mut() {
                    if r.latest_job_id == Some(job_id) && r.status == RepoStatus::Failing {
                        r.status = RepoStatus::Running;
                        any = true;
                    }
                }
                if let Some(j) = self.ci_jobs.iter_mut().find(|j| j.job_id == job_id) {
                    j.queue_state = "Active".into();
                    for st in &mut j.stages {
                        if st.state == StageState::Failed {
                            st.state = StageState::Running;
                        }
                    }
                    any = true;
                }
                any
            }
            Input::JobDetail(rec) => {
                self.loaded = true;
                let rec = rec.into_unwrapped();
                if matches!(self.source, DataSource::Scenario(_)) {
                    let trace = self.build_ci_trace_and_log(&rec, "Completed", 0);
                    if let Some(slot) = self
                        .observe
                        .traces
                        .iter_mut()
                        .find(|t| t.trace_id == trace.trace_id)
                    {
                        *slot = trace;
                    } else {
                        self.observe.traces.insert(0, trace);
                    }
                }
                let Some(summary) = self.ci_job_from_record(rec, None) else {
                    return false;
                };
                if let Some(existing) = self.ci_jobs.iter_mut().find(|j| j.job_id == summary.job_id)
                {
                    if !summary.stages.is_empty() {
                        existing.stages = summary.stages;
                    }
                    existing.commit_sha = summary.commit_sha;
                    existing.job_id_str = summary.job_id_str;
                    if summary.elapsed_secs > 0 {
                        existing.elapsed_secs = summary.elapsed_secs;
                    }
                    if !summary.benchmark_summary.is_empty() {
                        existing.benchmark_summary = summary.benchmark_summary;
                    }
                    if summary.quality_score > 0 || summary.tests_total > 0 {
                        existing.quality_score = summary.quality_score;
                        existing.coverage_bp = summary.coverage_bp;
                        existing.tests_passed = summary.tests_passed;
                        existing.tests_total = summary.tests_total;
                    }
                    if !summary.queue_state.is_empty() {
                        existing.queue_state = summary.queue_state;
                    }
                } else {
                    self.ci_jobs.insert(0, summary);
                }
                self.refresh_live_cd();
                self.refresh_live_problems();
                self.refresh_live_logs();
                true
            }
            Input::JobLog { job_id, lines } => {
                self.loaded = true;
                let normalized: Vec<String> = lines
                    .into_iter()
                    .map(|l| format_log_for_auth(&l, &self.auth, POLICY_CI_UNREDACTED_READ))
                    .collect();
                self.job_logs.insert(job_id, normalized.clone());
                if let Some(j) = self.ci_jobs.iter_mut().find(|j| j.job_id == job_id) {
                    j.raw_log_lines = normalized;
                }
                true
            }
            Input::JobCancelled { job_id, reason } => {
                let reason_text = reason
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("Cancelled by operator");
                if let Some(j) = self.ci_jobs.iter_mut().find(|j| j.job_id == job_id) {
                    let prev_state = j.queue_state.clone();
                    j.queue_state = "Skipped".into();
                    match prev_state.as_str() {
                        "Active" => {
                            self.ci_queue_stats.running_jobs =
                                self.ci_queue_stats.running_jobs.saturating_sub(1);
                            self.ci_queue_stats.skipped_jobs =
                                self.ci_queue_stats.skipped_jobs.saturating_add(1);
                        }
                        "Queued" => {
                            self.ci_queue_stats.queued_jobs =
                                self.ci_queue_stats.queued_jobs.saturating_sub(1);
                            self.ci_queue_stats.queue_depth =
                                self.ci_queue_stats.queue_depth.saturating_sub(1);
                            self.ci_queue_stats.skipped_jobs =
                                self.ci_queue_stats.skipped_jobs.saturating_add(1);
                        }
                        _ => {}
                    }
                    for st in &mut j.stages {
                        if matches!(st.state, StageState::Pending | StageState::Running) {
                            st.state = StageState::Skipped;
                            st.error = Some(reason_text.to_owned());
                        }
                    }
                    self.refresh_live_problems();
                    true
                } else {
                    false
                }
            }
            Input::LivePaused(paused) => {
                if self.live_paused == paused {
                    false
                } else {
                    self.live_paused = paused;
                    true
                }
            }
            Input::MetricsWindow(window) => {
                let norm = match window.trim() {
                    "5m" => "5m",
                    "24h" => "24h",
                    _ => "1h",
                };
                if self.metrics_window == norm {
                    false
                } else {
                    self.metrics_window = norm.to_owned();
                    true
                }
            }
            Input::JobLogRaw { job_id, raw } => {
                self.loaded = true;
                let unredacted = self.auth.has_unredacted_read(POLICY_CI_UNREDACTED_READ);
                let total_non_empty = raw.lines().filter(|l| !l.trim().is_empty()).count();
                let total = u32::try_from(total_non_empty).unwrap_or(u32::MAX);
                let styled =
                    format_ansi_log_styled_lines(&raw, DEFAULT_MAX_JOB_LOG_LINES, unredacted);
                let lines: Vec<String> = styled.iter().map(|s| s.text.clone()).collect();
                let tones: Vec<LogTone> = styled.iter().map(|s| s.tone).collect();
                self.job_logs.insert(job_id, lines.clone());
                self.job_log_tones.insert(job_id, tones.clone());
                self.job_log_totals.insert(job_id, total);
                if let Some(j) = self.ci_jobs.iter_mut().find(|j| j.job_id == job_id) {
                    j.raw_log_lines = lines;
                    j.raw_log_tones = tones;
                    j.total_log_lines = total;
                }
                true
            }
            Input::Restore {
                saved_epoch_ms,
                mut view,
            } => {
                if self.loaded || !self.can_emit_operational_data() {
                    false
                } else {
                    sanitize_view_for_auth(&mut view, &self.auth);
                    if self.selection.is_none() {
                        self.selection.clone_from(&view.selection);
                    }
                    self.offline = Some((saved_epoch_ms, view));
                    true
                }
            }
        };
        if changed && now_ms > 0 && self.loaded {
            self.last_synced_epoch_ms = now_ms;
        }
        self.dirty |= changed;
        changed
    }

    /// Advance time: remove deleted non-merged sidings whose fade-out finished,
    /// archive merged PR sidings (`live = false`), and tick timed role leases.
    pub fn tick(&mut self, now_ms: u64) -> bool {
        let mut changed = false;
        for topo in self.topologies.values_mut() {
            let t = &mut topo.t;
            let mut expired_deleted: Vec<String> = Vec::new();
            let mut archived_merged = false;
            for b in &mut t.branches {
                if let SidingPhase::Fading {
                    reason,
                    since_epoch_ms,
                } = b.phase
                {
                    if now_ms >= since_epoch_ms.saturating_add(FADE_MS) {
                        match reason {
                            FadeReason::Deleted => expired_deleted.push(b.ref_name.clone()),
                            FadeReason::Merged => {
                                b.live = false;
                                b.phase = SidingPhase::Active;
                                archived_merged = true;
                            }
                        }
                    }
                }
            }
            if expired_deleted.is_empty() && !archived_merged {
                continue;
            }
            if !expired_deleted.is_empty() {
                t.branches
                    .retain(|b| !expired_deleted.contains(&b.ref_name));
                t.trains
                    .retain(|tr| !expired_deleted.contains(&tr.ref_name));
            }
            t.fabric_rev += 1;
            changed = true;
        }
        if self.tick_role_leases(now_ms) {
            changed = true;
        }
        if changed && now_ms > 0 && self.loaded {
            self.last_synced_epoch_ms = now_ms;
        }
        self.dirty |= changed;
        changed
    }

    fn repos_loaded(&mut self, list: Vec<RepoDto>) -> bool {
        self.loaded = true;
        self.repos_loaded = true;
        self.offline = None;
        self.ensure_aux_defaults();
        let mut next = BTreeMap::new();
        for d in list {
            let id = RepoId::new(&d.owner, &d.repo);
            if let Some(job_id) = d.latest_job_id {
                self.record_job_id_str(job_id, "", &d.commit_sha);
            }
            let prev = self.repos.get(&id);
            let cd = prev.and_then(|r| r.cd.clone());
            let submodules: Vec<SubmoduleRef> = if d.submodules.is_empty() {
                prev.map(|r| r.submodules.clone()).unwrap_or_default()
            } else {
                d.submodules
                    .into_iter()
                    .map(|s| SubmoduleRef {
                        path: s.path,
                        repo: RepoId::new(&s.owner, &s.repo),
                        pinned_sha: s.pinned_sha,
                    })
                    .collect()
            };
            let parents: Vec<ParentRef> = if d.parents.is_empty() {
                prev.map(|r| r.parents.clone()).unwrap_or_default()
            } else {
                d.parents
                    .into_iter()
                    .map(|p| ParentRef {
                        repo: RepoId::new(&p.owner, &p.repo),
                        path: p.path,
                    })
                    .collect()
            };
            let score = RepoScore {
                id: id.clone(),
                visibility: d.visibility,
                default_branch: d.default_branch,
                status: d.status,
                score: d.score.min(100),
                coverage_bp: pct_to_bp(d.coverage),
                bench_delta_bp: signed_pct_to_bp(d.bench_delta),
                latest_job_id: d.latest_job_id,
                submodules,
                parents,
                cd,
                ..RepoScore::new(id.clone())
            };
            next.insert(id, score);
        }
        self.repos = next;
        self.refresh_live_cd();
        true
    }

    fn ci_job_from_record(
        &mut self,
        rec: CiQueueJobRecordDto,
        queue_state_hint: Option<&str>,
    ) -> Option<CiJobSummary> {
        let rec = rec.into_unwrapped();
        let job_id = parse_job_id_str(&rec.job.id);
        if job_id == 0 {
            return None;
        }
        self.record_job_id_str(job_id, &rec.job.id, &rec.job.commit_sha);
        let job_id_str = self.resolve_job_id_str(job_id);
        let repo = if let Some((owner, name)) = rec.job.repo_name.split_once('/') {
            RepoId::new(owner, name)
        } else if rec.job.repo_name.is_empty() {
            RepoId::new("LMA1980", "unknown")
        } else {
            RepoId::new("LMA1980", &rec.job.repo_name)
        };
        let ref_name = rec
            .job
            .ref_name
            .trim_start_matches("refs/heads/")
            .to_owned();
        let mut stages: Vec<CiJobStage> = rec
            .stages
            .iter()
            .map(|st| {
                let state =
                    StageState::from_status_str(&st.status.state, st.status.details.exit_code);
                CiJobStage {
                    id: st.id.clone(),
                    name: if st.name.is_empty() {
                        st.id.clone()
                    } else {
                        st.name.clone()
                    },
                    assigned_node: st
                        .assigned_node
                        .as_deref()
                        .or(st.status.details.node_id.as_deref())
                        .map(|n| format_log_for_auth(n, &self.auth, POLICY_CI_UNREDACTED_READ)),
                    threads: st.threads,
                    state,
                    duration_secs: st.status.details.duration_secs,
                    exit_code: st.status.details.exit_code,
                    skip_reason: st.effective_skip_reason().cloned(),
                    depends_on: st.depends_on.clone(),
                    exclusive: st.exclusive,
                    pid: st.status.details.pid,
                    toolchain: st.toolchain.clone(),
                    wave: 0,
                    error: st
                        .status
                        .details
                        .error
                        .as_deref()
                        .or(st.status.details.reason.as_deref())
                        .map(|e| format_log_for_auth(e, &self.auth, POLICY_CI_UNREDACTED_READ)),
                }
            })
            .collect();
        assign_stage_waves(&mut stages);
        let top_failed = rec.status.state.eq_ignore_ascii_case("failed")
            || (rec.status.state.eq_ignore_ascii_case("completed")
                && rec.status.details.exit_code != 0);
        let top_running = rec.status.state.eq_ignore_ascii_case("running");
        let top_queued = rec.status.state.eq_ignore_ascii_case("queued");
        let top_skipped = rec.status.state.eq_ignore_ascii_case("skipped")
            || rec.status.state.eq_ignore_ascii_case("cancelled");
        let any_failed = top_failed || stages.iter().any(|s| s.state == StageState::Failed);
        let any_running = top_running || stages.iter().any(|s| s.state == StageState::Running);
        let all_passed = !stages.is_empty() && stages.iter().all(|s| s.state == StageState::Passed);
        let all_pending =
            !stages.is_empty() && stages.iter().all(|s| s.state == StageState::Pending);
        let queue_state = match queue_state_hint {
            Some("Active") => "Active".into(),
            Some("Queued") => "Queued".into(),
            _ if top_skipped => "Skipped".into(),
            _ if any_failed => "Failed".into(),
            _ if any_running => "Active".into(),
            _ if top_queued => "Queued".into(),
            _ if all_passed => "Passed".into(),
            _ if all_pending => "Queued".into(),
            Some(other) => other.to_owned(),
            None => "Passed".into(),
        };
        let stage_dur_sum: u64 = stages.iter().map(|s| s.duration_secs).sum();
        let elapsed_secs = rec.elapsed_secs.max(stage_dur_sum);
        let (quality_score, coverage_bp, tests_passed, tests_total, benchmark_summary) = rec
            .metrics
            .as_ref()
            .map_or((0, 0, 0, 0, String::new()), |m| {
                (
                    m.quality_score.min(100),
                    pct_to_bp(m.coverage_pct),
                    m.tests_passed,
                    m.tests_total,
                    format_log_for_auth(
                        &m.benchmark_summary,
                        &self.auth,
                        POLICY_CI_UNREDACTED_READ,
                    ),
                )
            });
        let raw_log_lines = self.job_logs.get(&job_id).cloned().unwrap_or_default();
        let raw_log_tones = self.job_log_tones.get(&job_id).cloned().unwrap_or_default();
        let total_log_lines = self
            .job_log_totals
            .get(&job_id)
            .copied()
            .unwrap_or_else(|| u32::try_from(raw_log_lines.len()).unwrap_or(u32::MAX));
        Some(CiJobSummary {
            job_id,
            job_id_str,
            repo,
            ref_name,
            commit_sha: rec.job.commit_sha,
            queue_state,
            elapsed_secs,
            wait_secs: rec.wait_secs,
            queue_position: rec.position,
            sender: rec.job.sender,
            event_type: rec.job.event_type,
            quality_score,
            coverage_bp,
            tests_passed,
            tests_total,
            benchmark_summary,
            stages,
            raw_log_lines,
            raw_log_tones,
            total_log_lines,
        })
    }

    fn build_ci_trace_and_log(
        &mut self,
        rec: &CiQueueJobRecordDto,
        q_hint: &str,
        job_idx: usize,
    ) -> PurePathTrace {
        let short_job: String = if rec.job.commit_sha.len() >= 6 {
            rec.job.commit_sha.chars().take(6).collect()
        } else if !rec.job.id.is_empty() {
            rec.job.id.chars().take(6).collect()
        } else {
            format!("{:04}", job_idx + 1)
        };
        let trace_id = format!("tr-ci-{short_job}");
        let ref_clean = rec.job.ref_name.trim_start_matches("refs/heads/");
        let repo_label = if rec.job.repo_name.contains('/') {
            rec.job.repo_name.clone()
        } else {
            format!("LMA1980/{}", rec.job.repo_name)
        };
        let root_op = sanitize_public_log(&format!("ci.pipeline ({repo_label}) @{ref_clean}"));
        let default_node = rec
            .stages
            .iter()
            .find_map(|s| s.assigned_node.as_deref())
            .unwrap_or("fabric-worker");
        let node_hw = sanitize_public_log(default_node);
        let mut offset_us = 0_u64;
        let mut spans = Vec::with_capacity(rec.stages.len().max(1));
        for (st_idx, st) in rec.stages.iter().enumerate() {
            let dur_us = st
                .status
                .details
                .duration_secs
                .saturating_mul(1_000_000)
                .max(50_000);
            let span_id = format!("sp-{short_job}-{}", st_idx + 1);
            let parent_span_id = (st_idx > 0).then(|| format!("sp-{short_job}-{st_idx}"));
            let st_err =
                st.status.state.eq_ignore_ascii_case("failed") || st.status.details.exit_code != 0;
            let st_hw = st
                .assigned_node
                .as_deref()
                .map_or_else(|| node_hw.clone(), sanitize_public_log);
            spans.push(TraceSpan {
                span_id,
                parent_span_id,
                service: "actionrunner-rs".into(),
                operation: sanitize_public_log(&format!(
                    "stage.{}",
                    if st.name.is_empty() { &st.id } else { &st.name }
                )),
                start_offset_us: offset_us,
                duration_us: dur_us,
                self_time_us: dur_us,
                critical_path: true,
                error: st_err,
                hardware_class: st_hw,
            });
            offset_us = offset_us.saturating_add(dur_us);
        }
        if spans.is_empty() {
            spans.push(TraceSpan {
                span_id: format!("sp-{short_job}-1"),
                parent_span_id: None,
                service: "actionrunner-controller".into(),
                operation: "queue.dispatch".into(),
                start_offset_us: 0,
                duration_us: 100_000,
                self_time_us: 100_000,
                critical_path: true,
                error: false,
                hardware_class: node_hw.clone(),
            });
            offset_us = 100_000;
        }
        let duration_ms = u32::try_from((offset_us / 1_000).max(1)).unwrap_or(u32::MAX);
        let is_err = spans.iter().any(|s| s.error);
        let (cov_str, passed_t, total_t) = rec.metrics.as_ref().map_or_else(
            || ("--".into(), 0, 0),
            |m| {
                (
                    format!("{:.1}%", m.coverage_pct),
                    m.tests_passed,
                    m.tests_total,
                )
            },
        );
        let status_label = if is_err {
            "FAILED"
        } else if q_hint == "Active" {
            "RUNNING"
        } else if q_hint == "Queued" {
            "QUEUED"
        } else {
            "PASSED"
        };
        let log_msg = sanitize_public_log(&format!(
            "{repo_label} @{ref_clean} [{status_label}] stages={} tests={passed_t}/{total_t} cov={cov_str} on {node_hw}",
            rec.stages.len(),
        ));
        if matches!(self.source, DataSource::Scenario(_))
            && !self
                .observe
                .logs
                .iter()
                .any(|l| l.trace_id == trace_id && l.message == log_msg)
        {
            self.observe.logs.push(OtelLogEntry {
                timestamp_ms: 1_700_000_900_000_u64
                    .saturating_sub(u64::try_from(job_idx).unwrap_or(0) * 1_000),
                severity: if is_err {
                    LogSeverity::Error
                } else {
                    LogSeverity::Info
                },
                service: "actionrunner-rs".into(),
                span_id: Some(format!("sp-{short_job}-1")),
                trace_id: trace_id.clone(),
                message: log_msg,
            });
        }
        PurePathTrace {
            trace_id,
            root_service: "actionrunner-controller".into(),
            root_operation: root_op,
            domain: "CI".into(),
            duration_ms,
            error: is_err,
            slow_p99: duration_ms >= 30_000,
            started_epoch_ms: 1_700_000_900_000_u64
                .saturating_sub(u64::try_from(job_idx).unwrap_or(0) * 1_000),
            spans,
        }
    }

    #[allow(clippy::too_many_lines)]
    fn apply_ci_queue(&mut self, dto: CiQueueDto) -> bool {
        self.loaded = true;
        self.ensure_aux_defaults();
        let queue_depth = dto.queue_depth;
        let concurrency = dto.concurrency;
        let dto_stats = dto.stats;
        let tagged_jobs: Vec<(&str, CiQueueJobRecordDto)> = dto
            .active_jobs
            .into_iter()
            .map(|r| ("Active", r.into_unwrapped()))
            .chain(
                dto.queued_jobs
                    .into_iter()
                    .map(|r| ("Queued", r.into_unwrapped())),
            )
            .chain(
                dto.recent_jobs
                    .into_iter()
                    .map(|r| ("Completed", r.into_unwrapped())),
            )
            .collect();
        if tagged_jobs.is_empty() && dto_stats.total_jobs == 0 {
            return false;
        }
        if self.source == DataSource::Live {
            self.observe.logs.retain(|l| {
                !matches!(
                    l.trace_id.as_str(),
                    "tr-reg-taint-01" | "tr-obs-p99-07" | "tr-ci-1234" | "tr-cd-0042"
                )
            });
        }
        let prev_jobs = std::mem::take(&mut self.ci_jobs);
        let mut next_jobs = Vec::with_capacity(tagged_jobs.len());
        let mut live_traces = Vec::with_capacity(tagged_jobs.len());
        for (job_idx, (q_hint, rec)) in tagged_jobs.into_iter().enumerate() {
            if let Some(mut summary) = self.ci_job_from_record(rec.clone(), Some(q_hint)) {
                if let Some(prev) = prev_jobs.iter().find(|p| p.job_id == summary.job_id) {
                    if summary.stages.is_empty() && !prev.stages.is_empty() {
                        summary.stages.clone_from(&prev.stages);
                    }
                    if summary.raw_log_lines.is_empty() && !prev.raw_log_lines.is_empty() {
                        summary.raw_log_lines.clone_from(&prev.raw_log_lines);
                        summary.raw_log_tones.clone_from(&prev.raw_log_tones);
                        summary.total_log_lines = prev.total_log_lines;
                    }
                }
                if !next_jobs
                    .iter()
                    .any(|j: &CiJobSummary| j.job_id == summary.job_id)
                {
                    next_jobs.push(summary);
                }
            }
            if matches!(self.source, DataSource::Scenario(_)) {
                live_traces.push(self.build_ci_trace_and_log(&rec, q_hint, job_idx));
            }
        }
        let mut computed = CiQueueStats {
            queue_depth,
            concurrency,
            total_jobs: dto_stats.total_jobs,
            running_jobs: dto_stats.running_jobs,
            queued_jobs: dto_stats.queued_jobs,
            completed_jobs: dto_stats.completed_jobs,
            failed_jobs: dto_stats.failed_jobs,
            skipped_jobs: dto_stats.skipped_jobs,
            superseded_jobs: dto_stats.superseded_jobs,
        };
        if computed.total_jobs == 0 && !next_jobs.is_empty() {
            computed.total_jobs = u32::try_from(next_jobs.len()).unwrap_or(u32::MAX);
            for j in &next_jobs {
                match j.queue_state.as_str() {
                    "Active" => computed.running_jobs += 1,
                    "Queued" => computed.queued_jobs += 1,
                    "Passed" | "Completed" => computed.completed_jobs += 1,
                    "Failed" => computed.failed_jobs += 1,
                    "Skipped" => computed.skipped_jobs += 1,
                    _ => {}
                }
            }
        }
        self.ci_queue_stats = computed;
        self.ci_jobs = next_jobs;
        if matches!(self.source, DataSource::Scenario(_)) {
            if let Some(first_tr) = live_traces.first() {
                let tid = first_tr.trace_id.clone();
                for m in &mut self.observe.metrics {
                    if matches!(m.exemplar_trace_id.as_str(), "tr-obs-p99-07" | "tr-ci-1234") {
                        m.exemplar_trace_id.clone_from(&tid);
                    }
                }
            }
            for existing in std::mem::take(&mut self.observe.traces) {
                if !live_traces.iter().any(|t| t.trace_id == existing.trace_id) {
                    live_traces.push(existing);
                }
            }
            self.observe.traces = live_traces;
        }
        self.refresh_live_metrics();
        self.refresh_live_cd();
        self.refresh_live_problems();
        self.refresh_live_logs();
        self.refresh_live_smartscape();
        true
    }

    fn merge_into_live_obs_cached(&mut self, items: impl IntoIterator<Item = CachedObsLog>) {
        let incoming_vec: Vec<CachedObsLog> = items.into_iter().collect();
        let server_identities: BTreeSet<(u64, &str, &str, &str)> = incoming_vec
            .iter()
            .filter(|i| i.has_server_hash)
            .map(|i| {
                (
                    i.timestamp_ms,
                    i.service.as_str(),
                    i.trace_id.as_str(),
                    i.message.as_str(),
                )
            })
            .collect();
        if !server_identities.is_empty() {
            self.live_obs_cached.retain(|existing| {
                existing.has_server_hash
                    || existing.line_no != 0
                    || !server_identities.contains(&(
                        existing.timestamp_ms,
                        existing.service.as_str(),
                        existing.trace_id.as_str(),
                        existing.message.as_str(),
                    ))
            });
            self.window_obs_logs.retain(|existing| {
                existing.has_server_hash
                    || existing.line_no != 0
                    || !server_identities.contains(&(
                        existing.timestamp_ms,
                        existing.service.as_str(),
                        existing.trace_id.as_str(),
                        existing.message.as_str(),
                    ))
            });
        }
        let mut seen: BTreeSet<String> = self.live_obs_cached.iter().map(|l| l.k.clone()).collect();
        for item in incoming_vec {
            if seen.insert(item.k.clone()) {
                self.live_obs_cached.push(item);
            }
        }
        self.live_obs_cached.sort_by(|a, b| b.k.cmp(&a.k));
        self.live_obs_cached.truncate(OBS_LOG_WINDOW_CAPACITY);
        self.live_obs_logs = self
            .live_obs_cached
            .iter()
            .map(CachedObsLog::to_otel_entry)
            .collect();
    }

    fn apply_live_sse_cached_log(&mut self, cached: CachedObsLog) {
        self.merge_into_live_obs_cached(std::iter::once(cached.clone()));
        if self.can_cache_obs_logs() && !self.pending_cache_obs_logs.iter().any(|p| p.k == cached.k)
        {
            self.pending_cache_obs_logs.push(cached.clone());
        }
        self.obs_cached_total = self.obs_cached_total.saturating_add(1);
        if let Some(ref mut total) = self.obs_server_total_matched {
            *total = total.saturating_add(1);
        }
        let is_strictly_newer_than_head = self
            .newest_seen_live_key
            .as_ref()
            .is_none_or(|nk| &cached.k > nk);
        if is_strictly_newer_than_head {
            self.newest_seen_live_key = Some(cached.k.clone());
        }
        if self.observe.log_window.window_start_index == 0 {
            if !self.window_obs_logs.iter().any(|e| e.k == cached.k) {
                self.window_obs_logs.push(cached);
                self.window_obs_logs.sort_by(|a, b| b.k.cmp(&a.k));
                if self.window_obs_logs.len() > OBS_LOG_WINDOW_CAPACITY {
                    self.window_obs_logs.truncate(OBS_LOG_WINDOW_CAPACITY);
                    self.obs_local_has_older = true;
                }
            }
        } else if is_strictly_newer_than_head {
            self.observe.log_window.window_start_index =
                self.observe.log_window.window_start_index.saturating_add(1);
            self.observe.log_window.pending_live_count =
                self.observe.log_window.pending_live_count.saturating_add(1);
            self.observe.log_window.has_newer = true;
        }
    }

    fn refresh_live_after_sse(&mut self) {
        if !self.active_log_query && self.observe.log_window.window_start_index == 0 {
            self.refresh_live_logs();
        } else if !self.active_log_query {
            self.sync_obs_window_counters();
        }
        self.refresh_live_problems();
        self.refresh_live_smartscape();
    }

    fn refresh_live_logs(&mut self) {
        if self.source != DataSource::Live || self.active_log_query {
            return;
        }
        if self.observe.log_window.window_start_index > 0 {
            self.sync_obs_window_counters();
            return;
        }
        let mut seen_keys: BTreeSet<String> =
            self.window_obs_logs.iter().map(|w| w.k.clone()).collect();
        let mut seen_triples: BTreeSet<(u64, String, String)> = self
            .window_obs_logs
            .iter()
            .map(|w| (w.timestamp_ms, w.trace_id.clone(), w.message.clone()))
            .collect();
        for cached in &self.live_obs_cached {
            let triple = (
                cached.timestamp_ms,
                cached.trace_id.clone(),
                cached.message.clone(),
            );
            if !cached.has_server_hash && cached.line_no == 0 && seen_triples.contains(&triple) {
                continue;
            }
            if seen_keys.insert(cached.k.clone()) {
                seen_triples.insert(triple);
                self.window_obs_logs.push(cached.clone());
            }
        }
        self.window_obs_logs.sort_by(|a, b| b.k.cmp(&a.k));
        if self.window_obs_logs.len() > OBS_LOG_WINDOW_CAPACITY {
            self.window_obs_logs.truncate(OBS_LOG_WINDOW_CAPACITY);
            self.obs_local_has_older = true;
        }
        self.observe.logs = self
            .window_obs_logs
            .iter()
            .map(CachedObsLog::to_otel_entry)
            .collect();
        self.observe.log_window.has_newer = false;
        self.observe.log_window.pending_live_count = 0;
        self.sync_obs_window_counters();
    }

    fn sync_obs_window_counters(&mut self) {
        let len_u32 = u32::try_from(self.window_obs_logs.len()).unwrap_or(u32::MAX);
        self.obs_cached_total = self.obs_cached_total.max(len_u32);
        let window_end = self
            .observe
            .log_window
            .window_start_index
            .saturating_add(len_u32);
        self.observe.log_window.cached_total = self.obs_cached_total;
        self.observe.log_window.total_matched = self.obs_server_total_matched;
        self.observe.log_window.active_service = self.active_obs_service.clone();
        self.observe.log_window.active_severity = self.active_obs_severity;
        self.observe.log_window.has_older = self.obs_server_has_more
            || self.obs_local_has_older
            || self.obs_cached_total > window_end;
        self.dirty = true;
    }

    fn apply_live_head_cached_logs(
        &mut self,
        incoming: Vec<CachedObsLog>,
        page_meta: Option<(Option<String>, bool, Option<u64>)>,
    ) {
        if let Some((next_cursor, has_more, total_matched)) = page_meta {
            if let Some(total) = total_matched {
                self.obs_server_total_matched = Some(total);
            }
            let incoming_tail_k = incoming.last().map(|l| l.k.clone());
            let should_update_cursor = match (&self.obs_oldest_server_key, &incoming_tail_k) {
                (None, _) => true,
                (Some(prev_k), Some(new_k)) => new_k <= prev_k || self.window_obs_logs.is_empty(),
                (Some(_), None) => self.window_obs_logs.is_empty(),
            };
            if should_update_cursor {
                self.obs_server_next_cursor = next_cursor;
                self.obs_server_has_more = has_more;
                if let Some(k) = incoming_tail_k {
                    self.obs_oldest_server_key = Some(k);
                }
            }
        }
        if incoming.is_empty() {
            if !self.active_log_query {
                self.refresh_live_logs();
            }
            return;
        }
        let prev_newest_k = self.newest_seen_live_key.clone();
        let mut newly_arrived_count = 0_u32;
        let mut new_for_cache = Vec::new();
        let live_seen: Option<BTreeSet<(u64, &str, &str)>> = if incoming.len() > 8 {
            Some(
                self.live_obs_logs
                    .iter()
                    .map(|e| (e.timestamp_ms, e.trace_id.as_str(), e.message.as_str()))
                    .collect(),
            )
        } else {
            None
        };
        for item in &incoming {
            let matches_existing = |w: &CachedObsLog| {
                w.k == item.k
                    || (item.has_server_hash
                        && !w.has_server_hash
                        && w.line_no == 0
                        && w.timestamp_ms == item.timestamp_ms
                        && w.service == item.service
                        && w.trace_id == item.trace_id
                        && w.message == item.message)
            };
            let in_window = self.window_obs_logs.iter().any(matches_existing);
            let in_pending_cache = self.pending_cache_obs_logs.iter().any(|p| p.k == item.k);
            let in_live_cached = self.live_obs_cached.iter().any(matches_existing);
            let strictly_newer = !in_window
                && !in_live_cached
                && prev_newest_k.as_ref().is_none_or(|nk| &item.k > nk);
            if strictly_newer {
                newly_arrived_count = newly_arrived_count.saturating_add(1);
            }
            let already_in_live = in_window
                || in_pending_cache
                || in_live_cached
                || (!item.has_server_hash
                    && item.line_no == 0
                    && match &live_seen {
                        Some(set) => set.contains(&(
                            item.timestamp_ms,
                            item.trace_id.as_str(),
                            item.message.as_str(),
                        )),
                        None => self.live_obs_logs.iter().any(|e| {
                            e.timestamp_ms == item.timestamp_ms
                                && e.trace_id == item.trace_id
                                && e.message == item.message
                        }),
                    });
            if !already_in_live {
                new_for_cache.push(item.clone());
            }
        }
        if self.can_cache_obs_logs() && !new_for_cache.is_empty() {
            self.pending_cache_obs_logs.extend(new_for_cache);
        }
        if let Some(top) = incoming.iter().map(|i| &i.k).max() {
            if self.newest_seen_live_key.as_ref().is_none_or(|nk| top > nk) {
                self.newest_seen_live_key = Some(top.clone());
            }
        }
        self.merge_into_live_obs_cached(incoming.iter().cloned());

        if self.observe.log_window.window_start_index == 0 {
            let mut seen: BTreeSet<String> =
                self.window_obs_logs.iter().map(|l| l.k.clone()).collect();
            for item in incoming {
                if seen.insert(item.k.clone()) {
                    self.window_obs_logs.push(item);
                }
            }
            self.window_obs_logs.sort_by(|a, b| b.k.cmp(&a.k));
            if self.window_obs_logs.len() > OBS_LOG_WINDOW_CAPACITY {
                self.window_obs_logs.truncate(OBS_LOG_WINDOW_CAPACITY);
                self.obs_local_has_older = true;
            }
            if !self.active_log_query {
                self.refresh_live_logs();
            }
        } else if newly_arrived_count > 0 {
            self.observe.log_window.window_start_index = self
                .observe
                .log_window
                .window_start_index
                .saturating_add(newly_arrived_count);
            self.observe.log_window.pending_live_count = self
                .observe
                .log_window
                .pending_live_count
                .saturating_add(newly_arrived_count);
            self.observe.log_window.has_newer = true;
            self.obs_cached_total = self.obs_cached_total.saturating_add(newly_arrived_count);
            if !self.active_log_query {
                self.sync_obs_window_counters();
            }
        }
    }

    fn sync_search_window_slice(&mut self) {
        let rel_start = (self.observe.log_window.window_start_index as usize)
            .saturating_sub(self.search_archive_base_index)
            .min(self.search_archive_logs.len());
        let rel_end = (rel_start + OBS_LOG_WINDOW_CAPACITY).min(self.search_archive_logs.len());
        self.search_window_logs = self.search_archive_logs[rel_start..rel_end].to_vec();
        self.observe.logs = self
            .search_window_logs
            .iter()
            .map(CachedObsLog::to_otel_entry)
            .collect();
        self.observe.log_window.search_active = true;
        self.observe.log_window.active_service = self.active_obs_service.clone();
        self.observe.log_window.active_severity = self.active_obs_severity;
        self.observe.log_window.has_newer = self.observe.log_window.window_start_index > 0;
        self.observe.log_window.has_older =
            (rel_end < self.search_archive_logs.len()) || self.search_has_more;
        self.observe.log_window.total_matched = self.search_total_matched;
        let abs_cached = self
            .search_archive_base_index
            .saturating_add(self.search_archive_logs.len());
        self.observe.log_window.cached_total = u32::try_from(abs_cached).unwrap_or(u32::MAX);
        self.dirty = true;
    }

    fn apply_search_logs_page(&mut self, page: ObsLogsPageDto, append: bool) {
        let normalized = self.normalize_cached_logs(page.logs);
        self.active_log_query = true;
        self.observe.log_window.search_active = true;
        self.observe.log_window.loading_older = false;
        self.observe.log_window.loading_newer = false;
        if append {
            let mut seen: BTreeSet<String> = self
                .search_archive_logs
                .iter()
                .map(|l| l.k.clone())
                .collect();
            for item in normalized {
                if seen.insert(item.k.clone()) {
                    self.search_archive_logs.push(item);
                }
            }
            self.search_archive_logs.sort_by(|a, b| b.k.cmp(&a.k));
            if self.search_archive_logs.len() > OBS_SEARCH_ARCHIVE_CAPACITY {
                let drop_top = self.search_archive_logs.len() - OBS_SEARCH_ARCHIVE_CAPACITY;
                self.search_archive_logs.drain(0..drop_top);
                self.search_archive_base_index =
                    self.search_archive_base_index.saturating_add(drop_top);
            }
            let abs_end = self
                .search_archive_base_index
                .saturating_add(self.search_archive_logs.len());
            let next_start = abs_end
                .saturating_sub(OBS_LOG_WINDOW_CAPACITY)
                .max(self.observe.log_window.window_start_index as usize)
                .max(self.search_archive_base_index);
            self.observe.log_window.window_start_index =
                u32::try_from(next_start).unwrap_or(u32::MAX);
        } else {
            self.search_archive_logs = normalized;
            self.search_archive_logs.sort_by(|a, b| b.k.cmp(&a.k));
            self.search_archive_logs
                .truncate(OBS_SEARCH_ARCHIVE_CAPACITY);
            self.search_archive_base_index = 0;
            self.observe.log_window.window_start_index = 0;
            self.observe.log_window.pending_live_count = 0;
        }
        self.search_next_cursor = page.next_cursor;
        self.search_has_more = page.has_more;
        self.search_total_matched = page.total_matched;
        self.sync_search_window_slice();
    }

    /// Merge older logs loaded from IndexedDB or server cursor pagination into the 500-line window.
    pub fn apply_obs_logs_older_items(&mut self, items: Vec<CachedObsLog>, idb_total: Option<u32>) {
        if self.active_log_query {
            self.observe.log_window.loading_older = false;
            return;
        }
        let normalized = self.normalize_cached_logs(items);
        let mut seen: BTreeSet<String> = self.window_obs_logs.iter().map(|l| l.k.clone()).collect();
        for item in normalized {
            if seen.insert(item.k.clone()) {
                self.window_obs_logs.push(item);
            }
        }
        self.window_obs_logs.sort_by(|a, b| b.k.cmp(&a.k));
        if self.window_obs_logs.len() > OBS_LOG_WINDOW_CAPACITY {
            let drop_top = self.window_obs_logs.len() - OBS_LOG_WINDOW_CAPACITY;
            self.window_obs_logs.drain(0..drop_top);
            self.observe.log_window.window_start_index = self
                .observe
                .log_window
                .window_start_index
                .saturating_add(u32::try_from(drop_top).unwrap_or(u32::MAX));
            self.observe.log_window.has_newer = true;
        }
        if let Some(total) = idb_total {
            self.obs_cached_total = total;
        }
        self.observe.log_window.loading_older = false;
        self.observe.logs = self
            .window_obs_logs
            .iter()
            .map(CachedObsLog::to_otel_entry)
            .collect();
        self.sync_obs_window_counters();
    }

    /// Merge newer logs loaded from IndexedDB into the 500-line sliding window.
    pub fn apply_obs_logs_newer_items(&mut self, items: Vec<CachedObsLog>, idb_total: Option<u32>) {
        if self.active_log_query {
            self.observe.log_window.loading_newer = false;
            return;
        }
        let normalized = self.normalize_cached_logs(items);
        let prev_top = self.window_obs_logs.first().map(|l| l.k.clone());
        let mut seen: BTreeSet<String> = self.window_obs_logs.iter().map(|l| l.k.clone()).collect();
        let mut added_above = 0_u32;
        for item in normalized {
            if seen.insert(item.k.clone()) {
                if prev_top.as_ref().is_none_or(|top| &item.k > top) {
                    added_above = added_above.saturating_add(1);
                }
                self.window_obs_logs.push(item);
            }
        }
        self.window_obs_logs.sort_by(|a, b| b.k.cmp(&a.k));
        if self.window_obs_logs.len() > OBS_LOG_WINDOW_CAPACITY {
            self.window_obs_logs.truncate(OBS_LOG_WINDOW_CAPACITY);
            self.obs_local_has_older = true;
        }
        if let Some(total) = idb_total {
            self.obs_cached_total = total;
        }
        let next_start = self
            .observe
            .log_window
            .window_start_index
            .saturating_sub(added_above);
        let at_head = added_above == 0
            || next_start == 0
            || self
                .newest_seen_live_key
                .as_ref()
                .is_some_and(|nk| self.window_obs_logs.first().is_some_and(|top| &top.k >= nk));
        if at_head {
            self.observe.log_window.window_start_index = 0;
            self.observe.log_window.has_newer = false;
            self.observe.log_window.pending_live_count = 0;
        } else {
            self.observe.log_window.window_start_index = next_start;
            self.observe.log_window.has_newer = true;
            self.observe.log_window.pending_live_count = self
                .observe
                .log_window
                .pending_live_count
                .saturating_sub(added_above);
        }
        self.observe.log_window.loading_newer = false;
        self.observe.logs = self
            .window_obs_logs
            .iter()
            .map(CachedObsLog::to_otel_entry)
            .collect();
        self.sync_obs_window_counters();
    }

    /// Jump the live window back to the newest `<= 500` entries.
    pub fn apply_obs_logs_latest_items(
        &mut self,
        items: Vec<CachedObsLog>,
        idb_total: Option<u32>,
    ) {
        if self.active_log_query {
            self.observe.log_window.loading_older = false;
            self.observe.log_window.loading_newer = false;
            return;
        }
        let normalized = self.normalize_cached_logs(items);
        self.window_obs_logs.clear();
        let mut seen = BTreeSet::new();
        let mut seen_triples = BTreeSet::new();
        for item in normalized {
            let triple = (
                item.timestamp_ms,
                item.trace_id.clone(),
                item.message.clone(),
            );
            if seen.insert(item.k.clone()) {
                seen_triples.insert(triple);
                self.window_obs_logs.push(item);
            }
        }
        for cached in &self.live_obs_cached {
            let triple = (
                cached.timestamp_ms,
                cached.trace_id.clone(),
                cached.message.clone(),
            );
            if !cached.has_server_hash && cached.line_no == 0 && seen_triples.contains(&triple) {
                continue;
            }
            if seen.insert(cached.k.clone()) {
                seen_triples.insert(triple);
                self.window_obs_logs.push(cached.clone());
            }
        }
        self.window_obs_logs.sort_by(|a, b| b.k.cmp(&a.k));
        if self.window_obs_logs.len() > OBS_LOG_WINDOW_CAPACITY {
            self.window_obs_logs.truncate(OBS_LOG_WINDOW_CAPACITY);
            self.obs_local_has_older = true;
        }
        if let Some(top) = self.window_obs_logs.first() {
            if self
                .newest_seen_live_key
                .as_ref()
                .is_none_or(|nk| &top.k > nk)
            {
                self.newest_seen_live_key = Some(top.k.clone());
            }
        }
        if let Some(total) = idb_total {
            self.obs_cached_total = total;
        }
        self.observe.log_window.window_start_index = 0;
        self.observe.log_window.has_newer = false;
        self.observe.log_window.pending_live_count = 0;
        self.observe.log_window.loading_older = false;
        self.observe.log_window.loading_newer = false;
        self.observe.logs = self
            .window_obs_logs
            .iter()
            .map(CachedObsLog::to_otel_entry)
            .collect();
        self.sync_obs_window_counters();
    }

    fn refresh_live_smartscape(&mut self) {
        if self.source != DataSource::Live {
            return;
        }
        self.observe.smartscape_nodes = self.live_smartscape_nodes.clone();
        self.observe.smartscape_edges = self.live_smartscape_edges.clone();
    }

    fn refresh_live_metrics(&mut self) {
        if self.source != DataSource::Live {
            return;
        }
        self.observe.metrics = self.live_obs_metrics.clone();
    }

    fn refresh_live_problems(&mut self) {
        if self.source != DataSource::Live {
            return;
        }
        self.observe.problems = self.live_obs_problems.clone();
    }

    #[allow(clippy::too_many_lines)]
    fn refresh_live_cd(&mut self) {
        if self.source != DataSource::Live || self.registry.canaries.is_empty() {
            return;
        }
        let repo_keys: Vec<RepoId> = self.repos.keys().cloned().collect();
        for c in &mut self.registry.canaries {
            if let Some(matched) = repo_keys.iter().find(|id| {
                service_matches_repo(&c.repo.repo, &id.repo)
                    || service_matches_repo(&c.service, &id.repo)
            }) {
                c.repo = matched.clone();
            }
            if matches!(self.source, DataSource::Scenario(_))
                && !c.trace_id.is_empty()
                && !self.observe.traces.iter().any(|t| t.trace_id == c.trace_id)
            {
                let is_err = matches!(
                    c.state,
                    CanaryBundleState::Tainted | CanaryBundleState::RolledBack
                );
                let short_id: String = c.trace_id.chars().take(6).collect();
                self.observe.traces.push(PurePathTrace {
                    trace_id: c.trace_id.clone(),
                    root_service: "muregist".into(),
                    root_operation: format!("canary.promote ({}) {}", c.service, c.artifact_digest),
                    domain: "REGISTRY".into(),
                    duration_ms: 840,
                    error: is_err,
                    slow_p99: false,
                    started_epoch_ms: 1_700_000_800_000,
                    spans: vec![
                        TraceSpan {
                            span_id: format!("sp-reg-{short_id}-1"),
                            parent_span_id: None,
                            service: "muregist".into(),
                            operation: format!("cas.verify_blob ({})", c.artifact_digest),
                            start_offset_us: 0,
                            duration_us: 180_000,
                            self_time_us: 180_000,
                            critical_path: true,
                            error: false,
                            hardware_class: "node-b (CAS)".into(),
                        },
                        TraceSpan {
                            span_id: format!("sp-reg-{short_id}-2"),
                            parent_span_id: Some(format!("sp-reg-{short_id}-1")),
                            service: "muconde-controller".into(),
                            operation: format!("it.gate.verify ({})", c.deployment_id),
                            start_offset_us: 180_000,
                            duration_us: 480_000,
                            self_time_us: 480_000,
                            critical_path: true,
                            error: is_err,
                            hardware_class: "worker-riscv64 (K3)".into(),
                        },
                        TraceSpan {
                            span_id: format!("sp-reg-{short_id}-3"),
                            parent_span_id: Some(format!("sp-reg-{short_id}-2")),
                            service: "muregist".into(),
                            operation: format!("canary.status ({})", c.state.label()),
                            start_offset_us: 660_000,
                            duration_us: 180_000,
                            self_time_us: 180_000,
                            critical_path: true,
                            error: is_err,
                            hardware_class: "node-b (DuckDB)".into(),
                        },
                    ],
                });
            }
        }
        let canaries = self.registry.canaries.clone();
        for c in &canaries {
            let repo_id = c.repo.clone();
            let outcome = match c.state {
                CanaryBundleState::Promoted => GateOutcome::Promoted,
                CanaryBundleState::Tainted => GateOutcome::Tainted,
                CanaryBundleState::RolledBack => GateOutcome::RolledBack,
                CanaryBundleState::Candidate => GateOutcome::Pending,
            };
            let job_stages = self
                .ci_jobs
                .iter()
                .find(|j| {
                    (service_matches_repo(&j.repo.repo, &repo_id.repo)
                        || service_matches_repo(&j.repo.repo, &c.service))
                        && !j.stages.is_empty()
                })
                .map(|j| j.stages.clone());
            let tests: Vec<GateTest> = if let Some(stages) = job_stages {
                stages
                    .into_iter()
                    .map(|st| GateTest {
                        name: format!("it_{}", st.id.replace('-', "_")),
                        critical: true,
                        state: match st.state {
                            StageState::Passed => TestState::Passed,
                            StageState::Failed => TestState::Failed,
                            StageState::Running => TestState::Running,
                            StageState::Pending | StageState::Skipped => TestState::Pending,
                        },
                        duration_ms: st.duration_secs.saturating_mul(1_000).max(420),
                        crate_name: Some(repo_id.repo.clone()),
                        log_excerpt: Some(format!(
                            "stage {} verified on {} (exit {})",
                            st.name,
                            st.assigned_node.as_deref().unwrap_or("fabric-worker"),
                            st.exit_code
                        )),
                    })
                    .collect()
            } else if matches!(self.source, DataSource::Scenario(_)) {
                [
                    ("it_fmt_check", 420),
                    ("it_clippy_strict", 1_180),
                    ("it_unit_suite", 2_410),
                    ("it_security_audit", 640),
                ]
                .into_iter()
                .map(|(name, dur)| GateTest {
                    name: name.into(),
                    critical: true,
                    state: if outcome == GateOutcome::Tainted {
                        TestState::Failed
                    } else {
                        TestState::Passed
                    },
                    duration_ms: dur,
                    crate_name: Some(repo_id.repo.clone()),
                    log_excerpt: Some(format!("checkpoint {name}: status ok (exit 0)")),
                })
                .collect()
            } else {
                Vec::new()
            };
            let gate = if let Some(existing) = self.gates.get(&c.deployment_id) {
                existing.clone()
            } else if matches!(self.source, DataSource::Scenario(_)) {
                DeploymentGate {
                    deployment_id: c.deployment_id.clone(),
                    repo: repo_id.clone(),
                    service: c.service.clone(),
                    artifact_digest: c.artifact_digest.clone(),
                    target_node: "node-b".into(),
                    staged_slot: Slot::B,
                    restore_slot: Slot::A,
                    lease_expires_epoch_ms: 180_000,
                    outcome,
                    rollback_reason: None,
                    tainted: outcome == GateOutcome::Tainted,
                    tests,
                }
            } else {
                continue;
            };
            let summary = gate.summary();
            self.gates.insert(c.deployment_id.clone(), gate);
            self.latest
                .entry(repo_id.clone())
                .or_insert_with(|| c.deployment_id.clone());
            let hist = self.history.entry(repo_id.clone()).or_default();
            if let Some(existing) = hist.iter_mut().find(|h| h.deployment_id == c.deployment_id) {
                *existing = summary;
            } else {
                hist.push(summary);
            }
            self.refresh_cd(&c.deployment_id);
        }
        if matches!(self.source, DataSource::Scenario(_)) && self.leases.is_empty() {
            self.leases = canaries
                .iter()
                .map(|c| {
                    let short = c.deployment_id.trim_start_matches("dep-");
                    CdLease {
                        lease_id: format!("lse-{short}"),
                        deployment_id: c.deployment_id.clone(),
                        target_node: "node-b".into(),
                        service: c.service.clone(),
                        artifact_digest: c.artifact_digest.clone(),
                        active_slot: Slot::B,
                        candidate_slot: Slot::B,
                        ttl_remaining_ms: 180_000,
                        promoted: c.state == CanaryBundleState::Promoted,
                    }
                })
                .collect();
        }
        self.refresh_live_smartscape();
    }

    fn summary(&mut self, s: &RepoSummaryDto) -> bool {
        let repo_id = RepoId::new(&s.owner, &s.repo);
        if let Some(job_id) = s.latest_job_id {
            self.record_job_id_str(job_id, "", &s.commit_sha);
        }
        for h in &s.history {
            self.record_job_id_str(h.job_id, "", &h.commit_sha);
        }
        let subs: Vec<SubmoduleRef> = s
            .submodules
            .iter()
            .map(|sub| SubmoduleRef {
                path: sub.path.clone(),
                repo: RepoId::new(&sub.owner, &sub.repo),
                pinned_sha: sub.pinned_sha.clone(),
            })
            .collect();
        let parents: Vec<ParentRef> = s
            .parents
            .iter()
            .map(|p| ParentRef {
                repo: RepoId::new(&p.owner, &p.repo),
                path: p.path.clone(),
            })
            .collect();
        let Some(r) = self.repos.get_mut(&repo_id) else {
            return false;
        };
        r.status = s.status;
        r.score = s.score.min(100);
        r.coverage_bp = pct_to_bp(s.coverage);
        r.bench_delta_bp = signed_pct_to_bp(s.bench_delta);
        r.latest_job_id = s.latest_job_id.or(r.latest_job_id);
        let hist: Vec<u32> = if !s.recent_scores.is_empty() {
            s.recent_scores.iter().map(|v| (*v).min(100)).collect()
        } else {
            s.history.iter().map(|h| h.score.min(100)).collect()
        };
        if !hist.is_empty() {
            r.history_scores = hist;
        }
        r.tests_passed = s.tests_passed;
        r.tests_total = s.tests_total;
        r.clippy_warnings = s.clippy_warnings;
        r.advisories_count = s.advisories_count;
        if let Some(ref b) = s.bench_summary {
            r.bench_summary = b.clone();
        }
        if let Some(ref g) = s.letter_grade {
            r.letter_grade = g.clone();
        }
        if !subs.is_empty() {
            r.submodules.clone_from(&subs);
        }
        if !parents.is_empty() {
            r.parents = parents;
        }
        if let Some(topo) = self.topologies.get_mut(&repo_id) {
            if !subs.is_empty() {
                topo.t.submodules.clone_from(&subs);
            }
        }
        // Populate reverse parent pointers on child submodule repos so C5/C3 show parent links.
        for sub in subs {
            if let Some(child_repo) = self.repos.get_mut(&sub.repo) {
                let pref = ParentRef {
                    repo: repo_id.clone(),
                    path: sub.path,
                };
                if !child_repo.parents.contains(&pref) {
                    child_repo.parents.push(pref);
                }
            }
        }
        true
    }

    fn sanitize_ci_node(&self, node: Option<String>) -> Option<String> {
        node.map(|n| format_log_for_auth(&n, &self.auth, POLICY_CI_UNREDACTED_READ))
    }

    fn topology(&mut self, d: TopologyDto) -> bool {
        self.loaded = true;
        self.ensure_aux_defaults();
        let repo = RepoId::new(&d.owner, &d.repo);
        let stations: Vec<Station> = d
            .stations
            .into_iter()
            .map(|s| Station {
                label: compact_station_label(&s.id, &s.label),
                id: s.id,
            })
            .collect();
        let n = stations.len();
        let mut branches: Vec<Branch> = d
            .branches
            .into_iter()
            .filter(|b| b.ref_name != d.default_branch)
            .map(|b| {
                let is_live = b.live && !matches!(b.pr_state, PrState::Merged | PrState::Closed);
                Branch {
                    fork_stage: station_index(&stations, &b.fork_stage),
                    ref_name: b.ref_name,
                    base_ref: b.base_ref,
                    pr_state: b.pr_state,
                    pr_number: b.pr_number,
                    last_job: b.last_job,
                    phase: SidingPhase::Active,
                    live: is_live,
                    push_count: b.push_count.max(1),
                    updated_at_ms: b.updated_at_ms,
                }
            })
            .collect();
        branches.sort_by(|a, b| a.ref_name.cmp(&b.ref_name));
        branches.dedup_by(|a, b| a.ref_name == b.ref_name);
        let mut pr_by_ref: BTreeMap<String, u32> = BTreeMap::new();
        for b in &branches {
            if let Some(num) = b.pr_number {
                pr_by_ref.insert(b.ref_name.clone(), num);
            }
        }
        let mut trains: Vec<Train> = Vec::with_capacity(d.trains.len());
        for t in d.trains {
            self.record_job_id_str(t.job_id, "", &t.commit_sha);
            let mut states = t.stage_states;
            states.resize(n, StageState::Pending);
            let mut stage_nodes: Vec<Option<String>> = t
                .stage_nodes
                .into_iter()
                .map(|node| self.sanitize_ci_node(node))
                .collect();
            stage_nodes.resize(n, None);
            let clean_node = self.sanitize_ci_node(t.node_id);
            let tr = Train {
                job_id: t.job_id,
                stage: station_index(&stations, &t.stage),
                node_lost: self.node_offline(clean_node.as_deref()),
                ref_name: t.ref_name,
                stage_states: states,
                stage_nodes,
                node_id: clean_node,
                commit_sha: t.commit_sha.clone(),
                queued_at_ms: t.queued_at_ms,
            };
            if tr.job_id > 0 && !self.ci_jobs.iter().any(|j| j.job_id == tr.job_id) {
                let job_id_str = if self.job_id_strings.contains_key(&tr.job_id) {
                    self.resolve_job_id_str(tr.job_id)
                } else {
                    format!("job-{}", format_job_id(tr.job_id))
                };
                let repo_score = self.repos.get(&repo);
                let is_scenario = matches!(self.source, DataSource::Scenario(_));
                let stages: Vec<CiJobStage> = stations
                    .iter()
                    .enumerate()
                    .map(|(idx, st)| {
                        let state = tr
                            .stage_states
                            .get(idx)
                            .copied()
                            .unwrap_or(StageState::Pending);
                        let stage_node = tr
                            .stage_nodes
                            .get(idx)
                            .and_then(|n| n.clone())
                            .or_else(|| tr.node_id.clone());
                        CiJobStage {
                            id: st.id.clone(),
                            name: st.label.clone(),
                            assigned_node: stage_node,
                            threads: if is_scenario { 6 } else { 0 },
                            state,
                            duration_secs: if is_scenario && state == StageState::Passed {
                                12
                            } else {
                                0
                            },
                            exit_code: i32::from(state == StageState::Failed),
                            skip_reason: None,
                            ..CiJobStage::default()
                        }
                    })
                    .collect();
                let queue_state = if tr.failed() {
                    "Failed".into()
                } else if stages.iter().any(|s| s.state == StageState::Running) {
                    "Active".into()
                } else {
                    "Passed".into()
                };
                let elapsed_secs: u64 = stages.iter().map(|s| s.duration_secs).sum();
                self.ci_jobs.push(CiJobSummary {
                    job_id: tr.job_id,
                    job_id_str,
                    repo: repo.clone(),
                    ref_name: tr.ref_name.clone(),
                    commit_sha: t.commit_sha,
                    queue_state,
                    elapsed_secs,
                    wait_secs: 0,
                    quality_score: repo_score.map_or(0, |r| r.score),
                    coverage_bp: repo_score.map_or(0, |r| r.coverage_bp),
                    tests_passed: u32::try_from(
                        stages
                            .iter()
                            .filter(|s| s.state == StageState::Passed)
                            .count(),
                    )
                    .unwrap_or(0),
                    tests_total: u32::try_from(stages.len()).unwrap_or(0),
                    benchmark_summary: String::new(),
                    stages,
                    raw_log_lines: self.job_logs.get(&tr.job_id).cloned().unwrap_or_default(),
                    raw_log_tones: self
                        .job_log_tones
                        .get(&tr.job_id)
                        .cloned()
                        .unwrap_or_default(),
                    total_log_lines: self.job_log_totals.get(&tr.job_id).copied().unwrap_or(0),
                    ..CiJobSummary::default()
                });
            }
            trains.push(tr);
        }
        trains.sort_by_key(|t| t.job_id);
        trains.dedup_by_key(|t| t.job_id);
        let prev_rev = self.topologies.get(&repo).map_or(0, |t| t.t.fabric_rev);
        let submodules = self
            .repos
            .get(&repo)
            .map(|r| r.submodules.clone())
            .unwrap_or_default();
        let push_history: Vec<PushRunSummary> = if d.push_history.is_empty() {
            trains
                .iter()
                .map(|tr| PushRunSummary {
                    job_id: tr.job_id,
                    ref_name: tr.ref_name.clone(),
                    commit_sha: tr.commit_sha.clone(),
                    status: if tr.failed() {
                        StageState::Failed
                    } else if tr.stage_states.contains(&StageState::Running) {
                        StageState::Running
                    } else {
                        StageState::Passed
                    },
                    pr_number: pr_by_ref.get(&tr.ref_name).copied(),
                    queued_at_ms: tr.queued_at_ms,
                })
                .collect()
        } else {
            d.push_history
                .into_iter()
                .map(|p| PushRunSummary {
                    job_id: p.job_id,
                    ref_name: p.ref_name,
                    commit_sha: p.commit_sha,
                    status: p.status,
                    pr_number: p.pr_number,
                    queued_at_ms: p.queued_at_ms,
                })
                .collect()
        };
        let topo = RepoTopology {
            repo: repo.clone(),
            submodule: None,
            default_branch: d.default_branch,
            stations,
            branches,
            trains,
            push_history,
            submodules,
            fabric_rev: d.fabric_rev.max(prev_rev),
            submodule_bump_pending: false,
        };
        self.topologies.insert(
            repo,
            Topo {
                t: topo,
                head_sha: d.head_sha,
            },
        );
        true
    }

    fn node_offline(&self, node: Option<&str>) -> bool {
        node.and_then(|n| self.nodes.get(n))
            .is_some_and(|n| !n.online)
    }

    fn topo_mut(&mut self, owner: &str, repo: &str, server_rev: u64) -> Option<&mut RepoTopology> {
        let topo = &mut self.topologies.get_mut(&RepoId::new(owner, repo))?.t;
        topo.fabric_rev = server_rev.max(topo.fabric_rev + 1);
        Some(topo)
    }

    fn branch_created(&mut self, e: &BranchCreatedDto) -> bool {
        let Some(t) = self
            .topologies
            .get_mut(&RepoId::new(&e.owner, &e.repo))
            .map(|t| &mut t.t)
        else {
            return false;
        };
        if e.ref_name == t.default_branch || t.branches.iter().any(|b| b.ref_name == e.ref_name) {
            return false;
        }
        let fork_stage = station_index(&t.stations, &e.fork_stage);
        t.fabric_rev = e.fabric_rev.max(t.fabric_rev + 1);
        upsert_sorted(
            &mut t.branches,
            Branch {
                ref_name: e.ref_name.clone(),
                base_ref: e.base_ref.clone(),
                fork_stage,
                pr_state: PrState::None,
                pr_number: None,
                last_job: None,
                phase: SidingPhase::UnderConstruction,
                live: true,
                push_count: 1,
                updated_at_ms: 0,
            },
            |b| b.ref_name.clone(),
        );
        true
    }

    fn start_fade(t: &mut RepoTopology, r: &str, reason: FadeReason, now_ms: u64) -> bool {
        let Some(b) = t.branches.iter_mut().find(|b| b.ref_name == r) else {
            return false;
        };
        if matches!(b.phase, SidingPhase::Fading { .. }) {
            return false;
        }
        b.phase = SidingPhase::Fading {
            reason,
            since_epoch_ms: now_ms,
        };
        true
    }

    fn branch_deleted(&mut self, e: &BranchDeletedDto, now_ms: u64) -> bool {
        let Some(t) = self
            .topologies
            .get_mut(&RepoId::new(&e.owner, &e.repo))
            .map(|t| &mut t.t)
        else {
            return false;
        };
        let is_merged = e.merged
            || t.branches
                .iter()
                .find(|b| b.ref_name == e.ref_name)
                .is_some_and(|b| b.pr_state == PrState::Merged);
        let reason = if is_merged {
            if let Some(b) = t.branches.iter_mut().find(|b| b.ref_name == e.ref_name) {
                b.pr_state = PrState::Merged;
                b.live = false;
            }
            FadeReason::Merged
        } else {
            if let Some(b) = t.branches.iter_mut().find(|b| b.ref_name == e.ref_name) {
                b.live = false;
            }
            FadeReason::Deleted
        };
        let changed = Self::start_fade(t, &e.ref_name, reason, now_ms);
        if changed {
            t.fabric_rev = e.fabric_rev.max(t.fabric_rev + 1);
        }
        changed
    }

    fn pr_state(&mut self, e: &PrStateChangedDto, now_ms: u64) -> bool {
        let Some(t) = self.topo_mut(&e.owner, &e.repo, e.fabric_rev) else {
            return false;
        };
        let Some(b) = t.branches.iter_mut().find(|b| b.ref_name == e.ref_name) else {
            return false;
        };
        b.pr_state = e.pr_state;
        if let Some(num) = e.pr_number.and_then(|n| u32::try_from(n).ok()) {
            b.pr_number = Some(num);
        }
        b.live = !matches!(e.pr_state, PrState::Merged | PrState::Closed);
        if e.pr_state == PrState::Merged {
            Self::start_fade(t, &e.ref_name, FadeReason::Merged, now_ms);
        }
        true
    }

    fn job_stage(&mut self, e: &JobStageChangedDto) -> bool {
        let repo_id = RepoId::new(&e.owner, &e.repo);
        let clean_node = self.sanitize_ci_node(e.node_id.clone());
        let node_lost = self.node_offline(clean_node.as_deref());
        let mut changed = false;
        let mut default_train_status = None;
        if let Some(t) = self.topologies.get_mut(&repo_id).map(|t| &mut t.t) {
            if t.trains
                .iter()
                .any(|tr| tr.ref_name == e.ref_name && tr.job_id > e.job_id)
            {
                return false;
            }
            let n = t.stations.len();
            let stage = station_index(&t.stations, &e.stage);
            let prev_train = t.trains.iter().find(|tr| tr.job_id == e.job_id);
            let mut states = prev_train.map_or_else(
                || vec![StageState::Pending; n],
                |tr| tr.stage_states.clone(),
            );
            let mut stage_nodes = prev_train.map_or_else(
                || vec![None; n],
                |tr| {
                    let mut v = tr.stage_nodes.clone();
                    v.resize(n, None);
                    v
                },
            );
            let commit_sha = prev_train.map_or_else(String::new, |tr| tr.commit_sha.clone());
            let queued_at_ms = prev_train.map_or(0, |tr| tr.queued_at_ms);
            if e.stage_states.is_empty() {
                if let Some(slot) = usize::try_from(stage).ok().and_then(|i| states.get_mut(i)) {
                    *slot = e.state;
                }
            } else {
                states.clone_from(&e.stage_states);
                states.resize(n, StageState::Pending);
            }
            if clean_node.is_some() {
                if let Some(slot) = usize::try_from(stage)
                    .ok()
                    .and_then(|i| stage_nodes.get_mut(i))
                {
                    *slot = clean_node.clone();
                }
            }
            t.trains
                .retain(|tr| tr.ref_name != e.ref_name || tr.job_id == e.job_id);
            let train = Train {
                job_id: e.job_id,
                ref_name: e.ref_name.clone(),
                stage,
                stage_states: states,
                stage_nodes,
                node_id: clean_node.clone(),
                node_lost,
                commit_sha,
                queued_at_ms,
            };
            if e.ref_name == t.default_branch {
                default_train_status = Some(train_status(&train));
            } else if let Some(b) = t.branches.iter_mut().find(|b| b.ref_name == e.ref_name) {
                if b.last_job != Some(e.job_id) {
                    b.push_count = b.push_count.saturating_add(1);
                }
                b.last_job = Some(e.job_id);
                if b.phase == SidingPhase::UnderConstruction && clean_node.is_some() {
                    b.phase = SidingPhase::Active;
                }
            } else {
                upsert_sorted(
                    &mut t.branches,
                    Branch {
                        ref_name: e.ref_name.clone(),
                        base_ref: t.default_branch.clone(),
                        fork_stage: 0,
                        pr_state: PrState::None,
                        pr_number: None,
                        last_job: Some(e.job_id),
                        phase: SidingPhase::Active,
                        live: true,
                        push_count: 1,
                        updated_at_ms: 0,
                    },
                    |b| b.ref_name.clone(),
                );
            }
            upsert_sorted(&mut t.trains, train, |tr| tr.job_id);
            t.fabric_rev = e.fabric_rev.max(t.fabric_rev + 1);
            changed = true;
        }
        if let Some(r) = self.repos.get_mut(&repo_id) {
            if r.latest_job_id.is_none_or(|j| j <= e.job_id) {
                r.latest_job_id = Some(e.job_id);
            }
            if let Some(s) = default_train_status {
                r.status = s;
            }
            changed = true;
        }
        if let Some(j) = self.ci_jobs.iter_mut().find(|j| j.job_id == e.job_id) {
            let mut matched = false;
            for st in &mut j.stages {
                if st.id == e.stage || st.name == e.stage {
                    st.state = e.state;
                    if clean_node.is_some() {
                        st.assigned_node.clone_from(&clean_node);
                    }
                    matched = true;
                }
            }
            if !matched && !e.stage.is_empty() {
                j.stages.push(CiJobStage {
                    id: e.stage.clone(),
                    name: e.stage.clone(),
                    assigned_node: clean_node,
                    threads: 0,
                    state: e.state,
                    duration_secs: 0,
                    exit_code: i32::from(e.state == StageState::Failed),
                    skip_reason: None,
                    ..CiJobStage::default()
                });
            }
            if j.stages.iter().any(|s| s.state == StageState::Failed) {
                j.queue_state = "Failed".into();
            } else if j.stages.iter().any(|s| s.state == StageState::Running) {
                j.queue_state = "Active".into();
            } else if !j.stages.is_empty() && j.stages.iter().all(|s| s.state == StageState::Passed)
            {
                j.queue_state = "Passed".into();
            }
            self.refresh_live_problems();
            changed = true;
        }
        changed
    }

    fn node_membership(&mut self, e: &NodeMembershipChangedDto) -> bool {
        let clean_id = sanitize_public_log(&e.node_id);
        let node = if let Some(mut existing) = self.nodes.get(&clean_id).cloned() {
            existing.online = e.online;
            existing
        } else {
            FabricNode::new(clean_id.clone(), e.online)
        };
        let changed = self.nodes.get(&clean_id) != Some(&node);
        self.nodes.insert(clean_id.clone(), node);
        for topo in self.topologies.values_mut() {
            let mut touched = false;
            for tr in &mut topo.t.trains {
                if tr.node_id.as_deref() == Some(clean_id.as_str()) && tr.node_lost == e.online {
                    tr.node_lost = !e.online;
                    touched = true;
                }
            }
            if touched {
                topo.t.fabric_rev = e.fabric_rev.max(topo.t.fabric_rev + 1);
            }
        }
        changed
    }

    fn select_application(&mut self, app: Option<String>) -> bool {
        let next = app.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());
        let changed = self.selected_application != next;
        self.selected_application = next;
        changed
    }

    fn summary_from_dto(&self, d: &DeploymentDto) -> DeploymentSummary {
        self.gates.get(&d.deployment_id).map_or_else(
            || DeploymentSummary {
                deployment_id: d.deployment_id.clone(),
                artifact_digest: d.artifact_digest.clone(),
                it_passed: d.it_passed,
                it_total: d.it_total,
                outcome: d.outcome,
            },
            DeploymentGate::summary,
        )
    }

    fn deployment_gate_from_dto(&self, d: &DeploymentDto) -> DeploymentGate {
        if let Some(existing) = self.gates.get(&d.deployment_id) {
            return existing.clone();
        }
        let repo = RepoId::new(&d.owner, &d.repo);
        let restore_slot = if d.active_slot == d.staged_slot {
            d.staged_slot.other()
        } else {
            d.active_slot
        };
        DeploymentGate {
            deployment_id: d.deployment_id.clone(),
            repo: repo.clone(),
            service: app_key(&d.service, &repo, &d.deployment_id),
            artifact_digest: d.artifact_digest.clone(),
            target_node: format_log_for_auth(&d.target_node, &self.auth, POLICY_AB_UNREDACTED_READ),
            staged_slot: d.staged_slot,
            restore_slot,
            lease_expires_epoch_ms: 0,
            outcome: d.outcome,
            rollback_reason: None,
            tainted: d.outcome == GateOutcome::Tainted,
            tests: Vec::new(),
        }
    }

    fn upsert_app_deployments_from_sorted(&mut self, sorted: &[&DeploymentDto]) {
        for d in sorted {
            let repo = RepoId::new(&d.owner, &d.repo);
            let app = app_key(&d.service, &repo, &d.deployment_id);
            let summary = self.summary_from_dto(d);
            let hist = self.app_history.entry(app.clone()).or_default();
            if let Some(slot) = hist.iter_mut().find(|h| h.deployment_id == d.deployment_id) {
                *slot = summary;
            } else {
                hist.push(summary);
            }
            if !self.app_latest.contains_key(&app) {
                self.app_latest.insert(app.clone(), d.deployment_id.clone());
                self.ab_deployments
                    .insert(app, self.deployment_gate_from_dto(d));
            }
        }
        if !self.ab_deployments.is_empty()
            && self
                .selected_application
                .as_ref()
                .is_none_or(|app| !self.ab_deployments.contains_key(app))
        {
            self.selected_application = self.ab_deployments.keys().next().cloned();
        }
    }

    fn all_deployments(&mut self, list: &[DeploymentDto]) -> bool {
        self.loaded = true;
        self.ensure_aux_defaults();
        if list.is_empty() && self.source == DataSource::Live {
            if !self.registry.canaries.is_empty() {
                self.refresh_live_cd();
                self.refresh_live_logs();
                return true;
            }
            let mut changed = false;
            changed |= clear_map_if(&mut self.ab_deployments);
            changed |= clear_map_if(&mut self.app_history);
            changed |= clear_map_if(&mut self.app_latest);
            changed |= clear_opt_if(&mut self.selected_application);
            return changed;
        }
        let mut sorted: Vec<&DeploymentDto> = list.iter().collect();
        sorted.sort_by(|a, b| {
            b.started_epoch_ms
                .cmp(&a.started_epoch_ms)
                .then_with(|| a.deployment_id.cmp(&b.deployment_id))
        });
        let mut next_ab = BTreeMap::new();
        let mut next_hist: BTreeMap<String, Vec<DeploymentSummary>> = BTreeMap::new();
        let mut next_latest = BTreeMap::new();
        let mut seen_repos = BTreeSet::new();
        for d in &sorted {
            let repo = RepoId::new(&d.owner, &d.repo);
            let app = app_key(&d.service, &repo, &d.deployment_id);
            let summary = self.summary_from_dto(d);
            next_hist.entry(app.clone()).or_default().push(summary);
            if !next_latest.contains_key(&app) {
                next_latest.insert(app.clone(), d.deployment_id.clone());
                next_ab.insert(app, self.deployment_gate_from_dto(d));
            }
            if seen_repos.insert(repo.clone()) {
                if let Some(r) = self.repos.get_mut(&repo) {
                    r.cd = Some(CdScore {
                        deployment_id: d.deployment_id.clone(),
                        active_slot: d.active_slot,
                        outcome: d.outcome,
                        it_passed: d.it_passed,
                        it_total: d.it_total,
                    });
                }
            }
        }
        self.ab_deployments = next_ab;
        self.app_history = next_hist;
        self.app_latest = next_latest;
        if self
            .selected_application
            .as_ref()
            .is_none_or(|app| !self.ab_deployments.contains_key(app))
        {
            self.selected_application = self.ab_deployments.keys().next().cloned();
        }
        let ids: Vec<String> = self.app_latest.values().cloned().collect();
        for id in ids {
            self.refresh_cd(&id);
        }
        if self.source == DataSource::Live {
            self.refresh_live_logs();
        }
        true
    }

    fn deployments(&mut self, repo: &RepoId, list: &[DeploymentDto]) -> bool {
        self.loaded = true;
        self.ensure_aux_defaults();
        if list.is_empty() && self.source == DataSource::Live && !self.registry.canaries.is_empty()
        {
            self.refresh_live_cd();
            self.refresh_live_logs();
            return true;
        }
        let mut sorted: Vec<&DeploymentDto> = list.iter().collect();
        sorted.sort_by(|a, b| {
            b.started_epoch_ms
                .cmp(&a.started_epoch_ms)
                .then_with(|| a.deployment_id.cmp(&b.deployment_id))
        });
        let history: Vec<DeploymentSummary> =
            sorted.iter().map(|d| self.summary_from_dto(d)).collect();
        if let Some(first) = sorted.first() {
            self.latest
                .insert(repo.clone(), first.deployment_id.clone());
            if let Some(r) = self.repos.get_mut(repo) {
                r.cd = Some(CdScore {
                    deployment_id: first.deployment_id.clone(),
                    active_slot: first.active_slot,
                    outcome: first.outcome,
                    it_passed: first.it_passed,
                    it_total: first.it_total,
                });
            }
        } else {
            self.latest.remove(repo);
            if let Some(r) = self.repos.get_mut(repo) {
                r.cd = None;
            }
        }
        self.history.insert(repo.clone(), history);
        self.upsert_app_deployments_from_sorted(&sorted);
        let latest = self.latest.get(repo).cloned();
        if let Some(id) = latest {
            self.refresh_cd(&id);
        }
        if self.source == DataSource::Live {
            self.refresh_live_logs();
        }
        true
    }

    fn gate(&mut self, d: GateDto) -> bool {
        self.loaded = true;
        self.ensure_aux_defaults();
        let id = d.deployment_id.clone();
        let raw_repo = RepoId::new(&d.owner, &d.repo);
        let resolved_repo = if self.repos.contains_key(&raw_repo) {
            raw_repo
        } else {
            self.repos
                .keys()
                .find(|k| {
                    service_matches_repo(&d.repo, &k.repo)
                        || service_matches_repo(&d.service, &k.repo)
                })
                .cloned()
                .unwrap_or(raw_repo)
        };
        let gate = DeploymentGate {
            deployment_id: d.deployment_id,
            repo: resolved_repo.clone(),
            service: d.service,
            artifact_digest: d.artifact_digest,
            target_node: format_log_for_auth(&d.target_node, &self.auth, POLICY_AB_UNREDACTED_READ),
            staged_slot: d.staged_slot,
            restore_slot: d.restore_slot,
            lease_expires_epoch_ms: d.lease_expires_epoch_ms,
            outcome: d.outcome,
            rollback_reason: d.rollback_reason,
            tainted: d.tainted,
            tests: d
                .tests
                .into_iter()
                .map(|t| GateTest {
                    name: t.name,
                    critical: t.critical,
                    state: t.state,
                    duration_ms: t.duration_ms,
                    crate_name: t.crate_name,
                    log_excerpt: t
                        .log_excerpt
                        .map(|l| format_log_for_auth(&l, &self.auth, POLICY_AB_UNREDACTED_READ)),
                })
                .collect(),
        };
        let app = app_key(&gate.service, &gate.repo, &id);
        let gate_summary = gate.summary();
        self.gates.insert(id.clone(), gate.clone());
        self.latest
            .entry(resolved_repo)
            .or_insert_with(|| id.clone());
        if self.app_latest.get(&app).is_none_or(|cur| cur == &id) {
            self.app_latest.insert(app.clone(), id.clone());
            self.ab_deployments.insert(app.clone(), gate);
        }
        let app_hist = self.app_history.entry(app.clone()).or_default();
        if let Some(entry) = app_hist.iter_mut().find(|h| h.deployment_id == id) {
            *entry = gate_summary;
        } else {
            app_hist.push(gate_summary);
        }
        if self.selected_application.is_none() {
            self.selected_application = Some(app);
        }
        self.refresh_cd(&id);
        if self.source == DataSource::Live {
            self.refresh_live_cd();
            self.refresh_live_logs();
        }
        true
    }

    fn it_progress(&mut self, e: &ItProgressDto) -> bool {
        self.with_gate(&e.deployment_id, |g| {
            if let Some(t) = g.tests.iter_mut().find(|t| t.name == e.test_name) {
                t.critical = e.critical;
                t.state = e.state;
                t.duration_ms = e.duration_ms;
            } else {
                g.tests.push(GateTest {
                    name: e.test_name.clone(),
                    critical: e.critical,
                    state: e.state,
                    duration_ms: e.duration_ms,
                    crate_name: None,
                    log_excerpt: None,
                });
            }
        })
    }

    fn with_gate(&mut self, id: &str, f: impl FnOnce(&mut DeploymentGate)) -> bool {
        if let Some(g) = self.gates.get_mut(id) {
            let before = g.clone();
            f(g);
            let changed = *g != before;
            if changed {
                self.refresh_cd(id);
            }
            return changed;
        }
        if let Some((app, g)) = self
            .ab_deployments
            .iter_mut()
            .find(|(_, g)| g.deployment_id == id)
        {
            let app_name = app.clone();
            let before = g.clone();
            f(g);
            let changed = *g != before;
            if changed {
                let summary = g.summary();
                if let Some(hist) = self.app_history.get_mut(&app_name) {
                    if let Some(e) = hist.iter_mut().find(|e| e.deployment_id == id) {
                        *e = summary;
                    }
                }
            }
            return changed;
        }
        false
    }

    /// Propagate a gate into its history entry and the repo's CD score.
    fn refresh_cd(&mut self, id: &str) {
        let Some(g) = self.gates.get(id).cloned() else {
            return;
        };
        let summary = g.summary();
        if let Some(h) = self.history.get_mut(&g.repo) {
            if let Some(e) = h.iter_mut().find(|e| e.deployment_id == id) {
                *e = summary.clone();
            }
        }
        let app = app_key(&g.service, &g.repo, id);
        if let Some(h) = self.app_history.get_mut(&app) {
            if let Some(e) = h.iter_mut().find(|e| e.deployment_id == id) {
                *e = summary.clone();
            }
        }
        if self.app_latest.get(&app).map(String::as_str) == Some(id) {
            self.ab_deployments.insert(app, g.clone());
        }
        let target_repo = if self.repos.contains_key(&g.repo) {
            Some(g.repo.clone())
        } else {
            self.repos
                .keys()
                .find(|k| {
                    service_matches_repo(&g.repo.repo, &k.repo)
                        || service_matches_repo(&g.service, &k.repo)
                })
                .cloned()
        };
        let is_latest = self.latest.get(&g.repo).map(String::as_str) == Some(id)
            || target_repo
                .as_ref()
                .and_then(|tr| self.latest.get(tr))
                .map(String::as_str)
                == Some(id);
        if is_latest {
            if let Some(tr) = target_repo {
                if let Some(r) = self.repos.get_mut(&tr) {
                    let active_slot = match g.outcome {
                        GateOutcome::Promoted => g.staged_slot,
                        GateOutcome::RolledBack | GateOutcome::Tainted => g.restore_slot,
                        GateOutcome::Pending => {
                            r.cd.as_ref().map_or(g.restore_slot, |c| c.active_slot)
                        }
                    };
                    r.cd = Some(CdScore {
                        deployment_id: id.to_owned(),
                        active_slot,
                        outcome: summary.outcome,
                        it_passed: summary.it_passed,
                        it_total: summary.it_total,
                    });
                }
            }
        }
    }

    /// Alert counts per area.
    #[must_use]
    pub fn badges(&self) -> AreaBadges {
        if !self.can_emit_operational_data() {
            return AreaBadges::default();
        }
        if let Some((_, v)) = self.offline.as_ref() {
            return badges_of_view(v);
        }
        let dashboard = u32::try_from(
            self.subsystem_health
                .entries()
                .iter()
                .filter(|(_, e)| {
                    matches!(
                        e.status,
                        SubsystemStatus::Offline | SubsystemStatus::Degraded
                    )
                })
                .count(),
        )
        .unwrap_or(u32::MAX);
        let ci = u32::try_from(
            self.repos
                .values()
                .filter(|r| {
                    r.status == RepoStatus::Failing
                        || self.topologies.get(&r.id).is_some_and(|t| t.t.stop())
                })
                .count()
                + self.nodes.values().filter(|n| !n.online).count(),
        )
        .unwrap_or(u32::MAX);
        let cd = u32::try_from(
            self.cd_runs
                .iter()
                .filter(|r| {
                    matches!(
                        r.state,
                        CdRunState::Failed | CdRunState::Blocked | CdRunState::RolledBack
                    )
                })
                .count(),
        )
        .unwrap_or(u32::MAX);
        let mut ab_failed_ids: BTreeSet<&str> = self
            .ab_deployments
            .values()
            .filter(|g| matches!(g.outcome, GateOutcome::RolledBack | GateOutcome::Tainted))
            .map(|g| g.deployment_id.as_str())
            .collect();
        for c in self.repos.values().filter_map(|r| r.cd.as_ref()) {
            if matches!(c.outcome, GateOutcome::RolledBack | GateOutcome::Tainted) {
                ab_failed_ids.insert(c.deployment_id.as_str());
            }
        }
        let ab_deploy = u32::try_from(ab_failed_ids.len()).unwrap_or(u32::MAX);
        let repository = u32::try_from(
            self.registry
                .canaries
                .iter()
                .filter(|c| c.state == CanaryBundleState::Tainted)
                .count()
                + usize::from(self.registry.cas.corrupt_blobs > 0),
        )
        .unwrap_or(u32::MAX);
        let observability =
            u32::try_from(self.observe.problems.iter().filter(|p| p.active).count())
                .unwrap_or(u32::MAX);
        let model_runner = u32::from(self.model_runner.connection.as_ref().is_some_and(|c| {
            !c.interface_state.is_empty()
                && !c.interface_state.eq_ignore_ascii_case("up")
                && !c.interface_state.eq_ignore_ascii_case("live")
        }));
        let platform = u32::try_from(
            self.subsystem_health
                .entries()
                .iter()
                .filter(|(_, e)| {
                    matches!(
                        e.status,
                        SubsystemStatus::InMaintenance | SubsystemStatus::PartialMaintenance
                    )
                })
                .count(),
        )
        .unwrap_or(u32::MAX);
        AreaBadges {
            dashboard,
            ci,
            cd,
            ab_deploy,
            repository,
            observability,
            model_runner,
            platform,
        }
    }

    /// Project the store into the view model for the current selection.
    #[must_use]
    pub fn view(&self) -> ViewModel {
        if !self.can_emit_operational_data() {
            let user_profile = if self.auth.status == AuthStatus::PasskeyEnrollmentRequired {
                self.user_profile.clone()
            } else {
                None
            };
            let active_dialog = self.projected_active_dialog();
            return ViewModel {
                source: self.source.clone(),
                auth: self.auth.clone(),
                max_active_roles_header_chars: self.effective_header_chars(),
                user_profile,
                active_dialog,
                accessibility: self.accessibility.clone(),
                ..ViewModel::default()
            };
        }
        if let Some((saved, v)) = self.offline.as_ref() {
            let mut v = v.clone();
            v.source = DataSource::OfflineCache;
            v.stale_since_epoch_ms = Some(*saved);
            v.selection.clone_from(&self.selection);
            v.auth = self.auth.clone();
            v.max_active_roles_header_chars = self.effective_header_chars();
            v.user_profile.clone_from(&self.user_profile);
            v.active_dialog.clone_from(&self.active_dialog);
            sanitize_view_for_auth(&mut v, &self.auth);
            return v;
        }
        let selection = self.selection.clone();
        let topology = self.topology_repo().and_then(|repo| {
            let topo = self.topologies.get(&repo)?;
            let mut t = topo.t.clone();
            t.submodules = self
                .repos
                .get(&repo)
                .map(|r| r.submodules.clone())
                .unwrap_or_default();
            if let Some(sel) = selection.as_ref() {
                if let Some(sub) = sel.submodule.as_ref() {
                    t.submodule = Some(sub.clone());
                    let pinned = self.repos.get(&sel.repo).and_then(|p| {
                        p.submodules
                            .iter()
                            .find(|s| s.path == sub.path)
                            .map(|s| s.pinned_sha.clone())
                    });
                    t.submodule_bump_pending = pinned.is_some_and(|p| {
                        !p.is_empty() && !topo.head_sha.is_empty() && p != topo.head_sha
                    });
                }
            }
            Some(t)
        });
        let ab_deployments: Vec<DeploymentGate> = self.ab_deployments.values().cloned().collect();
        let selected_application = self.selected_application.clone();
        let active_app = self.active_application();
        let (gate, history) = if let Some(app) = active_app {
            let gate = self
                .app_latest
                .get(app)
                .and_then(|id| self.gates.get(id))
                .or_else(|| self.ab_deployments.get(app))
                .cloned();
            let history = self.app_history.get(app).cloned().unwrap_or_default();
            (gate, history)
        } else {
            let parent = selection.as_ref().map(|s| &s.repo);
            let resolved_cd_repo = parent.and_then(|p| {
                if self.latest.contains_key(p) {
                    Some(p)
                } else {
                    self.latest
                        .keys()
                        .find(|k| service_matches_repo(&k.repo, &p.repo))
                }
            });
            let gate = resolved_cd_repo
                .and_then(|p| self.latest.get(p))
                .and_then(|id| self.gates.get(id))
                .cloned();
            let history = resolved_cd_repo
                .and_then(|p| self.history.get(p))
                .cloned()
                .unwrap_or_default();
            (gate, history)
        };
        ViewModel {
            source: self.source.clone(),
            repos: self.repos.values().cloned().collect(),
            selection,
            topology,
            gate,
            ab_deployments,
            selected_application,
            history,
            nodes: self.nodes.values().cloned().collect(),
            stale_since_epoch_ms: None,
            leases: self.leases.clone(),
            sandboxes: self.sandboxes.clone(),
            registry: self.registry.clone(),
            observe: self.observe.clone(),
            auth: self.auth.clone(),
            max_active_roles_header_chars: self.effective_header_chars(),
            user_profile: self.user_profile.clone(),
            active_dialog: self.active_dialog.clone(),
            ci_jobs: self.ci_jobs.clone(),
            ci_queue_stats: self.ci_queue_stats.clone(),
            live_paused: self.live_paused,
            last_synced_epoch_ms: self.last_synced_epoch_ms,
            metrics_window: if self.metrics_window.is_empty() {
                "1h".into()
            } else {
                self.metrics_window.clone()
            },
            subsystem_health: self.subsystem_health.clone(),
            cd_runs: self.cd_runs.clone(),
            model_runner: self.model_runner.clone(),
            platform: self.platform.clone(),
            qoe_scorecards: self.qoe_scorecards.clone(),
            cad_dfm_scorecards: self.cad_dfm_scorecards.clone(),
            provenance_badges: self.provenance_badges.clone(),
            conformal_intervals: self.conformal_intervals.clone(),
            accessibility: self.accessibility.clone(),
            prefetch_status: self.prefetch_status.clone(),
        }
    }
}

fn compact_station_label(id: &str, label: &str) -> String {
    if !label.is_empty() && label.chars().count() <= 12 {
        return label.to_owned();
    }
    let clean_id = id
        .trim_end_matches("-check")
        .trim_end_matches("_check")
        .trim_end_matches("-gate")
        .trim_end_matches("_gate")
        .trim_end_matches("-build")
        .trim_end_matches("_build");
    let base = if clean_id.is_empty() { id } else { clean_id };
    match base {
        "fmt" | "rustfmt" => "FMT".into(),
        "doc-format" | "doc_format" | "docs" => "DOCS".into(),
        "clippy" => "CLIPPY".into(),
        "wasm32" | "wasm" => "WASM32".into(),
        "unit-tests" | "unit_tests" | "test" | "tests" => "TESTS".into(),
        "audit" | "cargo-audit" => "AUDIT".into(),
        "coverage" | "llvm-cov" | "cov" => "COV".into(),
        "miri" => "MIRI".into(),
        "bench" | "benchmarks" => "BENCH".into(),
        other if !other.is_empty() => other
            .replace(['-', '_'], " ")
            .chars()
            .take(10)
            .collect::<String>()
            .to_ascii_uppercase(),
        _ => label
            .chars()
            .take(10)
            .collect::<String>()
            .to_ascii_uppercase(),
    }
}

fn trace_from_dto(d: TraceDto, auth: &AuthState) -> PurePathTrace {
    let duration_ms = d.effective_duration_ms();
    let error = d.effective_error();
    let domain = if d.domain.is_empty() {
        if d.root_service.contains("actionrunner") || d.root_operation.contains("ci") {
            "CI".into()
        } else if d.root_service.contains("muconde") || d.root_operation.contains("cd") {
            "CD".into()
        } else if d.root_service.contains("muregist") || d.root_operation.contains("cas") {
            "REGISTRY".into()
        } else {
            "OBS".into()
        }
    } else {
        d.domain
    };
    PurePathTrace {
        trace_id: d.trace_id,
        root_service: d.root_service,
        root_operation: format_log_for_auth(&d.root_operation, auth, POLICY_OBS_UNREDACTED_READ),
        domain,
        duration_ms,
        error,
        slow_p99: d.slow_p99 || duration_ms >= 2_500,
        started_epoch_ms: d.started_epoch_ms,
        spans: d
            .spans
            .into_iter()
            .map(|s| {
                let sp_err = s.effective_error();
                TraceSpan {
                    span_id: s.span_id,
                    parent_span_id: s.parent_span_id,
                    service: s.service,
                    operation: format_log_for_auth(&s.operation, auth, POLICY_OBS_UNREDACTED_READ),
                    start_offset_us: s.start_offset_us,
                    duration_us: s.duration_us,
                    self_time_us: if s.self_time_us > 0 {
                        s.self_time_us
                    } else {
                        s.duration_us
                    },
                    critical_path: s.critical_path,
                    error: sp_err,
                    hardware_class: format_log_for_auth(
                        &s.hardware_class,
                        auth,
                        POLICY_OBS_UNREDACTED_READ,
                    ),
                }
            })
            .collect(),
    }
}

fn train_status(t: &Train) -> RepoStatus {
    if t.failed() {
        RepoStatus::Failing
    } else if t
        .stage_states
        .iter()
        .any(|s| matches!(s, StageState::Running | StageState::Pending))
    {
        RepoStatus::Running
    } else {
        RepoStatus::Passing
    }
}

fn clear_vec_if<T>(v: &mut Vec<T>) -> bool {
    if v.is_empty() {
        false
    } else {
        v.clear();
        true
    }
}

fn clear_map_if<K, V>(m: &mut BTreeMap<K, V>) -> bool {
    if m.is_empty() {
        false
    } else {
        m.clear();
        true
    }
}

fn clear_set_if<T>(s: &mut BTreeSet<T>) -> bool {
    if s.is_empty() {
        false
    } else {
        s.clear();
        true
    }
}

fn clear_opt_if<T>(o: &mut Option<T>) -> bool {
    if o.is_some() {
        *o = None;
        true
    } else {
        false
    }
}

fn reset_default_if<T: Default + PartialEq>(v: &mut T) -> bool {
    if *v == T::default() {
        false
    } else {
        *v = T::default();
        true
    }
}

fn sanitize_view_for_auth(v: &mut ViewModel, auth: &AuthState) -> bool {
    let mut scrubbed = false;
    let can_ci = auth_can_access_area(auth, Area::Ci);
    let can_public_repos = auth_has_policy(auth, "ci:repos.public.read");
    let can_private_repos = auth_has_policy(auth, "ci:repos.private.read");
    if !can_ci {
        scrubbed |= clear_vec_if(&mut v.repos);
        scrubbed |= clear_opt_if(&mut v.topology);
        scrubbed |= clear_vec_if(&mut v.ci_jobs);
        scrubbed |= reset_default_if(&mut v.ci_queue_stats);
        scrubbed |= clear_vec_if(&mut v.nodes);
        scrubbed |= clear_vec_if(&mut v.sandboxes);
    } else {
        let before = v.repos.len();
        v.repos.retain(|r| match r.visibility {
            Visibility::Public => can_public_repos,
            Visibility::Private => can_private_repos,
        });
        scrubbed |= v.repos.len() != before;
        if !auth_has_policy(auth, "ci:nodes.read") {
            scrubbed |= clear_vec_if(&mut v.nodes);
        }
        if !auth_has_policy(auth, "ci:sandboxes.read") {
            scrubbed |= clear_vec_if(&mut v.sandboxes);
        }
        if !auth_has_policy(auth, "ci:jobs.read") && !auth_has_policy(auth, "ci:queue.read") {
            scrubbed |= clear_vec_if(&mut v.ci_jobs);
            scrubbed |= reset_default_if(&mut v.ci_queue_stats);
        } else if !auth_has_policy(auth, "ci:jobs.logs.read")
            && !auth_has_policy(auth, "obs:logs.read")
        {
            for j in &mut v.ci_jobs {
                scrubbed |= clear_vec_if(&mut j.raw_log_lines);
                scrubbed |= clear_vec_if(&mut j.raw_log_tones);
                if j.total_log_lines != 0 {
                    j.total_log_lines = 0;
                    scrubbed = true;
                }
            }
        }
    }
    if !auth_has_policy(auth, "cd:runs.read") {
        scrubbed |= clear_vec_if(&mut v.cd_runs);
    }
    if !auth_can_access_area(auth, Area::AbDeploy) {
        scrubbed |= clear_opt_if(&mut v.gate);
        scrubbed |= clear_vec_if(&mut v.ab_deployments);
        scrubbed |= clear_opt_if(&mut v.selected_application);
        scrubbed |= clear_vec_if(&mut v.history);
        scrubbed |= clear_vec_if(&mut v.leases);
        for r in &mut v.repos {
            scrubbed |= clear_opt_if(&mut r.cd);
        }
    } else if !auth_has_policy(auth, "ab:gate.logs.read") {
        if let Some(g) = v.gate.as_mut() {
            scrubbed |= clear_vec_if(&mut g.tests);
        }
        for g in &mut v.ab_deployments {
            scrubbed |= clear_vec_if(&mut g.tests);
        }
    }
    if !auth_can_access_area(auth, Area::Repository) {
        scrubbed |= reset_default_if(&mut v.registry);
    } else {
        if !auth_has_policy(auth, "reg:packages.read") {
            scrubbed |= clear_vec_if(&mut v.registry.packages);
        }
        if !auth_has_policy(auth, "reg:canaries.read") {
            scrubbed |= clear_vec_if(&mut v.registry.canaries);
        }
        if !auth_has_policy(auth, "reg:cas.read") {
            scrubbed |= reset_default_if(&mut v.registry.cas);
        }
    }
    if !auth_can_access_area(auth, Area::Observability) {
        scrubbed |= reset_default_if(&mut v.observe);
    } else {
        if !auth_has_policy(auth, "obs:logs.read") {
            scrubbed |= clear_vec_if(&mut v.observe.logs);
            scrubbed |= reset_default_if(&mut v.observe.log_window);
        }
        if !auth_has_policy(auth, "obs:traces.read") {
            scrubbed |= clear_vec_if(&mut v.observe.traces);
        }
        if !auth_has_policy(auth, "obs:metrics.read") {
            scrubbed |= clear_vec_if(&mut v.observe.metrics);
        }
        if !auth_has_policy(auth, "obs:problems.read") {
            scrubbed |= clear_vec_if(&mut v.observe.problems);
        }
        if !auth_has_policy(auth, "obs:smartscape.read") {
            scrubbed |= clear_vec_if(&mut v.observe.smartscape_nodes);
            scrubbed |= clear_vec_if(&mut v.observe.smartscape_edges);
        }
        if !auth_has_policy(auth, "obs:store.read") {
            scrubbed |= reset_default_if(&mut v.observe.store);
        }
        if !auth_has_policy(auth, "obs:ingress.read") {
            scrubbed |= clear_opt_if(&mut v.observe.tls_health);
            scrubbed |= clear_vec_if(&mut v.observe.ingress_routes);
            scrubbed |= clear_vec_if(&mut v.observe.ingress_upstreams);
        }
        if !auth_has_policy(auth, "obs:logs.read")
            && !auth_has_policy(auth, "obs:traces.read")
            && !auth_has_policy(auth, "obs:metrics.read")
            && !auth_has_policy(auth, "obs:smartscape.read")
            && !auth_has_policy(auth, "obs:ingress.read")
        {
            scrubbed |= clear_vec_if(&mut v.observe.known_services);
        }
    }
    if !auth_can_access_area(auth, Area::ModelRunner) {
        scrubbed |= reset_default_if(&mut v.model_runner);
    } else {
        if !auth_has_policy(auth, "mr:models.read") && !auth_has_policy(auth, "mr:queue.read") {
            scrubbed |= clear_opt_if(&mut v.model_runner.status);
        }
        if !auth_has_policy(auth, "mr:openai_api.read")
            && !auth_has_policy(auth, "mr:wireguard_vpn.read")
        {
            scrubbed |= clear_opt_if(&mut v.model_runner.connection);
        }
    }
    if !auth_has_policy(auth, "system:status.read")
        && !auth_has_policy(auth, "system:dashboard.read")
        && !auth_has_policy(auth, "platform:maintenance.read")
    {
        scrubbed |= reset_default_if(&mut v.subsystem_health);
    }
    if !auth_has_policy(auth, "platform:users.read") {
        scrubbed |= clear_vec_if(&mut v.platform.users);
    }
    if !auth_has_policy(auth, "platform:invites.read") {
        scrubbed |= clear_vec_if(&mut v.platform.invites);
    }
    if !auth_has_policy(auth, "platform:roles.read") {
        scrubbed |= clear_vec_if(&mut v.platform.roles);
    }
    if !auth_has_policy(auth, "platform:folios.read") {
        scrubbed |= clear_vec_if(&mut v.platform.folios);
        scrubbed |= clear_vec_if(&mut v.platform.policies);
        scrubbed |= reset_default_if(&mut v.platform.role_folio_index);
    }
    if !auth_has_policy(auth, "platform:activity.read") {
        scrubbed |= clear_vec_if(&mut v.platform.recent_activity);
    }
    if !auth_has_policy(auth, "platform:maintenance.read")
        && !auth_has_policy(auth, "system:status.read")
    {
        scrubbed |= clear_vec_if(&mut v.platform.subsystems);
    }
    scrubbed
}

fn badges_of_view(v: &ViewModel) -> AreaBadges {
    let dashboard = v
        .subsystem_health
        .entries()
        .iter()
        .filter(|(_, e)| {
            matches!(
                e.status,
                SubsystemStatus::Offline | SubsystemStatus::Degraded
            )
        })
        .count();
    let ci = v
        .repos
        .iter()
        .filter(|r| r.status == RepoStatus::Failing)
        .count()
        + v.nodes.iter().filter(|n| !n.online).count();
    let cd = v
        .cd_runs
        .iter()
        .filter(|r| {
            matches!(
                r.state,
                CdRunState::Failed | CdRunState::Blocked | CdRunState::RolledBack
            )
        })
        .count();
    let mut ab_failed_ids: BTreeSet<&str> = v
        .ab_deployments
        .iter()
        .filter(|g| matches!(g.outcome, GateOutcome::RolledBack | GateOutcome::Tainted))
        .map(|g| g.deployment_id.as_str())
        .collect();
    for c in v.repos.iter().filter_map(|r| r.cd.as_ref()) {
        if matches!(c.outcome, GateOutcome::RolledBack | GateOutcome::Tainted) {
            ab_failed_ids.insert(c.deployment_id.as_str());
        }
    }
    let ab_deploy = ab_failed_ids.len();
    let repository = v
        .registry
        .canaries
        .iter()
        .filter(|c| c.state == CanaryBundleState::Tainted)
        .count()
        + usize::from(v.registry.cas.corrupt_blobs > 0);
    let observability = v.observe.problems.iter().filter(|p| p.active).count();
    let model_runner = usize::from(v.model_runner.connection.as_ref().is_some_and(|c| {
        !c.interface_state.is_empty()
            && !c.interface_state.eq_ignore_ascii_case("up")
            && !c.interface_state.eq_ignore_ascii_case("live")
    }));
    let platform = v
        .subsystem_health
        .entries()
        .iter()
        .filter(|(_, e)| {
            matches!(
                e.status,
                SubsystemStatus::InMaintenance | SubsystemStatus::PartialMaintenance
            )
        })
        .count();
    let c = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
    AreaBadges {
        dashboard: c(dashboard),
        ci: c(ci),
        cd: c(cd),
        ab_deploy: c(ab_deploy),
        repository: c(repository),
        observability: c(observability),
        model_runner: c(model_runner),
        platform: c(platform),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_conversions_clamp() {
        assert_eq!(pct_to_bp(83.456), 8_346);
        assert_eq!(pct_to_bp(-3.0), 0);
        assert_eq!(pct_to_bp(250.0), 10_000);
        assert_eq!(pct_to_bp(f64::NAN), 0);
        assert_eq!(signed_pct_to_bp(-1.25), -125);
        assert_eq!(signed_pct_to_bp(f64::NAN), 0);
    }

    #[test]
    fn events_for_unknown_targets_are_ignored() {
        let mut s = Store::new(DataSource::Live);
        s.take_dirty();
        assert!(!s.apply(
            Input::LeaseExpired(LeaseExpiredDto {
                deployment_id: "nope".into()
            }),
            0
        ));
        assert!(!s.apply(
            Input::BranchDeleted(BranchDeletedDto {
                owner: "o".into(),
                repo: "r".into(),
                ref_name: "feat/x".into(),
                merged: false,
                fabric_rev: 0,
            }),
            0
        ));
        assert!(!s.is_dirty());
        assert_eq!(s.view(), ViewModel::default());
    }

    #[test]
    fn service_matches_repo_normalizes_hyphens_and_canonical_aliases() {
        assert!(service_matches_repo("muconsole", "mu-console"));
        assert!(service_matches_repo("action-runner-web", "mu-console"));
        assert!(service_matches_repo("muregist", "mu-registry"));
        assert!(service_matches_repo("LMA1980/muregist", "MuRegist"));
        assert!(service_matches_repo("muobserve", "mu-observable-hub"));
        assert!(service_matches_repo(
            "muobserve-collector",
            "mu-observable-hub"
        ));
        assert!(service_matches_repo(
            "action-runner-controller",
            "mu-ci-controller"
        ));
        assert!(service_matches_repo("action-runner-rs", "mu-ci-worker"));
        assert!(service_matches_repo(
            "muconde-controller",
            "mu-cd-controller"
        ));
        assert!(service_matches_repo("muconde-agent", "mu-cd-agent"));
        assert!(service_matches_repo("muisolation", "mu-isolation"));
        assert!(!service_matches_repo("muconsole", "mu-registry"));
    }

    fn live_operator_store() -> Store {
        let auth = scenario_operator_auth();
        let mut s = Store::new(DataSource::Live);
        s.apply(
            Input::AuthSession(AuthSessionDto {
                authenticated: true,
                github_login: auth.github_login,
                invite_bound: true,
                passkey_count: auth.passkey_count,
                baseline_role: auth.baseline_role,
                bound_roles: auth.bound_roles,
                active_folios: auth.active_folios,
                active_policies: auth.active_policies,
                ..AuthSessionDto::default()
            }),
            0,
        );
        s.take_dirty();
        s
    }

    #[test]
    fn live_metrics_merge_and_problems_synthesize_from_canaries_jobs_and_logs() {
        let mut s = live_operator_store();
        s.apply(
            Input::Repos(vec![RepoDto {
                owner: "LMA1980".into(),
                repo: "mu-console".into(),
                visibility: mu_console_protocol::Visibility::Public,
                default_branch: "main".into(),
                commit_sha: "abc12345".into(),
                latest_job_id: Some(42),
                score: 98,
                coverage: 92.0,
                bench_delta: 0.0,
                status: RepoStatus::Passing,
                submodules: Vec::new(),
                parents: Vec::new(),
            }]),
            10,
        );
        s.apply(
            Input::Select(Selection {
                repo: RepoId::new("LMA1980", "mu-console"),
                submodule: None,
            }),
            12,
        );
        s.apply(
            Input::ClusterNodes(vec![ClusterNodeDto {
                node_id: "worker-riscv64".into(),
                is_online: true,
                arch: "riscv64".into(),
                active_slots: 1,
                max_slots: 1,
                cpu_load_pct: 15.0,
                ram_used_mb: 2048,
                ram_total_mb: 32768,
                btrfs_enabled: true,
                exclusive_locked: false,
                last_seen_secs_ago: 1,
                tags: Vec::new(),
                toolchains: Vec::new(),
            }]),
            15,
        );
        s.apply(
            Input::ObsMetrics(vec![MetricSeriesDto {
                service: "muobserve-collector · host.psi.memory.some_avg60 (%)".into(),
                hardware_class: "worker-riscv64 · riscv64 · X100 · rvv-256".into(),
                rps: 3,
                error_rate_bp: 0,
                p50_ms: 42,
                p95_ms: 48,
                p99_ms: 52,
                exemplar_trace_id: String::new(),
                samples: vec![38, 42, 52],
            }]),
            20,
        );

        let v = s.view();
        assert!(v
            .observe
            .metrics
            .iter()
            .any(|m| m.service == "muobserve-collector · host.psi.memory.some_avg60 (%)"));

        // Canary with legacy alias "muconsole" matches repo "mu-console" and populates view.gate.
        s.apply(
            Input::RegCanaries(vec![CanaryBundleDto {
                bundle_id: "cny-901".into(),
                owner: "LMA1980".into(),
                repo: String::new(),
                service: "muconsole".into(),
                artifact_digest: "sha256:9f82c01a334e".into(),
                state: CanaryBundleState::Tainted,
                taint_reason: Some("smoke test failed".into()),
                deployment_id: "dep-9f82".into(),
                trace_id: "tr-ci-9f82c0".into(),
            }]),
            25,
        );
        s.apply(
            Input::Gate(GateDto {
                deployment_id: "dep-9f82".into(),
                owner: "LMA1980".into(),
                repo: "mu-console".into(),
                service: "muconsole".into(),
                artifact_digest: "sha256:9f82c01a334e".into(),
                target_node: "worker-riscv64".into(),
                staged_slot: Slot::B,
                restore_slot: Slot::A,
                lease_expires_epoch_ms: 180_000,
                outcome: GateOutcome::Tainted,
                rollback_reason: Some(RollbackReason::CriticalTestFailed),
                tainted: true,
                tests: Vec::new(),
            }),
            26,
        );
        s.apply(
            Input::ObsLogs(vec![OtelLogDto {
                timestamp_ms: 1_700_000_000_000,
                severity: LogSeverity::Error,
                service: "muobserve-collector".into(),
                span_id: None,
                trace_id: "tr-err-log-1".into(),
                message: "OTel exporter connection timeout on node-a".into(),
            }]),
            30,
        );
        s.apply(
            Input::ObsProblems(vec![
                ProblemDto {
                    problem_id: "PRB-CANARY-cny-901".into(),
                    title: "Tainted canary bundle sha256:9f82c01a334e".into(),
                    category: ProblemCategory::CanaryTaint,
                    severity: "ERROR".into(),
                    burn_rate_bp: 100,
                    impacted_entity: "svc:muconsole (cny-901)".into(),
                    root_cause_trace_id: "tr-ci-9f82c0".into(),
                    active: true,
                    status: "OPEN".into(),
                    ..Default::default()
                },
                ProblemDto {
                    problem_id: "PRB-LOG-muobserve-collector-1".into(),
                    title: "OTel exporter connection timeout on node-a".into(),
                    category: ProblemCategory::ErrorRateSpike,
                    severity: "ERROR".into(),
                    burn_rate_bp: 50,
                    impacted_entity: "svc:muobserve-collector".into(),
                    root_cause_trace_id: "tr-err-log-1".into(),
                    active: true,
                    status: "OPEN".into(),
                    ..Default::default()
                },
            ]),
            35,
        );

        let v2 = s.view();
        assert_eq!(v2.registry.canaries[0].repo.repo, "mu-console");
        assert!(v2.gate.is_some());
        assert_eq!(
            v2.repos[0].cd.as_ref().map(|c| c.outcome),
            Some(GateOutcome::Tainted)
        );
        assert!(v2
            .observe
            .problems
            .iter()
            .any(|p| p.problem_id == "PRB-CANARY-cny-901"));
        assert!(v2
            .observe
            .problems
            .iter()
            .any(|p| p.problem_id.starts_with("PRB-LOG-muobserve-collector-")));
    }

    #[test]
    fn obs_logs_normalization_and_multi_service_synthesis() {
        let mut s = live_operator_store();
        s.apply(
            Input::ClusterNodes(vec![ClusterNodeDto {
                node_id: "worker-riscv64".into(),
                is_online: true,
                arch: "riscv64".into(),
                active_slots: 1,
                max_slots: 1,
                cpu_load_pct: 12.0,
                ram_used_mb: 2048,
                ram_total_mb: 32768,
                btrfs_enabled: true,
                exclusive_locked: false,
                last_seen_secs_ago: 1,
                tags: vec!["spacemit-k3".into()],
                toolchains: vec!["stable".into(), "nightly".into()],
            }]),
            5,
        );
        s.apply(
            Input::RegPackages(vec![PackageDto {
                ecosystem: PackageEcosystem::Cargo,
                name: "mu-isolation".into(),
                latest_version: "0.4.2".into(),
                versions_count: 3,
                sha256_prefix: "4a8b91e0c21f".into(),
                sha256: String::new(),
                deps_count: 4,
                yanked: false,
                tainted: false,
                taint_reason: None,
                versions: vec!["0.4.2".into()],
            }]),
            8,
        );
        s.apply(
            Input::RegCanaries(vec![CanaryBundleDto {
                bundle_id: "cny-101".into(),
                owner: "LMA1980".into(),
                repo: "mu-console".into(),
                service: "muconsole".into(),
                artifact_digest: "sha256:9f82c01a334e".into(),
                state: CanaryBundleState::Promoted,
                taint_reason: None,
                deployment_id: "dep-101".into(),
                trace_id: "tr-cd-101".into(),
            }]),
            10,
        );
        s.apply(
            Input::ObsLogs(vec![
                OtelLogDto {
                    timestamp_ms: 1_762_742_500_000,
                    severity: LogSeverity::Error,
                    service: "action-runner-controller".into(),
                    span_id: None,
                    trace_id: "tr-ok-1".into(),
                    message: "\u{1b}[32mtest result: ok.\u{1b}[0m 42 passed; 0 failed".into(),
                },
                OtelLogDto {
                    timestamp_ms: 1_762_742_499_000,
                    severity: LogSeverity::Info,
                    service: "actionrunner-rs".into(),
                    span_id: None,
                    trace_id: "tr-skip-1".into(),
                    message: "   running 0 tests   ".into(),
                },
                OtelLogDto {
                    timestamp_ms: 1_762_742_498_000,
                    severity: LogSeverity::Error,
                    service: "muobserve-collector".into(),
                    span_id: None,
                    trace_id: "tr-dstate-1".into(),
                    message: "Host pressure / D-state alert on node-a: wchan=0 io_some_avg10=1.25"
                        .into(),
                },
                OtelLogDto {
                    timestamp_ms: 1_762_742_497_000,
                    severity: LogSeverity::Error,
                    service: "muobserve-collector".into(),
                    span_id: None,
                    trace_id: "tr-dstate-2".into(),
                    message: "Host pressure / D-state alert on node-a: wchan=0 io_some_avg10=2.10"
                        .into(),
                },
                OtelLogDto {
                    timestamp_ms: 1_762_742_496_000,
                    severity: LogSeverity::Error,
                    service: "muobserve-collector".into(),
                    span_id: None,
                    trace_id: "tr-dstate-3".into(),
                    message: "Host pressure / D-state alert on node-a: wchan=0 io_some_avg10=0.50"
                        .into(),
                },
                OtelLogDto {
                    timestamp_ms: 1_762_742_495_000,
                    severity: LogSeverity::Error,
                    service: "muobserve-collector".into(),
                    span_id: None,
                    trace_id: "tr-dstate-4".into(),
                    message: "Host pressure / D-state alert on node-a: wchan=0 io_some_avg10=3.10"
                        .into(),
                },
            ]),
            15,
        );

        let v = s.view();
        let first = &v.observe.logs[0];
        assert_eq!(first.service, "actionrunner-controller");
        assert_eq!(first.severity, LogSeverity::Info);
        assert_eq!(first.message, "test result: ok. 42 passed; 0 failed");
        assert!(!v
            .observe
            .logs
            .iter()
            .any(|l| l.message.eq_ignore_ascii_case("running 0 tests")));
        let dstates: Vec<&OtelLogEntry> = v
            .observe
            .logs
            .iter()
            .filter(|l| l.message.contains("Host pressure / D-state alert"))
            .collect();
        assert_eq!(dstates.len(), 3);
        assert!(dstates.iter().all(|l| l.severity == LogSeverity::Warn));
    }

    #[test]
    fn test_log_query_disentanglement_and_500_capacity() {
        let mut s = live_operator_store();

        // 1. Send 550 live logs via polling
        let poll_logs: Vec<OtelLogDto> = (0..550)
            .map(|i| OtelLogDto {
                timestamp_ms: 1_700_000_000_000 + i,
                severity: LogSeverity::Info,
                service: "mu-service".into(),
                span_id: Some(format!("sp-{i}")),
                trace_id: format!("tr-{i}"),
                message: format!("Log entry number {i}"),
            })
            .collect();

        s.apply(Input::ObsLogs(poll_logs), 100);

        let v = s.view();
        // Preserves full 500 capacity (not truncated to 200)
        assert_eq!(v.observe.logs.len(), 500);
        assert_eq!(s.live_obs_logs.len(), 500);
        assert_eq!(v.observe.logs[0].timestamp_ms, 1_700_000_000_549);
        assert!(!s.is_active_log_query());

        // 2. 0-hit search query: renders empty observe.logs without wiping live_obs_logs
        s.apply(Input::ObsLogsQueryResult(Vec::new()), 101);
        assert!(s.is_active_log_query());
        let v_empty = s.view();
        assert_eq!(v_empty.observe.logs.len(), 0);
        assert_eq!(s.live_obs_logs.len(), 500);

        // 3. Background polling while search query is active: merges into live_obs_logs but does not wipe active search
        let poll_update = vec![OtelLogDto {
            timestamp_ms: 1_700_000_000_600,
            severity: LogSeverity::Warn,
            service: "mu-service".into(),
            span_id: Some("sp-poll-new".into()),
            trace_id: "tr-poll-new".into(),
            message: "Fresh poll log while searching".into(),
        }];
        s.apply(Input::ObsLogs(poll_update), 102);
        assert!(s.is_active_log_query());
        assert_eq!(s.view().observe.logs.len(), 0);
        assert!(s.live_obs_logs.iter().any(|l| l.trace_id == "tr-poll-new"));

        // 4. SSE log entry while search query is active: appends to live_obs_logs without wiping active search
        let sse_entry = OtelLogDto {
            timestamp_ms: 1_700_000_000_601,
            severity: LogSeverity::Error,
            service: "mu-service".into(),
            span_id: Some("sp-sse-1".into()),
            trace_id: "tr-sse-1".into(),
            message: "Live SSE streaming log".into(),
        };
        s.apply(Input::ObsLogEntry(sse_entry), 103);
        assert!(s.is_active_log_query());
        assert_eq!(s.view().observe.logs.len(), 0);
        assert!(s.live_obs_logs.iter().any(|l| l.trace_id == "tr-sse-1"));

        // 5. 1-hit search query: isolates single log and does not pollute live buffer
        let single_hit = OtelLogDto {
            timestamp_ms: 1_700_000_000_700,
            severity: LogSeverity::Info,
            service: "special-service".into(),
            span_id: Some("sp-hit-1".into()),
            trace_id: "tr-hit-1".into(),
            message: "Unique needle in haystack".into(),
        };
        s.apply(Input::ObsLogsQueryResult(vec![single_hit]), 104);
        assert!(s.is_active_log_query());
        let v_single = s.view();
        assert_eq!(v_single.observe.logs.len(), 1);
        assert_eq!(v_single.observe.logs[0].trace_id, "tr-hit-1");
        assert!(!s.live_obs_logs.iter().any(|l| l.trace_id == "tr-hit-1"));

        // 6. Clear active log query: restores full 500 live logs view
        s.clear_active_log_query();
        assert!(!s.is_active_log_query());
        let v_restored = s.view();
        assert_eq!(v_restored.observe.logs.len(), 500);
        assert!(v_restored
            .observe
            .logs
            .iter()
            .any(|l| l.trace_id == "tr-sse-1"));
        assert!(v_restored
            .observe
            .logs
            .iter()
            .any(|l| l.trace_id == "tr-poll-new"));
    }

    #[test]
    fn test_zero_synthetic_live_fabrications() {
        let mut s = live_operator_store();

        // 1. In Live mode, canary bundles do NOT fabricate synthetic "node-b" DeploymentGate
        s.apply(
            Input::RegCanaries(vec![CanaryBundleDto {
                bundle_id: "cny-200".into(),
                owner: "LMA1980".into(),
                repo: "mu-console".into(),
                service: "muconsole".into(),
                artifact_digest: "sha256:abcd1234ef56".into(),
                state: CanaryBundleState::Candidate,
                taint_reason: None,
                deployment_id: "dep-live-200".into(),
                trace_id: "tr-live-200".into(),
            }]),
            100,
        );
        assert!(!s.gates.contains_key("dep-live-200"));
        assert!(s.view().gate.is_none());

        // 2. In Live mode, apply_ci_queue does NOT fabricate 2023 traces or logs
        let ci_dto: CiQueueDto = serde_json::from_str(
            r#"{
            "queue_depth": 1,
            "concurrency": 2,
            "active_jobs": [
                {
                    "job": {
                        "id": "job-live-9999",
                        "repo": "LMA1980/mu-console",
                        "git_ref": "main",
                        "commit_sha": "abcd1234abcd1234"
                    },
                    "status": {
                        "state": "RUNNING"
                    },
                    "stages": []
                }
            ],
            "queued_jobs": [],
            "recent_jobs": []
        }"#,
        )
        .unwrap();
        s.apply(Input::CiQueue(ci_dto), 101);
        assert!(!s
            .view()
            .observe
            .logs
            .iter()
            .any(|l| l.timestamp_ms >= 1_700_000_800_000 && l.timestamp_ms <= 1_700_000_999_999));
        assert!(s.view().observe.traces.is_empty());

        // 3. In Live mode, Input::ObsLogs does NOT fabricate 12ms "fabric-collector" spans
        s.apply(
            Input::ObsLogs(vec![OtelLogDto {
                timestamp_ms: 1_762_742_500_000,
                severity: LogSeverity::Info,
                service: "mu-test".into(),
                span_id: Some("sp-live-1".into()),
                trace_id: "tr-live-has-real-trace-42".into(),
                message: "Valid live log with trace ID".into(),
            }]),
            102,
        );
        assert!(s.view().observe.traces.is_empty());
    }

    #[test]
    fn test_issue_35_live_job_detail_topology_and_trace_detail_isolation() {
        let mut s = live_operator_store();
        let repo = RepoId::new("LMA1980", "superproject");

        // (a) Input::Topology in DataSource::Live yields threads == 0 and duration_secs == 0 on stages
        let repos_in =
            crate::api::parse_fetch(&crate::api::FetchKind::Repos, crate::api::tests::REPOS)
                .expect("parse repos");
        s.apply(repos_in, 10);
        s.apply(
            Input::Select(Selection {
                repo: repo.clone(),
                submodule: None,
            }),
            11,
        );
        let topo_in = crate::api::parse_fetch(
            &crate::api::FetchKind::Topology(repo),
            crate::api::tests::TOPOLOGY,
        )
        .expect("parse topology");
        s.apply(topo_in, 12);

        let v_topo = s.view();
        assert!(
            !v_topo.ci_jobs.is_empty(),
            "Topology train must hydrate a CI job entry"
        );
        let topo_job = &v_topo.ci_jobs[0];
        assert!(
            !topo_job.stages.is_empty(),
            "Topology job must expose stage placeholders"
        );
        assert!(
            topo_job
                .stages
                .iter()
                .all(|st| st.threads == 0 && st.duration_secs == 0),
            "Live Topology stages must keep threads=0 and duration_secs=0, got: {:?}",
            topo_job.stages
        );

        // (b) Input::JobDetail in DataSource::Live does NOT synthesize tr-ci-* traces into observe.traces
        let job_detail_json = r#"{
            "job": {
                "id": "job-1794054497-af7344e0",
                "repo_name": "LMA1980/superproject",
                "ref_name": "refs/heads/main",
                "commit_sha": "af7344e01234",
                "event_type": "push"
            },
            "status": { "state": "Completed", "details": { "duration_secs": 11, "exit_code": 0 } },
            "stages": [
                {
                    "id": "fmt",
                    "name": "fmt-check",
                    "assigned_node": "worker-riscv64",
                    "threads": 6,
                    "status": { "state": "Completed", "details": { "duration_secs": 8, "exit_code": 0 } }
                }
            ]
        }"#;
        let job_detail_in =
            crate::api::parse_fetch(&crate::api::FetchKind::JobDetail(1234), job_detail_json)
                .expect("parse job detail");
        s.apply(job_detail_in, 20);
        let v_job = s.view();
        assert!(
            v_job.observe.traces.is_empty(),
            "Live JobDetail must not synthesize tr-ci-* traces: {:?}",
            v_job.observe.traces
        );

        // (c) Input::ObsTraceDetail while is_active_log_query() == true isolates active search view
        // while persisting normalized correlated logs into live_obs_logs for display on clear.
        s.apply(
            Input::ObsLogsQueryResult(vec![OtelLogDto {
                timestamp_ms: 1_762_742_550_000,
                severity: LogSeverity::Info,
                service: "query-svc".into(),
                span_id: Some("sp-q-1".into()),
                trace_id: "tr-query-1".into(),
                message: "search query hit".into(),
            }]),
            30,
        );
        assert!(s.is_active_log_query());
        assert_eq!(s.view().observe.logs.len(), 1);
        assert_eq!(s.view().observe.logs[0].message, "search query hit");

        let trace_detail_json = r#"{
            "trace_id": "tr-detail-1",
            "root_service": "mu-db",
            "root_operation": "SELECT",
            "domain": "OBS",
            "duration_ms": 42,
            "error": true,
            "slow_p99": false,
            "started_epoch_ms": 1762742600000,
            "spans": [],
            "correlated_logs": [
                {
                    "timestamp_ms": 1762742600000,
                    "trace_id": "tr-detail-1",
                    "span_id": "sp-detail-1",
                    "severity_text": "ERROR",
                    "service": "mu-db",
                    "body": "correlated deadlock detail"
                }
            ]
        }"#;
        let trace_detail_in = crate::api::parse_fetch(
            &crate::api::FetchKind::ObsTraceDetail("tr-detail-1".into()),
            trace_detail_json,
        )
        .expect("parse trace detail");
        s.apply(trace_detail_in, 40);

        // Active log query must stay isolated from background correlated_logs
        let v_during = s.view();
        assert!(s.is_active_log_query());
        assert_eq!(v_during.observe.logs.len(), 1);
        assert_eq!(v_during.observe.logs[0].message, "search query hit");

        // Clearing the active query reveals the normalized correlated_logs from live_obs_logs
        s.clear_active_log_query();
        assert!(!s.is_active_log_query());
        let v_after = s.view();
        assert!(
            v_after
                .observe
                .logs
                .iter()
                .any(|l| l.message == "correlated deadlock detail" && l.service == "mu-db"),
            "Correlated logs must persist in live_obs_logs after query clear: {:?}",
            v_after.observe.logs
        );
    }

    #[test]
    fn sse_stream_item_dedups_with_rest_poll_and_legacy_cursor_fallback() {
        let mut s = live_operator_store();

        let mk_server = |seq: u64, sub_ns: i64| {
            let ts_ms = 1_795_000_000_000_u64 + seq * 10;
            let ts_ns = (ts_ms as i64) * 1_000_000 + sub_ns;
            CachedObsLog::with_meta(
                OtelLogEntry {
                    timestamp_ms: ts_ms,
                    severity: LogSeverity::Info,
                    service: "muobserve".into(),
                    span_id: Some(format!("sp-{seq}")),
                    trace_id: format!("tr-{seq}"),
                    message: format!("Log {seq}"),
                },
                ts_ns,
                u32::try_from(seq).unwrap_or(0),
                1_000 + seq,
            )
        };

        // Initial head page at window_start_index == 0
        let initial = vec![mk_server(3, 777), mk_server(2, 555), mk_server(1, 333)];
        s.apply(
            Input::ObsLogsPage(ObsLogsPageDto {
                logs: initial,
                next_cursor: Some("1795000000010000333:1:1001".into()),
                has_more: true,
                total_matched: Some(3),
            }),
            10,
        );
        let _ = s.take_pending_cache_obs_logs();
        assert_eq!(
            s.oldest_obs_log_cursor().as_deref(),
            Some("1795000000010000333:1:1001")
        );

        // SSE arrival at head with exact server metadata, then overlapping REST poll
        let sse_head = mk_server(4, 999);
        assert!(s.apply(Input::ObsLogStreamItem(sse_head.clone()), 15));
        assert_eq!(s.take_pending_cache_obs_logs().len(), 1);
        assert_eq!(s.view().observe.logs.len(), 4);

        // Duplicate SSE replay returns false and emits no IDB write or duplicate row
        assert!(!s.apply(Input::ObsLogStreamItem(sse_head.clone()), 16));
        assert!(s.take_pending_cache_obs_logs().is_empty());
        assert_eq!(s.view().observe.logs.len(), 4);

        // Overlapping REST poll containing seq 4..=2 produces 0 duplicates and 0 IDB writes
        s.apply(
            Input::ObsLogsPage(ObsLogsPageDto {
                logs: vec![sse_head, mk_server(3, 777), mk_server(2, 555)],
                next_cursor: Some("1795000000020000555:2:1002".into()),
                has_more: true,
                total_matched: Some(4),
            }),
            20,
        );
        assert!(s.take_pending_cache_obs_logs().is_empty());
        assert_eq!(s.view().observe.logs.len(), 4);

        // Legacy fallback entry with line_no == 0 and !has_server_hash emits 1-part <ts_ns> cursor
        let mut legacy_store = live_operator_store();
        legacy_store.apply(
            Input::ObsLogEntry(OtelLogDto {
                timestamp_ms: 1_795_000_000_000,
                severity: LogSeverity::Warn,
                service: "legacy".into(),
                span_id: None,
                trace_id: "tr-legacy".into(),
                message: "Legacy ms only".into(),
            }),
            30,
        );
        assert_eq!(
            legacy_store.oldest_obs_log_cursor().as_deref(),
            Some("1795000000000000000")
        );
    }

    #[test]
    fn search_error_clears_archive_cursor_and_window_meta() {
        let mut s = live_operator_store();
        let hit = CachedObsLog::with_meta(
            OtelLogEntry {
                timestamp_ms: 1_795_000_000_000,
                severity: LogSeverity::Info,
                service: "svc".into(),
                span_id: None,
                trace_id: "tr-1".into(),
                message: "First query hit".into(),
            },
            1_795_000_000_000_111_222,
            1,
            42,
        );
        s.apply(
            Input::ObsLogsQueryPage {
                page: ObsLogsPageDto {
                    logs: vec![hit],
                    next_cursor: Some("1795000000000111222:1:42".into()),
                    has_more: true,
                    total_matched: Some(50),
                },
                append: false,
            },
            10,
        );
        assert_eq!(s.view().observe.logs.len(), 1);
        assert_eq!(
            s.search_next_cursor().as_deref(),
            Some("1795000000000111222:1:42")
        );

        s.apply_search_logs_error();
        assert!(s.is_dirty());
        assert!(s.search_next_cursor().is_none());
        assert!(s.search_archive_logs.is_empty());
        let v = s.view();
        assert!(v.observe.logs.is_empty());
        assert!(v.observe.log_window.search_active);
        assert_eq!(v.observe.log_window.total_matched, Some(0));
        assert!(!v.observe.log_window.has_older);
        assert!(!v.observe.log_window.has_newer);
    }
}
