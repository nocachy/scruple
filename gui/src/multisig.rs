use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use zeroize::{Zeroize, Zeroizing};

use scruple::chain::ChainState;
#[cfg(test)]
use scruple::crypto::format_address;
use scruple::crypto::{
    derive_multisig_pubkey_pool_cancellable, format_address_bech32m, parse_address,
    validate_public_key_curve, Hash32, PK_LEN,
};
use scruple::multisig_qr::{
    derive_pubkey_from_ephemeral_mnemonic, derive_pubkey_pool_from_ephemeral_mnemonic_cancellable,
    encode_chunked_qr, generate_session_id, sanitize_label, verify_ephemeral_backup_phrase,
    ChunkedQrAssembler, CosignRequestPayload, CosignerRole, EphemeralBackupKey, FinalVaultPayload,
    KeySharePayload, LanHandoffPointer, MultisigQrMessage, PairingInvite, PairingResponse,
    PopMetadataAuth, VaultCosignerEntry, DEFAULT_QR_CHUNK_CHARS, MAX_SINGLE_QR_CHARS,
};
use scruple::p2p::NodeContext;
use scruple::params::{
    Network, ADDR_VERSION_MULTISIG_SQISIGN_L1, MAX_MULTISIG_KEYS, MIN_RELAY_FEE_PER_BYTE,
};
use scruple::rpc::SpendableUtxo;
use scruple::types::{OutPoint, Utxo};
use scruple::wallet::{
    recover_vault_from_mnemonics, MultisigDescriptor, MultisigVault, PartialTx, VaultBackupConfig,
    Wallet, DEFAULT_BACKUP_RESERVE_TOTAL, DEFAULT_VAULT_GAP_LIMIT, DEFAULT_VAULT_POOL_SIZE,
};

use crate::byoe::ByoeWizardState;
use crate::pairing::{
    push_final_vault_to_phone, LanPairingServer, LanVaultSyncServer, PhoneFetchJob,
};
use crate::snapshot::{classify_tx_for_wallet, ChainTxHistoryRow};
use crate::webcam_qr::{list_cameras, CameraDeviceInfo, QrScannerSession, WebcamQrScanner};

/// Label returned by [`SetupWizardState::submit_pasted_device_code`] when a phone Wi-Fi
/// handoff QR started a background fetch (result arrives via `poll_lan_pairing`).
pub const PHONE_FETCH_PENDING_LABEL: &str = "phone (fetching over Wi-Fi\u{2026})";
/// Strict byte cap enforced before parsing untrusted `PartialTx` JSON payloads (M-9).
pub const MAX_PARTIAL_TX_JSON_BYTES: usize = 4 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Guided "Create Shared Vault" Wizard Types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultPreset {
    TwoOfThree,
    TwoOfTwo,
    ThreeOfFive,
    Custom,
}

impl VaultPreset {
    pub fn title(self) -> &'static str {
        match self {
            Self::TwoOfThree => "2 of 3 — Everyday + Paper Backup",
            Self::TwoOfTwo => "2 of 2 — Two-Device Vault",
            Self::ThreeOfFive => "3 of 5 — High-Security / Family Vault",
            Self::Custom => "Custom M-of-N",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::TwoOfThree => {
                "Use PC + Phone for everyday spends. If you lose a device, your written Paper Backup recovers your funds."
            }
            Self::TwoOfTwo => "Both your PC and Phone must approve every spend.",
            Self::ThreeOfFive => {
                "Any 3 of 5 keys approve a spend. Great for family vaults or multi-location backups."
            }
            Self::Custom => "Choose any threshold and up to 15 cosigners.",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtraSlotKind {
    Device,
    PaperBackup,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WizardStep {
    ChoosePreset,
    PairDevices,
    PaperBackup,
    VerifyAndSave,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CosignerSlotKind {
    LocalPc,
    RemoteDevice,
    PaperBackup,
}

#[derive(Debug, Clone)]
pub struct WizardSlot {
    pub kind: CosignerSlotKind,
    pub role: CosignerRole,
    pub label: String,
    pub pubkey: Option<[u8; PK_LEN]>,
    pub extra_pubkeys: Vec<[u8; PK_LEN]>,
    pub backup_reserve: Vec<[u8; PK_LEN]>,
    pub verified_backup: bool,
}

/// Background progress handle for parallel SQIsign keypool derivation (keeps GUI at 60fps).
pub struct PoolDeriveJob {
    pub label: String,
    pub done: Arc<AtomicUsize>,
    pub total: usize,
    pub cancel: Arc<AtomicBool>,
    pub rx: mpsc::Receiver<Result<PoolDeriveOutcome, String>>,
}

impl Drop for PoolDeriveJob {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
    }
}

pub enum PoolDeriveOutcome {
    PcPool {
        network: Network,
        pool: Vec<[u8; PK_LEN]>,
    },
    PaperBackupPool {
        slot_idx: usize,
        pool: Vec<[u8; PK_LEN]>,
        reserve: Vec<[u8; PK_LEN]>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupMode {
    CreateNew,
    ImportExisting,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreateBackupPhase {
    Entropy,
    ShowWords,
    ConfirmWords,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportBackupMode {
    PubkeyOrKeyShare,
    ExistingPhrase,
}

/// Ephemeral in-memory state for generating/verifying or importing a Paper Backup key slot.
///
/// Automatically zeroizes all mnemonics, word buffers, and BYOE entropy inputs on drop.
pub struct ActiveBackupFlow {
    pub slot_idx: usize,
    pub mode: BackupMode,
    pub create_phase: CreateBackupPhase,
    pub byoe: ByoeWizardState,
    pub ephemeral: Option<EphemeralBackupKey>,
    pub confirm_words: [String; 24],
    pub active_confirm_word_idx: Option<usize>,
    pub confirm_single_mode: bool,
    pub confirm_phrase_input: String,
    pub import_mode: ImportBackupMode,
    pub import_pubkey_input: String,
    pub import_phrase_input: String,
    pub error: Option<String>,
}

impl ActiveBackupFlow {
    pub fn new(slot_idx: usize) -> Self {
        Self {
            slot_idx,
            mode: BackupMode::CreateNew,
            create_phase: CreateBackupPhase::Entropy,
            byoe: ByoeWizardState::default(),
            ephemeral: None,
            confirm_words: std::array::from_fn(|_| String::new()),
            active_confirm_word_idx: None,
            confirm_single_mode: false,
            confirm_phrase_input: String::new(),
            import_mode: ImportBackupMode::PubkeyOrKeyShare,
            import_pubkey_input: String::new(),
            import_phrase_input: String::new(),
            error: None,
        }
    }

    pub fn zeroize_confirmation_inputs(&mut self) {
        for w in &mut self.confirm_words {
            w.zeroize();
        }
        self.active_confirm_word_idx = None;
        self.confirm_phrase_input.zeroize();
    }

    pub fn zeroize_all(&mut self) {
        self.byoe.clear_input();
        self.ephemeral = None;
        self.zeroize_confirmation_inputs();
        self.import_phrase_input.zeroize();
    }

    pub fn switch_mode(&mut self, mode: BackupMode) {
        if self.mode != mode {
            self.zeroize_all();
            self.mode = mode;
            self.create_phase = CreateBackupPhase::Entropy;
            self.error = None;
        }
    }
}

impl Drop for ActiveBackupFlow {
    fn drop(&mut self) {
        self.zeroize_all();
    }
}

/// Guided wizard state for creating a new shared multisig vault.
pub struct SetupWizardState {
    pub active: bool,
    pub step: WizardStep,
    pub preset: VaultPreset,
    pub vault_name: String,
    pub pc_label: String,
    pub three_of_five_kinds: [ExtraSlotKind; 3],
    pub custom_threshold: u8,
    pub custom_total: u8,
    pub custom_extra_kinds: Vec<ExtraSlotKind>,
    pub network: Network,
    pub account: u32,
    /// Enable rotating private addresses (`500`-address pre-derived HD pool). Default `true`.
    pub enable_rotating_addresses: bool,
    pub pool_size: u16,
    pub session_id: [u8; 8],
    pub slots: Vec<WizardSlot>,
    pub active_device_slot: usize,
    /// Opt-in private-LAN 1-tap callback (default `false` for single-key tests; enabled by user
    /// or auto-offered for fast 500-key Wi-Fi sync).
    pub enable_lan_fast_pair: bool,
    pub lan_server: Option<LanPairingServer>,
    pub lan_vault_server: Option<LanVaultSyncServer>,
    /// In-flight background fetch of a phone's pairing response over LAN (`xslms1:l:` handoff),
    /// polled from [`SetupWizardState::poll_lan_pairing`] so the UI thread never blocks on I/O.
    pub phone_fetch_job: Option<PhoneFetchJob>,
    /// Phone-hosted ephemeral LAN endpoints discovered via `xslms1:l:` handoff QR so Step 4 can
    /// push the Final Vault directly over an outbound PC -> Phone connection (zero PC firewall rules!).
    pub paired_phone_handoffs: Vec<LanHandoffPointer>,
    pub lan_final_pushed_count: Arc<AtomicUsize>,
    pub lan_final_push_stop: Arc<AtomicBool>,
    pub lan_final_push_error: Arc<Mutex<Option<String>>>,
    pub cameras: Vec<CameraDeviceInfo>,
    pub selected_camera_idx: usize,
    pub webcam_scanner: Option<WebcamQrScanner>,
    pub webcam_error: Option<String>,
    pub webcam_chunks: ChunkedQrAssembler,
    pub invite_qr: Option<String>,
    pub paste_response_input: String,
    pub pair_error: Option<String>,
    pub backup_flow: Option<ActiveBackupFlow>,
    pub pool_derive_job: Option<PoolDeriveJob>,
    pub final_payload: Option<FinalVaultPayload>,
    pub final_qr: Option<String>,
    pub final_qr_frames: Vec<String>,
    pub final_qr_frame_idx: usize,
    pub final_qr_last_tick: Instant,
    pub final_bech32m: Option<String>,
    pub final_security_code: Option<String>,
    pub error: Option<String>,
}

impl Default for SetupWizardState {
    fn default() -> Self {
        Self {
            active: false,
            step: WizardStep::ChoosePreset,
            preset: VaultPreset::TwoOfThree,
            vault_name: "Savings Vault".into(),
            pc_label: "Desktop PC".into(),
            three_of_five_kinds: [
                ExtraSlotKind::Device,
                ExtraSlotKind::PaperBackup,
                ExtraSlotKind::PaperBackup,
            ],
            custom_threshold: 2,
            custom_total: 3,
            custom_extra_kinds: vec![ExtraSlotKind::Device, ExtraSlotKind::PaperBackup],
            network: Network::Mainnet,
            account: 0,
            enable_rotating_addresses: true,
            pool_size: DEFAULT_VAULT_POOL_SIZE as u16,
            session_id: [0u8; 8],
            slots: Vec::new(),
            active_device_slot: 1,
            enable_lan_fast_pair: false,
            lan_server: None,
            lan_vault_server: None,
            phone_fetch_job: None,
            paired_phone_handoffs: Vec::new(),
            lan_final_pushed_count: Arc::new(AtomicUsize::new(0)),
            lan_final_push_stop: Arc::new(AtomicBool::new(false)),
            lan_final_push_error: Arc::new(Mutex::new(None)),
            cameras: Vec::new(),
            selected_camera_idx: 0,
            webcam_scanner: None,
            webcam_error: None,
            webcam_chunks: ChunkedQrAssembler::new(),
            invite_qr: None,
            paste_response_input: String::new(),
            pair_error: None,
            backup_flow: None,
            pool_derive_job: None,
            final_payload: None,
            final_qr: None,
            final_qr_frames: Vec::new(),
            final_qr_frame_idx: 0,
            final_qr_last_tick: Instant::now(),
            final_bech32m: None,
            final_security_code: None,
            error: None,
        }
    }
}

impl Drop for SetupWizardState {
    fn drop(&mut self) {
        self.clear_secrets_and_server();
    }
}

impl SetupWizardState {
    /// Immediately zeroize and drop any ephemeral backup key, word buffers, LAN listener,
    /// and active webcam scanner.
    pub fn clear_secrets_and_server(&mut self) {
        if let Some(mut flow) = self.backup_flow.take() {
            flow.zeroize_all();
        }
        if let Some(mut srv) = self.lan_server.take() {
            srv.shutdown();
        }
        if let Some(mut srv) = self.lan_vault_server.take() {
            srv.shutdown();
        }
        // Dropping the job signals cancellation without blocking the UI thread.
        self.phone_fetch_job = None;
        self.lan_final_push_stop.store(true, Ordering::Relaxed);
        self.lan_final_pushed_count.store(0, Ordering::Relaxed);
        if let Ok(mut e) = self.lan_final_push_error.lock() {
            *e = None;
        }
        self.pool_derive_job = None;
        self.webcam_chunks.reset();
        self.stop_webcam();
    }

    pub fn refresh_cameras(&mut self) {
        self.cameras = list_cameras();
        if self.selected_camera_idx >= self.cameras.len() {
            self.selected_camera_idx = 0;
        }
    }

    pub fn start_webcam(&mut self, repaint_ctx: Option<eframe::egui::Context>) {
        self.stop_webcam();
        self.webcam_error = None;
        if self.cameras.is_empty() {
            self.refresh_cameras();
        }
        let Some(cam) = self.cameras.get(self.selected_camera_idx) else {
            self.webcam_error = Some(
                "No supported webcam found. You can paste your phone's reply code below instead."
                    .into(),
            );
            return;
        };
        let path = cam.path.clone();
        match WebcamQrScanner::start(&path, repaint_ctx) {
            Ok(scanner) => {
                self.webcam_scanner = Some(scanner);
            }
            Err(e) => {
                self.webcam_error = Some(e);
            }
        }
    }

    pub fn stop_webcam(&mut self) {
        if let Some(mut cam) = self.webcam_scanner.take() {
            cam.shutdown();
        }
    }

    /// Reset the wizard completely and scrub all volatile secrets and sockets.
    pub fn reset(&mut self) {
        self.clear_secrets_and_server();
        *self = Self::default();
    }

    /// Open the guided setup wizard at Step 1 (defaulting to 2-of-3 Recommended).
    pub fn start(&mut self, network: Network) {
        self.reset();
        self.active = true;
        self.network = network;
    }

    /// Switch preset in Step 1 (scrubbing any lingering ephemeral secrets first).
    pub fn select_preset(&mut self, preset: VaultPreset) {
        if self.preset != preset {
            self.clear_secrets_and_server();
            self.preset = preset;
            self.error = None;
        }
    }

    pub fn sync_custom_slots(&mut self) {
        self.custom_total = self.custom_total.clamp(2, MAX_MULTISIG_KEYS as u8);
        self.custom_threshold = self.custom_threshold.clamp(1, self.custom_total);
        let extra = (self.custom_total as usize).saturating_sub(1);
        while self.custom_extra_kinds.len() < extra {
            self.custom_extra_kinds.push(ExtraSlotKind::Device);
        }
        self.custom_extra_kinds.truncate(extra);
    }

    pub fn effective_threshold_and_total(&self) -> (u8, u8) {
        match self.preset {
            VaultPreset::TwoOfThree => (2, 3),
            VaultPreset::TwoOfTwo => (2, 2),
            VaultPreset::ThreeOfFive => (3, 5),
            VaultPreset::Custom => (
                self.custom_threshold.clamp(1, self.custom_total.max(1)),
                self.custom_total.clamp(2, MAX_MULTISIG_KEYS as u8),
            ),
        }
    }

    pub fn has_paper_backup_slots(&self) -> bool {
        self.slots
            .iter()
            .any(|s| s.kind == CosignerSlotKind::PaperBackup)
    }

    pub fn all_devices_paired(&self) -> bool {
        self.slots
            .iter()
            .filter(|s| s.kind == CosignerSlotKind::RemoteDevice)
            .all(|s| s.pubkey.is_some())
    }

    pub fn next_unpaired_device_slot(&self) -> Option<usize> {
        self.slots
            .iter()
            .position(|s| s.kind == CosignerSlotKind::RemoteDevice && s.pubkey.is_none())
    }

    pub fn next_unverified_backup_slot(&self) -> Option<usize> {
        self.slots
            .iter()
            .position(|s| s.kind == CosignerSlotKind::PaperBackup && !s.verified_backup)
    }

    fn local_pc_pubkey(&self) -> Result<[u8; PK_LEN], String> {
        self.slots
            .first()
            .and_then(|s| s.pubkey)
            .ok_or_else(|| "Desktop PC key is missing from wizard session".into())
    }

    fn existing_pubkeys(&self) -> Vec<[u8; PK_LEN]> {
        self.slots.iter().filter_map(|s| s.pubkey).collect()
    }

    /// Effective keypool size for this wizard session (`1` for legacy single-address, `500` by default).
    pub fn effective_pool_size(&self) -> u16 {
        if self.enable_rotating_addresses {
            self.pool_size.max(2)
        } else {
            1
        }
    }

    /// Start background derivation of PC's `pool_size` SQIsign public keys before entering Step 2.
    pub fn start_pc_pool_derivation(
        &mut self,
        master_seed: Zeroizing<[u8; 64]>,
        network: Network,
        repaint_ctx: Option<eframe::egui::Context>,
    ) {
        let count = self.effective_pool_size() as usize;
        let account = self.account;
        let done = Arc::new(AtomicUsize::new(0));
        let done_bg = Arc::clone(&done);
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_bg = Arc::clone(&cancel);
        let (tx, rx) = mpsc::channel();
        std::thread::Builder::new()
            .name("scruple-pc-keypool".into())
            .spawn(move || {
                let maybe_pool = derive_multisig_pubkey_pool_cancellable(
                    &master_seed,
                    account,
                    0,
                    count,
                    &cancel_bg,
                    |c, _| {
                        done_bg.store(c, Ordering::Relaxed);
                        if let Some(ctx) = &repaint_ctx {
                            ctx.request_repaint();
                        }
                    },
                );
                drop(master_seed);
                if let Some(pool) = maybe_pool {
                    let _ = tx.send(Ok(PoolDeriveOutcome::PcPool { network, pool }));
                    if let Some(ctx) = &repaint_ctx {
                        ctx.request_repaint();
                    }
                }
            })
            .expect("spawn PC keypool thread");
        self.pool_derive_job = Some(PoolDeriveJob {
            label: format!("Preparing {count} private vault addresses for this PC…"),
            done,
            total: count,
            cancel,
            rx,
        });
    }

    /// Poll any active background keypool derivation job (PC pool or Paper Backup reserve pool).
    pub fn poll_pool_derive_job(
        &mut self,
        repaint_ctx: Option<eframe::egui::Context>,
    ) -> Result<Option<String>, String> {
        let Some(job) = self.pool_derive_job.as_ref() else {
            return Ok(None);
        };
        let res = match job.rx.try_recv() {
            Ok(r) => r,
            Err(mpsc::TryRecvError::Empty) => return Ok(None),
            Err(mpsc::TryRecvError::Disconnected) => {
                self.pool_derive_job = None;
                return Err("Keypool derivation thread stopped unexpectedly.".into());
            }
        };
        self.pool_derive_job = None;
        match res? {
            PoolDeriveOutcome::PcPool { network, pool } => {
                self.begin_from_preset_with_pool(network, pool, repaint_ctx)?;
                Ok(Some("Prepared private rotating vault addresses ✓".into()))
            }
            PoolDeriveOutcome::PaperBackupPool {
                slot_idx,
                pool,
                reserve,
            } => {
                if let Some(mut flow) = self.backup_flow.take() {
                    flow.zeroize_all();
                }
                if let Some(slot) = self.slots.get_mut(slot_idx) {
                    if let Some((&first, rest)) = pool.split_first() {
                        slot.pubkey = Some(first);
                        slot.extra_pubkeys = rest.to_vec();
                        slot.backup_reserve = reserve;
                        slot.verified_backup = true;
                    }
                }
                if let Some(next_bak) = self.next_unverified_backup_slot() {
                    self.backup_flow = Some(ActiveBackupFlow::new(next_bak));
                    Ok(Some("Paper Backup verified & erased from memory ✓".into()))
                } else {
                    self.enter_verify_and_save_with_ctx(repaint_ctx)?;
                    Ok(Some(
                        "Paper Backup verified & public reserve prepared ✓".into(),
                    ))
                }
            }
        }
    }

    /// Advance from Step 1 (Choose Preset) into Step 2 (Pair Devices) or Step 3 (Paper Backup)
    /// using a single legacy PC public key (sets single-address mode for backwards compatibility).
    pub fn begin_from_preset(
        &mut self,
        network: Network,
        pc_pubkey: [u8; PK_LEN],
        repaint_ctx: Option<eframe::egui::Context>,
    ) -> Result<(), String> {
        self.enable_rotating_addresses = false;
        self.pool_size = 1;
        self.begin_from_preset_with_pool(network, vec![pc_pubkey], repaint_ctx)
    }

    /// Advance from Step 1 into Step 2/3 using a pre-derived PC public keypool (`len == 1` for
    /// legacy single-address or `len >= 2` for rotating private addresses).
    pub fn begin_from_preset_with_pool(
        &mut self,
        network: Network,
        pc_pool: Vec<[u8; PK_LEN]>,
        repaint_ctx: Option<eframe::egui::Context>,
    ) -> Result<(), String> {
        let (&pc_pubkey, pc_extra) = pc_pool
            .split_first()
            .ok_or_else(|| "PC public keypool cannot be empty".to_string())?;
        validate_public_key_curve(&pc_pubkey)
            .map_err(|_| "Active wallet public key failed SQIsign curve validation".to_string())?;
        self.clear_secrets_and_server();
        self.paired_phone_handoffs.clear();
        self.network = network;
        self.pool_size = pc_pool.len() as u16;
        self.enable_rotating_addresses = pc_pool.len() > 1;
        // Enable local Wi-Fi fast sync automatically for rotating 500-key vaults so Phone <-> PC
        // transfers finish in ~20ms (user can still toggle it off for air-gapped animated QR!).
        if self.enable_rotating_addresses {
            self.enable_lan_fast_pair = true;
        }
        self.error = None;
        self.pair_error = None;
        self.paste_response_input.clear();

        let (threshold, total) = self.effective_threshold_and_total();
        let clean_name = sanitize_label(&self.vault_name);
        if clean_name.is_empty() {
            self.vault_name = format!("{threshold}-of-{total} Vault");
        } else {
            self.vault_name = clean_name;
        }
        let clean_pc = sanitize_label(&self.pc_label);
        if clean_pc.is_empty() {
            self.pc_label = "Desktop PC".into();
        } else {
            self.pc_label = clean_pc;
        }

        let empty_slot = |kind, role, label: String| WizardSlot {
            kind,
            role,
            label,
            pubkey: None,
            extra_pubkeys: Vec::new(),
            backup_reserve: Vec::new(),
            verified_backup: false,
        };

        let mut slots = vec![WizardSlot {
            kind: CosignerSlotKind::LocalPc,
            role: CosignerRole::Desktop,
            label: self.pc_label.clone(),
            pubkey: Some(pc_pubkey),
            extra_pubkeys: pc_extra.to_vec(),
            backup_reserve: Vec::new(),
            verified_backup: true,
        }];

        match self.preset {
            VaultPreset::TwoOfTwo => {
                slots.push(empty_slot(
                    CosignerSlotKind::RemoteDevice,
                    CosignerRole::Phone,
                    "Phone".into(),
                ));
            }
            VaultPreset::TwoOfThree => {
                slots.push(empty_slot(
                    CosignerSlotKind::RemoteDevice,
                    CosignerRole::Phone,
                    "Phone".into(),
                ));
                slots.push(empty_slot(
                    CosignerSlotKind::PaperBackup,
                    CosignerRole::OfflineBackup,
                    "Paper Backup".into(),
                ));
            }
            VaultPreset::ThreeOfFive => {
                slots.push(empty_slot(
                    CosignerSlotKind::RemoteDevice,
                    CosignerRole::Phone,
                    "Phone".into(),
                ));
                let mut dev_n = 2usize;
                let mut bak_n = 1usize;
                for kind in self.three_of_five_kinds {
                    match kind {
                        ExtraSlotKind::Device => {
                            slots.push(empty_slot(
                                CosignerSlotKind::RemoteDevice,
                                CosignerRole::Phone,
                                format!("Cosigner Device {dev_n}"),
                            ));
                            dev_n += 1;
                        }
                        ExtraSlotKind::PaperBackup => {
                            slots.push(empty_slot(
                                CosignerSlotKind::PaperBackup,
                                CosignerRole::OfflineBackup,
                                format!("Paper Backup {bak_n}"),
                            ));
                            bak_n += 1;
                        }
                    }
                }
            }
            VaultPreset::Custom => {
                self.sync_custom_slots();
                let mut dev_n = 1usize;
                let mut bak_n = 1usize;
                for &kind in &self.custom_extra_kinds {
                    match kind {
                        ExtraSlotKind::Device => {
                            slots.push(empty_slot(
                                CosignerSlotKind::RemoteDevice,
                                if dev_n == 1 {
                                    CosignerRole::Phone
                                } else {
                                    CosignerRole::Other
                                },
                                if dev_n == 1 {
                                    "Phone".into()
                                } else {
                                    format!("Cosigner {dev_n}")
                                },
                            ));
                            dev_n += 1;
                        }
                        ExtraSlotKind::PaperBackup => {
                            slots.push(empty_slot(
                                CosignerSlotKind::PaperBackup,
                                CosignerRole::OfflineBackup,
                                format!("Paper Backup {bak_n}"),
                            ));
                            bak_n += 1;
                        }
                    }
                }
            }
        }

        self.session_id = generate_session_id();
        self.slots = slots;

        if let Some(first_dev) = self.next_unpaired_device_slot() {
            self.active_device_slot = first_dev;
            self.step = WizardStep::PairDevices;
            self.refresh_invite_and_listener(repaint_ctx)?;
        } else if let Some(first_bak) = self.next_unverified_backup_slot() {
            self.step = WizardStep::PaperBackup;
            self.backup_flow = Some(ActiveBackupFlow::new(first_bak));
        } else {
            self.enter_verify_and_save_with_ctx(repaint_ctx)?;
        }
        Ok(())
    }

    /// Toggle optional Local Wi-Fi Fast Pair mode on Step 2 and rebuild the Invite QR.
    pub fn set_lan_fast_pair(
        &mut self,
        enable: bool,
        repaint_ctx: Option<eframe::egui::Context>,
    ) -> Result<(), String> {
        if self.enable_lan_fast_pair != enable {
            self.enable_lan_fast_pair = enable;
            if self.step == WizardStep::PairDevices && !self.all_devices_paired() {
                self.refresh_invite_and_listener(repaint_ctx)?;
            } else if !enable {
                if let Some(mut srv) = self.lan_server.take() {
                    srv.shutdown();
                }
            }
        }
        Ok(())
    }

    /// Restart the optional LAN listener (only if opted in) and encode the Step 2 Invite QR.
    pub fn refresh_invite_and_listener(
        &mut self,
        repaint_ctx: Option<eframe::egui::Context>,
    ) -> Result<(), String> {
        if let Some(mut srv) = self.lan_server.take() {
            srv.shutdown();
        }
        let pc_pk = self.local_pc_pubkey()?;
        let (threshold, total) = self.effective_threshold_and_total();

        let callback_url = if self.enable_lan_fast_pair && !self.all_devices_paired() {
            let existing = self.existing_pubkeys();
            match LanPairingServer::start_lan(
                self.network,
                self.session_id,
                pc_pk,
                existing,
                repaint_ctx,
            ) {
                Ok(Some(srv)) => {
                    let url = srv.callback_url().to_string();
                    self.lan_server = Some(srv);
                    Some(url)
                }
                Ok(None) | Err(_) => None,
            }
        } else {
            None
        };

        let invite = PairingInvite {
            network: self.network,
            session_id: self.session_id,
            threshold,
            total_keys: total,
            vault_name: self.vault_name.clone(),
            initiator_role: CosignerRole::Desktop,
            initiator_label: self.pc_label.clone(),
            initiator_pubkey: pc_pk,
            callback_url,
            account: self.account,
            pool_size: self.effective_pool_size(),
        };
        let encoded = invite
            .encode()
            .map_err(|e| format!("failed to build Invite QR: {e}"))?;
        self.invite_qr = Some(encoded);
        Ok(())
    }

    /// Poll the ephemeral LAN pairing listener for an incoming cryptographically verified response.
    /// Returns `Ok(Some(paired_label))` if a new device just paired over LAN.
    pub fn poll_lan_pairing(
        &mut self,
        repaint_ctx: Option<eframe::egui::Context>,
    ) -> Result<Option<String>, String> {
        if self.step != WizardStep::PairDevices {
            return Ok(None);
        }
        if let Some(res) = self
            .phone_fetch_job
            .as_ref()
            .and_then(PhoneFetchJob::try_take)
        {
            let ptr = self
                .phone_fetch_job
                .take()
                .map(|job| job.ptr)
                .ok_or_else(|| "phone fetch job vanished".to_string())?;
            let fetched = res?;
            let label = self.accept_fetched_phone_response(ptr, &fetched, repaint_ctx)?;
            return Ok(Some(label));
        }
        let maybe_resp = self
            .lan_server
            .as_ref()
            .and_then(LanPairingServer::take_response);
        if let Some(resp) = maybe_resp {
            let label = self.accept_verified_response(resp, repaint_ctx)?;
            return Ok(Some(label));
        }
        if let Some(err) = self
            .lan_server
            .as_ref()
            .and_then(LanPairingServer::last_error)
        {
            self.pair_error = Some(err);
        }
        Ok(None)
    }

    /// Poll the active webcam QR scanner (Step 2 pairing or Step 3 existing-key import).
    /// Immediately stops and closes the webcam once a valid QR payload is accepted.
    pub fn poll_webcam_qr(
        &mut self,
        repaint_ctx: Option<eframe::egui::Context>,
    ) -> Result<Option<String>, String> {
        let Some(scanner) = self.webcam_scanner.as_ref() else {
            return Ok(None);
        };
        if let Some(err) = scanner.last_error() {
            self.webcam_error = Some(err);
            self.stop_webcam();
            return Ok(None);
        }
        // Drain every queued QR detection so fast animated QR frames are never dropped.
        let mut completed_payload: Option<String> = None;
        while let Some(raw_qr) = self
            .webcam_scanner
            .as_ref()
            .and_then(WebcamQrScanner::take_detected_qr)
        {
            if ChunkedQrAssembler::is_chunk_frame(&raw_qr) {
                match self.webcam_chunks.feed(&raw_qr) {
                    Ok(prog) => {
                        self.pair_error = None;
                        if let Some(full) = prog.completed {
                            completed_payload = Some(full);
                            break;
                        }
                    }
                    Err(e) => {
                        self.pair_error = Some(format!("Animated QR frame error: {e}"));
                    }
                }
            } else {
                completed_payload = Some(raw_qr);
                break;
            }
        }
        let Some(qr_text) = completed_payload else {
            return Ok(None);
        };

        match self.step {
            WizardStep::PairDevices => {
                match self.submit_pasted_device_code(&qr_text, repaint_ctx) {
                    Ok(_) if self.phone_fetch_job.is_some() => {
                        // Wi-Fi handoff QR: the response is fetched in the background and
                        // reported via `poll_lan_pairing` once verified.
                        self.stop_webcam();
                        Ok(None)
                    }
                    Ok(label) => {
                        self.stop_webcam();
                        Ok(Some(label))
                    }
                    Err(e) => {
                        self.pair_error = Some(e);
                        Ok(None)
                    }
                }
            }
            WizardStep::PaperBackup => {
                let in_import_pk = self.backup_flow.as_ref().is_some_and(|f| {
                    f.mode == BackupMode::ImportExisting
                        && f.import_mode == ImportBackupMode::PubkeyOrKeyShare
                });
                if !in_import_pk {
                    return Ok(None);
                }
                if let Some(flow) = self.backup_flow.as_mut() {
                    flow.import_pubkey_input = qr_text;
                }
                match self.import_existing_backup_pubkey() {
                    Ok(_) => {
                        self.stop_webcam();
                        Ok(Some("Existing Paper Backup".into()))
                    }
                    Err(e) => {
                        if let Some(flow) = self.backup_flow.as_mut() {
                            flow.error = Some(e);
                        }
                        Ok(None)
                    }
                }
            }
            _ => {
                self.stop_webcam();
                Ok(None)
            }
        }
    }

    /// Validate and accept a pasted `xslms1:r:...` or `xslms1:k:...` code (or raw 166-hex in Custom mode).
    ///
    /// For a phone Wi-Fi handoff QR (`xslms1:l:`) this starts a background [`PhoneFetchJob`]
    /// and returns [`PHONE_FETCH_PENDING_LABEL`]; the verified result is delivered later by
    /// [`Self::poll_lan_pairing`].
    pub fn submit_pasted_device_code(
        &mut self,
        raw: &str,
        repaint_ctx: Option<eframe::egui::Context>,
    ) -> Result<String, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("Paste the code shown on your phone first.".into());
        }
        let _ = self.local_pc_pubkey()?;

        if LanHandoffPointer::is_handoff_qr(trimmed) {
            let ptr = LanHandoffPointer::decode(trimmed)
                .map_err(|e| format!("Invalid phone Wi-Fi handoff QR: {e}"))?;
            if ptr.session_id != self.session_id {
                return Err(
                    "Session mismatch: that phone Wi-Fi QR belongs to a different pairing session."
                        .into(),
                );
            }
            if self.phone_fetch_job.is_some() {
                return Err(
                    "Already fetching a pairing response from your phone over Wi-Fi \u{2014} please wait."
                        .into(),
                );
            }
            // SEC-25 / L-7: the outbound LAN fetch (up to ~4 s connect + 5 s I/O) runs on a
            // background worker with session_id enforced at the transport boundary;
            // `poll_lan_pairing` verifies and accepts the result.
            self.phone_fetch_job = Some(PhoneFetchJob::spawn(ptr, self.session_id, repaint_ctx)?);
            return Ok(PHONE_FETCH_PENDING_LABEL.into());
        }

        if trimmed.to_ascii_lowercase().starts_with("xslms1:") {
            let msg = MultisigQrMessage::decode(trimmed)
                .map_err(|e| format!("Could not read pairing code: {e}"))?;
            match msg {
                MultisigQrMessage::Response(resp) => {
                    self.accept_verified_response(resp, repaint_ctx)
                }
                MultisigQrMessage::KeyShare(ks) => {
                    let auth = ks
                        .verify_for_network_compat(self.network)
                        .map_err(|e| format!("Key share verification failed: {e}"))?;
                    let (role, label) = match auth {
                        PopMetadataAuth::Authenticated => (ks.cosigner_role, ks.cosigner_label),
                        PopMetadataAuth::UnauthenticatedLegacy => {
                            (CosignerRole::Other, "Cosigner (legacy)".to_string())
                        }
                    };
                    self.accept_verified_device_key(role, label, ks.cosigner_pubkey, repaint_ctx)
                }
                MultisigQrMessage::Invite(_) => Err(
                    "That is a PC Invite code — paste the Phone Response code from your Android app instead."
                        .into(),
                ),
                MultisigQrMessage::FinalVault(_) => Err(
                    "That is a Final Vault code — paste the Phone Response code from your Android app instead."
                        .into(),
                ),
                MultisigQrMessage::CosignRequest(_) => Err(
                    "That is a Vault Spend cosign request — use the 'Approve & Cosign Vault Spend' section instead."
                        .into(),
                ),
            }
        } else if self.preset == VaultPreset::Custom {
            let pk = parse_and_validate_hex_pubkey(trimmed)?;
            self.accept_verified_device_key(
                CosignerRole::Other,
                "Custom Cosigner".into(),
                pk,
                repaint_ctx,
            )
        } else {
            Err("Expected a Scruple pairing code starting with xslms1:r: or xslms1:k:.".into())
        }
    }

    /// Verify and accept a pairing response fetched in the background from a phone handoff.
    fn accept_fetched_phone_response(
        &mut self,
        ptr: LanHandoffPointer,
        fetched: &str,
        repaint_ctx: Option<eframe::egui::Context>,
    ) -> Result<String, String> {
        let msg = MultisigQrMessage::decode(fetched)
            .map_err(|e| format!("Could not verify response fetched from phone: {e}"))?;
        match msg {
            MultisigQrMessage::Response(resp) => {
                let label = self.accept_verified_response(resp, repaint_ctx)?;
                if !self.paired_phone_handoffs.contains(&ptr) {
                    self.paired_phone_handoffs.push(ptr);
                }
                Ok(label)
            }
            _ => Err("Phone Wi-Fi endpoint did not return a valid pairing response.".into()),
        }
    }

    fn accept_verified_response(
        &mut self,
        resp: PairingResponse,
        repaint_ctx: Option<eframe::egui::Context>,
    ) -> Result<String, String> {
        let pc_pk = self.local_pc_pubkey()?;
        let auth = resp
            .verify_for_session_compat(self.network, &self.session_id, &pc_pk)
            .map_err(|e| format!("Response verification failed: {e}"))?;
        let expected_pool = self.effective_pool_size() as usize;
        let got_pool = resp.pool_size();
        if expected_pool > 1 && got_pool != expected_pool {
            if got_pool == 1 {
                // Graceful fallback if paired with an older single-address app: downgrade this
                // wizard session cleanly to single-address mode.
                self.enable_rotating_addresses = false;
                self.pool_size = 1;
                for s in &mut self.slots {
                    s.extra_pubkeys.clear();
                    s.backup_reserve.clear();
                }
            } else {
                return Err(format!(
                    "Phone sent {got_pool} address keys, expected {expected_pool}."
                ));
            }
        }
        // Only trust cosigner_role/cosigner_label when cryptographically bound by v3 PoP.
        // Legacy v1/v2 responses still pair cleanly, but use a safe unauthenticated default
        // so a MITM cannot silently spoof `OfflineBackup` or a trusted label.
        let (role, label) = match auth {
            PopMetadataAuth::Authenticated => (resp.cosigner_role, resp.cosigner_label),
            PopMetadataAuth::UnauthenticatedLegacy => {
                (CosignerRole::Other, "Cosigner (legacy)".to_string())
            }
        };
        self.accept_verified_device_key_with_pool(
            role,
            label,
            resp.cosigner_pubkey,
            resp.extra_pubkeys,
            repaint_ctx,
        )
    }

    fn accept_verified_device_key(
        &mut self,
        role: CosignerRole,
        label: String,
        pubkey: [u8; PK_LEN],
        repaint_ctx: Option<eframe::egui::Context>,
    ) -> Result<String, String> {
        // Standalone key share or raw hex only provides index 0 -> gracefully downgrade to single-address.
        if self.effective_pool_size() > 1 {
            self.enable_rotating_addresses = false;
            self.pool_size = 1;
            for s in &mut self.slots {
                s.extra_pubkeys.clear();
                s.backup_reserve.clear();
            }
        }
        self.accept_verified_device_key_with_pool(role, label, pubkey, Vec::new(), repaint_ctx)
    }

    fn accept_verified_device_key_with_pool(
        &mut self,
        role: CosignerRole,
        label: String,
        pubkey: [u8; PK_LEN],
        extra_pubkeys: Vec<[u8; PK_LEN]>,
        repaint_ctx: Option<eframe::egui::Context>,
    ) -> Result<String, String> {
        validate_public_key_curve(&pubkey)
            .map_err(|_| "Cosigner public key failed SQIsign curve validation".to_string())?;
        if self.existing_pubkeys().contains(&pubkey) {
            return Err(
                "That device key is already part of this vault — pair a different device.".into(),
            );
        }
        // Reject cross-cosigner key collisions at any rotated pool index (`1..pool_size`).
        for (extra_idx, pk) in extra_pubkeys.iter().enumerate() {
            for existing in &self.slots {
                if existing.extra_pubkeys.get(extra_idx) == Some(pk) {
                    return Err(format!(
                        "Device keypool collides with '{}' at rotated address index {}.",
                        existing.label,
                        extra_idx + 1
                    ));
                }
            }
        }
        let target_idx = if self
            .slots
            .get(self.active_device_slot)
            .is_some_and(|s| s.kind == CosignerSlotKind::RemoteDevice && s.pubkey.is_none())
        {
            self.active_device_slot
        } else {
            self.next_unpaired_device_slot()
                .ok_or_else(|| "All device slots are already paired.".to_string())?
        };

        let clean_label = {
            let s = sanitize_label(&label);
            if s.is_empty() {
                role.display_name().to_string()
            } else {
                s
            }
        };
        self.slots[target_idx].role = role;
        self.slots[target_idx].label = clean_label.clone();
        self.slots[target_idx].pubkey = Some(pubkey);
        self.slots[target_idx].extra_pubkeys = extra_pubkeys;
        self.paste_response_input.clear();
        self.pair_error = None;
        self.webcam_chunks.reset();

        // Immediately close LAN listener & webcam once matched; reopen LAN only if opted in and
        // another device slot remains.
        if let Some(mut srv) = self.lan_server.take() {
            srv.shutdown();
        }
        self.stop_webcam();
        if let Some(next_dev) = self.next_unpaired_device_slot() {
            self.active_device_slot = next_dev;
            let _ = self.refresh_invite_and_listener(repaint_ctx);
        }
        Ok(clean_label)
    }

    /// Advance from Step 2 once all RemoteDevice slots are paired.
    pub fn advance_from_pairing(&mut self) -> Result<(), String> {
        if !self.all_devices_paired() {
            return Err("Pair your phone (and any other device slots) before continuing.".into());
        }
        if let Some(mut srv) = self.lan_server.take() {
            srv.shutdown();
        }
        self.stop_webcam();
        if let Some(next_bak) = self.next_unverified_backup_slot() {
            self.step = WizardStep::PaperBackup;
            self.backup_flow = Some(ActiveBackupFlow::new(next_bak));
            Ok(())
        } else {
            self.enter_verify_and_save()
        }
    }

    /// Generate a fresh strictly-volatile `EphemeralBackupKey` using `ByoeWizardState` entropy.
    pub fn generate_paper_backup_key(&mut self) -> Result<(), String> {
        let flow = self
            .backup_flow
            .as_mut()
            .ok_or_else(|| "No active paper backup slot.".to_string())?;
        let key = match flow.byoe.derive_entropy()? {
            None => EphemeralBackupKey::generate_random().map_err(|e| e.to_string())?,
            Some(ent) => {
                EphemeralBackupKey::generate_from_entropy_32(ent).map_err(|e| e.to_string())?
            }
        };
        flow.byoe.clear_input();
        flow.zeroize_confirmation_inputs();
        flow.ephemeral = Some(key);
        flow.create_phase = CreateBackupPhase::ShowWords;
        flow.error = None;
        Ok(())
    }

    /// Hide the 24-word grid and enter the Real Backup Confirmation Test.
    pub fn start_paper_backup_test(&mut self) -> Result<(), String> {
        let flow = self
            .backup_flow
            .as_mut()
            .ok_or_else(|| "No active paper backup slot.".to_string())?;
        if flow.ephemeral.is_none() {
            return Err("Generate a backup key first.".into());
        }
        flow.zeroize_confirmation_inputs();
        flow.create_phase = CreateBackupPhase::ConfirmWords;
        flow.error = None;
        Ok(())
    }

    /// Return from confirmation test to viewing the 24 words (resets typed confirmation inputs).
    pub fn back_to_view_backup_words(&mut self) {
        if let Some(flow) = self.backup_flow.as_mut() {
            flow.zeroize_confirmation_inputs();
            flow.create_phase = CreateBackupPhase::ShowWords;
            flow.error = None;
        }
    }

    /// Run the Real Cryptographic Backup Confirmation Test:
    /// re-derives the HD index-0 SQIsign pubkey from the user's entered words and verifies it
    /// matches `expected_pubkey`. On pass:
    /// - For single-address vaults: IMMEDIATELY drops and zeroizes `EphemeralBackupKey`.
    /// - For rotating vaults: spawns a short background worker deriving the active pool +
    ///   Paper Backup public reserve in RAM, immediately zeroizing the phrase & seed on completion.
    #[cfg(test)]
    pub fn verify_paper_backup_test(&mut self) -> Result<bool, String> {
        self.verify_paper_backup_test_with_ctx(None)
    }

    pub fn verify_paper_backup_test_with_ctx(
        &mut self,
        repaint_ctx: Option<eframe::egui::Context>,
    ) -> Result<bool, String> {
        let (slot_idx, expected_pk, entered) = {
            let flow = self
                .backup_flow
                .as_ref()
                .ok_or_else(|| "No active paper backup slot.".to_string())?;
            let key = flow
                .ephemeral
                .as_ref()
                .ok_or_else(|| "No generated backup key to verify.".to_string())?;
            let phrase = if flow.confirm_single_mode {
                Zeroizing::new(flow.confirm_phrase_input.clone())
            } else {
                Zeroizing::new(
                    flow.confirm_words
                        .iter()
                        .map(|w| w.trim())
                        .collect::<Vec<_>>()
                        .join(" "),
                )
            };
            (flow.slot_idx, key.pubkey(), phrase)
        };

        if self.existing_pubkeys().contains(&expected_pk) {
            return Err(
                "Generated backup key collided with an existing cosigner key; please regenerate."
                    .into(),
            );
        }

        if let Err(e) = verify_ephemeral_backup_phrase(&expected_pk, entered.as_str()) {
            if let Some(flow) = self.backup_flow.as_mut() {
                flow.error = Some(e.to_string());
            }
            return Err(e.to_string());
        }

        let pool_len = self.effective_pool_size() as usize;
        if pool_len > 1 {
            // Immediately scrub visible UI word buffers and ephemeral holder; keep only the
            // zeroizing `entered` phrase for the short background public-keypool derivation!
            if let Some(mut flow) = self.backup_flow.take() {
                flow.zeroize_all();
            }
            let total_derive = (DEFAULT_BACKUP_RESERVE_TOTAL as usize).max(pool_len);
            let account = self.account;
            let done = Arc::new(AtomicUsize::new(0));
            let done_bg = Arc::clone(&done);
            let cancel = Arc::new(AtomicBool::new(false));
            let cancel_bg = Arc::clone(&cancel);
            let (tx, rx) = mpsc::channel();
            std::thread::Builder::new()
                .name("scruple-paper-reserve".into())
                .spawn(move || {
                    let res = derive_pubkey_pool_from_ephemeral_mnemonic_cancellable(
                        entered.as_str(),
                        account,
                        0,
                        total_derive,
                        &cancel_bg,
                        |c, _| {
                            done_bg.store(c, Ordering::Relaxed);
                            if let Some(ctx) = &repaint_ctx {
                                ctx.request_repaint();
                            }
                        },
                    );
                    drop(entered);
                    match res {
                        Ok(Some(mut all)) => {
                            let reserve = all.split_off(pool_len);
                            let _ = tx.send(Ok(PoolDeriveOutcome::PaperBackupPool {
                                slot_idx,
                                pool: all,
                                reserve,
                            }));
                            if let Some(ctx) = &repaint_ctx {
                                ctx.request_repaint();
                            }
                        }
                        Ok(None) => {}
                        Err(e) => {
                            let _ = tx.send(Err(e.to_string()));
                            if let Some(ctx) = &repaint_ctx {
                                ctx.request_repaint();
                            }
                        }
                    }
                })
                .expect("spawn paper backup pool thread");
            self.pool_derive_job = Some(PoolDeriveJob {
                label: format!(
                    "Deriving Paper Backup public keys ({pool_len} active + {} future reserve)…",
                    total_derive - pool_len
                ),
                done,
                total: total_derive,
                cancel,
                rx,
            });
            return Ok(false);
        }

        drop(entered);

        // Immediately zeroize and drop EphemeralBackupKey + all word buffers BEFORE advancing!
        if let Some(mut flow) = self.backup_flow.take() {
            flow.zeroize_all();
        }

        if let Some(slot) = self.slots.get_mut(slot_idx) {
            slot.pubkey = Some(expected_pk);
            slot.verified_backup = true;
        }

        if let Some(next_bak) = self.next_unverified_backup_slot() {
            self.backup_flow = Some(ActiveBackupFlow::new(next_bak));
            Ok(false)
        } else {
            self.enter_verify_and_save_with_ctx(repaint_ctx)?;
            Ok(true)
        }
    }

    /// Alternate path: import an existing backup key via `xslms1:k:...` or 166-char hex pubkey.
    pub fn import_existing_backup_pubkey(&mut self) -> Result<bool, String> {
        let (slot_idx, raw) = {
            let flow = self
                .backup_flow
                .as_ref()
                .ok_or_else(|| "No active paper backup slot.".to_string())?;
            (flow.slot_idx, flow.import_pubkey_input.trim().to_string())
        };
        if raw.is_empty() {
            return Err(
                "Paste an existing backup public key (166-char hex or xslms1:k: code).".into(),
            );
        }

        let pk = if raw.to_ascii_lowercase().starts_with("xslms1:") {
            let msg = MultisigQrMessage::decode(&raw)
                .map_err(|e| format!("Invalid key share code: {e}"))?;
            match msg {
                MultisigQrMessage::KeyShare(ks) => {
                    ks.verify_for_network_compat(self.network)
                        .map_err(|e| format!("Key share verification failed: {e}"))?;
                    ks.cosigner_pubkey
                }
                _ => {
                    return Err(
                        "Expected a standalone Key Share code (xslms1:k:) or 166-char hex pubkey."
                            .into(),
                    );
                }
            }
        } else {
            parse_and_validate_hex_pubkey(&raw)?
        };

        if self.existing_pubkeys().contains(&pk) {
            return Err("That backup key is already used in another slot of this vault.".into());
        }

        // Single-pubkey backup import cannot derive rotating indices -> downgrade cleanly.
        if self.effective_pool_size() > 1 {
            self.enable_rotating_addresses = false;
            self.pool_size = 1;
            for s in &mut self.slots {
                s.extra_pubkeys.clear();
                s.backup_reserve.clear();
            }
        }

        if let Some(mut flow) = self.backup_flow.take() {
            flow.zeroize_all();
        }
        if let Some(slot) = self.slots.get_mut(slot_idx) {
            slot.pubkey = Some(pk);
            slot.verified_backup = true;
        }

        if let Some(next_bak) = self.next_unverified_backup_slot() {
            self.backup_flow = Some(ActiveBackupFlow::new(next_bak));
            Ok(false)
        } else {
            self.enter_verify_and_save()?;
            Ok(true)
        }
    }

    /// Alternate path: derive public key(s) from an existing 24-word backup recovery phrase
    /// strictly in volatile memory, then immediately zeroize the phrase/seed/sk.
    #[cfg(test)]
    pub fn import_existing_backup_phrase(&mut self) -> Result<bool, String> {
        self.import_existing_backup_phrase_with_ctx(None)
    }

    pub fn import_existing_backup_phrase_with_ctx(
        &mut self,
        repaint_ctx: Option<eframe::egui::Context>,
    ) -> Result<bool, String> {
        let (slot_idx, phrase) = {
            let flow = self
                .backup_flow
                .as_mut()
                .ok_or_else(|| "No active paper backup slot.".to_string())?;
            let p = Zeroizing::new(flow.import_phrase_input.clone());
            flow.import_phrase_input.zeroize();
            (flow.slot_idx, p)
        };
        if phrase.trim().is_empty() {
            return Err("Enter your existing 24-word recovery phrase.".into());
        }
        let pk =
            derive_pubkey_from_ephemeral_mnemonic(phrase.as_str()).map_err(|e| e.to_string())?;

        if self.existing_pubkeys().contains(&pk) {
            return Err("That backup key is already used in another slot of this vault.".into());
        }

        let pool_len = self.effective_pool_size() as usize;
        if pool_len > 1 {
            if let Some(mut flow) = self.backup_flow.take() {
                flow.zeroize_all();
            }
            let total_derive = (DEFAULT_BACKUP_RESERVE_TOTAL as usize).max(pool_len);
            let account = self.account;
            let done = Arc::new(AtomicUsize::new(0));
            let done_bg = Arc::clone(&done);
            let cancel = Arc::new(AtomicBool::new(false));
            let cancel_bg = Arc::clone(&cancel);
            let (tx, rx) = mpsc::channel();
            std::thread::Builder::new()
                .name("scruple-paper-import-pool".into())
                .spawn(move || {
                    let res = derive_pubkey_pool_from_ephemeral_mnemonic_cancellable(
                        phrase.as_str(),
                        account,
                        0,
                        total_derive,
                        &cancel_bg,
                        |c, _| {
                            done_bg.store(c, Ordering::Relaxed);
                            if let Some(ctx) = &repaint_ctx {
                                ctx.request_repaint();
                            }
                        },
                    );
                    drop(phrase);
                    match res {
                        Ok(Some(mut all)) => {
                            let reserve = all.split_off(pool_len);
                            let _ = tx.send(Ok(PoolDeriveOutcome::PaperBackupPool {
                                slot_idx,
                                pool: all,
                                reserve,
                            }));
                            if let Some(ctx) = &repaint_ctx {
                                ctx.request_repaint();
                            }
                        }
                        Ok(None) => {}
                        Err(e) => {
                            let _ = tx.send(Err(e.to_string()));
                            if let Some(ctx) = &repaint_ctx {
                                ctx.request_repaint();
                            }
                        }
                    }
                })
                .expect("spawn paper backup import pool thread");
            self.pool_derive_job = Some(PoolDeriveJob {
                label: format!("Deriving Paper Backup public keys ({pool_len} active + reserve)…"),
                done,
                total: total_derive,
                cancel,
                rx,
            });
            return Ok(false);
        }

        drop(phrase);

        if let Some(mut flow) = self.backup_flow.take() {
            flow.zeroize_all();
        }
        if let Some(slot) = self.slots.get_mut(slot_idx) {
            slot.pubkey = Some(pk);
            slot.verified_backup = true;
        }

        if let Some(next_bak) = self.next_unverified_backup_slot() {
            self.backup_flow = Some(ActiveBackupFlow::new(next_bak));
            Ok(false)
        } else {
            self.enter_verify_and_save_with_ctx(repaint_ctx)?;
            Ok(true)
        }
    }

    /// Build the canonical `FinalVaultPayload` (`xslms1:v:`), Bech32m address, and 8-digit
    /// Security Code, ensuring all ephemeral backup secrets and LAN sockets are scrubbed first.
    pub fn enter_verify_and_save(&mut self) -> Result<(), String> {
        self.enter_verify_and_save_with_ctx(None)
    }

    pub fn enter_verify_and_save_with_ctx(
        &mut self,
        repaint_ctx: Option<eframe::egui::Context>,
    ) -> Result<(), String> {
        self.clear_secrets_and_server();

        let (threshold, _) = self.effective_threshold_and_total();
        let mut entries = Vec::with_capacity(self.slots.len());
        let mut compact_entries = Vec::with_capacity(self.slots.len());
        for s in &self.slots {
            let pk = s
                .pubkey
                .ok_or_else(|| format!("Slot '{}' is missing a public key.", s.label))?;
            if s.kind == CosignerSlotKind::PaperBackup && !s.verified_backup {
                return Err(format!(
                    "Paper backup '{}' must be verified before finalizing.",
                    s.label
                ));
            }
            entries.push(VaultCosignerEntry {
                role: s.role,
                label: s.label.clone(),
                pubkey: pk,
                extra_pubkeys: s.extra_pubkeys.clone(),
                backup_reserve: s.backup_reserve.clone(),
            });
            compact_entries.push(VaultCosignerEntry {
                role: s.role,
                label: s.label.clone(),
                pubkey: pk,
                extra_pubkeys: s.extra_pubkeys.clone(),
                backup_reserve: Vec::new(),
            });
        }

        let payload = FinalVaultPayload::new_with_account(
            self.network,
            self.session_id,
            threshold,
            self.vault_name.clone(),
            self.account,
            entries,
        )
        .map_err(|e| e.to_string())?;
        payload.validate_pubkeys().map_err(|e| e.to_string())?;

        let qr_full = payload.encode().map_err(|e| e.to_string())?;
        let compact_payload = FinalVaultPayload::new_with_account(
            self.network,
            self.session_id,
            threshold,
            self.vault_name.clone(),
            self.account,
            compact_entries,
        )
        .map_err(|e| e.to_string())?;
        let qr_compact = compact_payload.encode().map_err(|e| e.to_string())?;
        let qr_frames = if qr_compact.len() <= MAX_SINGLE_QR_CHARS {
            vec![qr_compact]
        } else {
            encode_chunked_qr(&qr_compact, DEFAULT_QR_CHUNK_CHARS).map_err(|e| e.to_string())?
        };
        let bech32m = payload.bech32m_address().map_err(|e| e.to_string())?;
        let code = payload.security_code().map_err(|e| e.to_string())?;

        if self.enable_lan_fast_pair {
            if let Ok(Some(srv)) =
                LanVaultSyncServer::start_lan(self.session_id, qr_full.clone(), repaint_ctx.clone())
            {
                self.lan_vault_server = Some(srv);
            }
        }
        // Push the Final Vault directly via outbound PC -> Phone TCP to every phone that paired
        // through a reverse-LAN handoff QR (`xslms1:l:`), bypassing PC inbound firewalls cleanly!
        self.final_payload = Some(payload);
        self.final_qr = Some(qr_full);
        self.final_qr_frames = qr_frames;
        self.final_qr_frame_idx = 0;
        self.final_qr_last_tick = Instant::now();
        self.final_bech32m = Some(bech32m);
        self.final_security_code = Some(code);
        self.step = WizardStep::VerifyAndSave;
        self.error = None;
        self.spawn_final_vault_phone_push(repaint_ctx);
        Ok(())
    }

    /// Spawn (or re-trigger) outbound Wi-Fi push of `self.final_qr` to all paired phones.
    /// Retries cleanly every 1.5s for up to 60s so even if the phone briefly slept during Paper
    /// Backup, waking it immediately receives the Final Vault in ~25ms.
    pub fn spawn_final_vault_phone_push(&mut self, repaint_ctx: Option<eframe::egui::Context>) {
        if self.paired_phone_handoffs.is_empty() {
            return;
        }
        let Some(payload_str) = self.final_qr.clone() else {
            return;
        };
        // Cancel any previous retry loop and start a fresh one.
        self.lan_final_push_stop.store(true, Ordering::Relaxed);
        let stop_flag = Arc::new(AtomicBool::new(false));
        self.lan_final_push_stop = Arc::clone(&stop_flag);
        self.lan_final_pushed_count.store(0, Ordering::Relaxed);
        if let Ok(mut e) = self.lan_final_push_error.lock() {
            *e = None;
        }

        let targets = self.paired_phone_handoffs.clone();
        let pushed_counter = Arc::clone(&self.lan_final_pushed_count);
        let err_slot = Arc::clone(&self.lan_final_push_error);
        let _ = std::thread::Builder::new()
            .name("scruple-lan-vault-push".into())
            .spawn(move || {
                let mut remaining = targets;
                for attempt in 0..40 {
                    if stop_flag.load(Ordering::Relaxed) || remaining.is_empty() {
                        break;
                    }
                    let mut still_pending = Vec::new();
                    let mut last_err = None;
                    for ptr in remaining {
                        if stop_flag.load(Ordering::Relaxed) {
                            break;
                        }
                        match push_final_vault_to_phone(&ptr, &payload_str) {
                            Ok(()) => {
                                pushed_counter.fetch_add(1, Ordering::Relaxed);
                                if let Ok(mut e) = err_slot.lock() {
                                    *e = None;
                                }
                                if let Some(ctx) = &repaint_ctx {
                                    ctx.request_repaint();
                                }
                            }
                            Err(err) => {
                                last_err = Some(err);
                                still_pending.push(ptr);
                            }
                        }
                    }
                    remaining = still_pending;
                    if let Some(err) = last_err {
                        if let Ok(mut e) = err_slot.lock() {
                            *e = Some(err);
                        }
                        if let Some(ctx) = &repaint_ctx {
                            ctx.request_repaint();
                        }
                    }
                    if !remaining.is_empty() && attempt < 39 {
                        for _ in 0..15 {
                            if stop_flag.load(Ordering::Relaxed) {
                                return;
                            }
                            std::thread::sleep(std::time::Duration::from_millis(100));
                        }
                    }
                }
            });
    }

    /// Construct the persisted `MultisigVault` record ready to save into `Wallet.multisig_vaults`.
    pub fn build_persisted_vault(&self) -> Result<MultisigVault, String> {
        let payload = self
            .final_payload
            .as_ref()
            .ok_or_else(|| "Final vault has not been prepared yet.".to_string())?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        MultisigVault::from_final_payload(payload, now).map_err(|e| e.to_string())
    }
}

fn parse_and_validate_hex_pubkey(hex_str: &str) -> Result<[u8; PK_LEN], String> {
    let raw = hex::decode(hex_str.trim()).map_err(|e| format!("Invalid public key hex: {e}"))?;
    let pk: [u8; PK_LEN] = raw.try_into().map_err(|v: Vec<u8>| {
        format!(
            "Public key must be {PK_LEN} bytes ({} hex chars), got {} bytes",
            PK_LEN * 2,
            v.len()
        )
    })?;
    validate_public_key_curve(&pk)
        .map_err(|_| "Public key is not a valid SQIsign Level 1 curve".to_string())?;
    Ok(pk)
}

/// Build a signed standalone `xslms1:k:...` key share for this PC's primary cosigner key.
pub fn build_local_key_share(
    network: Network,
    wallet: &mut Wallet,
    label: &str,
) -> Result<String, String> {
    let rec = wallet
        .ensure_primary_cosigner_key()
        .map_err(|e| e.to_string())?;
    let pk = rec.pubkey_bytes().map_err(|e| e.to_string())?;
    let sk = Zeroizing::new(rec.secret_key_bytes().map_err(|e| e.to_string())?);
    let clean = {
        let s = sanitize_label(label);
        if s.is_empty() {
            "Desktop PC".to_string()
        } else {
            s
        }
    };
    let payload = KeySharePayload::create_signed(network, CosignerRole::Desktop, clean, pk, &sk)
        .map_err(|e| e.to_string())?;
    payload.encode().map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// Multisig Tab State (Saved Vaults + Wizard + Cosigning)
// ---------------------------------------------------------------------------

/// Confirmed and mempool-pending balance breakdown for a single `xsl2:` multisig vault.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VaultBalanceSummary {
    /// Confirmed mature UTXOs NOT currently spent in the mempool (immediately spendable).
    pub confirmed_mature: u64,
    /// Confirmed immature coinbase UTXOs NOT currently spent in the mempool.
    pub confirmed_immature: u64,
    /// Unconfirmed change outputs returning to this vault from mempool spends.
    pub pending_change: u64,
    /// Unconfirmed external incoming deposits to this vault in the mempool.
    pub pending_incoming: u64,
    /// Net value leaving this vault in the mempool (`spent_vault_inputs - change_back`).
    pub pending_outgoing: u64,
    /// Count of confirmed UTXOs not spent in the mempool.
    pub utxo_count: usize,
}

impl VaultBalanceSummary {
    /// Total unconfirmed funds belonging to this vault (`pending_change + pending_incoming`).
    pub fn unconfirmed_total(self) -> u64 {
        self.pending_change.saturating_add(self.pending_incoming)
    }

    /// Effective vault balance after deducting mempool spends and including unconfirmed change/deposits.
    pub fn effective_balance(self) -> u64 {
        self.confirmed_mature
            .saturating_add(self.confirmed_immature)
            .saturating_add(self.pending_change)
            .saturating_add(self.pending_incoming)
    }
}

/// Snapshot key tracking when vault UTXOs & mempool balances were last synced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultSyncKey {
    pub height: u64,
    pub tip_hash: String,
    pub mempool_len: usize,
    pub mempool_bytes: usize,
    pub active_hash: Option<Hash32>,
    pub vault_hashes: Vec<Hash32>,
}

/// Compute confirmed (mature + immature, excluding mempool-spent UTXOs) and unconfirmed mempool
/// (pending change, incoming deposits, and net outgoing) balances for all `vault_hashes`, plus
/// the currently spendable `SpendableUtxo` list for `active_hash`.
#[cfg(test)]
pub fn compute_vault_balances(
    chain: &ChainState,
    vault_hashes: &[Hash32],
    active_hash: Option<Hash32>,
) -> (HashMap<Hash32, VaultBalanceSummary>, Vec<SpendableUtxo>) {
    let mut watched: HashSet<Hash32> = vault_hashes.iter().copied().collect();
    if let Some(ah) = active_hash {
        watched.insert(ah);
    }
    if watched.is_empty() {
        return (HashMap::new(), Vec::new());
    }

    let query_list: Vec<Hash32> = watched.iter().copied().collect();
    let next_h = chain.height().saturating_add(1);
    let maturity = chain.params.coinbase_maturity;

    let mut balances: HashMap<Hash32, VaultBalanceSummary> = query_list
        .iter()
        .map(|&h| (h, VaultBalanceSummary::default()))
        .collect();
    let mut active_utxos: Vec<SpendableUtxo> = Vec::new();

    let mut all_vault_utxos: Vec<(OutPoint, Utxo)> = Vec::new();
    let mut confirmed_by_op: HashMap<OutPoint, (Hash32, u64)> = HashMap::new();
    for (op, u) in chain.utxos_for_addresses(&query_list) {
        if u.output.addr_version != ADDR_VERSION_MULTISIG_SQISIGN_L1 {
            continue;
        }
        confirmed_by_op.insert(op, (u.output.addr_hash, u.output.amount));
        all_vault_utxos.push((op, u));
    }

    // Scan live mempool first so UTXOs already spent in mempool are excluded from confirmed balance
    // and spendable coin selection, while returning change & incoming deposits are tracked cleanly.
    let mut mempool_spent_ops: HashSet<OutPoint> = HashSet::new();
    for mp in chain.mempool_entries() {
        let mut spent_by_vault: HashMap<Hash32, u64> = HashMap::new();
        for inp in &mp.tx.inputs {
            if let Some(&(vh, amt)) = confirmed_by_op.get(inp) {
                mempool_spent_ops.insert(*inp);
                let s = spent_by_vault.entry(vh).or_insert(0);
                *s = s.saturating_add(amt);
            }
        }
        let mut out_by_vault: HashMap<Hash32, u64> = HashMap::new();
        for out in &mp.tx.outputs {
            if out.addr_version == ADDR_VERSION_MULTISIG_SQISIGN_L1
                && watched.contains(&out.addr_hash)
            {
                let s = out_by_vault.entry(out.addr_hash).or_insert(0);
                *s = s.saturating_add(out.amount);
            }
        }
        for (&vh, &in_amt) in &spent_by_vault {
            let change_back = out_by_vault.remove(&vh).unwrap_or(0);
            let net_out = in_amt.saturating_sub(change_back);
            if let Some(entry) = balances.get_mut(&vh) {
                entry.pending_outgoing = entry.pending_outgoing.saturating_add(net_out);
                entry.pending_change = entry.pending_change.saturating_add(change_back);
            }
        }
        for (vh, recv_amt) in out_by_vault {
            if let Some(entry) = balances.get_mut(&vh) {
                entry.pending_incoming = entry.pending_incoming.saturating_add(recv_amt);
            }
        }
    }

    for (op, u) in all_vault_utxos {
        if mempool_spent_ops.contains(&op) {
            continue;
        }
        let h = u.output.addr_hash;
        let mature = !u.is_coinbase || next_h >= op.height.saturating_add(maturity);
        if let Some(entry) = balances.get_mut(&h) {
            if mature {
                entry.confirmed_mature = entry.confirmed_mature.saturating_add(u.output.amount);
            } else {
                entry.confirmed_immature = entry.confirmed_immature.saturating_add(u.output.amount);
            }
            entry.utxo_count += 1;
        }
        if active_hash == Some(h) {
            active_utxos.push(SpendableUtxo {
                outpoint: op,
                utxo: u,
                mature,
            });
        }
    }

    (balances, active_utxos)
}

/// Multi-address balance & UTXO computation across ALL active rotating addresses (`0..pool_size`)
/// of every saved `MultisigVault` (plus an optional manually-derived single `active_fallback_hash`).
///
/// Balances are aggregated by each vault's canonical index-0 `Hash32` (`vault.addr_hash()`), so
/// funds spread across multiple receive & change addresses roll up cleanly into one vault balance.
/// Also returns `active_used_hashes` (any address of the active vault touched by live UTXOs or
/// unconfirmed mempool inputs/outputs) so receive & change addresses rotate even on 0-conf activity.
pub fn compute_vault_balances_multi(
    chain: &ChainState,
    vaults: &[MultisigVault],
    active_vault_id: Option<&str>,
    active_fallback_hash: Option<Hash32>,
) -> (
    HashMap<Hash32, VaultBalanceSummary>,
    Vec<SpendableUtxo>,
    HashSet<Hash32>,
) {
    let mut addr_to_vault: HashMap<Hash32, Hash32> = HashMap::new();
    let mut active_vault_addr_set: HashSet<Hash32> = HashSet::new();
    let mut balances: HashMap<Hash32, VaultBalanceSummary> = HashMap::new();

    for vault in vaults {
        let Ok(vault_root) = vault.addr_hash() else {
            continue;
        };
        balances.entry(vault_root).or_default();
        let is_active = active_vault_id.is_some_and(|id| id == vault.id);
        let pool = vault.pool_size();
        if let Ok(descs) = vault.all_descriptors_up_to(pool) {
            for (_, h, _) in descs {
                addr_to_vault.insert(h, vault_root);
                if is_active {
                    active_vault_addr_set.insert(h);
                }
            }
        } else {
            // Defense-in-depth: if a single rotated index in a malformed legacy file fails,
            // derive valid indices individually instead of silently hiding all rotated funds.
            for idx in 0..pool {
                if let Ok(h) = vault.addr_hash_at(idx) {
                    addr_to_vault.insert(h, vault_root);
                    if is_active {
                        active_vault_addr_set.insert(h);
                    }
                }
            }
        }
    }
    if let Some(fb) = active_fallback_hash {
        addr_to_vault.entry(fb).or_insert(fb);
        balances.entry(fb).or_default();
        if active_vault_addr_set.is_empty() {
            active_vault_addr_set.insert(fb);
        }
    }
    if addr_to_vault.is_empty() {
        return (HashMap::new(), Vec::new(), HashSet::new());
    }

    let query_list: Vec<Hash32> = addr_to_vault.keys().copied().collect();
    let next_h = chain.height().saturating_add(1);
    let maturity = chain.params.coinbase_maturity;

    let mut active_utxos: Vec<SpendableUtxo> = Vec::new();
    let mut active_used_hashes: HashSet<Hash32> = HashSet::new();
    let mut all_vault_utxos: Vec<(OutPoint, Utxo)> = Vec::new();
    let mut confirmed_by_op: HashMap<OutPoint, (Hash32, Hash32, u64)> = HashMap::new();

    for (op, u) in chain.utxos_for_addresses(&query_list) {
        if u.output.addr_version != ADDR_VERSION_MULTISIG_SQISIGN_L1 {
            continue;
        }
        let Some(&vault_root) = addr_to_vault.get(&u.output.addr_hash) else {
            continue;
        };
        if active_vault_addr_set.contains(&u.output.addr_hash) {
            active_used_hashes.insert(u.output.addr_hash);
        }
        confirmed_by_op.insert(op, (vault_root, u.output.addr_hash, u.output.amount));
        all_vault_utxos.push((op, u));
    }

    let mut mempool_spent_ops: HashSet<OutPoint> = HashSet::new();
    for mp in chain.mempool_entries() {
        let mut spent_by_vault: HashMap<Hash32, u64> = HashMap::new();
        for inp in &mp.tx.inputs {
            if let Some(&(vault_root, addr_h, amt)) = confirmed_by_op.get(inp) {
                mempool_spent_ops.insert(*inp);
                if active_vault_addr_set.contains(&addr_h) {
                    active_used_hashes.insert(addr_h);
                }
                let s = spent_by_vault.entry(vault_root).or_insert(0);
                *s = s.saturating_add(amt);
            }
        }
        let mut out_by_vault: HashMap<Hash32, u64> = HashMap::new();
        for out in &mp.tx.outputs {
            if out.addr_version == ADDR_VERSION_MULTISIG_SQISIGN_L1 {
                if let Some(&vault_root) = addr_to_vault.get(&out.addr_hash) {
                    if active_vault_addr_set.contains(&out.addr_hash) {
                        active_used_hashes.insert(out.addr_hash);
                    }
                    let s = out_by_vault.entry(vault_root).or_insert(0);
                    *s = s.saturating_add(out.amount);
                }
            }
        }
        for (&vault_root, &in_amt) in &spent_by_vault {
            let change_back = out_by_vault.remove(&vault_root).unwrap_or(0);
            let net_out = in_amt.saturating_sub(change_back);
            if let Some(entry) = balances.get_mut(&vault_root) {
                entry.pending_outgoing = entry.pending_outgoing.saturating_add(net_out);
                entry.pending_change = entry.pending_change.saturating_add(change_back);
            }
        }
        for (vault_root, recv_amt) in out_by_vault {
            if let Some(entry) = balances.get_mut(&vault_root) {
                entry.pending_incoming = entry.pending_incoming.saturating_add(recv_amt);
            }
        }
    }

    for (op, u) in all_vault_utxos {
        if mempool_spent_ops.contains(&op) {
            continue;
        }
        let addr_h = u.output.addr_hash;
        let Some(&vault_root) = addr_to_vault.get(&addr_h) else {
            continue;
        };
        let mature = !u.is_coinbase || next_h >= op.height.saturating_add(maturity);
        if let Some(entry) = balances.get_mut(&vault_root) {
            if mature {
                entry.confirmed_mature = entry.confirmed_mature.saturating_add(u.output.amount);
            } else {
                entry.confirmed_immature = entry.confirmed_immature.saturating_add(u.output.amount);
            }
            entry.utxo_count += 1;
        }
        if active_vault_addr_set.contains(&addr_h) {
            active_utxos.push(SpendableUtxo {
                outpoint: op,
                utxo: u,
                mature,
            });
        }
    }

    (balances, active_utxos, active_used_hashes)
}

/// Completed background scan of confirmed + mempool activity and ever-used addresses for one vault.
#[derive(Debug, Clone)]
pub struct VaultActivityResult {
    pub vault_id: String,
    pub rows: Vec<ChainTxHistoryRow>,
    pub used_hashes: HashSet<Hash32>,
}

/// Spawn a non-blocking background scan of mempool + confirmed chain blocks to collect recent
/// vault activity (`ChainTxHistoryRow`) and every vault address hash ever touched on-chain.
pub fn spawn_vault_activity_scan(
    ctx: Arc<NodeContext>,
    vault_id: String,
    vault_hashes: HashSet<Hash32>,
    max_rows: usize,
    repaint_ctx: Option<eframe::egui::Context>,
) -> mpsc::Receiver<VaultActivityResult> {
    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new()
        .name("scruple-vault-activity".into())
        .spawn(move || {
            let mut rows: Vec<ChainTxHistoryRow> = Vec::new();
            let mut used_hashes: HashSet<Hash32> = HashSet::new();

            if !vault_hashes.is_empty() {
                let (tip, min_h, mempool, network) = {
                    let c = ctx.chain.lock().unwrap();
                    (
                        c.height(),
                        c.pruned_below_height(),
                        c.mempool_entries(),
                        c.params.network,
                    )
                };
                let now_unix = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);

                // 1. Live mempool transactions touching this vault (newest/pending at top).
                for mp in &mempool {
                    let mp_ts = now_unix.saturating_sub(mp.received_at.elapsed().as_secs());
                    if let Some(row) = classify_tx_for_wallet(
                        &mp.tx,
                        |idx, _| mp.spent_utxos.get(idx).map(|u| u.output.clone()),
                        None,
                        mp_ts,
                        tip,
                        Some(mp.fee),
                        &vault_hashes,
                        network,
                    ) {
                        for o in &mp.tx.outputs {
                            if vault_hashes.contains(&o.addr_hash) {
                                used_hashes.insert(o.addr_hash);
                            }
                        }
                        for u in &mp.spent_utxos {
                            if vault_hashes.contains(&u.output.addr_hash) {
                                used_hashes.insert(u.output.addr_hash);
                            }
                        }
                        rows.push(row);
                    }
                }

                // 2. Scan confirmed blocks newest-to-oldest in small lock batches so the UI &
                // node stay responsive. Record all touched vault addresses so address rotation
                // never reuses a spent/previously-used address.
                let batch_size: u64 = 128;
                let mut cur_high = tip;
                loop {
                    let cur_low = cur_high.saturating_sub(batch_size - 1).max(min_h);
                    let batch = {
                        let c = ctx.chain.lock().unwrap();
                        let mut v = Vec::with_capacity((cur_high - cur_low + 1) as usize);
                        for h in (cur_low..=cur_high).rev() {
                            if let Some(block) = c.get_block_by_height(h) {
                                let has_vault_activity_hint = block.transactions.iter().any(|t| {
                                    t.outputs
                                        .iter()
                                        .any(|o| vault_hashes.contains(&o.addr_hash))
                                        || !t.is_coinbase()
                                });
                                let prevouts =
                                    if has_vault_activity_hint && block.transactions.len() > 1 {
                                        c.resolve_block_prevouts(&block)
                                    } else {
                                        HashMap::new()
                                    };
                                v.push((h, block, prevouts));
                            }
                        }
                        v
                    };

                    for (h, block, prevouts) in batch {
                        for t in block.transactions.iter().rev() {
                            if let Some(row) = classify_tx_for_wallet(
                                t,
                                |_idx, op| prevouts.get(op).cloned(),
                                Some(h),
                                block.header.timestamp,
                                tip,
                                None,
                                &vault_hashes,
                                network,
                            ) {
                                for o in &t.outputs {
                                    if vault_hashes.contains(&o.addr_hash) {
                                        used_hashes.insert(o.addr_hash);
                                    }
                                }
                                for op in &t.inputs {
                                    if let Some(prev) = prevouts.get(op) {
                                        if vault_hashes.contains(&prev.addr_hash) {
                                            used_hashes.insert(prev.addr_hash);
                                        }
                                    }
                                }
                                if rows.len() < max_rows {
                                    rows.push(row);
                                }
                            }
                        }
                    }

                    if cur_low <= min_h || cur_low == 0 {
                        break;
                    }
                    cur_high = cur_low - 1;
                }
            }

            let _ = tx.send(VaultActivityResult {
                vault_id,
                rows,
                used_hashes,
            });
            if let Some(ctx) = &repaint_ctx {
                ctx.request_repaint();
            }
        })
        .expect("spawn vault activity thread");
    rx
}

// ---------------------------------------------------------------------------
// Dual Vault Recovery (Method A: .scruple-vault.json | Method B: All N Seeds)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryMode {
    ConfigFile,
    AllMnemonics,
}

pub struct SeedRecoveryResult {
    pub vault: MultisigVault,
    pub highest_used: Option<u32>,
    pub used_count: usize,
}

/// Interactive state for restoring a multisig vault from EITHER a `.scruple-vault.json` config
/// backup (survives losing a device + its seed!) OR purely from all N 24-word seed phrases.
pub struct VaultRecoveryState {
    pub active: bool,
    pub mode: RecoveryMode,
    // Method A: Vault Config Backup (.scruple-vault.json)
    pub config_file_path: String,
    pub config_json_input: String,
    pub preview_vault: Option<MultisigVault>,
    pub preview_highest_used: Option<u32>,
    pub preview_used_count: Option<usize>,
    // Method B: Pure All-N Seed Phrases Recovery
    pub seed_vault_name: String,
    pub seed_threshold: u8,
    pub seed_total: u8,
    pub seed_account: u32,
    pub include_local_wallet_seed: bool,
    pub seed_phrases: Vec<String>,
    pub seed_labels: Vec<String>,
    pub seed_job_rx: Option<mpsc::Receiver<Result<SeedRecoveryResult, String>>>,
    pub error: Option<String>,
}

impl Default for VaultRecoveryState {
    fn default() -> Self {
        Self {
            active: false,
            mode: RecoveryMode::ConfigFile,
            config_file_path: String::new(),
            config_json_input: String::new(),
            preview_vault: None,
            preview_highest_used: None,
            preview_used_count: None,
            seed_vault_name: "Recovered Vault".into(),
            seed_threshold: 2,
            seed_total: 3,
            seed_account: 0,
            include_local_wallet_seed: true,
            seed_phrases: vec![String::new(); 3],
            seed_labels: vec!["Desktop PC".into(), "Phone".into(), "Paper Backup".into()],
            seed_job_rx: None,
            error: None,
        }
    }
}

impl Drop for VaultRecoveryState {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

impl VaultRecoveryState {
    pub fn zeroize_secrets(&mut self) {
        for p in &mut self.seed_phrases {
            p.zeroize();
        }
    }

    pub fn reset(&mut self) {
        self.zeroize_secrets();
        *self = Self::default();
    }

    pub fn open(&mut self) {
        self.reset();
        self.active = true;
    }

    pub fn sync_seed_slots(&mut self) {
        self.seed_total = self.seed_total.clamp(2, MAX_MULTISIG_KEYS as u8);
        self.seed_threshold = self.seed_threshold.clamp(1, self.seed_total);
        let n = self.seed_total as usize;
        while self.seed_phrases.len() < n {
            self.seed_phrases.push(String::new());
        }
        while self.seed_phrases.len() > n {
            if let Some(mut s) = self.seed_phrases.pop() {
                s.zeroize();
            }
        }
        while self.seed_labels.len() < n {
            let idx = self.seed_labels.len() + 1;
            self.seed_labels.push(format!("Cosigner {idx}"));
        }
        self.seed_labels.truncate(n);
    }

    /// Validate a `.scruple-vault.json` config file or pasted JSON into `preview_vault`.
    pub fn load_config_preview(&mut self, network: Network) -> Result<(), String> {
        self.error = None;
        self.preview_vault = None;
        self.preview_highest_used = None;
        self.preview_used_count = None;

        let vault = if !self.config_json_input.trim().is_empty() {
            VaultBackupConfig::from_json(self.config_json_input.trim())
                .map_err(|e| format!("Invalid vault config JSON: {e}"))?
                .into_validated_vault(network)
                .map_err(|e| e.to_string())?
        } else if !self.config_file_path.trim().is_empty() {
            let path = Path::new(self.config_file_path.trim());
            VaultBackupConfig::load(path, network).map_err(|e| e.to_string())?
        } else {
            return Err("Enter a .scruple-vault.json file path or paste the backup JSON.".into());
        };
        self.preview_vault = Some(vault);
        Ok(())
    }

    /// Spawn background recovery purely from all N seed phrases (scans embedded node for used
    /// addresses and auto-expands past gap limit; immediately zeroizes every seed phrase!).
    pub fn start_seed_recovery(
        &mut self,
        local_wallet_phrase: Option<Zeroizing<String>>,
        ctx: Arc<NodeContext>,
        repaint_ctx: Option<eframe::egui::Context>,
    ) -> Result<(), String> {
        self.sync_seed_slots();
        self.error = None;
        self.preview_vault = None;

        let n = self.seed_total as usize;
        let mut entries: Vec<(String, CosignerRole, Zeroizing<String>)> = Vec::with_capacity(n);
        for i in 0..n {
            let role = match i {
                0 => CosignerRole::Desktop,
                1 => CosignerRole::Phone,
                2 => CosignerRole::OfflineBackup,
                _ => CosignerRole::Other,
            };
            let label = self
                .seed_labels
                .get(i)
                .cloned()
                .unwrap_or_else(|| format!("Cosigner {}", i + 1));
            let phrase = if i == 0 && self.include_local_wallet_seed {
                local_wallet_phrase.clone().ok_or_else(|| {
                    "This PC wallet does not have a stored 24-word phrase — uncheck 'Use this PC wallet' and enter all phrases manually.".to_string()
                })?
            } else {
                let raw = self.seed_phrases.get(i).cloned().unwrap_or_default();
                if raw.trim().is_empty() {
                    return Err(format!("Enter the 24-word seed phrase for {label}."));
                }
                Zeroizing::new(raw)
            };
            entries.push((label, role, phrase));
        }

        // Scrub UI inputs right away!
        self.zeroize_secrets();

        let vault_name = self.seed_vault_name.clone();
        let threshold = self.seed_threshold;
        let account = self.seed_account;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let (tx, rx) = mpsc::channel();
        std::thread::Builder::new()
            .name("scruple-vault-seed-recover".into())
            .spawn(move || {
                let owned_triples: Vec<(String, CosignerRole, String)> = entries
                    .iter()
                    .map(|(l, r, p)| (l.clone(), *r, p.as_str().to_string()))
                    .collect();
                drop(entries);

                let res = recover_vault_from_mnemonics(
                    vault_name,
                    threshold,
                    account,
                    &owned_triples,
                    DEFAULT_VAULT_POOL_SIZE,
                    DEFAULT_VAULT_GAP_LIMIT,
                    now,
                    |hashes| {
                        let c = ctx.chain.lock().unwrap();
                        let mut used: HashSet<Hash32> = HashSet::new();
                        for (_, u) in c.utxos_for_addresses(hashes) {
                            used.insert(u.output.addr_hash);
                        }
                        let wanted: HashSet<Hash32> = hashes.iter().copied().collect();
                        for mp in c.mempool_entries() {
                            for o in &mp.tx.outputs {
                                if wanted.contains(&o.addr_hash) {
                                    used.insert(o.addr_hash);
                                }
                            }
                            for u in &mp.spent_utxos {
                                if wanted.contains(&u.output.addr_hash) {
                                    used.insert(u.output.addr_hash);
                                }
                            }
                        }
                        // Also check recent confirmed blocks for spent vault addresses.
                        let tip = c.height();
                        let min_h = c.pruned_below_height();
                        for h in (min_h..=tip).rev() {
                            if let Some(blk) = c.get_block_by_height(h) {
                                for t in &blk.transactions {
                                    for o in &t.outputs {
                                        if wanted.contains(&o.addr_hash) {
                                            used.insert(o.addr_hash);
                                        }
                                    }
                                }
                            }
                        }
                        Ok(used)
                    },
                )
                .map(|(vault, highest_used, used_count)| SeedRecoveryResult {
                    vault,
                    highest_used,
                    used_count,
                })
                .map_err(|e| e.to_string());

                // Zeroize temporary phrase copies.
                for (_, _, mut p) in owned_triples {
                    p.zeroize();
                }
                let _ = tx.send(res);
                if let Some(ctx) = &repaint_ctx {
                    ctx.request_repaint();
                }
            })
            .expect("spawn vault seed recovery thread");
        self.seed_job_rx = Some(rx);
        Ok(())
    }

    pub fn poll_seed_recovery(&mut self) -> Option<Result<(), String>> {
        let rx = self.seed_job_rx.as_ref()?;
        match rx.try_recv() {
            Ok(Ok(res)) => {
                self.seed_job_rx = None;
                self.preview_vault = Some(res.vault);
                self.preview_highest_used = res.highest_used;
                self.preview_used_count = Some(res.used_count);
                self.error = None;
                Some(Ok(()))
            }
            Ok(Err(e)) => {
                self.seed_job_rx = None;
                self.error = Some(e.clone());
                Some(Err(e))
            }
            Err(mpsc::TryRecvError::Empty) => None,
            Err(mpsc::TryRecvError::Disconnected) => {
                self.seed_job_rx = None;
                let msg = "Vault recovery thread stopped unexpectedly.".to_string();
                self.error = Some(msg.clone());
                Some(Err(msg))
            }
        }
    }
}

/// Result of checking whether a pending `PartialTx` has appeared on the embedded node
/// (e.g., after the user scanned the QR and broadcast it from their phone).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpendBroadcastStatus {
    InMempool,
    Confirmed { height: u64 },
}

/// Short-lived celebration banner shown when a vault spend is detected as broadcast.
#[derive(Debug, Clone)]
pub struct SpendBroadcastCelebration {
    pub txid_hex: String,
    pub amount_grains: u64,
    pub recipient_display: Option<String>,
    pub confirmed_height: Option<u64>,
    pub via_phone: bool,
    pub started_at: Instant,
}

/// Detect whether `partial`'s exact non-malleable `txid` has already been broadcast (in mempool
/// or confirmed in a block, even when `--txindex` is disabled).
pub fn detect_partial_tx_broadcast(
    chain: &ChainState,
    partial: &PartialTx,
) -> Option<SpendBroadcastStatus> {
    let txid = partial.txid();
    if chain.mempool_contains(&txid) {
        return Some(SpendBroadcastStatus::InMempool);
    }
    if let Some((height, _)) = chain.get_tx_location(&txid) {
        return Some(SpendBroadcastStatus::Confirmed { height });
    }
    // Fallback when txindex is off: scan up to the 3 most recent tip blocks.
    let tip_h = chain.height();
    let start_h = tip_h.saturating_sub(2);
    for h in (start_h..=tip_h).rev() {
        if let Some(bh) = chain.hash_at_height(h) {
            if let Some(blk) = chain.get_block(&bh) {
                if blk.transactions.iter().any(|tx| tx.txid() == txid) {
                    return Some(SpendBroadcastStatus::Confirmed { height: h });
                }
            }
        }
    }
    None
}

/// Build a `SpendBroadcastCelebration`, treating any output to `vault_own_hashes` (including a
/// fresh rotating odd change address!) as internal vault change rather than an external recipient.
///
/// Classifies vault change strictly from caller-supplied trusted `vault_own_hashes` and NEVER
/// trusts `partial.multisig_descriptors`.
pub fn build_spend_celebration_for_hashes(
    partial: &PartialTx,
    network: Network,
    vault_own_hashes: &HashSet<Hash32>,
    confirmed_height: Option<u64>,
    via_phone: bool,
) -> SpendBroadcastCelebration {
    let non_change: Vec<_> = partial
        .outputs
        .iter()
        .filter(|o| {
            !(o.addr_version == ADDR_VERSION_MULTISIG_SQISIGN_L1
                && vault_own_hashes.contains(&o.addr_hash))
        })
        .collect();
    let (amount_grains, recipient_display) = if !non_change.is_empty() {
        let amt = non_change
            .iter()
            .fold(0u64, |acc, o| acc.saturating_add(o.amount));
        let first = non_change[0];
        (
            amt,
            Some(format_output_addr_bech32m(
                network,
                first.addr_version,
                &first.addr_hash,
            )),
        )
    } else {
        let amt = partial
            .outputs
            .iter()
            .fold(0u64, |acc, o| acc.saturating_add(o.amount));
        let recip = partial
            .outputs
            .first()
            .map(|o| format_output_addr_bech32m(network, o.addr_version, &o.addr_hash));
        (amt, recip)
    };
    SpendBroadcastCelebration {
        txid_hex: hex::encode(partial.txid()),
        amount_grains,
        recipient_display,
        confirmed_height,
        via_phone,
        started_at: Instant::now(),
    }
}

/// UI & domain state for the Multisig / Shared Vaults tab.
pub struct MultisigState {
    // --- Guided setup wizard ---
    pub wizard: SetupWizardState,
    // --- Dual Vault Recovery (.scruple-vault.json or All N Seed Phrases) ---
    pub recovery: VaultRecoveryState,
    // --- Selected saved vault id (64-hex addr_hash) ---
    pub selected_vault_id: Option<String>,
    pub pending_delete_vault_id: Option<String>,
    // --- Live auto-synced vault balances (confirmed + mempool pending) ---
    pub vault_balances: HashMap<Hash32, VaultBalanceSummary>,
    pub last_vault_sync: Option<VaultSyncKey>,
    // --- Rotating Receive Address + Vault Activity ---
    pub active_receive_index: u32,
    pub active_receive_address: Option<String>,
    pub active_used_hashes: HashSet<Hash32>,
    pub active_activity: Vec<ChainTxHistoryRow>,
    pub activity_loading: bool,
    pub activity_rx: Option<mpsc::Receiver<VaultActivityResult>>,
    pub last_activity_key: Option<(String, u64, String, usize)>,
    // --- Vault Config Backup Export (.scruple-vault.json) ---
    pub show_export_config: bool,
    pub export_config_path: String,
    // --- Vault derivation (M-of-N xsl2:) ---
    pub threshold: u8,
    pub pubkeys_text: String,
    pub local_key_idx: usize,
    pub derived_descriptor: Option<MultisigDescriptor>,
    pub derived_address: Option<String>,
    pub derive_error: Option<String>,
    pub vault_utxos: Vec<SpendableUtxo>,
    pub vault_error: Option<String>,
    // --- Propose PartialTx from vault ---
    pub show_send_form: bool,
    pub show_vault_details: bool,
    pub propose_to: String,
    pub propose_amount: String,
    pub propose_fee_rate: u64,
    pub spend_to_scanner: QrScannerSession,
    pub spend_awaiting_paste: Option<Instant>,
    // --- PartialTx Cosign workflow ---
    pub partial_json_input: String,
    pub partial_file_path: String,
    pub partial_tx: Option<PartialTx>,
    pub partial_error: Option<String>,
    partial_summary_cache: Option<Result<PartialTxSummary, String>>,
    #[cfg(test)]
    summary_compute_count: usize,
    pub spend_success: Option<SpendBroadcastCelebration>,
    pub show_cosign_qr: bool,
    pub cosign_qr_cache: Option<(Network, String)>,
    pub cosign_cameras: Vec<CameraDeviceInfo>,
    pub cosign_selected_camera_idx: usize,
    pub cosign_webcam_scanner: Option<WebcamQrScanner>,
    pub cosign_webcam_error: Option<String>,
    pub show_emergency_sign: bool,
    pub emergency_phrase_input: String,
    pub emergency_sign_error: Option<String>,
    pub merge_json_input: String,
    pub merge_file_path: String,
    pub save_file_path: String,
}

impl Default for MultisigState {
    fn default() -> Self {
        Self {
            wizard: SetupWizardState::default(),
            recovery: VaultRecoveryState::default(),
            selected_vault_id: None,
            pending_delete_vault_id: None,
            vault_balances: HashMap::new(),
            last_vault_sync: None,
            active_receive_index: 0,
            active_receive_address: None,
            active_used_hashes: HashSet::new(),
            active_activity: Vec::new(),
            activity_loading: false,
            activity_rx: None,
            last_activity_key: None,
            show_export_config: false,
            export_config_path: String::from("./vault-backup.scruple-vault.json"),
            threshold: 2,
            pubkeys_text: String::new(),
            local_key_idx: 0,
            derived_descriptor: None,
            derived_address: None,
            derive_error: None,
            vault_utxos: Vec::new(),
            vault_error: None,
            show_send_form: false,
            show_vault_details: false,
            propose_to: String::new(),
            propose_amount: String::new(),
            propose_fee_rate: MIN_RELAY_FEE_PER_BYTE,
            spend_to_scanner: QrScannerSession::default(),
            spend_awaiting_paste: None,
            partial_json_input: String::new(),
            partial_file_path: String::new(),
            partial_tx: None,
            partial_error: None,
            partial_summary_cache: None,
            #[cfg(test)]
            summary_compute_count: 0,
            spend_success: None,
            show_cosign_qr: false,
            cosign_qr_cache: None,
            cosign_cameras: Vec::new(),
            cosign_selected_camera_idx: 0,
            cosign_webcam_scanner: None,
            cosign_webcam_error: None,
            show_emergency_sign: false,
            emergency_phrase_input: String::new(),
            emergency_sign_error: None,
            merge_json_input: String::new(),
            merge_file_path: String::new(),
            save_file_path: String::from("./partial-tx.json"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct PartialTxSummary {
    pub txid_hex: String,
    pub sighash_hex: String,
    #[allow(dead_code)]
    pub total_in: u64,
    #[allow(dead_code)]
    pub total_out: u64,
    pub fee: u64,
    pub progress: Vec<(String, usize, usize)>,
    pub valid_signer_pubkeys: HashSet<String>,
    pub ready_to_finalize: bool,
}

impl MultisigState {
    /// Scrub all ephemeral wizard secrets, stop any LAN pairing listener / webcam scanner, and
    /// clear active vault selection (called on wallet switch, wallet close, or app exit).
    pub fn reset_wizard_and_secrets(&mut self) {
        self.wizard.reset();
        self.recovery.reset();
        self.stop_cosign_webcam();
        self.spend_to_scanner.stop();
        self.spend_awaiting_paste = None;
        self.show_cosign_qr = false;
        self.cosign_qr_cache = None;
        self.show_emergency_sign = false;
        self.emergency_phrase_input.zeroize();
        self.emergency_sign_error = None;
        self.spend_success = None;
        self.show_send_form = false;
        self.show_vault_details = false;
        self.show_export_config = false;
        self.selected_vault_id = None;
        self.pending_delete_vault_id = None;
        self.derived_descriptor = None;
        self.derived_address = None;
        self.active_receive_index = 0;
        self.active_receive_address = None;
        self.active_used_hashes.clear();
        self.active_activity.clear();
        self.activity_loading = false;
        self.activity_rx = None;
        self.last_activity_key = None;
        self.vault_utxos.clear();
        self.vault_balances.clear();
        self.last_vault_sync = None;
        self.vault_error = None;
    }

    pub fn refresh_cosign_cameras(&mut self) {
        self.cosign_cameras = list_cameras();
        if self.cosign_selected_camera_idx >= self.cosign_cameras.len() {
            self.cosign_selected_camera_idx = 0;
        }
    }

    pub fn start_cosign_webcam(&mut self, repaint_ctx: Option<eframe::egui::Context>) {
        self.stop_cosign_webcam();
        self.cosign_webcam_error = None;
        if self.cosign_cameras.is_empty() {
            self.refresh_cosign_cameras();
        }
        let Some(cam) = self.cosign_cameras.get(self.cosign_selected_camera_idx) else {
            self.cosign_webcam_error = Some(
                "No supported webcam found. You can paste a cosign code or JSON in Advanced below."
                    .into(),
            );
            return;
        };
        let path = cam.path.clone();
        match WebcamQrScanner::start(&path, repaint_ctx) {
            Ok(scanner) => {
                self.cosign_webcam_scanner = Some(scanner);
            }
            Err(e) => {
                self.cosign_webcam_error = Some(e);
            }
        }
    }

    pub fn stop_cosign_webcam(&mut self) {
        if let Some(mut cam) = self.cosign_webcam_scanner.take() {
            cam.shutdown();
        }
    }

    pub fn stop_all_webcams(&mut self) {
        self.wizard.stop_webcam();
        self.stop_cosign_webcam();
        self.spend_to_scanner.stop();
    }

    pub fn any_webcam_active(&self) -> bool {
        self.wizard.webcam_scanner.is_some()
            || self.cosign_webcam_scanner.is_some()
            || self.spend_to_scanner.is_active()
    }

    /// Poll the cosign webcam QR scanner. When a valid `xslms1:p:...` QR is detected:
    /// - If a `PartialTx` with the same TxID is already loaded, merges its signatures.
    /// - Otherwise loads it as the active `PartialTx`.
    pub fn poll_cosign_webcam_qr(&mut self, network: Network) -> Result<Option<String>, String> {
        let Some(scanner) = self.cosign_webcam_scanner.as_ref() else {
            return Ok(None);
        };
        if let Some(err) = scanner.last_error() {
            self.cosign_webcam_error = Some(err);
            self.stop_cosign_webcam();
            return Ok(None);
        }
        let mut completed_payload: Option<String> = None;
        while let Some(raw_qr) = self
            .cosign_webcam_scanner
            .as_ref()
            .and_then(WebcamQrScanner::take_detected_qr)
        {
            if ChunkedQrAssembler::is_chunk_frame(&raw_qr) {
                match self.wizard.webcam_chunks.feed(&raw_qr) {
                    Ok(prog) => {
                        self.cosign_webcam_error = None;
                        if let Some(full) = prog.completed {
                            completed_payload = Some(full);
                            break;
                        }
                    }
                    Err(e) => {
                        self.cosign_webcam_error = Some(format!("Animated QR frame error: {e}"));
                    }
                }
            } else {
                completed_payload = Some(raw_qr);
                break;
            }
        }
        let Some(qr_text) = completed_payload else {
            return Ok(None);
        };

        let other = match parse_partial_tx_input(&qr_text, Some(network)) {
            Ok(p) => p,
            Err(e) => {
                self.cosign_webcam_error = Some(e);
                return Ok(None);
            }
        };

        let same_tx = self
            .partial_tx
            .as_ref()
            .is_some_and(|cur| cur.txid() == other.txid());

        if same_tx {
            self.cosign_qr_cache = None;
            self.invalidate_partial_summary_cache();
            let partial = self.partial_tx.as_mut().unwrap();
            let added = partial
                .merge_signatures(&other)
                .map_err(|e| e.to_string())?;
            if let Ok(pretty) = serde_json::to_string_pretty(partial) {
                self.partial_json_input = pretty;
            }
            self.partial_error = None;
            self.cosign_webcam_error = None;
            self.stop_cosign_webcam();
            if let Some(Ok(sum)) = self.summary() {
                if sum.ready_to_finalize {
                    self.show_cosign_qr = false;
                }
            }
            Ok(Some(format!(
                "Scanned & merged {added} new signature(s) via webcam ✓"
            )))
        } else {
            let pretty = serde_json::to_string_pretty(&other).map_err(|e| e.to_string())?;
            self.partial_json_input = pretty;
            self.partial_tx = Some(other);
            self.cosign_qr_cache = None;
            self.invalidate_partial_summary_cache();
            self.partial_error = None;
            self.cosign_webcam_error = None;
            self.show_cosign_qr = false;
            self.stop_cosign_webcam();
            Ok(Some("Scanned & loaded cosign request via webcam ✓".into()))
        }
    }

    /// Encode (or return cached) compact `xslms1:p:...` QR payload for the loaded `PartialTx`.
    pub fn ensure_cosign_qr_payload(&mut self, network: Network) -> Result<&str, String> {
        let cache_hit = self
            .cosign_qr_cache
            .as_ref()
            .is_some_and(|(net, _)| *net == network);
        if !cache_hit {
            let ptx = self
                .partial_tx
                .clone()
                .ok_or_else(|| "Load or start a vault spend first".to_string())?;
            let encoded = CosignRequestPayload::new(network, ptx)
                .and_then(|p| p.encode())
                .map_err(|e| e.to_string())?;
            self.cosign_qr_cache = Some((network, encoded));
        }
        Ok(self.cosign_qr_cache.as_ref().unwrap().1.as_str())
    }

    /// Returns whether the encoded `xslms1:p:` QR fits in a single standard QR code.
    pub fn cosign_qr_fits_single(payload: &str) -> bool {
        payload.len() <= MAX_SINGLE_QR_CHARS
    }

    /// Select a persisted `MultisigVault` and load its descriptor into the active vault/spend state.
    pub fn select_saved_vault(
        &mut self,
        vault: &MultisigVault,
        network: Network,
    ) -> Result<(), String> {
        let desc = vault.descriptor().map_err(|e| e.to_string())?;
        let bech32m = vault.address_bech32m(network).map_err(|e| e.to_string())?;
        self.selected_vault_id = Some(vault.id.clone());
        self.threshold = vault.threshold;
        self.pubkeys_text = vault
            .cosigners
            .iter()
            .map(|c| c.pubkey_hex.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        self.derived_descriptor = Some(desc);
        self.derived_address = Some(bech32m.clone());
        self.active_receive_index = vault.next_receive_index & !1;
        self.active_receive_address = vault
            .address_bech32m_at(network, self.active_receive_index)
            .ok()
            .or(Some(bech32m));
        self.active_used_hashes.clear();
        self.active_activity.clear();
        self.activity_loading = false;
        self.activity_rx = None;
        self.last_activity_key = None;
        let slug: String = vault
            .name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    c.to_ascii_lowercase()
                } else {
                    '-'
                }
            })
            .collect();
        let slug = slug.trim_matches('-');
        let fname = if slug.is_empty() { "vault" } else { slug };
        self.export_config_path = format!("./{fname}.scruple-vault.json");
        self.derive_error = None;
        self.vault_utxos.clear();
        self.last_vault_sync = None;
        self.vault_error = None;
        self.show_send_form = false;
        self.show_vault_details = false;
        self.show_export_config = false;
        Ok(())
    }

    /// Recompute the next unused even receive address for `vault` given `self.active_used_hashes`.
    pub fn refresh_active_receive_address(&mut self, vault: &MultisigVault, network: Network) {
        if let Ok(idx) = vault.next_unused_receive_index(&self.active_used_hashes) {
            self.active_receive_index = idx;
            if let Ok(addr) = vault.address_bech32m_at(network, idx) {
                self.active_receive_address = Some(addr);
            }
        }
    }

    /// Return the best current receive address to show the user (rotating fresh unused address
    /// for rotating vaults, or the single vault address for legacy vaults).
    pub fn current_receive_address(&self) -> Option<String> {
        self.active_receive_address
            .clone()
            .or_else(|| self.derived_address.clone())
    }

    /// Parse cosigner pubkeys (one 166-char hex string per non-empty line) and derive
    /// the canonical M-of-N `xsl2:` vault descriptor & address.
    pub fn derive_vault(&mut self) -> Result<(MultisigDescriptor, String), String> {
        let keys = parse_pubkey_lines(&self.pubkeys_text);
        if keys.is_empty() {
            let msg = "Add at least one 83-byte (166-hex) cosigner public key".to_string();
            self.derived_descriptor = None;
            self.derived_address = None;
            self.derive_error = Some(msg.clone());
            return Err(msg);
        }
        if keys.len() > MAX_MULTISIG_KEYS {
            let msg = format!("At most {MAX_MULTISIG_KEYS} cosigner keys are supported");
            self.derived_descriptor = None;
            self.derived_address = None;
            self.derive_error = Some(msg.clone());
            return Err(msg);
        }
        let desc =
            MultisigDescriptor::from_hex(self.threshold, &keys).map_err(|e| e.to_string())?;
        for pk in &desc.pubkeys {
            validate_public_key_curve(pk).map_err(|_| {
                "One or more cosigner public keys is not a valid SQIsign Level 1 curve".to_string()
            })?;
        }
        let addr = desc.address().map_err(|e| e.to_string())?;
        self.derived_descriptor = Some(desc.clone());
        self.derived_address = Some(addr.clone());
        self.active_receive_index = 0;
        self.active_receive_address = None;
        self.vault_utxos.clear();
        self.active_used_hashes.clear();
        self.active_activity.clear();
        self.last_activity_key = None;
        self.derive_error = None;
        Ok((desc, addr))
    }

    /// Append a cosigner pubkey hex line if not already present.
    pub fn append_pubkey_hex(&mut self, pubkey_hex: &str) -> bool {
        let trimmed = pubkey_hex.trim();
        if trimmed.is_empty() {
            return false;
        }
        let existing = parse_pubkey_lines(&self.pubkeys_text);
        if existing.iter().any(|k| k.eq_ignore_ascii_case(trimmed)) {
            return false;
        }
        if !self.pubkeys_text.is_empty() && !self.pubkeys_text.ends_with('\n') {
            self.pubkeys_text.push('\n');
        }
        self.pubkeys_text.push_str(trimmed);
        self.pubkeys_text.push('\n');
        true
    }

    /// Load and validate a `PartialTx` from raw JSON text or an `xslms1:p:...` cosign code.
    #[cfg(test)]
    pub fn load_partial_json(&mut self, json_str: &str) -> Result<(), String> {
        self.load_partial_input(json_str, None)
    }

    /// Load and validate a `PartialTx` from raw JSON or `xslms1:p:...`, enforcing network match
    /// when `expected_network` is provided.
    pub fn load_partial_input(
        &mut self,
        raw: &str,
        expected_network: Option<Network>,
    ) -> Result<(), String> {
        let partial = parse_partial_tx_input(raw, expected_network)?;
        let pretty =
            serde_json::to_string_pretty(&partial).unwrap_or_else(|_| raw.trim().to_string());
        self.partial_json_input = pretty;
        self.partial_tx = Some(partial);
        self.cosign_qr_cache = None;
        self.invalidate_partial_summary_cache();
        self.show_cosign_qr = false;
        self.partial_error = None;
        Ok(())
    }

    /// Load and validate a `PartialTx` from a file path.
    /// Load a `PartialTx` from disk, enforcing `MAX_PARTIAL_TX_JSON_BYTES` before reading.
    pub fn load_partial_file(&mut self, path: &Path) -> Result<(), String> {
        check_partial_tx_file_size(path)?;
        let partial = PartialTx::load(path).map_err(|e| e.to_string())?;
        let pretty = serde_json::to_string_pretty(&partial).map_err(|e| e.to_string())?;
        self.partial_json_input = pretty;
        self.partial_tx = Some(partial);
        self.cosign_qr_cache = None;
        self.invalidate_partial_summary_cache();
        self.show_cosign_qr = false;
        self.partial_error = None;
        Ok(())
    }

    /// Sign the loaded `PartialTx` with the active wallet and refresh the JSON & QR state.
    pub fn sign_loaded(&mut self, wallet: &Wallet) -> Result<usize, String> {
        if self.partial_tx.is_none() {
            return Err("Load a PartialTx first".to_string());
        }
        self.cosign_qr_cache = None;
        self.invalidate_partial_summary_cache();
        let partial = self.partial_tx.as_mut().unwrap();
        let added = partial
            .sign_with_wallet(wallet)
            .map_err(|e| e.to_string())?;
        if let Ok(pretty) = serde_json::to_string_pretty(partial) {
            self.partial_json_input = pretty;
        }
        self.partial_error = None;
        // Automatically show the scannable QR code when more approvals are still needed!
        let still_needs_approvals = self
            .summary()
            .and_then(Result::ok)
            .is_some_and(|s| !s.ready_to_finalize);
        self.show_cosign_qr = still_needs_approvals;
        Ok(added)
    }

    /// Merge cosigner signatures from another `PartialTx` JSON string or `xslms1:p:...` code.
    #[cfg(test)]
    pub fn merge_json(&mut self, other_json: &str) -> Result<usize, String> {
        self.merge_partial_input(other_json, None)
    }

    /// Merge cosigner signatures from raw JSON or `xslms1:p:...`, enforcing network match if given.
    pub fn merge_partial_input(
        &mut self,
        other_raw: &str,
        expected_network: Option<Network>,
    ) -> Result<usize, String> {
        let other = parse_partial_tx_input(other_raw, expected_network)?;
        if self.partial_tx.is_none() {
            return Err("Load a base PartialTx first".to_string());
        }
        self.cosign_qr_cache = None;
        self.invalidate_partial_summary_cache();
        let partial = self.partial_tx.as_mut().unwrap();
        let added = partial
            .merge_signatures(&other)
            .map_err(|e| e.to_string())?;
        if let Ok(pretty) = serde_json::to_string_pretty(partial) {
            self.partial_json_input = pretty;
        }
        self.partial_error = None;
        if self
            .summary()
            .and_then(Result::ok)
            .is_some_and(|s| s.ready_to_finalize)
        {
            self.show_cosign_qr = false;
        }
        Ok(added)
    }

    /// Merge cosigner signatures from another `PartialTx` file on disk.
    pub fn merge_file(&mut self, path: &Path) -> Result<usize, String> {
        check_partial_tx_file_size(path)?;
        let other = PartialTx::load(path).map_err(|e| e.to_string())?;
        if self.partial_tx.is_none() {
            return Err("Load a base PartialTx first".to_string());
        }
        self.cosign_qr_cache = None;
        self.invalidate_partial_summary_cache();
        let partial = self.partial_tx.as_mut().unwrap();
        let added = partial
            .merge_signatures(&other)
            .map_err(|e| e.to_string())?;
        if let Ok(pretty) = serde_json::to_string_pretty(partial) {
            self.partial_json_input = pretty;
        }
        self.partial_error = None;
        Ok(added)
    }

    /// Emergency volatile-RAM cosigning of the loaded `PartialTx` using a 24-word Paper Backup
    /// recovery phrase. Immediately zeroizes the entered phrase before returning.
    pub fn emergency_sign_loaded(&mut self, vault: &MultisigVault) -> Result<usize, String> {
        let phrase = Zeroizing::new(self.emergency_phrase_input.clone());
        self.emergency_phrase_input.zeroize();
        if phrase.trim().is_empty() {
            return Err("Enter your 24-word Paper Backup phrase first.".into());
        }
        if self.partial_tx.is_none() {
            return Err("Load a PartialTx first".to_string());
        }
        self.cosign_qr_cache = None;
        self.invalidate_partial_summary_cache();
        let partial = self.partial_tx.as_mut().unwrap();
        let added = partial
            .sign_with_ephemeral_mnemonic(phrase.as_str(), vault)
            .map_err(|e| e.to_string())?;
        drop(phrase);
        if let Ok(pretty) = serde_json::to_string_pretty(partial) {
            self.partial_json_input = pretty;
        }
        self.partial_error = None;
        self.emergency_sign_error = None;
        self.show_emergency_sign = false;
        if self
            .summary()
            .and_then(Result::ok)
            .is_some_and(|s| s.ready_to_finalize)
        {
            self.show_cosign_qr = false;
        }
        Ok(added)
    }

    /// Clear the active `PartialTx` cosign session (e.g., after broadcast or cancel).
    pub fn clear_partial_tx(&mut self) {
        self.partial_tx = None;
        self.partial_json_input.clear();
        self.partial_error = None;
        self.cosign_qr_cache = None;
        self.invalidate_partial_summary_cache();
        self.show_cosign_qr = false;
        self.show_emergency_sign = false;
        self.emergency_phrase_input.zeroize();
        self.emergency_sign_error = None;
        self.stop_cosign_webcam();
    }

    /// Propose a new `PartialTx` spending the active vault's mature UTXOs (legacy single-address).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn propose_vault_spend(
        &mut self,
        recipient: &str,
        amount_grains: u64,
        fee_rate: u64,
    ) -> Result<u64, String> {
        self.propose_vault_spend_for_vault(None, recipient, amount_grains, fee_rate)
    }

    /// Propose a new `PartialTx` spending mature UTXOs across all active rotating addresses of
    /// `vault` (or the single manually-derived descriptor when `vault` is `None`), routing change
    /// to a fresh unused odd change address for maximum privacy.
    pub fn propose_vault_spend_for_vault(
        &mut self,
        vault: Option<&MultisigVault>,
        recipient: &str,
        amount_grains: u64,
        fee_rate: u64,
    ) -> Result<u64, String> {
        let (recipient_version, recipient_hash) = parse_address(recipient.trim())
            .map_err(|e| format!("invalid recipient address: {e}"))?;
        let mature: Vec<(OutPoint, Utxo)> = self
            .vault_utxos
            .iter()
            .filter(|s| s.mature)
            .map(|s| (s.outpoint, s.utxo.clone()))
            .collect();
        if mature.is_empty() {
            return Err("No mature UTXOs fetched for this vault (click Refresh Balance)".into());
        }
        let rate = fee_rate.max(MIN_RELAY_FEE_PER_BYTE);

        let (partial, fee) = if let Some(v) = vault.filter(|v| v.is_rotating()) {
            let all_descs = v
                .all_descriptors_up_to(v.pool_size())
                .map_err(|e| e.to_string())?;
            let desc_map: BTreeMap<Hash32, MultisigDescriptor> =
                all_descs.into_iter().map(|(_, h, d)| (h, d)).collect();
            let change_idx = v
                .next_unused_change_index(&self.active_used_hashes)
                .map_err(|e| e.to_string())?;
            let change_hash = v.addr_hash_at(change_idx).map_err(|e| e.to_string())?;
            let (ptx, prev) = PartialTx::propose_multi_with_fee_rate(
                &desc_map,
                change_hash,
                &mature,
                recipient_version,
                recipient_hash,
                Some(amount_grains),
                rate,
                None,
                false,
            )
            .map_err(|e| e.to_string())?;
            (ptx, prev.fee)
        } else {
            let desc = self
                .derived_descriptor
                .clone()
                .ok_or_else(|| "Select or derive a valid multisig vault first".to_string())?;
            let est_bytes = 16 + mature.len() * 12 + 2 * 43 + desc.auth_encoded_len();
            let fee = (est_bytes as u64)
                .saturating_mul(rate)
                .max(est_bytes as u64);
            let ptx = PartialTx::propose(
                desc,
                &mature,
                recipient_version,
                recipient_hash,
                amount_grains,
                fee,
            )
            .map_err(|e| e.to_string())?;
            (ptx, fee)
        };

        let pretty = serde_json::to_string_pretty(&partial).map_err(|e| e.to_string())?;
        self.partial_json_input = pretty;
        self.partial_tx = Some(partial);
        self.cosign_qr_cache = None;
        self.invalidate_partial_summary_cache();
        self.show_cosign_qr = false;
        self.show_send_form = false;
        self.spend_success = None;
        self.partial_error = None;
        Ok(fee)
    }

    fn invalidate_partial_summary_cache(&mut self) {
        self.partial_summary_cache = None;
    }

    /// Return the cached `PartialTxSummary`, computing and verifying SQIsign signatures at most
    /// once per loaded/signed/merged/imported/cleared state transition so egui redraws never
    /// re-verify signatures every frame.
    pub fn summary(&mut self) -> Option<Result<PartialTxSummary, String>> {
        let partial = self.partial_tx.as_ref()?;
        if self.partial_summary_cache.is_none() {
            #[cfg(test)]
            {
                self.summary_compute_count += 1;
            }
            self.partial_summary_cache = Some(summarize_partial_tx(partial));
        }
        self.partial_summary_cache.clone()
    }
}

/// Check file metadata size before loading a `PartialTx` file from disk (M-9).
fn check_partial_tx_file_size(path: &Path) -> Result<(), String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("failed to inspect file: {e}"))?;
    if meta.len() > MAX_PARTIAL_TX_JSON_BYTES as u64 {
        return Err(format!(
            "PartialTx file size {} exceeds max {} bytes",
            meta.len(),
            MAX_PARTIAL_TX_JSON_BYTES
        ));
    }
    Ok(())
}

/// Parse either an `xslms1:p:...` QR cosign payload or raw `PartialTx` JSON.
pub fn parse_partial_tx_input(
    raw: &str,
    expected_network: Option<Network>,
) -> Result<PartialTx, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Paste a cosign code (xslms1:p:...) or PartialTx JSON first.".into());
    }
    if trimmed.to_ascii_lowercase().starts_with("xslms1:") {
        let msg = MultisigQrMessage::decode(trimmed)
            .map_err(|e| format!("Invalid Scruple cosign QR code: {e}"))?;
        match msg {
            MultisigQrMessage::CosignRequest(req) => {
                if let Some(net) = expected_network {
                    if req.network != net {
                        return Err(format!(
                            "Wrong network: QR is for {:?}, but desktop is on {:?}.",
                            req.network, net
                        ));
                    }
                }
                Ok(req.partial_tx)
            }
            _ => Err(
                "That QR code is a vault pairing message, not a spend cosign request (xslms1:p:)."
                    .into(),
            ),
        }
    } else {
        if trimmed.len() > MAX_PARTIAL_TX_JSON_BYTES {
            return Err(format!(
                "PartialTx JSON size {} exceeds max {} bytes",
                trimmed.len(),
                MAX_PARTIAL_TX_JSON_BYTES
            ));
        }
        let partial: PartialTx =
            serde_json::from_str(trimmed).map_err(|e| format!("invalid PartialTx JSON: {e}"))?;
        partial.validate().map_err(|e| e.to_string())?;
        Ok(partial)
    }
}

pub fn parse_pubkey_lines(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(ToOwned::to_owned)
        .collect()
}

pub fn summarize_partial_tx(partial: &PartialTx) -> Result<PartialTxSummary, String> {
    let sighash = partial.sighash().map_err(|e| e.to_string())?;
    let txid = partial.txid();
    let total_in: u64 = partial
        .spent_inputs
        .iter()
        .try_fold(0u64, |acc, i| acc.checked_add(i.utxo.output.amount))
        .ok_or_else(|| "input sum overflow".to_string())?;
    let total_out: u64 = partial
        .outputs
        .iter()
        .try_fold(0u64, |acc, o| acc.checked_add(o.amount))
        .ok_or_else(|| "output sum overflow".to_string())?;
    let fee = total_in.saturating_sub(total_out);
    let (progress, valid_signer_pubkeys) = partial
        .signature_progress_and_signers()
        .map_err(|e| e.to_string())?;
    let ready_to_finalize = !progress.is_empty()
        && progress
            .iter()
            .all(|(_, valid, required)| *required > 0 && *valid >= *required);
    Ok(PartialTxSummary {
        txid_hex: hex::encode(txid),
        sighash_hex: hex::encode(sighash),
        total_in,
        total_out,
        fee,
        progress,
        valid_signer_pubkeys,
        ready_to_finalize,
    })
}

#[cfg(test)]
pub fn format_output_addr(version: u8, hash: &[u8; 32]) -> String {
    format_address(version, hash)
}

pub fn format_output_addr_bech32m(network: Network, version: u8, hash: &[u8; 32]) -> String {
    format_address_bech32m(network, version, hash)
}

#[cfg(test)]
mod tests {
    use super::*;
    use scruple::params::GRAINS_PER_SCRUPLE;
    use scruple::types::Output;

    #[test]
    fn multisig_derive_sign_merge_finalize_roundtrip() {
        let (w1, _) = Wallet::create_new();
        let (w2, _) = Wallet::create_new();
        let (w3, _) = Wallet::create_new();

        let mut ms = MultisigState {
            threshold: 2,
            ..Default::default()
        };
        assert!(ms.append_pubkey_hex(&w1.keys[0].pubkey_hex));
        assert!(!ms.append_pubkey_hex(&w1.keys[0].pubkey_hex));
        assert!(ms.append_pubkey_hex(&w2.keys[0].pubkey_hex));
        assert!(ms.append_pubkey_hex(&w3.keys[0].pubkey_hex));

        let (desc, vault_addr) = ms.derive_vault().expect("derive 2-of-3 vault");
        assert!(vault_addr.starts_with("xsl2:"));

        let vault_hash = desc.addr_hash().unwrap();
        let op = OutPoint {
            height: 10,
            tx_index: 0,
            out_index: 0,
        };
        let utxo = Utxo {
            txid: [1u8; 32],
            output: Output::new_v2(vault_hash, 2 * GRAINS_PER_SCRUPLE),
            is_coinbase: false,
        };
        ms.vault_utxos = vec![SpendableUtxo {
            outpoint: op,
            utxo,
            mature: true,
        }];

        let recipient = &w3.keys[0].address;
        let fee = ms
            .propose_vault_spend(recipient, GRAINS_PER_SCRUPLE, MIN_RELAY_FEE_PER_BYTE)
            .expect("propose spend");
        assert!(fee > 0);

        let base_json = ms.partial_json_input.clone();

        // Sign with wallet 1
        assert_eq!(ms.sign_loaded(&w1).expect("sign w1"), 1);
        let sum1 = ms.summary().unwrap().unwrap();
        assert!(!sum1.ready_to_finalize);
        assert_eq!(sum1.progress[0].1, 1);
        assert_eq!(sum1.progress[0].2, 2);

        // Cosigner 2 signs independently from base JSON
        let mut ms2 = MultisigState::default();
        ms2.load_partial_json(&base_json).expect("load base");
        assert_eq!(ms2.sign_loaded(&w2).expect("sign w2"), 1);
        let cosigned_json = ms2.partial_json_input.clone();

        // Merge cosigner 2 into ms
        assert_eq!(ms.merge_json(&cosigned_json).expect("merge w2"), 1);
        let sum2 = ms.summary().unwrap().unwrap();
        assert!(sum2.ready_to_finalize);
        assert_eq!(sum2.progress[0].1, 2);
        assert_eq!(sum2.progress[0].2, 2);

        // Finalize produces valid transaction
        let tx = ms
            .partial_tx
            .as_ref()
            .unwrap()
            .finalize()
            .expect("finalize");
        assert_eq!(tx.inputs.len(), 1);
        assert_eq!(tx.auth.len(), 1);
    }

    #[test]
    fn guided_wizard_2of3_full_flow_verifies_and_zeroizes_backup_before_save() {
        let (mut pc_wallet, _) = Wallet::create_new();
        let (phone_wallet, _) = Wallet::create_new();
        let pc_key = pc_wallet.ensure_primary_cosigner_key().unwrap();
        let pc_pk = pc_key.pubkey_bytes().unwrap();
        let phone_pk = phone_wallet.keys[0].pubkey_bytes().unwrap();
        let phone_sk = phone_wallet.keys[0].secret_key_bytes().unwrap();

        let mut wiz = SetupWizardState::default();
        wiz.start(Network::Mainnet);
        assert!(!wiz.enable_lan_fast_pair, "pure QR/webcam must be default");
        wiz.vault_name = "Family Savings".into();
        wiz.begin_from_preset(Network::Mainnet, pc_pk, None)
            .expect("enter Step 2");
        assert_eq!(wiz.step, WizardStep::PairDevices);
        assert!(wiz.invite_qr.as_deref().unwrap().starts_with("xslms1:i:"));

        // Phone decodes invite and responds with signed PoP.
        let invite = match MultisigQrMessage::decode(wiz.invite_qr.as_deref().unwrap()).unwrap() {
            MultisigQrMessage::Invite(i) => i,
            other => panic!("expected Invite, got {other:?}"),
        };
        assert_eq!(invite.threshold, 2);
        assert_eq!(invite.total_keys, 3);
        assert!(invite.callback_url.is_none());

        let resp_str = PairingResponse::create_signed(
            Network::Mainnet,
            invite.session_id,
            &invite.initiator_pubkey,
            CosignerRole::Phone,
            "Pixel Phone".into(),
            phone_pk,
            &phone_sk,
        )
        .unwrap()
        .encode()
        .unwrap();

        let paired_name = wiz
            .submit_pasted_device_code(&resp_str, None)
            .expect("accept phone response");
        assert_eq!(paired_name, "Pixel Phone");
        assert!(wiz.all_devices_paired());

        // Advance to Step 3 (Paper Backup).
        wiz.advance_from_pairing().expect("enter Step 3");
        assert_eq!(wiz.step, WizardStep::PaperBackup);
        wiz.generate_paper_backup_key()
            .expect("generate ephemeral backup");
        let backup_phrase = wiz
            .backup_flow
            .as_ref()
            .unwrap()
            .ephemeral
            .as_ref()
            .unwrap()
            .mnemonic_phrase()
            .to_string();
        let expected_backup_pk = wiz
            .backup_flow
            .as_ref()
            .unwrap()
            .ephemeral
            .as_ref()
            .unwrap()
            .pubkey();

        // Hide words and enter confirmation test.
        wiz.start_paper_backup_test().unwrap();
        assert_eq!(
            wiz.backup_flow.as_ref().unwrap().create_phase,
            CreateBackupPhase::ConfirmWords
        );

        // Wrong phrase MUST fail and NOT drop backup flow.
        wiz.backup_flow.as_mut().unwrap().confirm_single_mode = true;
        wiz.backup_flow.as_mut().unwrap().confirm_phrase_input = "abandon ".repeat(23) + "art";
        assert!(wiz.verify_paper_backup_test().is_err());
        assert_eq!(wiz.step, WizardStep::PaperBackup);

        // Exact phrase succeeds, IMMEDIATELY drops & zeroizes EphemeralBackupKey, advances to Step 4!
        wiz.backup_flow.as_mut().unwrap().confirm_phrase_input = backup_phrase.clone();
        assert!(wiz.verify_paper_backup_test().unwrap());
        assert!(
            wiz.backup_flow.is_none(),
            "EphemeralBackupKey MUST be dropped immediately after confirmation test passes"
        );
        assert_eq!(wiz.step, WizardStep::VerifyAndSave);
        assert!(wiz.final_qr.as_deref().unwrap().starts_with("xslms1:v:"));
        assert_eq!(wiz.final_security_code.as_deref().unwrap().len(), 9);
        assert!(wiz.final_bech32m.as_deref().unwrap().starts_with("xsl1z"));

        // Save vault into PC wallet and verify recovery key (paper backup) can actually cosign!
        let persisted = wiz.build_persisted_vault().unwrap();
        pc_wallet.upsert_multisig_vault(persisted.clone()).unwrap();
        assert_eq!(pc_wallet.multisig_vaults.len(), 1);
        assert!(persisted
            .cosigners
            .iter()
            .any(|c| c.pubkey_hex == hex::encode(expected_backup_pk)));
        // Ensure wallet JSON never contains the backup mnemonic words!
        let wallet_json = serde_json::to_string(&pc_wallet).unwrap();
        assert!(!wallet_json.contains(&backup_phrase));

        // Emergency recovery check: recovering from the 24-word paper backup + phone can spend!
        let recovered_backup = Wallet::from_mnemonic(&backup_phrase, 1).unwrap();
        assert_eq!(
            recovered_backup.keys[0].pubkey_bytes().unwrap(),
            expected_backup_pk
        );
    }

    #[test]
    fn guided_wizard_2of2_skips_paper_backup_step() {
        let (mut pc_wallet, _) = Wallet::create_new();
        let (phone_wallet, _) = Wallet::create_new();
        let pc_pk = pc_wallet
            .ensure_primary_cosigner_key()
            .unwrap()
            .pubkey_bytes()
            .unwrap();
        let phone_pk = phone_wallet.keys[0].pubkey_bytes().unwrap();
        let phone_sk = phone_wallet.keys[0].secret_key_bytes().unwrap();

        let mut wiz = SetupWizardState::default();
        wiz.start(Network::Testnet);
        wiz.select_preset(VaultPreset::TwoOfTwo);
        wiz.begin_from_preset(Network::Testnet, pc_pk, None)
            .unwrap();

        let invite = match MultisigQrMessage::decode(wiz.invite_qr.as_deref().unwrap()).unwrap() {
            MultisigQrMessage::Invite(i) => i,
            other => panic!("expected Invite, got {other:?}"),
        };
        let resp_str = PairingResponse::create_signed(
            Network::Testnet,
            invite.session_id,
            &invite.initiator_pubkey,
            CosignerRole::Phone,
            "My Phone".into(),
            phone_pk,
            &phone_sk,
        )
        .unwrap()
        .encode()
        .unwrap();
        wiz.submit_pasted_device_code(&resp_str, None).unwrap();
        wiz.advance_from_pairing().unwrap();

        assert_eq!(wiz.step, WizardStep::VerifyAndSave);
        assert!(wiz.final_bech32m.as_deref().unwrap().starts_with("txsl1z"));
        let vault = wiz.build_persisted_vault().unwrap();
        assert_eq!(vault.threshold, 2);
        assert_eq!(vault.cosigners.len(), 2);
    }

    #[test]
    fn guided_wizard_3of5_mixed_slots_dice_byoe_import_and_zeroization() {
        let (mut pc_wallet, _) = Wallet::create_new();
        let (phone1, _) = Wallet::create_new();
        let (phone2, _) = Wallet::create_new();
        let (existing_backup_w, existing_backup_phrase) = Wallet::create_new();

        let pc_pk = pc_wallet
            .ensure_primary_cosigner_key()
            .unwrap()
            .pubkey_bytes()
            .unwrap();
        let p1_pk = phone1.keys[0].pubkey_bytes().unwrap();
        let p1_sk = phone1.keys[0].secret_key_bytes().unwrap();
        let p2_pk = phone2.keys[0].pubkey_bytes().unwrap();
        let p2_sk = phone2.keys[0].secret_key_bytes().unwrap();
        let existing_bak_pk = existing_backup_w.keys[0].pubkey_bytes().unwrap();

        let mut wiz = SetupWizardState::default();
        wiz.start(Network::Mainnet);
        wiz.select_preset(VaultPreset::ThreeOfFive);
        wiz.three_of_five_kinds = [
            ExtraSlotKind::Device,
            ExtraSlotKind::PaperBackup,
            ExtraSlotKind::PaperBackup,
        ];
        wiz.begin_from_preset(Network::Mainnet, pc_pk, None)
            .unwrap();

        let invite = match MultisigQrMessage::decode(wiz.invite_qr.as_deref().unwrap()).unwrap() {
            MultisigQrMessage::Invite(i) => i,
            other => panic!("expected Invite, got {other:?}"),
        };
        assert_eq!(invite.threshold, 3);
        assert_eq!(invite.total_keys, 5);

        // Pair Device 1 via PairingResponse (`r`)
        let r1 = PairingResponse::create_signed(
            Network::Mainnet,
            invite.session_id,
            &pc_pk,
            CosignerRole::Phone,
            "Phone 1".into(),
            p1_pk,
            &p1_sk,
        )
        .unwrap()
        .encode()
        .unwrap();
        wiz.submit_pasted_device_code(&r1, None).unwrap();
        assert!(!wiz.all_devices_paired());

        // Duplicate device key MUST be rejected!
        assert!(wiz.submit_pasted_device_code(&r1, None).is_err());

        // Pair Device 2 via standalone KeyShare (`k`)
        let k2 = KeySharePayload::create_signed(
            Network::Mainnet,
            CosignerRole::Phone,
            "Phone 2".into(),
            p2_pk,
            &p2_sk,
        )
        .unwrap()
        .encode()
        .unwrap();
        wiz.submit_pasted_device_code(&k2, None).unwrap();
        assert!(wiz.all_devices_paired());

        // Step 3: Paper Backup 1 via Dice BYOE + 24-box confirmation test
        wiz.advance_from_pairing().unwrap();
        assert_eq!(wiz.step, WizardStep::PaperBackup);
        {
            let flow = wiz.backup_flow.as_mut().unwrap();
            flow.byoe
                .switch_source(crate::byoe::EntropySource::DiceRolls);
            flow.byoe.input = "123456".repeat(17);
            flow.byoe.mix_os_rng = false;
        }
        wiz.generate_paper_backup_key().unwrap();
        // BYOE input must be scrubbed immediately after generation.
        assert!(wiz.backup_flow.as_ref().unwrap().byoe.input.is_empty());

        let words1: Vec<String> = wiz
            .backup_flow
            .as_ref()
            .unwrap()
            .ephemeral
            .as_ref()
            .unwrap()
            .mnemonic_phrase()
            .split_whitespace()
            .map(ToOwned::to_owned)
            .collect();
        assert_eq!(words1.len(), 24);
        wiz.start_paper_backup_test().unwrap();
        for (i, w) in words1.iter().enumerate() {
            wiz.backup_flow.as_mut().unwrap().confirm_words[i] = w.clone();
        }
        // Returns Ok(false) because Paper Backup 2 still remains!
        assert!(!wiz.verify_paper_backup_test().unwrap());
        assert_eq!(wiz.step, WizardStep::PaperBackup);

        // Paper Backup 2 via "Use Existing Backup Key -> Existing 24-Word Phrase"
        {
            let flow = wiz.backup_flow.as_mut().unwrap();
            flow.switch_mode(BackupMode::ImportExisting);
            flow.import_mode = ImportBackupMode::ExistingPhrase;
            flow.import_phrase_input = existing_backup_phrase;
        }
        assert!(wiz.import_existing_backup_phrase().unwrap());
        assert!(wiz.backup_flow.is_none());
        assert_eq!(wiz.step, WizardStep::VerifyAndSave);

        let vault = wiz.build_persisted_vault().unwrap();
        assert_eq!(vault.threshold, 3);
        assert_eq!(vault.cosigners.len(), 5);
        assert!(vault
            .cosigners
            .iter()
            .any(|c| c.pubkey_hex == hex::encode(existing_bak_pk)));
    }

    #[test]
    fn compute_vault_balances_tracks_pending_mempool_and_confirmed_utxos() {
        use scruple::params::{NetworkParams, ADDR_VERSION_SQISIGN_L1};
        use scruple::pow::RandomXEngine;

        let mut params = NetworkParams::for_network(Network::Devnet);
        params.coinbase_maturity = 2;
        let mut chain = ChainState::new_in_memory(params);
        let mut pow = RandomXEngine::new();

        let (mut sender, _) = Wallet::create_new();
        let (c1, _) = Wallet::create_new();
        let (c2, _) = Wallet::create_new();
        let (c3, _) = Wallet::create_new();

        let sender_hash = sender.keys[0].addr_hash().unwrap();
        let desc = MultisigDescriptor::new(
            2,
            vec![
                c1.keys[0].pubkey_bytes().unwrap(),
                c2.keys[0].pubkey_bytes().unwrap(),
                c3.keys[0].pubkey_bytes().unwrap(),
            ],
        )
        .unwrap();
        let vault_hash = desc.addr_hash().unwrap();

        // Also include the exact reported mainnet vault address hash to ensure v2 lookup parity.
        let (rep_ver, rep_hash) =
            parse_address("xsl2:3c01c2650e73cf59207d2d276a5b7e718807fbacf6a58b9b4a3e17014380964c")
                .unwrap();
        assert_eq!(rep_ver, ADDR_VERSION_MULTISIG_SQISIGN_L1);

        // Mine 3 blocks so sender has a mature coinbase.
        for _ in 0..3 {
            chain.mine_one_block(sender_hash, &mut pow).unwrap();
        }
        let sender_utxos = chain.utxos_for_addresses(&[sender_hash]);

        // 1. Send 0.01 XSL (1_000_000 grains) to the vault in mempool (unconfirmed 0-conf).
        let deposit_tx = sender
            .build_and_sign_tx_to(
                &[sender_utxos[0].clone()],
                ADDR_VERSION_MULTISIG_SQISIGN_L1,
                vault_hash,
                1_000_000,
                1_000,
            )
            .unwrap();
        chain.add_to_mempool(deposit_tx).unwrap();

        let (bals0, active0) =
            compute_vault_balances(&chain, &[vault_hash, rep_hash], Some(vault_hash));
        let vb0 = bals0.get(&vault_hash).copied().unwrap();
        assert_eq!(vb0.confirmed_mature, 0);
        assert_eq!(vb0.pending_incoming, 1_000_000);
        assert_eq!(vb0.pending_outgoing, 0);
        assert!(active0.is_empty());

        // 2. Confirm deposit in next block + also send to reported vault hash in mempool.
        chain.mine_one_block(sender_hash, &mut pow).unwrap();
        let (bals1, active1) =
            compute_vault_balances(&chain, &[vault_hash, rep_hash], Some(vault_hash));
        let vb1 = bals1.get(&vault_hash).copied().unwrap();
        assert_eq!(vb1.confirmed_mature, 1_000_000);
        assert_eq!(vb1.pending_incoming, 0);
        assert_eq!(vb1.utxo_count, 1);
        assert_eq!(active1.len(), 1);
        assert!(active1[0].mature);

        // 3. Unconfirmed 2-of-3 spend of 400_000 + 20_000 fee (with 580_000 change back to vault)
        //    must deduct the spent UTXO from confirmed_mature, track 580_000 in pending_change,
        //    report net pending_outgoing = 420_000, and compute effective_balance = 580_000!
        let vault_utxos = chain.utxos_for_addresses(&[vault_hash]);
        let mut ptx = PartialTx::propose(
            desc,
            &vault_utxos,
            ADDR_VERSION_SQISIGN_L1,
            sender_hash,
            400_000,
            20_000,
        )
        .unwrap();
        ptx.sign_with_wallet(&c1).unwrap();
        ptx.sign_with_wallet(&c2).unwrap();
        let spend_tx = ptx.finalize().unwrap();
        chain.add_to_mempool(spend_tx).unwrap();

        let (bals2, active2) = compute_vault_balances(&chain, &[vault_hash], Some(vault_hash));
        let vb2 = bals2.get(&vault_hash).copied().unwrap();
        assert_eq!(vb2.confirmed_mature, 0);
        assert_eq!(vb2.pending_change, 580_000);
        assert_eq!(vb2.pending_incoming, 0);
        assert_eq!(vb2.pending_outgoing, 420_000);
        assert_eq!(vb2.effective_balance(), 580_000);
        assert!(
            active2.is_empty(),
            "mempool-spent vault UTXO must not remain spendable"
        );
    }

    #[test]
    fn cosign_qr_auto_shows_after_desktop_sign_and_roundtrips_to_phone() {
        let (w_pc, _) = Wallet::create_new();
        let (w_phone, _) = Wallet::create_new();
        let (w_bak, _) = Wallet::create_new();

        let mut desktop = MultisigState {
            threshold: 2,
            ..Default::default()
        };
        desktop.append_pubkey_hex(&w_pc.keys[0].pubkey_hex);
        desktop.append_pubkey_hex(&w_phone.keys[0].pubkey_hex);
        desktop.append_pubkey_hex(&w_bak.keys[0].pubkey_hex);
        let (desc, _) = desktop.derive_vault().unwrap();
        let vault_hash = desc.addr_hash().unwrap();

        desktop.vault_utxos = vec![SpendableUtxo {
            outpoint: OutPoint {
                height: 15,
                tx_index: 1,
                out_index: 0,
            },
            utxo: Utxo {
                txid: [0x77; 32],
                output: Output::new_v2(vault_hash, 10 * GRAINS_PER_SCRUPLE),
                is_coinbase: false,
            },
            mature: true,
        }];

        desktop
            .propose_vault_spend(&w_bak.keys[0].address, 2 * GRAINS_PER_SCRUPLE, 1)
            .unwrap();
        assert!(!desktop.show_cosign_qr);

        // Desktop signs -> 1/2 approvals -> show_cosign_qr auto-enables!
        assert_eq!(desktop.sign_loaded(&w_pc).unwrap(), 1);
        assert!(desktop.show_cosign_qr);
        let sum1 = desktop.summary().unwrap().unwrap();
        assert!(!sum1.ready_to_finalize);
        assert!(sum1
            .valid_signer_pubkeys
            .contains(&w_pc.keys[0].pubkey_hex.to_ascii_lowercase()));

        let qr = desktop
            .ensure_cosign_qr_payload(Network::Mainnet)
            .unwrap()
            .to_string();
        assert!(qr.starts_with("xslms1:p:"));
        assert!(MultisigState::cosign_qr_fits_single(&qr));

        // Wrong network rejected; Mainnet accepted on phone.
        let mut phone = MultisigState::default();
        assert!(phone
            .load_partial_input(&qr, Some(Network::Testnet))
            .is_err());
        phone
            .load_partial_input(&qr, Some(Network::Mainnet))
            .unwrap();
        assert_eq!(phone.sign_loaded(&w_phone).unwrap(), 1);
        // Phone now has 2/2 -> ready_to_finalize and show_cosign_qr stays false.
        let sum2 = phone.summary().unwrap().unwrap();
        assert!(sum2.ready_to_finalize);
        assert!(!phone.show_cosign_qr);
        let final_tx = phone.partial_tx.as_ref().unwrap().finalize().unwrap();
        assert_eq!(final_tx.inputs.len(), 1);

        // Also verify desktop can merge a phone-signed xslms1:p: QR back in.
        let phone_qr = phone
            .ensure_cosign_qr_payload(Network::Mainnet)
            .unwrap()
            .to_string();
        assert_eq!(
            desktop
                .merge_partial_input(&phone_qr, Some(Network::Mainnet))
                .unwrap(),
            1
        );
        assert!(desktop.summary().unwrap().unwrap().ready_to_finalize);
        assert!(!desktop.show_cosign_qr);
    }

    #[test]
    fn detect_partial_tx_broadcast_catches_phone_mempool_and_mined_block() {
        use scruple::params::{NetworkParams, ADDR_VERSION_SQISIGN_L1};
        use scruple::pow::RandomXEngine;

        let mut params = NetworkParams::for_network(Network::Devnet);
        params.coinbase_maturity = 2;
        let mut chain = ChainState::new_in_memory(params);
        let mut pow = RandomXEngine::new();

        let (mut sender, _) = Wallet::create_new();
        let (c1, _) = Wallet::create_new();
        let (c2, _) = Wallet::create_new();
        let (c3, _) = Wallet::create_new();
        let sender_hash = sender.keys[0].addr_hash().unwrap();

        let desc = MultisigDescriptor::new(
            2,
            vec![
                c1.keys[0].pubkey_bytes().unwrap(),
                c2.keys[0].pubkey_bytes().unwrap(),
                c3.keys[0].pubkey_bytes().unwrap(),
            ],
        )
        .unwrap();
        let vault_hash = desc.addr_hash().unwrap();

        for _ in 0..3 {
            chain.mine_one_block(sender_hash, &mut pow).unwrap();
        }
        let sender_utxos = chain.utxos_for_addresses(&[sender_hash]);
        let fund_tx = sender
            .build_and_sign_tx_to(
                &[sender_utxos[0].clone()],
                ADDR_VERSION_MULTISIG_SQISIGN_L1,
                vault_hash,
                2_000_000,
                1_000,
            )
            .unwrap();
        chain.add_to_mempool(fund_tx).unwrap();
        chain.mine_one_block(sender_hash, &mut pow).unwrap();

        // Desktop proposes & signs 1/2 (still sitting in desktop UI waiting on phone).
        let vault_utxos = chain.utxos_for_addresses(&[vault_hash]);
        let mut desktop_ptx = PartialTx::propose(
            desc,
            &vault_utxos,
            ADDR_VERSION_SQISIGN_L1,
            sender_hash,
            750_000,
            10_000,
        )
        .unwrap();
        desktop_ptx.sign_with_wallet(&c1).unwrap();
        assert_eq!(detect_partial_tx_broadcast(&chain, &desktop_ptx), None);

        // Phone scans desktop's 1/2 PartialTx, signs 2nd key, finalizes, and broadcasts to mempool.
        let mut phone_ptx = desktop_ptx.clone();
        phone_ptx.sign_with_wallet(&c2).unwrap();
        let final_tx = phone_ptx.finalize().unwrap();
        chain.add_to_mempool(final_tx).unwrap();

        // Desktop IMMEDIATELY detects the broadcast in mempool using its 1/2 PartialTx!
        assert_eq!(
            detect_partial_tx_broadcast(&chain, &desktop_ptx),
            Some(SpendBroadcastStatus::InMempool)
        );

        let own_hashes: HashSet<Hash32> = [vault_hash].into_iter().collect();
        let cel = build_spend_celebration_for_hashes(
            &desktop_ptx,
            Network::Devnet,
            &own_hashes,
            None,
            true,
        );
        assert_eq!(cel.amount_grains, 750_000);
        assert!(cel.via_phone);
        assert!(cel
            .recipient_display
            .as_deref()
            .is_some_and(|a| a.starts_with("dxsl1")));

        // Once mined into a block (even with txindex off), desktop still detects it as Confirmed!
        chain.mine_one_block(sender_hash, &mut pow).unwrap();
        let expected_h = chain.height();
        assert_eq!(
            detect_partial_tx_broadcast(&chain, &desktop_ptx),
            Some(SpendBroadcastStatus::Confirmed { height: expected_h })
        );
    }

    #[test]
    fn manual_derive_vault_clears_stale_rotating_receive_address() {
        let (pk1, _) = scruple::crypto::generate_keypair_from_seed([0x41; 32]);
        let (pk2, _) = scruple::crypto::generate_keypair_from_seed([0x42; 32]);
        // Simulate previously viewing a saved rotating vault
        let mut st = MultisigState {
            active_receive_index: 4,
            active_receive_address: Some("xsl1stale_previous_vault_addr".into()),
            threshold: 2,
            pubkeys_text: format!("{}\n{}", hex::encode(pk1), hex::encode(pk2)),
            ..Default::default()
        };

        let (_desc, manual_addr) = st.derive_vault().expect("derive manual vault");
        assert_eq!(st.active_receive_index, 0);
        assert_eq!(st.active_receive_address, None);
        assert_eq!(
            st.current_receive_address().as_deref(),
            Some(manual_addr.as_str())
        );
    }

    #[test]
    fn sec08_multisig_state_summary_caches_and_invalidates_on_mutations() {
        let (w1, _) = Wallet::create_new();
        let (w2, _) = Wallet::create_new();
        let (w3, _) = Wallet::create_new();

        let mut ms = MultisigState {
            threshold: 2,
            ..Default::default()
        };
        ms.append_pubkey_hex(&w1.keys[0].pubkey_hex);
        ms.append_pubkey_hex(&w2.keys[0].pubkey_hex);
        ms.append_pubkey_hex(&w3.keys[0].pubkey_hex);
        let (desc, _) = ms.derive_vault().unwrap();
        let vault_hash = desc.addr_hash().unwrap();

        ms.vault_utxos = vec![SpendableUtxo {
            outpoint: OutPoint {
                height: 10,
                tx_index: 0,
                out_index: 0,
            },
            utxo: Utxo {
                txid: [0x33u8; 32],
                output: Output::new_v2(vault_hash, 2 * GRAINS_PER_SCRUPLE),
                is_coinbase: false,
            },
            mature: true,
        }];
        ms.propose_vault_spend(
            &w3.keys[0].address,
            GRAINS_PER_SCRUPLE,
            MIN_RELAY_FEE_PER_BYTE,
        )
        .unwrap();
        let base_json = ms.partial_json_input.clone();

        // Repeated summary() calls across egui frames must compute exactly ONCE.
        assert_eq!(ms.summary_compute_count, 0);
        for _ in 0..10 {
            let sum = ms.summary().unwrap().unwrap();
            assert_eq!(sum.progress[0].1, 0);
            assert!(!sum.ready_to_finalize);
            assert!(sum.valid_signer_pubkeys.is_empty());
        }
        assert_eq!(
            ms.summary_compute_count, 1,
            "summary() must return cached result across repeated calls"
        );

        // Signing invalidates the cache (sign_loaded recomputes once internally).
        assert_eq!(ms.sign_loaded(&w1).unwrap(), 1);
        assert_eq!(ms.summary_compute_count, 2);
        for _ in 0..5 {
            let sum = ms.summary().unwrap().unwrap();
            assert_eq!(sum.progress[0].1, 1);
            assert!(!sum.ready_to_finalize);
            assert!(sum.valid_signer_pubkeys.contains(&w1.keys[0].pubkey_hex));
        }
        assert_eq!(ms.summary_compute_count, 2);

        // Merging a second cosigner invalidates and updates the cache.
        let mut ms2 = MultisigState::default();
        ms2.load_partial_json(&base_json).unwrap();
        assert_eq!(ms2.sign_loaded(&w2).unwrap(), 1);
        assert_eq!(ms.merge_json(&ms2.partial_json_input).unwrap(), 1);
        assert_eq!(ms.summary_compute_count, 3);
        for _ in 0..5 {
            let sum = ms.summary().unwrap().unwrap();
            assert_eq!(sum.progress[0].1, 2);
            assert!(sum.ready_to_finalize);
            assert!(sum.valid_signer_pubkeys.contains(&w1.keys[0].pubkey_hex));
            assert!(sum.valid_signer_pubkeys.contains(&w2.keys[0].pubkey_hex));
        }
        assert_eq!(ms.summary_compute_count, 3);

        // Loading a fresh PartialTx invalidates the cache.
        ms.load_partial_json(&base_json).unwrap();
        let sum_reloaded = ms.summary().unwrap().unwrap();
        assert_eq!(sum_reloaded.progress[0].1, 0);
        assert_eq!(ms.summary_compute_count, 4);

        // Clearing invalidates the cache and returns None without recomputing.
        ms.clear_partial_tx();
        assert!(ms.summary().is_none());
        assert_eq!(ms.summary_compute_count, 4);
    }

    #[test]
    fn build_spend_celebration_for_hashes_ignores_untrusted_partial_descriptors() {
        use scruple::params::DUST_FLOOR;
        let (w1, _) = Wallet::create_new();
        let (w2, _) = Wallet::create_new();
        let (attacker, _) = Wallet::create_new();
        let vault_desc = MultisigDescriptor::new(
            2,
            vec![
                w1.keys[0].pubkey_bytes().unwrap(),
                w2.keys[0].pubkey_bytes().unwrap(),
            ],
        )
        .unwrap();
        let vault_hash = vault_desc.addr_hash().unwrap();
        let attacker_desc =
            MultisigDescriptor::new(1, vec![attacker.keys[0].pubkey_bytes().unwrap()]).unwrap();
        let attacker_hash = attacker_desc.addr_hash().unwrap();

        let ptx = PartialTx {
            spent_inputs: vec![
                scruple::wallet::PartialInput {
                    outpoint: OutPoint {
                        height: 5,
                        tx_index: 0,
                        out_index: 0,
                    },
                    utxo: Utxo {
                        txid: [0x11u8; 32],
                        output: Output::new_v2(vault_hash, 100_000_000),
                        is_coinbase: false,
                    },
                },
                scruple::wallet::PartialInput {
                    outpoint: OutPoint {
                        height: 6,
                        tx_index: 0,
                        out_index: 0,
                    },
                    utxo: Utxo {
                        txid: [0x22u8; 32],
                        output: Output::new_v2(attacker_hash, DUST_FLOOR),
                        is_coinbase: false,
                    },
                },
            ],
            outputs: vec![
                Output::new_v2(attacker_hash, 99_990_000),
                Output::new_v1(w1.keys[0].addr_hash().unwrap(), DUST_FLOOR),
            ],
            multisig_descriptors: vec![vault_desc, attacker_desc],
            signatures: Vec::new(),
        };

        let trusted_own: HashSet<Hash32> = [vault_hash].into_iter().collect();
        let cel =
            build_spend_celebration_for_hashes(&ptx, Network::Mainnet, &trusted_own, None, false);
        assert_eq!(
            cel.amount_grains,
            99_990_000 + DUST_FLOOR,
            "attacker xsl2 output must be counted as external spend, not hidden as vault change"
        );
        let expected_attacker = format_output_addr_bech32m(
            Network::Mainnet,
            ADDR_VERSION_MULTISIG_SQISIGN_L1,
            &attacker_hash,
        );
        assert_eq!(
            cel.recipient_display.as_deref(),
            Some(expected_attacker.as_str())
        );
    }

    #[test]
    fn l3_m9_wizard_rejects_tampered_role_label_and_oversized_partial_json() {
        let (mut pc_wallet, _) = Wallet::create_new();
        let (phone_wallet, _) = Wallet::create_new();
        let pc_pk = pc_wallet
            .ensure_primary_cosigner_key()
            .unwrap()
            .pubkey_bytes()
            .unwrap();
        let phone_pk = phone_wallet.keys[0].pubkey_bytes().unwrap();
        let phone_sk = phone_wallet.keys[0].secret_key_bytes().unwrap();

        let mut wiz = SetupWizardState::default();
        wiz.start(Network::Mainnet);
        wiz.begin_from_preset(Network::Mainnet, pc_pk, None)
            .unwrap();
        let invite = match MultisigQrMessage::decode(wiz.invite_qr.as_deref().unwrap()).unwrap() {
            MultisigQrMessage::Invite(i) => i,
            other => panic!("expected Invite, got {other:?}"),
        };

        let resp = PairingResponse::create_signed(
            Network::Mainnet,
            invite.session_id,
            &invite.initiator_pubkey,
            CosignerRole::Phone,
            "My Phone".into(),
            phone_pk,
            &phone_sk,
        )
        .unwrap();

        // Tampering cosigner_label (with recomputed BLAKE3 tag via encode) must be rejected.
        let mut tampered_label = resp.clone();
        tampered_label.cosigner_label = "Spoofed Hardware".into();
        let err_lbl = wiz
            .submit_pasted_device_code(&tampered_label.encode().unwrap(), None)
            .unwrap_err();
        assert!(
            err_lbl.to_lowercase().contains("proof-of-possession"),
            "err_lbl={err_lbl}"
        );

        // Tampering cosigner_role (with recomputed BLAKE3 tag via encode) must be rejected.
        let mut tampered_role = resp.clone();
        tampered_role.cosigner_role = CosignerRole::OfflineBackup;
        let err_role = wiz
            .submit_pasted_device_code(&tampered_role.encode().unwrap(), None)
            .unwrap_err();
        assert!(
            err_role.to_lowercase().contains("proof-of-possession"),
            "err_role={err_role}"
        );

        // Unmodified response still succeeds!
        let accepted = wiz
            .submit_pasted_device_code(&resp.encode().unwrap(), None)
            .expect("valid v3 response accepted");
        assert_eq!(accepted, "My Phone");

        // M-9: oversized raw PartialTx JSON is rejected before serde_json parsing.
        let huge_json = format!("{{{}}}", " ".repeat(MAX_PARTIAL_TX_JSON_BYTES));
        let err_json = parse_partial_tx_input(&huge_json, None).unwrap_err();
        assert!(err_json.contains("exceeds max"), "err_json={err_json}");
    }

    #[test]
    fn l3_gui_pairs_legacy_v1_v2_response_and_v1_keyshare_without_role_spoofing() {
        use scruple::crypto::{derive_multisig_pubkey_pool, sign_message};
        use scruple::multisig_qr::{
            key_share_pop_digest, response_pop_digest, response_pop_digest_v2, XSLMS_VERSION,
        };

        let (mut pc_wallet, _) = Wallet::create_new();
        let (phone1, _) = Wallet::create_new();
        let (phone2, _) = Wallet::create_new();
        let (phone3, _) = Wallet::create_new();
        let pc_pk = pc_wallet
            .ensure_primary_cosigner_key()
            .unwrap()
            .pubkey_bytes()
            .unwrap();

        // 1. Legacy v1 PairingResponse with attacker-spoofed OfflineBackup role/label pairs cleanly
        //    but MUST NOT adopt spoofed metadata (role forced to CosignerRole::Other, safe label).
        let p1_pk = phone1.keys[0].pubkey_bytes().unwrap();
        let p1_sk = phone1.keys[0].secret_key_bytes().unwrap();
        let mut wiz1 = SetupWizardState::default();
        wiz1.start(Network::Mainnet);
        wiz1.begin_from_preset(Network::Mainnet, pc_pk, None)
            .unwrap();
        let inv1 = match MultisigQrMessage::decode(wiz1.invite_qr.as_deref().unwrap()).unwrap() {
            MultisigQrMessage::Invite(i) => i,
            other => panic!("expected Invite, got {other:?}"),
        };
        let v1_digest = response_pop_digest(Network::Mainnet, &inv1.session_id, &pc_pk, &p1_pk);
        let v1_sig = sign_message(&p1_sk, &v1_digest).unwrap();
        let legacy_v1_resp = PairingResponse {
            network: Network::Mainnet,
            session_id: inv1.session_id,
            cosigner_role: CosignerRole::OfflineBackup,
            cosigner_label: "Trusted Paper Backup".into(),
            cosigner_pubkey: p1_pk,
            pop_sig: v1_sig,
            extra_pubkeys: Vec::new(),
        };
        let paired_lbl1 = wiz1
            .submit_pasted_device_code(&legacy_v1_resp.encode().unwrap(), None)
            .expect("legacy v1 PairingResponse pairs cleanly");
        assert_eq!(paired_lbl1, "Cosigner (legacy)");
        let slot1 = wiz1
            .slots
            .iter()
            .find(|s| s.pubkey == Some(p1_pk))
            .expect("paired slot1");
        assert_eq!(slot1.role, CosignerRole::Other);
        assert_eq!(slot1.label, "Cosigner (legacy)");

        // 2. Legacy v2 keypool PairingResponse with spoofed OfflineBackup role/label pairs cleanly
        //    in rotating mode with safe default metadata (no role/label spoofing).
        let p2_seed = phone2.master_seed_bytes().unwrap().unwrap();
        let p2_pool = derive_multisig_pubkey_pool(&p2_seed, 0, 0, 3);
        let p2_sk0 = phone2.keys[0].secret_key_bytes().unwrap();
        let mut wiz2 = SetupWizardState::default();
        wiz2.start(Network::Mainnet);
        wiz2.enable_rotating_addresses = true;
        wiz2.pool_size = 3;
        wiz2.begin_from_preset(Network::Mainnet, pc_pk, None)
            .unwrap();
        let inv2 = match MultisigQrMessage::decode(wiz2.invite_qr.as_deref().unwrap()).unwrap() {
            MultisigQrMessage::Invite(i) => i,
            other => panic!("expected Invite, got {other:?}"),
        };
        let v2_digest = response_pop_digest_v2(
            Network::Mainnet,
            &inv2.session_id,
            &pc_pk,
            &p2_pool[0],
            &p2_pool[1..],
        );
        let v2_sig = sign_message(&p2_sk0, &v2_digest).unwrap();
        let legacy_v2_resp = PairingResponse {
            network: Network::Mainnet,
            session_id: inv2.session_id,
            cosigner_role: CosignerRole::OfflineBackup,
            cosigner_label: "Spoofed Backup".into(),
            cosigner_pubkey: p2_pool[0],
            pop_sig: v2_sig,
            extra_pubkeys: p2_pool[1..].to_vec(),
        };
        let paired_lbl2 = wiz2
            .submit_pasted_device_code(&legacy_v2_resp.encode().unwrap(), None)
            .expect("legacy v2 keypool PairingResponse pairs cleanly");
        assert_eq!(paired_lbl2, "Cosigner (legacy)");
        let slot2 = wiz2
            .slots
            .iter()
            .find(|s| s.pubkey == Some(p2_pool[0]))
            .expect("paired slot2");
        assert_eq!(slot2.role, CosignerRole::Other);
        assert_eq!(slot2.label, "Cosigner (legacy)");
        assert_eq!(slot2.extra_pubkeys.len(), 2);

        // 3. KeySharePayload v2 rejects tampered role/label and downgrade, while genuine legacy v1
        //    KeySharePayload pairs cleanly without role/label spoofing.
        let p3_pk = phone3.keys[0].pubkey_bytes().unwrap();
        let p3_sk = phone3.keys[0].secret_key_bytes().unwrap();
        let mut wiz3 = SetupWizardState::default();
        wiz3.start(Network::Mainnet);
        wiz3.begin_from_preset(Network::Mainnet, pc_pk, None)
            .unwrap();

        let ks_v2 = KeySharePayload::create_signed(
            Network::Mainnet,
            CosignerRole::Phone,
            "Phone 3".into(),
            p3_pk,
            &p3_sk,
        )
        .unwrap();
        let mut tampered_ks = ks_v2.clone();
        tampered_ks.cosigner_role = CosignerRole::OfflineBackup;
        assert!(wiz3
            .submit_pasted_device_code(&tampered_ks.encode().unwrap(), None)
            .is_err());
        let mut downgraded_ks = ks_v2;
        downgraded_ks.version = XSLMS_VERSION;
        downgraded_ks.cosigner_label = "Spoofed".into();
        assert!(wiz3
            .submit_pasted_device_code(&downgraded_ks.encode().unwrap(), None)
            .is_err());

        let ks_v1_sig =
            sign_message(&p3_sk, &key_share_pop_digest(Network::Mainnet, &p3_pk)).unwrap();
        let ks_v1 = KeySharePayload {
            version: XSLMS_VERSION,
            network: Network::Mainnet,
            cosigner_role: CosignerRole::OfflineBackup,
            cosigner_label: "Spoofed Paper Backup".into(),
            cosigner_pubkey: p3_pk,
            pop_sig: ks_v1_sig,
        };
        let paired_lbl3 = wiz3
            .submit_pasted_device_code(&ks_v1.encode().unwrap(), None)
            .expect("legacy v1 KeyShare pairs cleanly");
        assert_eq!(paired_lbl3, "Cosigner (legacy)");
        let slot3 = wiz3
            .slots
            .iter()
            .find(|s| s.pubkey == Some(p3_pk))
            .expect("paired slot3");
        assert_eq!(slot3.role, CosignerRole::Other);
        assert_eq!(slot3.label, "Cosigner (legacy)");
    }
}
