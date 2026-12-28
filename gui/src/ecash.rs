//! Desktop GUI state, zeroize hygiene, and non-blocking background worker for
//! SIP-0002 federated eCash (Spending pocket) in `scruple-gui`.
//!
//! All `scruple::ecash::EcashSession` I/O, HTTP calls, and Winterfell STARK proof
//! generation run on a dedicated `std::thread` owning the locked `EcashSession`,
//! communicating snapshots and outcomes back to the egui UI thread over `mpsc`.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use eframe::egui;
use zeroize::{Zeroize, Zeroizing};

use scruple::ecash::{
    EcashActivityRecord, EcashError, EcashSession, EcashSnapshot, MaxAmountQuote, MeltSpeed,
    MeltState, MintQuoteState, OutgoingTokenStatus, PendingDepositView, SendTokenResult,
    DEFAULT_RESTORE_GAP_LIMIT,
};
use scruple::params::Network;
use scruple::wallet::Wallet;

use crate::fmt_xsl_clean;
use crate::webcam_qr::QrScannerSession;

/// Auto-poll interval for active deposits, withdrawals, and unclaimed sent tokens.
pub const ECASH_AUTO_POLL_INTERVAL: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MoneyPocket {
    Spending,
    Saving,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivityPocketFilter {
    All,
    Spending,
    Saving,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferDirection {
    Deposit,
    Withdraw,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WithdrawDestMode {
    MySavingWallet,
    CustomAddress,
}

#[derive(Debug, Clone)]
pub struct ReceivedPaymentSummary {
    pub amount_grains: u64,
    pub memo: String,
    pub fed_name: String,
}

#[derive(Debug, Clone)]
pub struct CompletedTransferNotice {
    pub direction: TransferDirection,
    pub amount_grains: u64,
}

#[derive(Debug, Clone)]
pub struct RestoreSummaryNotice {
    pub fed_name: String,
    pub unspent_notes_restored: usize,
    pub restored_balance_grains: u64,
    pub unclaimed_sent_tokens_restored: usize,
    pub unclaimed_sent_grains: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct FedMaxQuotes {
    pub send: MaxAmountQuote,
    pub withdraw_batched: MaxAmountQuote,
    pub withdraw_immediate: MaxAmountQuote,
}

pub enum EcashModal {
    JoinMint {
        urls_input: String,
        soft_cap_xsl: String,
        restore_from_seed: bool,
        error: Option<String>,
    },
    LeaveMint {
        fed_id: String,
        display_name: String,
        available_grains: u64,
        pending_change_grains: u64,
        pending_deposits: usize,
        pending_deposit_grains: u64,
        pending_withdrawals: usize,
        pending_sends: usize,
        pending_send_grains: u64,
        unclaimed_outgoing: usize,
        unclaimed_outgoing_grains: u64,
        legacy_unclaimed_outgoing: usize,
        confirm_understood: bool,
    },
    OutgoingTokenQr {
        outgoing_id: String,
        fed_name: String,
        amount_grains: u64,
        memo: String,
        token: Zeroizing<String>,
        show_code: bool,
        animated_qr: bool,
        has_lock_descriptor: bool,
        is_restored: bool,
    },
    ActivityDetail {
        record: EcashActivityRecord,
        fed_name: String,
    },
}

impl EcashModal {
    pub fn zeroize_secrets(&mut self) {
        if let EcashModal::OutgoingTokenQr { token, .. } = self {
            token.zeroize();
        }
    }
}

pub enum EcashCommand {
    SyncAll {
        silent: bool,
    },
    SyncFederation {
        fed_id: String,
    },
    RetryDefaultMint,
    ReAddDefaultMint,
    JoinFederation {
        urls: Vec<String>,
        soft_cap_grains: Option<u64>,
        restore: bool,
    },
    LeaveFederation {
        fed_id: String,
    },
    SetSoftCap {
        fed_id: String,
        cap_grains: u64,
    },
    SendToken {
        fed_id: String,
        amount_grains: u64,
        memo: Option<String>,
    },
    ReceiveToken {
        raw_token: Zeroizing<String>,
        auto_join: bool,
    },
    ReclaimOutgoing {
        outgoing_id: String,
    },
    DismissOutgoing {
        outgoing_id: String,
    },
    CheckSentTokenStatuses,
    RecoverPending,
    CreateDepositQuote {
        fed_id: String,
        amount_grains: u64,
    },
    PollDepositQuote {
        fed_id: String,
        quote_id: String,
        auto_claim: bool,
    },
    ClaimDepositQuote {
        fed_id: String,
        quote_id: String,
    },
    WithdrawMelt {
        fed_id: String,
        l1_address: String,
        amount_grains: u64,
        speed: MeltSpeed,
    },
    MigrateRetired {
        fed_id: String,
    },
    RestoreFederation {
        fed_id: String,
        gap_limit: u32,
    },
    ConsolidateNotes {
        fed_id: String,
    },
    Shutdown,
}

pub enum EcashOutcome {
    None,
    SentToken(Box<SendTokenResult>),
    ReceivedToken {
        amount_grains: u64,
        memo: String,
        fed_id: String,
    },
    ReclaimedOutgoing {
        outgoing_id: String,
    },
    DepositQuoteCreated(Box<PendingDepositView>),
    DepositClaimed {
        quote_id: String,
        amount_grains: u64,
    },
    WithdrawalSubmitted {
        quote_id: String,
    },
    JoinedFederation(String),
    LeftFederation(String),
    Restored(RestoreSummaryNotice),
}

pub enum EcashEvent {
    Unavailable {
        gen: u64,
        missing_mnemonic: bool,
        message: String,
    },
    OpenFailed {
        gen: u64,
        message: String,
    },
    Ready {
        gen: u64,
        snapshot: Box<EcashSnapshot>,
        max_quotes: HashMap<String, FedMaxQuotes>,
    },
    Busy {
        gen: u64,
        label: Option<String>,
    },
    OfflineBanner {
        gen: u64,
        message: Option<String>,
    },
    Updated {
        gen: u64,
        snapshot: Box<EcashSnapshot>,
        max_quotes: HashMap<String, FedMaxQuotes>,
        toast: Option<(bool, String)>,
        outcome: EcashOutcome,
        clear_busy: bool,
        from_auto_poll: bool,
    },
    Error {
        gen: u64,
        message: String,
        silent: bool,
        clear_busy: bool,
        from_auto_poll: bool,
    },
    /// Permanent deposit claim failure (`401/1007` or legacy unbound quote) so the UI stops
    /// background auto-polling for that quote and surfaces a clear recovery status.
    DepositClaimFailed {
        gen: u64,
        quote_id: String,
        message: String,
    },
}

/// Complete UI & background worker state for the Spending (eCash) pocket.
pub struct EcashUiState {
    // Unified pocket & transfer navigation
    pub send_pocket: MoneyPocket,
    pub receive_pocket: MoneyPocket,
    pub activity_filter: ActivityPocketFilter,
    pub transfer_dir: TransferDirection,

    // Session lifecycle & status
    pub ready: bool,
    pub missing_mnemonic: bool,
    pub open_error: Option<String>,
    pub offline_banner: Option<String>,
    pub busy_label: Option<String>,
    pub auto_poll_in_flight: bool,
    pub last_sync: Option<Instant>,
    pub last_auto_poll: Instant,

    // Cached snapshot & max quotes from worker
    pub snapshot: Option<EcashSnapshot>,
    pub max_quotes: HashMap<String, FedMaxQuotes>,

    // Send Spending state machine (Compose -> Working -> Payment Ready)
    pub send_fed_id: Option<String>,
    /// Set when the user scans a `scruple-ecash:` payment request targeting an unjoined
    /// federation. Blocks sending from an unrelated mint until joined or cleared.
    pub send_unjoined_request: Option<crate::qr_uri::ParsedEcashRequest>,
    pub send_amount: String,
    pub send_memo: String,
    pub send_in_flight: bool,
    pub send_reclaiming: bool,
    pub send_show_code: bool,
    pub send_qr_animated: bool,
    pub send_req_scanner: QrScannerSession,
    pub last_sent_token: Option<SendTokenResult>,

    // Receive Spending state machine (Paste/Scan -> Preview -> Working -> Received)
    pub receive_input: String,
    pub receive_auto_join: bool,
    pub receive_in_flight: bool,
    pub last_received: Option<ReceivedPaymentSummary>,
    pub awaiting_paste: Option<Instant>,
    pub receive_scanner: QrScannerSession,
    pub receive_scanned_wrong_type: Option<crate::qr_uri::NonEcashQrHint>,

    // Move Money (Saving <-> Spending) state machine
    pub deposit_fed_id: Option<String>,
    pub deposit_amount: String,
    pub active_deposit_quote_id: Option<String>,
    pub deposit_show_external: bool,
    /// Local double-deposit guard keyed by `quote_id -> l1_txid` (cleared on wallet switch/close).
    pub paid_deposit_quotes: HashMap<String, String>,
    /// Local double-deposit guard keyed by normalized lowercase deposit address -> `l1_txid`.
    pub paid_deposit_addresses: HashMap<String, String>,
    /// Re-entrancy / rapid double-click guard while an L1 deposit payment is executing.
    pub deposit_pay_in_flight: bool,
    /// Unpaid deposit quotes cancelled or dismissed by the user (cleared on wallet switch/close,
    /// and automatically removed if the mint later reports `SeenMempool`/`Paid` or a payment is recorded).
    pub dismissed_unpaid_quotes: HashSet<String>,
    /// `PAID` deposit quotes whose claim failed permanently (e.g. HTTP 401/1007 `MINT_AUTH_FAILED`
    /// or pre-upgrade legacy unbound quote with `claim_pubkey: None`), keyed by `quote_id -> error`.
    /// Prevents background auto-polling / auto-claim loops from spinning indefinitely.
    pub failed_deposit_claims: HashMap<String, String>,
    pub withdraw_fed_id: Option<String>,
    pub withdraw_amount: String,
    pub withdraw_speed: MeltSpeed,
    pub withdraw_dest_mode: WithdrawDestMode,
    pub withdraw_custom_addr: String,
    pub withdraw_awaiting_paste: Option<Instant>,
    pub withdraw_addr_scanner: QrScannerSession,
    pub withdraw_options_open: bool,
    pub active_withdrawal_quote_id: Option<String>,
    pub transfer_in_flight: bool,
    pub last_completed_transfer: Option<CompletedTransferNotice>,

    // Mints manager & restore/outbox UI state
    pub cap_drafts: HashMap<String, String>,
    pub expanded_mints: HashSet<String>,
    pub last_restore_notice: Option<RestoreSummaryNotice>,
    pub outbox_show_resolved: bool,
    pub mint_awaiting_paste: Option<Instant>,
    pub mint_url_scanner: QrScannerSession,

    // Active eCash modal (rendered via `ui_kit::show_modal` in `ecash_view.rs`)
    pub modal: Option<EcashModal>,

    // Background worker plumbing
    generation: u64,
    cmd_tx: Option<mpsc::Sender<EcashCommand>>,
    evt_rx: Option<mpsc::Receiver<EcashEvent>>,
    worker: Option<JoinHandle<()>>,
    worker_exited: Option<Arc<AtomicBool>>,
    stalled_workers: Vec<(Arc<AtomicBool>, JoinHandle<()>)>,
}

impl Default for EcashUiState {
    fn default() -> Self {
        Self {
            send_pocket: MoneyPocket::Spending,
            receive_pocket: MoneyPocket::Spending,
            activity_filter: ActivityPocketFilter::All,
            transfer_dir: TransferDirection::Deposit,
            ready: false,
            missing_mnemonic: false,
            open_error: None,
            offline_banner: None,
            busy_label: None,
            auto_poll_in_flight: false,
            last_sync: None,
            last_auto_poll: Instant::now(),
            snapshot: None,
            max_quotes: HashMap::new(),
            send_fed_id: None,
            send_unjoined_request: None,
            send_amount: String::new(),
            send_memo: String::new(),
            send_in_flight: false,
            send_reclaiming: false,
            send_show_code: false,
            send_qr_animated: false,
            send_req_scanner: QrScannerSession::default(),
            last_sent_token: None,
            receive_input: String::new(),
            receive_auto_join: false,
            receive_in_flight: false,
            last_received: None,
            awaiting_paste: None,
            receive_scanner: QrScannerSession::default(),
            receive_scanned_wrong_type: None,
            deposit_fed_id: None,
            deposit_amount: String::new(),
            active_deposit_quote_id: None,
            deposit_show_external: false,
            paid_deposit_quotes: HashMap::new(),
            paid_deposit_addresses: HashMap::new(),
            deposit_pay_in_flight: false,
            dismissed_unpaid_quotes: HashSet::new(),
            failed_deposit_claims: HashMap::new(),
            withdraw_fed_id: None,
            withdraw_amount: String::new(),
            withdraw_speed: MeltSpeed::Batched,
            withdraw_dest_mode: WithdrawDestMode::MySavingWallet,
            withdraw_custom_addr: String::new(),
            withdraw_awaiting_paste: None,
            withdraw_addr_scanner: QrScannerSession::default(),
            withdraw_options_open: false,
            active_withdrawal_quote_id: None,
            transfer_in_flight: false,
            last_completed_transfer: None,
            cap_drafts: HashMap::new(),
            expanded_mints: HashSet::new(),
            last_restore_notice: None,
            outbox_show_resolved: false,
            mint_awaiting_paste: None,
            mint_url_scanner: QrScannerSession::default(),
            modal: None,
            generation: 0,
            cmd_tx: None,
            evt_rx: None,
            worker: None,
            worker_exited: None,
            stalled_workers: Vec::new(),
        }
    }
}

impl Drop for EcashUiState {
    fn drop(&mut self) {
        self.close_and_zeroize();
    }
}

impl EcashUiState {
    /// Stop all eCash-related webcam scanners cleanly.
    pub fn stop_webcam(&mut self) {
        self.receive_scanner.stop();
        self.send_req_scanner.stop();
        self.withdraw_addr_scanner.stop();
        self.mint_url_scanner.stop();
        self.receive_scanned_wrong_type = None;
    }

    pub fn any_webcam_active(&self) -> bool {
        self.receive_scanner.is_active()
            || self.send_req_scanner.is_active()
            || self.withdraw_addr_scanner.is_active()
            || self.mint_url_scanner.is_active()
    }

    fn reap_finished_stalled_workers(&mut self) {
        let mut still_running = Vec::new();
        for (exited, handle) in self.stalled_workers.drain(..) {
            if exited.load(Ordering::Acquire) {
                let _ = handle.join();
            } else {
                still_running.push((exited, handle));
            }
        }
        self.stalled_workers = still_running;
    }

    fn shutdown_active_worker_bounded(&mut self, max_wait: Duration) -> bool {
        self.reap_finished_stalled_workers();
        if let Some(tx) = self.cmd_tx.take() {
            let _ = tx.send(EcashCommand::Shutdown);
        }
        self.evt_rx = None;

        if let (Some(exited), Some(handle)) = (self.worker_exited.take(), self.worker.take()) {
            let deadline = Instant::now() + max_wait;
            while !exited.load(Ordering::Acquire) && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(10));
            }
            if exited.load(Ordering::Acquire) {
                let _ = handle.join();
            } else {
                // Never freeze the egui UI thread if a worker is mid-HTTP timeout or STARK proof.
                self.stalled_workers.push((exited, handle));
            }
        }

        // Wait bounded for any previously stalled worker too.
        let deadline = Instant::now() + max_wait;
        while !self.stalled_workers.is_empty() && Instant::now() < deadline {
            self.reap_finished_stalled_workers();
            if !self.stalled_workers.is_empty() {
                thread::sleep(Duration::from_millis(10));
            }
        }
        self.stalled_workers.is_empty()
    }

    /// Stop the active eCash worker with a bounded wait so `.lock` is released before
    /// atomic L1 + eCash passphrase rekeying. Returns `false` if a background operation
    /// is still running and could not be stopped within `max_wait`.
    pub fn stop_worker_for_rekey(&mut self, max_wait: Duration) -> bool {
        self.generation = self.generation.wrapping_add(1);
        self.auto_poll_in_flight = false;
        self.busy_label = None;
        self.shutdown_active_worker_bounded(max_wait)
    }

    /// Zeroize all sensitive form/token buffers and shut down the active eCash worker
    /// without blocking the UI thread past a short bounded wait.
    pub fn close_and_zeroize(&mut self) {
        self.stop_webcam();
        self.generation = self.generation.wrapping_add(1);
        let _ = self.shutdown_active_worker_bounded(Duration::from_millis(150));

        // Zeroize sensitive in-memory fields
        self.receive_input.zeroize();
        self.send_memo.zeroize();
        self.send_amount.zeroize();
        self.deposit_amount.zeroize();
        self.withdraw_amount.zeroize();
        self.withdraw_custom_addr.zeroize();
        self.last_sent_token = None;
        if let Some(mut m) = self.modal.take() {
            m.zeroize_secrets();
        }

        self.ready = false;
        self.missing_mnemonic = false;
        self.open_error = None;
        self.offline_banner = None;
        self.busy_label = None;
        self.auto_poll_in_flight = false;
        self.last_sync = None;
        self.snapshot = None;
        self.max_quotes.clear();
        self.send_fed_id = None;
        self.send_unjoined_request = None;
        self.send_in_flight = false;
        self.send_reclaiming = false;
        self.send_show_code = false;
        self.send_qr_animated = false;
        self.receive_auto_join = false;
        self.receive_in_flight = false;
        self.last_received = None;
        self.receive_scanned_wrong_type = None;
        self.deposit_fed_id = None;
        self.active_deposit_quote_id = None;
        self.deposit_show_external = false;
        self.paid_deposit_quotes.clear();
        self.paid_deposit_addresses.clear();
        self.deposit_pay_in_flight = false;
        self.dismissed_unpaid_quotes.clear();
        self.failed_deposit_claims.clear();
        self.withdraw_fed_id = None;
        self.withdraw_options_open = false;
        self.active_withdrawal_quote_id = None;
        self.transfer_in_flight = false;
        self.last_completed_transfer = None;
        self.cap_drafts.clear();
        self.expanded_mints.clear();
        self.last_restore_notice = None;
        self.outbox_show_resolved = false;
        self.awaiting_paste = None;
        self.withdraw_awaiting_paste = None;
        self.mint_awaiting_paste = None;
    }

    /// Open the eCash worker for an unlocked L1 wallet.
    pub fn open_for_wallet(
        &mut self,
        wallet_path: PathBuf,
        l1_wallet: Wallet,
        network: Network,
        passphrase: Option<Zeroizing<String>>,
        repaint_ctx: Option<egui::Context>,
    ) {
        self.close_and_zeroize();

        let gen = self.generation;
        let (cmd_tx, cmd_rx) = mpsc::channel::<EcashCommand>();
        let (evt_tx, evt_rx) = mpsc::channel::<EcashEvent>();
        let worker_exited = Arc::new(AtomicBool::new(false));
        let worker_exited_bg = Arc::clone(&worker_exited);
        // Hand off any still-finishing previous worker handle into the new background thread
        // so `.lock` release is awaited off the egui UI thread before opening the new session.
        let prev_workers: Vec<JoinHandle<()>> =
            self.stalled_workers.drain(..).map(|(_, h)| h).collect();

        self.cmd_tx = Some(cmd_tx);
        self.evt_rx = Some(evt_rx);
        self.worker_exited = Some(worker_exited);
        self.busy_label = Some("Opening Spending pocket…".into());
        self.last_auto_poll = Instant::now();

        let handle = thread::Builder::new()
            .name("scruple-gui-ecash".into())
            .spawn(move || {
                for prev in prev_workers {
                    let _ = prev.join();
                }
                ecash_worker_main(
                    gen,
                    wallet_path,
                    l1_wallet,
                    network,
                    passphrase,
                    cmd_rx,
                    evt_tx,
                    repaint_ctx,
                );
                worker_exited_bg.store(true, Ordering::Release);
            })
            .expect("spawn scruple-gui-ecash worker thread");
        self.worker = Some(handle);
    }

    /// Dispatch a background eCash command without blocking the UI thread.
    pub fn send_command(&mut self, cmd: EcashCommand, busy_label: Option<&str>) -> bool {
        let Some(tx) = &self.cmd_tx else {
            return false;
        };
        if let Some(lbl) = busy_label {
            self.busy_label = Some(lbl.to_string());
        }
        tx.send(cmd).is_ok()
    }

    /// Drain all completed events from the background worker and return any toasts `(is_err, msg)`.
    pub fn poll_events(&mut self) -> Vec<(bool, String)> {
        self.reap_finished_stalled_workers();
        let mut toasts = Vec::new();
        let Some(rx) = &self.evt_rx else {
            return toasts;
        };

        let mut drained = Vec::new();
        while let Ok(evt) = rx.try_recv() {
            drained.push(evt);
        }

        for evt in drained {
            match evt {
                EcashEvent::Unavailable {
                    gen,
                    missing_mnemonic,
                    message,
                } if gen == self.generation => {
                    self.missing_mnemonic = missing_mnemonic;
                    self.open_error = Some(message);
                    self.busy_label = None;
                }
                EcashEvent::OpenFailed { gen, message } if gen == self.generation => {
                    self.open_error = Some(message);
                    self.busy_label = None;
                }
                EcashEvent::Ready {
                    gen,
                    snapshot,
                    max_quotes,
                } if gen == self.generation => {
                    self.ready = true;
                    self.open_error = None;
                    self.busy_label = None;
                    self.apply_snapshot(*snapshot, max_quotes);
                }
                EcashEvent::Busy { gen, label } if gen == self.generation => {
                    self.busy_label = label;
                }
                EcashEvent::OfflineBanner { gen, message } if gen == self.generation => {
                    self.offline_banner = message;
                    self.busy_label = None;
                }
                EcashEvent::Updated {
                    gen,
                    snapshot,
                    max_quotes,
                    toast,
                    outcome,
                    clear_busy,
                    from_auto_poll,
                } if gen == self.generation => {
                    self.ready = true;
                    self.open_error = None;
                    self.last_sync = Some(Instant::now());
                    if from_auto_poll {
                        self.auto_poll_in_flight = false;
                        self.last_auto_poll = Instant::now();
                    }
                    if clear_busy {
                        self.busy_label = None;
                        self.send_in_flight = false;
                        self.send_reclaiming = false;
                        self.receive_in_flight = false;
                        self.transfer_in_flight = false;
                    }
                    self.apply_snapshot(*snapshot, max_quotes);
                    match outcome {
                        EcashOutcome::SentToken(res) => {
                            self.send_amount.clear();
                            self.send_memo.clear();
                            self.send_unjoined_request = None;
                            self.send_in_flight = false;
                            self.send_reclaiming = false;
                            self.send_show_code = false;
                            self.send_qr_animated = false;
                            self.send_req_scanner.stop();
                            self.last_sent_token = Some(*res);
                        }
                        EcashOutcome::ReceivedToken {
                            amount_grains,
                            memo,
                            fed_id,
                        } => {
                            let fed_name = self.fed_name(&fed_id);
                            self.receive_input.zeroize();
                            self.receive_input.clear();
                            self.receive_auto_join = false;
                            self.receive_in_flight = false;
                            self.last_received = Some(ReceivedPaymentSummary {
                                amount_grains,
                                memo,
                                fed_name,
                            });
                            self.stop_webcam();
                        }
                        EcashOutcome::ReclaimedOutgoing { outgoing_id } => {
                            if self
                                .last_sent_token
                                .as_ref()
                                .is_some_and(|s| s.outgoing_id == outgoing_id)
                            {
                                self.last_sent_token = None;
                                self.send_show_code = false;
                            }
                            self.send_in_flight = false;
                            self.send_reclaiming = false;
                        }
                        EcashOutcome::DepositQuoteCreated(dep) => {
                            self.deposit_amount.clear();
                            self.transfer_in_flight = false;
                            self.deposit_show_external = false;
                            self.last_completed_transfer = None;
                            self.dismissed_unpaid_quotes.remove(&dep.quote_id);
                            self.active_deposit_quote_id = Some(dep.quote_id);
                        }
                        EcashOutcome::DepositClaimed {
                            quote_id,
                            amount_grains,
                        } => {
                            self.failed_deposit_claims.remove(&quote_id);
                            if self.active_deposit_quote_id.as_deref() == Some(quote_id.as_str()) {
                                self.active_deposit_quote_id = None;
                                self.last_completed_transfer = Some(CompletedTransferNotice {
                                    direction: TransferDirection::Deposit,
                                    amount_grains,
                                });
                            }
                        }
                        EcashOutcome::WithdrawalSubmitted { quote_id } => {
                            self.withdraw_amount.clear();
                            self.transfer_in_flight = false;
                            self.last_completed_transfer = None;
                            self.active_withdrawal_quote_id = Some(quote_id);
                        }
                        EcashOutcome::JoinedFederation(fed_id) => {
                            self.offline_banner = None;
                            if self
                                .send_unjoined_request
                                .as_ref()
                                .is_some_and(|r| r.fed_id.eq_ignore_ascii_case(&fed_id))
                            {
                                self.send_unjoined_request = None;
                                self.send_fed_id = Some(fed_id.clone());
                            } else if self.send_unjoined_request.is_none() {
                                self.send_fed_id = Some(fed_id.clone());
                            }
                            self.deposit_fed_id = Some(fed_id.clone());
                            self.withdraw_fed_id = Some(fed_id);
                            if matches!(self.modal, Some(EcashModal::JoinMint { .. })) {
                                self.modal = None;
                            }
                        }
                        EcashOutcome::LeftFederation(fed_id) => {
                            if self.send_fed_id.as_deref() == Some(fed_id.as_str()) {
                                self.send_fed_id = None;
                            }
                            if self.deposit_fed_id.as_deref() == Some(fed_id.as_str()) {
                                self.deposit_fed_id = None;
                            }
                            if self.withdraw_fed_id.as_deref() == Some(fed_id.as_str()) {
                                self.withdraw_fed_id = None;
                            }
                            self.cap_drafts.remove(&fed_id);
                            self.expanded_mints.remove(&fed_id);
                            if matches!(self.modal, Some(EcashModal::LeaveMint { .. })) {
                                self.modal = None;
                            }
                        }
                        EcashOutcome::Restored(notice) => {
                            self.last_restore_notice = Some(notice);
                        }
                        EcashOutcome::None => {
                            if clear_busy {
                                self.send_in_flight = false;
                                self.send_reclaiming = false;
                                self.receive_in_flight = false;
                                self.transfer_in_flight = false;
                            }
                        }
                    }
                    if let Some(t) = toast {
                        toasts.push(t);
                    }
                }
                EcashEvent::Error {
                    gen,
                    message,
                    silent,
                    clear_busy,
                    from_auto_poll,
                } if gen == self.generation => {
                    if from_auto_poll {
                        self.auto_poll_in_flight = false;
                        self.last_auto_poll = Instant::now();
                    }
                    if clear_busy {
                        self.busy_label = None;
                        self.send_in_flight = false;
                        self.send_reclaiming = false;
                        self.receive_in_flight = false;
                        self.transfer_in_flight = false;
                    }
                    if let Some(EcashModal::JoinMint { error, .. }) = &mut self.modal {
                        *error = Some(message.clone());
                    }
                    if !silent {
                        toasts.push((true, message));
                    }
                }
                EcashEvent::DepositClaimFailed {
                    gen,
                    quote_id,
                    message,
                } if gen == self.generation => {
                    self.failed_deposit_claims.insert(quote_id, message);
                }
                _ => {}
            }
        }
        toasts
    }

    pub(crate) fn apply_snapshot(
        &mut self,
        snapshot: EcashSnapshot,
        max_quotes: HashMap<String, FedMaxQuotes>,
    ) {
        let default_fed = snapshot.selected_fed_id.clone().or_else(|| {
            snapshot
                .federations
                .first()
                .map(|f| f.federation_id.clone())
        });

        if let Some(req) = &self.send_unjoined_request {
            if let Some(matched) = snapshot
                .federations
                .iter()
                .find(|f| f.federation_id.eq_ignore_ascii_case(&req.fed_id))
            {
                self.send_fed_id = Some(matched.federation_id.clone());
                self.send_unjoined_request = None;
            }
        }

        let valid_fed = |opt: &Option<String>| {
            opt.as_ref()
                .is_some_and(|id| snapshot.federations.iter().any(|f| &f.federation_id == id))
        };

        if self.send_unjoined_request.is_some() {
            self.send_fed_id = None;
        } else if !valid_fed(&self.send_fed_id) {
            self.send_fed_id = default_fed.clone();
        }
        if !valid_fed(&self.deposit_fed_id) {
            self.deposit_fed_id = default_fed.clone();
        }
        if !valid_fed(&self.withdraw_fed_id) {
            self.withdraw_fed_id = default_fed;
        }
        if let Some(qid) = &self.active_deposit_quote_id {
            if let Some(dep) = snapshot
                .pending_deposits
                .iter()
                .find(|d| &d.quote_id == qid)
            {
                if dep.state == MintQuoteState::Issued {
                    let amt = if dep.credited_grains > 0 {
                        dep.credited_grains
                    } else {
                        dep.amount_grains
                    };
                    self.active_deposit_quote_id = None;
                    self.last_completed_transfer = Some(CompletedTransferNotice {
                        direction: TransferDirection::Deposit,
                        amount_grains: amt,
                    });
                }
            } else {
                self.active_deposit_quote_id = None;
            }
        }
        if let Some(qid) = &self.active_withdrawal_quote_id {
            if !snapshot
                .pending_withdrawals
                .iter()
                .any(|w| &w.quote_id == qid)
            {
                self.active_withdrawal_quote_id = None;
            }
        }
        for dep in &snapshot.pending_deposits {
            if let Some(txid) = dep
                .l1_txid
                .as_deref()
                .map(str::trim)
                .filter(|t| !t.is_empty())
            {
                self.record_paid_deposit(&dep.quote_id, &dep.address, txid);
            }
            if dep.state != MintQuoteState::Unpaid {
                self.dismissed_unpaid_quotes.remove(&dep.quote_id);
            }
        }
        self.dismissed_unpaid_quotes.retain(|qid| {
            snapshot
                .pending_deposits
                .iter()
                .any(|d| d.quote_id == *qid && is_deposit_active(d.state))
        });
        self.failed_deposit_claims.retain(|qid, _| {
            snapshot
                .pending_deposits
                .iter()
                .any(|d| d.quote_id == *qid && d.state == MintQuoteState::Paid)
        });
        if !snapshot.federations.is_empty() {
            self.offline_banner = None;
        }
        self.snapshot = Some(snapshot);
        self.max_quotes = max_quotes;
    }

    /// Record that an L1 transaction (`txid_hex`) has already been broadcast for `quote_id`
    /// and/or `deposit_address` so neither UI nor execution paths can broadcast a duplicate.
    pub fn record_paid_deposit(&mut self, quote_id: &str, deposit_address: &str, txid_hex: &str) {
        let qid = quote_id.trim();
        let addr_norm = normalize_deposit_address(deposit_address);
        let txid = txid_hex.trim();
        if txid.is_empty() {
            return;
        }
        if !qid.is_empty() {
            self.paid_deposit_quotes
                .insert(qid.to_string(), txid.to_string());
            self.dismissed_unpaid_quotes.remove(qid);
        }
        if !addr_norm.is_empty() {
            self.paid_deposit_addresses
                .insert(addr_norm, txid.to_string());
        }
    }

    /// Clear in-memory deposit payment tracking for `quote_id`, any `extra_quote_ids`,
    /// `deposit_addresses`, and any `abandoned_txids` so an abandoned unbroadcast deposit
    /// can be cleanly dismissed without leaving stale local guard entries.
    pub fn clear_paid_deposit_tracking(
        &mut self,
        quote_id: &str,
        extra_quote_ids: &[String],
        deposit_addresses: &[String],
        abandoned_txids: &[String],
    ) {
        let qid = quote_id.trim();
        if !qid.is_empty() {
            self.paid_deposit_quotes.remove(qid);
        }
        for extra in extra_quote_ids {
            let e = extra.trim();
            if !e.is_empty() {
                self.paid_deposit_quotes.remove(e);
            }
        }
        for addr in deposit_addresses {
            let norm = normalize_deposit_address(addr);
            if !norm.is_empty() {
                self.paid_deposit_addresses.remove(&norm);
            }
        }
        if !abandoned_txids.is_empty() {
            let dead: HashSet<String> = abandoned_txids
                .iter()
                .map(|t| t.trim().to_ascii_lowercase())
                .filter(|t| !t.is_empty())
                .collect();
            self.paid_deposit_quotes
                .retain(|_, txid| !dead.contains(&txid.to_ascii_lowercase()));
            self.paid_deposit_addresses
                .retain(|_, txid| !dead.contains(&txid.to_ascii_lowercase()));
        }
    }

    /// Count of sent bearer tokens that have not yet been claimed or reclaimed.
    pub fn unclaimed_outgoing_count(&self) -> usize {
        let Some(snap) = &self.snapshot else {
            return 0;
        };
        snap.outgoing_tokens
            .iter()
            .filter(|t| t.status == OutgoingTokenStatus::Unclaimed)
            .count()
    }

    /// Total value (in grains) of sent tokens waiting in the Outbox to be claimed.
    pub fn unclaimed_outgoing_grains(&self) -> u64 {
        self.snapshot
            .as_ref()
            .map(|s| s.total_unclaimed_sent_grains)
            .unwrap_or(0)
    }

    /// Count of interrupted write-ahead sends awaiting recovery.
    pub fn pending_send_count(&self) -> usize {
        self.snapshot
            .as_ref()
            .map(|s| s.pending_sends.len())
            .unwrap_or(0)
    }

    /// Total value (in grains) locked in interrupted write-ahead sends.
    pub fn pending_send_grains(&self) -> u64 {
        self.snapshot
            .as_ref()
            .map(|s| s.total_pending_send_grains)
            .unwrap_or(0)
    }

    /// Whether periodic background auto-polling should fire right now.
    pub fn should_auto_poll(&self, spending_tab_open: bool) -> bool {
        if !self.ready
            || self.cmd_tx.is_none()
            || self.busy_label.is_some()
            || self.auto_poll_in_flight
        {
            return false;
        }
        let Some(snap) = &self.snapshot else {
            return false;
        };
        if snap.federations.is_empty() {
            return false;
        }
        let has_any_active_transfer = snap.pending_deposits.iter().any(|d| {
            is_deposit_active(d.state) && !self.failed_deposit_claims.contains_key(&d.quote_id)
        }) || snap
            .pending_withdrawals
            .iter()
            .any(|w| is_withdrawal_active(w.state));
        let has_in_flight = has_any_active_transfer
            || self.unclaimed_outgoing_count() > 0
            || self.pending_send_count() > 0;
        if !spending_tab_open && !has_in_flight {
            return false;
        }
        self.last_auto_poll.elapsed() >= ECASH_AUTO_POLL_INTERVAL
    }

    /// Trigger a silent background sync + quote/melt auto-poll.
    pub fn trigger_auto_poll(&mut self) {
        self.last_auto_poll = Instant::now();
        if self.send_command(EcashCommand::SyncAll { silent: true }, None) {
            self.auto_poll_in_flight = true;
        }
    }

    pub fn fed_name(&self, fed_id: &str) -> String {
        if let Some(snap) = &self.snapshot {
            if let Some(f) = snap.federations.iter().find(|f| f.federation_id == fed_id) {
                return f.display_name.clone();
            }
        }
        fed_id.chars().take(12).collect()
    }

    /// True if any joined mint is migrating/closing or has older coins needing upgrade.
    pub fn any_mint_needs_attention(&self) -> bool {
        self.snapshot.as_ref().is_some_and(|s| {
            s.federations.iter().any(|f| {
                f.status == scruple::ecash::FederationStatus::Migrating || f.retired_note_count > 0
            })
        })
    }
}

/// Normalize a deposit address for case-insensitive local map lookups.
pub fn normalize_deposit_address(address: &str) -> String {
    address.trim().to_ascii_lowercase()
}

pub fn is_deposit_active(state: MintQuoteState) -> bool {
    !matches!(
        state,
        MintQuoteState::Issued | MintQuoteState::Expired | MintQuoteState::DoubleSpendDetected
    )
}

pub fn is_withdrawal_active(state: MeltState) -> bool {
    !matches!(
        state,
        MeltState::Confirmed | MeltState::Refunded | MeltState::Expired
    )
}

// ---------------------------------------------------------------------------
// Background worker implementation
// ---------------------------------------------------------------------------

fn compute_all_max_quotes(session: &EcashSession) -> HashMap<String, FedMaxQuotes> {
    let snap = session.snapshot();
    let mut out = HashMap::with_capacity(snap.federations.len());
    for fed in &snap.federations {
        let send = session
            .max_sendable_quote(&fed.federation_id)
            .unwrap_or(MaxAmountQuote {
                max_grains: 0,
                fee_grains: fed.swap_fee_grains,
                needs_consolidation: false,
                max_after_consolidation_grains: 0,
                estimated_consolidation_swaps: 0,
            });
        let withdraw_batched = session
            .max_withdrawable_quote(&fed.federation_id, MeltSpeed::Batched)
            .unwrap_or(MaxAmountQuote {
                max_grains: 0,
                fee_grains: fed.min_melt_fee_reserve_grains,
                needs_consolidation: false,
                max_after_consolidation_grains: 0,
                estimated_consolidation_swaps: 0,
            });
        let withdraw_immediate = session
            .max_withdrawable_quote(&fed.federation_id, MeltSpeed::Immediate)
            .unwrap_or(MaxAmountQuote {
                max_grains: 0,
                fee_grains: fed.min_melt_fee_reserve_grains.saturating_mul(2),
                needs_consolidation: false,
                max_after_consolidation_grains: 0,
                estimated_consolidation_swaps: 0,
            });
        out.insert(
            fed.federation_id.clone(),
            FedMaxQuotes {
                send,
                withdraw_batched,
                withdraw_immediate,
            },
        );
    }
    out
}

struct AutoClaimOutcome {
    claimed: Vec<(String, u64)>,
    newly_failed: Vec<(String, String)>,
}

fn auto_claim_paid_deposits(
    session: &mut EcashSession,
    permanently_failed: &mut HashMap<String, String>,
) -> AutoClaimOutcome {
    let paid_quotes: Vec<(String, String)> = session
        .snapshot()
        .pending_deposits
        .into_iter()
        .filter(|d| {
            d.state == MintQuoteState::Paid && !permanently_failed.contains_key(&d.quote_id)
        })
        .map(|d| (d.fed_id, d.quote_id))
        .collect();
    let mut claimed = Vec::new();
    let mut newly_failed = Vec::new();
    for (fed_id, quote_id) in paid_quotes {
        match session.mint_claim(&fed_id, &quote_id) {
            Ok(res) => {
                claimed.push((res.quote_id, res.amount_grains));
            }
            Err(err) if err.is_permanent_mint_claim_error() => {
                let msg = err.to_string();
                permanently_failed.insert(quote_id.clone(), msg.clone());
                newly_failed.push((quote_id, msg));
            }
            Err(_) => {
                // Transient error (network/offline/timeout): retry on next poll.
            }
        }
    }
    AutoClaimOutcome {
        claimed,
        newly_failed,
    }
}

fn run_conditional_recovery(
    session: &mut EcashSession,
) -> Option<Result<scruple::ecash::RecoveryReport, EcashError>> {
    if !session.has_pending_recovery_work() {
        return None;
    }
    Some(session.recover_pending())
}

fn extract_recovery_outcome(
    rec_res: &Option<Result<scruple::ecash::RecoveryReport, EcashError>>,
) -> (usize, Option<String>) {
    match rec_res {
        None => (0, None),
        Some(Ok(report)) => (
            report.recovered_sends,
            report
                .errors
                .first()
                .map(|e| format!("Pending recovery issue: {e}")),
        ),
        Some(Err(err)) => (0, Some(format!("Pending recovery failed: {err}"))),
    }
}

fn format_dismiss_outgoing_toast(removed: bool) -> (bool, String) {
    if removed {
        (false, "Dismissed resolved payment from Outbox.".into())
    } else {
        (
            true,
            "Payment was not found or was already removed from Outbox.".into(),
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn ecash_worker_main(
    gen: u64,
    wallet_path: PathBuf,
    l1_wallet: Wallet,
    network: Network,
    passphrase: Option<Zeroizing<String>>,
    cmd_rx: mpsc::Receiver<EcashCommand>,
    evt_tx: mpsc::Sender<EcashEvent>,
    repaint_ctx: Option<egui::Context>,
) {
    let wake = || {
        if let Some(ctx) = &repaint_ctx {
            ctx.request_repaint();
        }
    };
    let send_evt = |evt: EcashEvent| {
        let _ = evt_tx.send(evt);
        wake();
    };

    let mut session = match EcashSession::open(
        &wallet_path,
        &l1_wallet,
        network,
        passphrase.as_deref().map(String::as_str),
    ) {
        Ok(s) => s,
        Err(EcashError::WalletMissingMnemonic) => {
            send_evt(EcashEvent::Unavailable {
                gen,
                missing_mnemonic: true,
                message: EcashError::WalletMissingMnemonic.to_string(),
            });
            return;
        }
        Err(e) => {
            send_evt(EcashEvent::OpenFailed {
                gen,
                message: e.to_string(),
            });
            return;
        }
    };

    // Emit immediate local snapshot so the UI shows cached balance with zero latency.
    let initial_snap = session.snapshot();
    let initial_quotes = compute_all_max_quotes(&session);
    send_evt(EcashEvent::Ready {
        gen,
        snapshot: Box::new(initial_snap.clone()),
        max_quotes: initial_quotes,
    });

    // Track `PAID` quotes that failed permanently (`401/1007` or legacy unbound `claim_pubkey: None`)
    // so background auto-claim loops stop retrying them indefinitely.
    let mut permanently_failed_claims: HashMap<String, String> = HashMap::new();

    // Zero-setup default mint onboarding (non-blocking, graceful offline fallback).
    if let Some(default_mint) = network
        .default_mint()
        .filter(|_| initial_snap.federations.is_empty() && !initial_snap.default_mint_dismissed)
    {
        send_evt(EcashEvent::Busy {
            gen,
            label: Some(format!("Connecting to {}…", default_mint.name)),
        });
        match session.ensure_default_mint() {
            Ok(Some(fed)) => {
                let snap = session.snapshot();
                let quotes = compute_all_max_quotes(&session);
                send_evt(EcashEvent::Updated {
                    gen,
                    snapshot: Box::new(snap),
                    max_quotes: quotes,
                    toast: Some((
                        false,
                        format!("Connected to default mint: {}", fed.display_name),
                    )),
                    outcome: EcashOutcome::JoinedFederation(fed.federation_id),
                    clear_busy: true,
                    from_auto_poll: false,
                });
            }
            Ok(None) => {
                send_evt(EcashEvent::Busy { gen, label: None });
            }
            Err(e) => {
                send_evt(EcashEvent::OfflineBanner {
                    gen,
                    message: Some(format!(
                        "{} is currently unreachable ({e}). You can retry or join another mint anytime.",
                        default_mint.name
                    )),
                });
            }
        }
    } else if !initial_snap.federations.is_empty() {
        // Recover pending WAL operations (only when pending work exists) & refresh mints on open.
        let rec_res = run_conditional_recovery(&mut session);
        let (ok, _errs) = session.sync_all_lenient();
        let AutoClaimOutcome {
            claimed,
            newly_failed,
        } = auto_claim_paid_deposits(&mut session, &mut permanently_failed_claims);
        for (qid, msg) in &newly_failed {
            send_evt(EcashEvent::DepositClaimFailed {
                gen,
                quote_id: qid.clone(),
                message: msg.clone(),
            });
        }
        let snap = session.snapshot();
        let quotes = compute_all_max_quotes(&session);
        let (recovered_sends, recovery_err) = extract_recovery_outcome(&rec_res);
        let sync_warn = ok.iter().find_map(|s| s.warnings.first()).cloned();
        let toast = if recovered_sends > 0 {
            if let Some(msg) = recovery_err {
                Some((
                    true,
                    format!(
                        "Recovered {recovered_sends} interrupted payment(s) into your Outbox ({msg})."
                    ),
                ))
            } else {
                Some((
                    false,
                    format!("Recovered {recovered_sends} interrupted payment(s) into your Outbox."),
                ))
            }
        } else if !claimed.is_empty() {
            let total: u64 = claimed
                .iter()
                .fold(0u64, |acc, (_, amt)| acc.saturating_add(*amt));
            Some((
                false,
                format!("Added {} to Spending.", fmt_xsl_clean(total)),
            ))
        } else if let Some((_, msg)) = newly_failed.first() {
            Some((true, format!("Deposit claim failed: {msg}")))
        } else if let Some(msg) = recovery_err {
            Some((true, msg))
        } else {
            sync_warn.map(|w| (true, format!("Sync warning: {w}")))
        };
        send_evt(EcashEvent::Updated {
            gen,
            snapshot: Box::new(snap),
            max_quotes: quotes,
            toast,
            outcome: EcashOutcome::None,
            clear_busy: false,
            from_auto_poll: false,
        });
    }

    // Command loop
    while let Ok(cmd) = cmd_rx.recv() {
        match cmd {
            EcashCommand::Shutdown => break,

            EcashCommand::SyncAll { silent } => {
                let rec_res = run_conditional_recovery(&mut session);
                let (ok, errs) = session.sync_all_lenient();
                let AutoClaimOutcome {
                    claimed,
                    newly_failed,
                } = auto_claim_paid_deposits(&mut session, &mut permanently_failed_claims);
                for (qid, msg) in &newly_failed {
                    send_evt(EcashEvent::DepositClaimFailed {
                        gen,
                        quote_id: qid.clone(),
                        message: msg.clone(),
                    });
                }
                let snap = session.snapshot();
                let quotes = compute_all_max_quotes(&session);
                let (recovered_sends, recovery_err) = extract_recovery_outcome(&rec_res);
                let sync_warn = ok.iter().find_map(|s| s.warnings.first()).cloned();
                if silent {
                    if let Some(msg) = &recovery_err {
                        eprintln!("[ecash] {msg}");
                    }
                    if let Some(w) = &sync_warn {
                        eprintln!("[ecash] sync warning: {w}");
                    }
                }

                let toast = if recovered_sends > 0 {
                    if let Some(msg) = recovery_err {
                        Some((
                            true,
                            format!(
                                "Recovered {recovered_sends} interrupted payment(s) into your Outbox ({msg})."
                            ),
                        ))
                    } else {
                        Some((
                            false,
                            format!(
                                "Recovered {recovered_sends} interrupted payment(s) into your Outbox."
                            ),
                        ))
                    }
                } else if !claimed.is_empty() {
                    let total: u64 = claimed
                        .iter()
                        .fold(0u64, |acc, (_, amt)| acc.saturating_add(*amt));
                    Some((
                        false,
                        format!(
                            "Transfer complete! Added {} to Spending.",
                            fmt_xsl_clean(total)
                        ),
                    ))
                } else if let Some((_, msg)) = newly_failed.first() {
                    Some((true, format!("Deposit claim failed: {msg}")))
                } else if !silent {
                    if let Some(msg) = recovery_err {
                        Some((true, msg))
                    } else if !errs.is_empty() {
                        Some((
                            true,
                            format!(
                                "Synced {} mint(s); {} failed: {}",
                                ok.len(),
                                errs.len(),
                                errs[0].1
                            ),
                        ))
                    } else if let Some(w) = sync_warn {
                        Some((true, format!("Synced {} mint(s) (warning: {w})", ok.len())))
                    } else {
                        Some((false, format!("Synced {} mint(s).", ok.len())))
                    }
                } else {
                    None
                };

                send_evt(EcashEvent::Updated {
                    gen,
                    snapshot: Box::new(snap),
                    max_quotes: quotes,
                    toast,
                    outcome: EcashOutcome::None,
                    clear_busy: !silent,
                    from_auto_poll: silent,
                });
            }

            EcashCommand::SyncFederation { fed_id } => {
                let rec_res = run_conditional_recovery(&mut session);
                let (recovered_sends, recovery_err) = extract_recovery_outcome(&rec_res);
                match session.sync_federation(&fed_id) {
                    Ok(summary) => {
                        let AutoClaimOutcome {
                            claimed,
                            newly_failed,
                        } = auto_claim_paid_deposits(&mut session, &mut permanently_failed_claims);
                        for (qid, msg) in &newly_failed {
                            send_evt(EcashEvent::DepositClaimFailed {
                                gen,
                                quote_id: qid.clone(),
                                message: msg.clone(),
                            });
                        }
                        let snap = session.snapshot();
                        let quotes = compute_all_max_quotes(&session);
                        let toast = if recovered_sends > 0 {
                            if let Some(msg) = recovery_err {
                                Some((
                                    true,
                                    format!(
                                        "Synced mint and recovered {recovered_sends} interrupted payment(s) into Outbox ({msg})."
                                    ),
                                ))
                            } else {
                                Some((
                                    false,
                                    format!(
                                        "Synced mint and recovered {recovered_sends} interrupted payment(s) into Outbox."
                                    ),
                                ))
                            }
                        } else if !claimed.is_empty() {
                            let total: u64 = claimed
                                .iter()
                                .fold(0u64, |acc, (_, a)| acc.saturating_add(*a));
                            Some((
                                false,
                                format!("Synced mint and added {}.", fmt_xsl_clean(total)),
                            ))
                        } else if let Some((_, msg)) = newly_failed.first() {
                            Some((true, format!("Deposit claim failed: {msg}")))
                        } else if let Some(msg) = recovery_err {
                            Some((true, format!("Mint synced, but {msg}")))
                        } else if let Some(w) = summary.warnings.first() {
                            Some((true, format!("Mint synced (warning: {w})")))
                        } else {
                            Some((false, "Mint synced.".into()))
                        };
                        send_evt(EcashEvent::Updated {
                            gen,
                            snapshot: Box::new(snap),
                            max_quotes: quotes,
                            toast,
                            outcome: EcashOutcome::None,
                            clear_busy: true,
                            from_auto_poll: false,
                        });
                    }
                    Err(e) => {
                        let message = match recovery_err {
                            Some(rec_msg) => format!("Sync failed: {e} ({rec_msg})"),
                            None => format!("Sync failed: {e}"),
                        };
                        send_evt(EcashEvent::Error {
                            gen,
                            message,
                            silent: false,
                            clear_busy: true,
                            from_auto_poll: false,
                        });
                    }
                }
            }

            EcashCommand::RetryDefaultMint => match session.ensure_default_mint() {
                Ok(Some(fed)) => {
                    let snap = session.snapshot();
                    let quotes = compute_all_max_quotes(&session);
                    send_evt(EcashEvent::Updated {
                        gen,
                        snapshot: Box::new(snap),
                        max_quotes: quotes,
                        toast: Some((false, format!("Connected to {}.", fed.display_name))),
                        outcome: EcashOutcome::JoinedFederation(fed.federation_id),
                        clear_busy: true,
                        from_auto_poll: false,
                    });
                }
                Ok(None) => send_evt(EcashEvent::Busy { gen, label: None }),
                Err(e) => {
                    let mint_name = network.default_mint_name().unwrap_or("default mint");
                    send_evt(EcashEvent::OfflineBanner {
                        gen,
                        message: Some(format!("Still unable to reach {mint_name}: {e}")),
                    });
                }
            },

            EcashCommand::ReAddDefaultMint => {
                let res = session
                    .reset_default_mint_dismissed()
                    .and_then(|()| session.ensure_default_mint());
                match res {
                    Ok(Some(fed)) => {
                        let snap = session.snapshot();
                        let quotes = compute_all_max_quotes(&session);
                        send_evt(EcashEvent::Updated {
                            gen,
                            snapshot: Box::new(snap),
                            max_quotes: quotes,
                            toast: Some((false, format!("Re-added {}.", fed.display_name))),
                            outcome: EcashOutcome::JoinedFederation(fed.federation_id),
                            clear_busy: true,
                            from_auto_poll: false,
                        });
                    }
                    Ok(None) => send_evt(EcashEvent::Busy { gen, label: None }),
                    Err(e) => {
                        let mint_name = network.default_mint_name().unwrap_or("default mint");
                        send_evt(EcashEvent::Error {
                            gen,
                            message: format!("Failed to add {mint_name}: {e}"),
                            silent: false,
                            clear_busy: true,
                            from_auto_poll: false,
                        });
                    }
                }
            }

            EcashCommand::JoinFederation {
                urls,
                soft_cap_grains,
                restore,
            } => match session.join_federation(&urls, soft_cap_grains, restore) {
                Ok(res) => {
                    let snap = session.snapshot();
                    let quotes = compute_all_max_quotes(&session);
                    let fed_name = res.federation.display_name.clone();
                    let fed_id = res.federation.federation_id.clone();
                    let (msg, restore_notice) = if let Some(rest) = res.restore {
                        let notice = RestoreSummaryNotice {
                            fed_name: fed_name.clone(),
                            unspent_notes_restored: rest.unspent_notes_restored,
                            restored_balance_grains: rest.restored_balance_grains,
                            unclaimed_sent_tokens_restored: rest.unclaimed_sent_tokens_restored,
                            unclaimed_sent_grains: rest.unclaimed_sent_grains,
                        };
                        let text = if rest.unclaimed_sent_tokens_restored > 0 {
                            format!(
                                "Joined {fed_name}: recovered {} spendable + {} unclaimed sent payment(s) ({}) into Outbox.",
                                fmt_xsl_clean(rest.restored_balance_grains),
                                rest.unclaimed_sent_tokens_restored,
                                fmt_xsl_clean(rest.unclaimed_sent_grains),
                            )
                        } else {
                            format!(
                                "Joined {fed_name} and recovered {}.",
                                fmt_xsl_clean(rest.restored_balance_grains),
                            )
                        };
                        (text, Some(notice))
                    } else {
                        (format!("Joined mint: {fed_name}."), None)
                    };
                    send_evt(EcashEvent::Updated {
                        gen,
                        snapshot: Box::new(snap.clone()),
                        max_quotes: quotes.clone(),
                        toast: Some((false, msg)),
                        outcome: EcashOutcome::JoinedFederation(fed_id),
                        clear_busy: true,
                        from_auto_poll: false,
                    });
                    if let Some(notice) = restore_notice {
                        send_evt(EcashEvent::Updated {
                            gen,
                            snapshot: Box::new(snap),
                            max_quotes: quotes,
                            toast: None,
                            outcome: EcashOutcome::Restored(notice),
                            clear_busy: false,
                            from_auto_poll: false,
                        });
                    }
                }
                Err(e) => send_evt(EcashEvent::Error {
                    gen,
                    message: format!("Failed to join mint: {e}"),
                    silent: false,
                    clear_busy: true,
                    from_auto_poll: false,
                }),
            },

            EcashCommand::LeaveFederation { fed_id } => match session.leave_federation(&fed_id) {
                Ok(summary) => {
                    let snap = session.snapshot();
                    let quotes = compute_all_max_quotes(&session);
                    let recovery_source = match session.subseed_index() {
                        Some(idx) => format!(
                            "your SIP-0003 sub-seed (slot #{idx}) or primary 24-word phrase"
                        ),
                        None => "your 24-word phrase".to_string(),
                    };
                    send_evt(EcashEvent::Updated {
                        gen,
                        snapshot: Box::new(snap),
                        max_quotes: quotes,
                        toast: Some((
                            false,
                            format!(
                                "Left mint (removed {} note(s), {} outgoing token(s)). Unspent funds and deterministic sent payments can still be recovered with {recovery_source}.",
                                summary.removed_notes, summary.removed_outgoing_tokens
                            ),
                        )),
                        outcome: EcashOutcome::LeftFederation(summary.fed_id),
                        clear_busy: true,
                        from_auto_poll: false,
                    });
                }
                Err(e) => send_evt(EcashEvent::Error {
                    gen,
                    message: format!("Failed to leave mint: {e}"),
                    silent: false,
                    clear_busy: true,
                    from_auto_poll: false,
                }),
            },

            EcashCommand::SetSoftCap { fed_id, cap_grains } => {
                match session.set_soft_balance_cap(&fed_id, cap_grains) {
                    Ok(()) => {
                        let snap = session.snapshot();
                        let quotes = compute_all_max_quotes(&session);
                        send_evt(EcashEvent::Updated {
                            gen,
                            snapshot: Box::new(snap),
                            max_quotes: quotes,
                            toast: Some((
                                false,
                                format!("Updated balance limit to {}.", fmt_xsl_clean(cap_grains)),
                            )),
                            outcome: EcashOutcome::None,
                            clear_busy: true,
                            from_auto_poll: false,
                        });
                    }
                    Err(e) => send_evt(EcashEvent::Error {
                        gen,
                        message: format!("Failed to update balance limit: {e}"),
                        silent: false,
                        clear_busy: true,
                        from_auto_poll: false,
                    }),
                }
            }

            EcashCommand::SendToken {
                fed_id,
                amount_grains,
                memo,
            } => match session.send(&fed_id, amount_grains, memo.as_deref()) {
                Ok(res) => {
                    let snap = session.snapshot();
                    let quotes = compute_all_max_quotes(&session);
                    let amt = res.amount_grains;
                    send_evt(EcashEvent::Updated {
                        gen,
                        snapshot: Box::new(snap),
                        max_quotes: quotes,
                        toast: Some((false, format!("{} ready to send.", fmt_xsl_clean(amt)))),
                        outcome: EcashOutcome::SentToken(Box::new(res)),
                        clear_busy: true,
                        from_auto_poll: false,
                    });
                }
                Err(e) => send_evt(EcashEvent::Error {
                    gen,
                    message: format!("Send failed: {e}"),
                    silent: false,
                    clear_busy: true,
                    from_auto_poll: false,
                }),
            },

            EcashCommand::ReceiveToken {
                raw_token,
                auto_join,
            } => match session.receive(raw_token.as_str(), auto_join) {
                Ok(res) => {
                    let snap = session.snapshot();
                    let quotes = compute_all_max_quotes(&session);
                    let suffix = if res.auto_joined {
                        " (auto-joined mint)"
                    } else {
                        ""
                    };
                    let received_amt = res.amount_grains;
                    let received_memo = res.memo;
                    let received_fed = res.fed_id;
                    send_evt(EcashEvent::Updated {
                        gen,
                        snapshot: Box::new(snap),
                        max_quotes: quotes,
                        toast: Some((
                            false,
                            format!(
                                "Received {} into Spending{suffix}.",
                                fmt_xsl_clean(received_amt)
                            ),
                        )),
                        outcome: EcashOutcome::ReceivedToken {
                            amount_grains: received_amt,
                            memo: received_memo,
                            fed_id: received_fed,
                        },
                        clear_busy: true,
                        from_auto_poll: false,
                    });
                }
                Err(e) => send_evt(EcashEvent::Error {
                    gen,
                    message: format!("Claim failed: {e}"),
                    silent: false,
                    clear_busy: true,
                    from_auto_poll: false,
                }),
            },

            EcashCommand::ReclaimOutgoing { outgoing_id } => {
                match session.reclaim_outgoing(&outgoing_id) {
                    Ok(res) => {
                        let snap = session.snapshot();
                        let quotes = compute_all_max_quotes(&session);
                        send_evt(EcashEvent::Updated {
                            gen,
                            snapshot: Box::new(snap),
                            max_quotes: quotes,
                            toast: Some((
                                false,
                                format!(
                                    "Returned {} to your Spending balance.",
                                    fmt_xsl_clean(res.amount_grains)
                                ),
                            )),
                            outcome: EcashOutcome::ReclaimedOutgoing { outgoing_id },
                            clear_busy: true,
                            from_auto_poll: false,
                        });
                    }
                    Err(e) => {
                        let snap = session.snapshot();
                        let quotes = compute_all_max_quotes(&session);
                        send_evt(EcashEvent::Updated {
                            gen,
                            snapshot: Box::new(snap),
                            max_quotes: quotes,
                            toast: Some((true, format!("Reclaim failed: {e}"))),
                            outcome: EcashOutcome::None,
                            clear_busy: true,
                            from_auto_poll: false,
                        });
                    }
                }
            }

            EcashCommand::DismissOutgoing { outgoing_id } => {
                match session.dismiss_outgoing(&outgoing_id) {
                    Ok(removed) => {
                        let snap = session.snapshot();
                        let quotes = compute_all_max_quotes(&session);
                        send_evt(EcashEvent::Updated {
                            gen,
                            snapshot: Box::new(snap),
                            max_quotes: quotes,
                            toast: Some(format_dismiss_outgoing_toast(removed)),
                            outcome: EcashOutcome::None,
                            clear_busy: true,
                            from_auto_poll: false,
                        });
                    }
                    Err(e) => send_evt(EcashEvent::Error {
                        gen,
                        message: format!("Cannot dismiss payment: {e}"),
                        silent: false,
                        clear_busy: true,
                        from_auto_poll: false,
                    }),
                }
            }

            EcashCommand::CheckSentTokenStatuses => {
                let (changed, errs) = session.sync_all_sent_token_states();
                let snap = session.snapshot();
                let quotes = compute_all_max_quotes(&session);
                let toast = if !errs.is_empty() && changed == 0 {
                    Some((true, format!("Status check failed: {}", errs[0].1)))
                } else if changed > 0 {
                    Some((
                        false,
                        format!("{changed} sent payment(s) updated in Outbox."),
                    ))
                } else {
                    Some((
                        false,
                        "All sent payments in Outbox are still unclaimed.".into(),
                    ))
                };
                send_evt(EcashEvent::Updated {
                    gen,
                    snapshot: Box::new(snap),
                    max_quotes: quotes,
                    toast,
                    outcome: EcashOutcome::None,
                    clear_busy: true,
                    from_auto_poll: false,
                });
            }

            EcashCommand::RecoverPending => match session.recover_pending() {
                Ok(report) => {
                    let snap = session.snapshot();
                    let quotes = compute_all_max_quotes(&session);
                    let total = report.recovered_sends
                        + report.recovered_mints
                        + report.recovered_receives
                        + report.recovered_melts;
                    let toast = if !report.errors.is_empty() && total == 0 {
                        Some((true, format!("Recovery failed: {}", report.errors[0])))
                    } else if report.recovered_sends > 0 {
                        Some((
                            false,
                            format!(
                                "Recovered {} interrupted payment(s) into your Outbox.",
                                report.recovered_sends
                            ),
                        ))
                    } else if total > 0 {
                        Some((false, format!("Recovered {total} interrupted transfer(s).")))
                    } else {
                        Some((false, "No interrupted payments remaining.".into()))
                    };
                    send_evt(EcashEvent::Updated {
                        gen,
                        snapshot: Box::new(snap),
                        max_quotes: quotes,
                        toast,
                        outcome: EcashOutcome::None,
                        clear_busy: true,
                        from_auto_poll: false,
                    });
                }
                Err(e) => send_evt(EcashEvent::Error {
                    gen,
                    message: format!("Recovery failed: {e}"),
                    silent: false,
                    clear_busy: true,
                    from_auto_poll: false,
                }),
            },

            EcashCommand::CreateDepositQuote {
                fed_id,
                amount_grains,
            } => match session.mint_quote(&fed_id, amount_grains) {
                Ok(dep) => {
                    let snap = session.snapshot();
                    let quotes = compute_all_max_quotes(&session);
                    send_evt(EcashEvent::Updated {
                        gen,
                        snapshot: Box::new(snap),
                        max_quotes: quotes,
                        toast: None,
                        outcome: EcashOutcome::DepositQuoteCreated(Box::new(dep)),
                        clear_busy: true,
                        from_auto_poll: false,
                    });
                }
                Err(e) => send_evt(EcashEvent::Error {
                    gen,
                    message: format!("Deposit quote failed: {e}"),
                    silent: false,
                    clear_busy: true,
                    from_auto_poll: false,
                }),
            },

            EcashCommand::PollDepositQuote {
                fed_id,
                quote_id,
                auto_claim,
            } => match session.poll_mint_quote(&fed_id, &quote_id) {
                Ok(dep) => {
                    if auto_claim && dep.state == MintQuoteState::Paid {
                        match session.mint_claim(&fed_id, &quote_id) {
                            Ok(claimed) => {
                                permanently_failed_claims.remove(&claimed.quote_id);
                                let snap = session.snapshot();
                                let quotes = compute_all_max_quotes(&session);
                                send_evt(EcashEvent::Updated {
                                    gen,
                                    snapshot: Box::new(snap),
                                    max_quotes: quotes,
                                    toast: Some((
                                        false,
                                        format!(
                                            "Added {} to Spending.",
                                            fmt_xsl_clean(claimed.amount_grains)
                                        ),
                                    )),
                                    outcome: EcashOutcome::DepositClaimed {
                                        quote_id: claimed.quote_id,
                                        amount_grains: claimed.amount_grains,
                                    },
                                    clear_busy: true,
                                    from_auto_poll: false,
                                });
                            }
                            Err(e) => {
                                if e.is_permanent_mint_claim_error() {
                                    let msg = e.to_string();
                                    permanently_failed_claims.insert(quote_id.clone(), msg.clone());
                                    send_evt(EcashEvent::DepositClaimFailed {
                                        gen,
                                        quote_id: quote_id.clone(),
                                        message: msg,
                                    });
                                }
                                send_evt(EcashEvent::Error {
                                    gen,
                                    message: format!("Auto-claim failed: {e}"),
                                    silent: false,
                                    clear_busy: true,
                                    from_auto_poll: false,
                                });
                            }
                        }
                    } else {
                        let snap = session.snapshot();
                        let quotes = compute_all_max_quotes(&session);
                        send_evt(EcashEvent::Updated {
                            gen,
                            snapshot: Box::new(snap),
                            max_quotes: quotes,
                            toast: None,
                            outcome: EcashOutcome::None,
                            clear_busy: true,
                            from_auto_poll: false,
                        });
                    }
                }
                Err(e) => send_evt(EcashEvent::Error {
                    gen,
                    message: format!("Failed to check deposit: {e}"),
                    silent: false,
                    clear_busy: true,
                    from_auto_poll: false,
                }),
            },

            EcashCommand::ClaimDepositQuote { fed_id, quote_id } => {
                match session.mint_claim(&fed_id, &quote_id) {
                    Ok(claimed) => {
                        permanently_failed_claims.remove(&claimed.quote_id);
                        let snap = session.snapshot();
                        let quotes = compute_all_max_quotes(&session);
                        send_evt(EcashEvent::Updated {
                            gen,
                            snapshot: Box::new(snap),
                            max_quotes: quotes,
                            toast: Some((
                                false,
                                format!(
                                    "Added {} to Spending.",
                                    fmt_xsl_clean(claimed.amount_grains)
                                ),
                            )),
                            outcome: EcashOutcome::DepositClaimed {
                                quote_id: claimed.quote_id,
                                amount_grains: claimed.amount_grains,
                            },
                            clear_busy: true,
                            from_auto_poll: false,
                        });
                    }
                    Err(e) => {
                        if e.is_permanent_mint_claim_error() {
                            let msg = e.to_string();
                            permanently_failed_claims.insert(quote_id.clone(), msg.clone());
                            send_evt(EcashEvent::DepositClaimFailed {
                                gen,
                                quote_id,
                                message: msg,
                            });
                        }
                        send_evt(EcashEvent::Error {
                            gen,
                            message: format!("Claim failed: {e}"),
                            silent: false,
                            clear_busy: true,
                            from_auto_poll: false,
                        });
                    }
                }
            }

            EcashCommand::WithdrawMelt {
                fed_id,
                l1_address,
                amount_grains,
                speed,
            } => match session.melt(&fed_id, &l1_address, amount_grains, speed) {
                Ok(wd) => {
                    let snap = session.snapshot();
                    let quotes = compute_all_max_quotes(&session);
                    let qid = wd.quote_id.clone();
                    send_evt(EcashEvent::Updated {
                        gen,
                        snapshot: Box::new(snap),
                        max_quotes: quotes,
                        toast: Some((
                            false,
                            format!("Moving {} to Saving.", fmt_xsl_clean(wd.amount_grains)),
                        )),
                        outcome: EcashOutcome::WithdrawalSubmitted { quote_id: qid },
                        clear_busy: true,
                        from_auto_poll: false,
                    });
                }
                Err(e) => send_evt(EcashEvent::Error {
                    gen,
                    message: format!("Withdrawal failed: {e}"),
                    silent: false,
                    clear_busy: true,
                    from_auto_poll: false,
                }),
            },

            EcashCommand::MigrateRetired { fed_id } => {
                match session.migrate_retired_notes(&fed_id) {
                    Ok(res) => {
                        let snap = session.snapshot();
                        let quotes = compute_all_max_quotes(&session);
                        send_evt(EcashEvent::Updated {
                            gen,
                            snapshot: Box::new(snap),
                            max_quotes: quotes,
                            toast: Some((
                                false,
                                format!("Upgraded {} older coin(s) cleanly.", res.migrated_count),
                            )),
                            outcome: EcashOutcome::None,
                            clear_busy: true,
                            from_auto_poll: false,
                        });
                    }
                    Err(e) => send_evt(EcashEvent::Error {
                        gen,
                        message: format!("Coin upgrade failed: {e}"),
                        silent: false,
                        clear_busy: true,
                        from_auto_poll: false,
                    }),
                }
            }

            EcashCommand::RestoreFederation { fed_id, gap_limit } => {
                let gap = if gap_limit == 0 {
                    DEFAULT_RESTORE_GAP_LIMIT
                } else {
                    gap_limit
                };
                match session.restore_federation(&fed_id, gap) {
                    Ok(res) => {
                        let snap = session.snapshot();
                        let quotes = compute_all_max_quotes(&session);
                        let fed_name = snap
                            .federations
                            .iter()
                            .find(|f| f.federation_id == res.fed_id)
                            .map(|f| f.display_name.clone())
                            .unwrap_or_else(|| res.fed_id.chars().take(12).collect());
                        let toast_msg = if res.unclaimed_sent_tokens_restored > 0 {
                            format!(
                                "Recovery complete: {} spendable + {} unclaimed sent payment(s) ({}) restored to Outbox.",
                                fmt_xsl_clean(res.restored_balance_grains),
                                res.unclaimed_sent_tokens_restored,
                                fmt_xsl_clean(res.unclaimed_sent_grains),
                            )
                        } else {
                            format!(
                                "Recovery complete: {} restored.",
                                fmt_xsl_clean(res.restored_balance_grains),
                            )
                        };
                        let notice = RestoreSummaryNotice {
                            fed_name,
                            unspent_notes_restored: res.unspent_notes_restored,
                            restored_balance_grains: res.restored_balance_grains,
                            unclaimed_sent_tokens_restored: res.unclaimed_sent_tokens_restored,
                            unclaimed_sent_grains: res.unclaimed_sent_grains,
                        };
                        send_evt(EcashEvent::Updated {
                            gen,
                            snapshot: Box::new(snap),
                            max_quotes: quotes,
                            toast: Some((false, toast_msg)),
                            outcome: EcashOutcome::Restored(notice),
                            clear_busy: true,
                            from_auto_poll: false,
                        });
                    }
                    Err(e) => send_evt(EcashEvent::Error {
                        gen,
                        message: format!("Recovery failed: {e}"),
                        silent: false,
                        clear_busy: true,
                        from_auto_poll: false,
                    }),
                }
            }

            EcashCommand::ConsolidateNotes { fed_id } => match session.consolidate_notes(&fed_id) {
                Ok(rounds) => {
                    let snap = session.snapshot();
                    let quotes = compute_all_max_quotes(&session);
                    send_evt(EcashEvent::Updated {
                        gen,
                        snapshot: Box::new(snap),
                        max_quotes: quotes,
                        toast: Some((
                            false,
                            format!("Consolidated notes in {rounds} swap round(s)."),
                        )),
                        outcome: EcashOutcome::None,
                        clear_busy: true,
                        from_auto_poll: false,
                    });
                }
                Err(e) => send_evt(EcashEvent::Error {
                    gen,
                    message: format!("Consolidation failed: {e}"),
                    silent: false,
                    clear_busy: true,
                    from_auto_poll: false,
                }),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use scruple::ecash::{CustodyMode, FederationStatus, FederationSummary};

    fn dummy_snapshot_with_deposit(quote_id: &str, state: MintQuoteState) -> EcashSnapshot {
        let fed_id = "11".repeat(32);
        EcashSnapshot {
            network: Network::Testnet,
            sqisign_pubkey_hex: "aa".repeat(83),
            default_soft_balance_cap_grains: 10_000_000_000,
            total_available_grains: 0,
            total_pending_send_grains: 0,
            total_unclaimed_sent_grains: 0,
            total_pending_change_grains: 0,
            total_pending_deposit_grains: 100_000,
            total_pending_withdrawal_grains: 0,
            total_pending_melt_grains: 0,
            selected_fed_id: Some(fed_id.clone()),
            default_mint_dismissed: false,
            federations: vec![FederationSummary {
                federation_id: fed_id.clone(),
                display_name: "Test Mint".into(),
                network: "testnet".into(),
                status: FederationStatus::Active,
                migration_target_fed_id: None,
                migration_deadline_unix: None,
                custody_mode: CustodyMode::FederatedXsl2Tiered,
                threshold: 3,
                guardians_total: 4,
                guardian_urls: vec!["https://testmint.scruple.money".into()],
                guardian_names: vec!["g0".into()],
                active_tree_id: 1,
                retired_tree_count: 0,
                earliest_retired_sunset_unix: None,
                retired_note_count: 0,
                retired_grains: 0,
                swap_fee_grains: 1,
                min_melt_fee_reserve_grains: 5_000,
                min_mint_grains: 5_000,
                max_mint_grains: 100_000_000_000,
                min_melt_grains: 5_000,
                max_melt_grains: 50_000_000_000,
                standard_confirmations: 1,
                melt_batch_interval_secs: 120,
                epoch_id: 1,
                epoch_timestamp: 1_750_000_000,
                available_grains: 0,
                pending_send_grains: 0,
                unclaimed_sent_grains: 0,
                pending_melt_grains: 0,
                pending_change_grains: 0,
                pending_withdrawal_grains: 0,
                unspent_note_count: 0,
                pending_send_count: 0,
                unclaimed_sent_count: 0,
                soft_balance_cap_grains: 10_000_000_000,
                is_default: true,
                needs_consolidation: false,
                supported_lock_tags: vec![
                    scruple::ecash::LOCK_TAG_P2PK,
                    scruple::ecash::LOCK_TAG_HTLC,
                    scruple::ecash::LOCK_TAG_HTLC_SHA256,
                ],
            }],
            notes: vec![],
            pending_deposits: vec![PendingDepositView {
                fed_id,
                quote_id: quote_id.into(),
                address: "txsl1zdeposit".into(),
                amount_grains: 100_000,
                credited_grains: 100_000,
                confirmations: 1,
                required_confirmations: 1,
                state,
                expiry_unix: 1_800_000_000,
                monitor_until_unix: 1_802_592_000,
                l1_txid: None,
                additional_quote_ids: vec![],
            }],
            pending_withdrawals: vec![],
            pending_sends: vec![],
            outgoing_tokens: vec![],
            activity: vec![],
        }
    }

    #[test]
    fn failed_deposit_claim_stops_background_auto_poll_and_prunes_on_issue() {
        let mut ui = EcashUiState::default();
        let (cmd_tx, _cmd_rx) = mpsc::channel();
        ui.cmd_tx = Some(cmd_tx);
        ui.ready = true;
        ui.last_auto_poll = Instant::now() - Duration::from_secs(60);

        let qid = "mq_legacy_paid_quote";
        ui.apply_snapshot(
            dummy_snapshot_with_deposit(qid, MintQuoteState::Paid),
            HashMap::new(),
        );
        // Active PAID deposit triggers background polling when Spending tab is closed.
        assert!(ui.should_auto_poll(false));

        // Recording a permanent claim failure stops background auto-poll from spinning forever.
        ui.failed_deposit_claims.insert(
            qid.into(),
            "legacy deposit quote cannot be claimed automatically".into(),
        );
        assert!(!ui.should_auto_poll(false));

        // Once resolved/Issued, `apply_snapshot` prunes the failure entry cleanly.
        ui.apply_snapshot(
            dummy_snapshot_with_deposit(qid, MintQuoteState::Issued),
            HashMap::new(),
        );
        assert!(ui.failed_deposit_claims.is_empty());
    }

    #[test]
    fn receive_auto_join_defaults_to_false_and_resets_on_close() {
        let mut ui = EcashUiState::default();
        assert!(
            !ui.receive_auto_join,
            "receive_auto_join must default to false to prevent automatic outbound requests on untrusted tokens"
        );
        ui.receive_auto_join = true;
        ui.close_and_zeroize();
        assert!(!ui.receive_auto_join);
    }

    #[test]
    fn pending_sends_triggers_auto_poll_and_restore_notice_clears_on_close() {
        let mut ui = EcashUiState::default();
        let (cmd_tx, _cmd_rx) = mpsc::channel();
        ui.cmd_tx = Some(cmd_tx);
        ui.ready = true;
        ui.last_auto_poll = Instant::now() - Duration::from_secs(60);

        let mut snap = dummy_snapshot_with_deposit("mq_done", MintQuoteState::Issued);
        snap.total_pending_deposit_grains = 0;
        snap.pending_sends.push(scruple::ecash::PendingSendView {
            request_id: "swap_interrupted_1".into(),
            fed_id: snap.federations[0].federation_id.clone(),
            amount_grains: 25_000,
            change_grains: 74_999,
            fee_grains: 1,
            memo: "interrupted".into(),
            input_note_count: 1,
        });
        snap.total_pending_send_grains = 100_000;
        ui.apply_snapshot(snap, HashMap::new());

        assert_eq!(ui.pending_send_count(), 1);
        assert_eq!(ui.pending_send_grains(), 100_000);
        // Interrupted pending sends MUST trigger background auto-poll even when Spending tab is closed.
        assert!(ui.should_auto_poll(false));

        ui.last_restore_notice = Some(RestoreSummaryNotice {
            fed_name: "Test Mint".into(),
            unspent_notes_restored: 1,
            restored_balance_grains: 100_000,
            unclaimed_sent_tokens_restored: 2,
            unclaimed_sent_grains: 50_000,
        });
        ui.outbox_show_resolved = true;
        ui.close_and_zeroize();
        assert!(ui.last_restore_notice.is_none());
        assert!(!ui.outbox_show_resolved);
    }

    #[test]
    fn dismiss_outgoing_toast_distinguishes_removed_and_not_found() {
        let (is_err_ok, msg_ok) = format_dismiss_outgoing_toast(true);
        assert!(!is_err_ok);
        assert!(msg_ok.contains("Dismissed"), "{msg_ok}");

        let (is_err_missing, msg_missing) = format_dismiss_outgoing_toast(false);
        assert!(is_err_missing);
        assert!(
            msg_missing.contains("not found") || msg_missing.contains("already removed"),
            "{msg_missing}"
        );
    }

    #[test]
    fn extract_recovery_outcome_preserves_errors_and_warnings() {
        assert_eq!(extract_recovery_outcome(&None), (0, None));

        let clean = Some(Ok(scruple::ecash::RecoveryReport {
            recovered_sends: 2,
            recovered_mints: 0,
            recovered_receives: 0,
            recovered_melts: 0,
            errors: vec![],
        }));
        assert_eq!(extract_recovery_outcome(&clean), (2, None));

        let with_warn = Some(Ok(scruple::ecash::RecoveryReport {
            recovered_sends: 1,
            recovered_mints: 0,
            recovered_receives: 0,
            recovered_melts: 0,
            errors: vec!["send swap_1: guardian unreachable".into()],
        }));
        let (sends, warn) = extract_recovery_outcome(&with_warn);
        assert_eq!(sends, 1);
        assert!(
            warn.as_deref()
                .is_some_and(|w| w.contains("guardian unreachable")),
            "expected recovery warning preserved, got {warn:?}"
        );

        let hard_err: Option<Result<scruple::ecash::RecoveryReport, EcashError>> =
            Some(Err(EcashError::InvalidArgument("injected failure".into())));
        let (sends2, err_msg) = extract_recovery_outcome(&hard_err);
        assert_eq!(sends2, 0);
        assert!(
            err_msg.as_deref().is_some_and(
                |m| m.contains("Pending recovery failed") && m.contains("injected failure")
            ),
            "expected recovery Err preserved, got {err_msg:?}"
        );
    }

    #[test]
    fn run_conditional_recovery_skips_clean_session_without_network() {
        let uniq = format!(
            "scruple-gui-cond-rec-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let tmp_dir = std::env::temp_dir().join(uniq);
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let wallet_path = tmp_dir.join("wallet.json");
        let (l1_wallet, _phrase) = Wallet::create_new();
        let mut session =
            EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, None).unwrap();

        assert!(!session.has_pending_recovery_work());
        assert!(
            run_conditional_recovery(&mut session).is_none(),
            "idle session with no pending recovery work must skip recover_pending()"
        );

        drop(session);
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn sub_seed_wallet_opens_gui_ecash_session_cleanly() {
        let uniq = format!(
            "scruple-gui-subseed-ecash-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let tmp_dir = std::env::temp_dir().join(uniq);
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let wallet_path = tmp_dir.join("sub_wallet.json");
        let (primary, _phrase) = Wallet::create_new();
        let sub_tok = primary.derive_sub_seed_token(1).unwrap();
        let sub_wallet = Wallet::from_sub_seed(&sub_tok, 1).unwrap();
        assert!(sub_wallet.is_sub_seed());
        assert_eq!(sub_wallet.subseed_index(), Some(1));
        assert!(sub_wallet.recovery_mnemonic().unwrap().is_none());

        let mut session = EcashSession::open(&wallet_path, &sub_wallet, Network::Testnet, None)
            .expect("GUI eCash session must open cleanly for SIP-0003 sub-seed wallets");
        assert!(session.is_sub_seed());
        assert_eq!(session.subseed_index(), Some(1));
        assert!(!session.has_pending_recovery_work());
        assert!(run_conditional_recovery(&mut session).is_none());

        drop(session);
        let reopened = EcashSession::open(&wallet_path, &sub_wallet, Network::Testnet, None)
            .expect("GUI eCash session must reopen cleanly for SIP-0003 sub-seed wallets");
        assert!(reopened.is_sub_seed());
        assert_eq!(reopened.subseed_index(), Some(1));

        drop(reopened);
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
