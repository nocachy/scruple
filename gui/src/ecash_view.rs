//! Minimalist, grandma-friendly Spending (eCash), Move Money, Mints, and unified
//! Activity helpers for `scruple-gui`.
//!
//! All daily screens follow a strict one-thing-at-a-time state machine inside a
//! calm centered column (`max_width = 520px`), with single-baseline XSL amounts
//! and zero cypherpunk jargon.

use std::collections::HashSet;
use std::time::{Duration, Instant};

use eframe::egui::{
    self, Align, Color32, CornerRadius, CursorIcon, FontFamily, FontId, Layout, Margin, Pos2,
    RichText, Sense, Stroke, Ui, Vec2,
};
use zeroize::{Zeroize, Zeroizing};

use scruple::crypto::{
    format_address, format_address_bech32m, parse_address, parse_address_for_network, Hash32,
};
use scruple::ecash::{
    decode_token_preview, parse_mint_urls, CustodyMode, EcashActivityKind, EcashSnapshot,
    FederationStatus, FederationSummary, MeltSpeed, MeltState, MintQuoteState, OutgoingTokenRecord,
    OutgoingTokenStatus, PendingDepositView, PendingSendView, PendingWithdrawalView,
    DEFAULT_RESTORE_GAP_LIMIT, DEFAULT_SOFT_BALANCE_CAP_GRAINS, MAX_MEMO_LEN,
};
use scruple::params::{
    Network, ADDR_VERSION_SQISIGN_L1, DUST_FLOOR, MIN_RELAY_FEE_PER_BYTE, TICKER,
};
use scruple::types::{OutPoint, Transaction, Utxo};
use scruple::wallet::{TxBuildPreview, TxDirection};

use crate::ecash::{
    is_deposit_active, is_withdrawal_active, normalize_deposit_address, ActivityPocketFilter,
    EcashCommand, EcashModal, MoneyPocket, TransferDirection, WithdrawDestMode,
};
use crate::explorer;
use crate::icons::{paint_icon, Icon};
use crate::qr_uri::{
    classify_non_ecash_qr, format_chain_payment_uri, maybe_extract_chain_uri_input,
    parse_chain_payment_qr, parse_ecash_request_qr, parse_mint_urls_qr, NonEcashQrHint,
    ParsedEcashRequest,
};
use crate::snapshot::{ChainTxHistoryRow, HistoryKind, UiSnapshot};
use crate::theme::{font_bold, font_semibold, Palette};
use crate::ui_kit::{
    action_button, adaptive_qr_card, card, card_eyebrow, compact_card, explorer_link,
    explorer_link_wrap, hairline, icon_button, inset_well, pill_badge, progress_bar,
    qr_card_clickable, segmented_control, show_modal, small_pill_button, toolbar_row, ButtonTone,
    ADAPTIVE_QR_ANIMATED_OPT_IN_CHARS,
};
use crate::webcam_qr::{is_webcam_supported, render_inline_webcam_scanner};
use crate::{
    fmt_fee_plain, fmt_time, fmt_xsl_clean, format_xsl_plain, parse_scruples, short, Dialog,
    ScrupleApp, Tab,
};

const CENTERED_CARD_MAX_W: f32 = 520.0;

/// Plain-English label, icon, color, and credit flag for a Spending activity row.
pub(crate) fn ecash_activity_meta(
    kind: EcashActivityKind,
    p: &Palette,
) -> (&'static str, Icon, Color32, bool) {
    match kind {
        EcashActivityKind::Sent => ("Sent", Icon::ArrowUpRight, p.text_secondary, false),
        EcashActivityKind::Received => ("Received", Icon::ArrowDownLeft, p.success, true),
        EcashActivityKind::Deposit => ("Moved to Spending", Icon::ArrowLeftRight, p.accent, true),
        EcashActivityKind::Withdraw => ("Moved to Saving", Icon::ArrowUpRight, p.info, false),
        EcashActivityKind::Reclaimed => ("Cancelled payment", Icon::Repeat, p.warning, true),
    }
}

fn custody_quorum_label(fed: &FederationSummary) -> String {
    match fed.custody_mode {
        CustodyMode::SingleNodeDev => "1 of 1 guardian (test)".into(),
        CustodyMode::FederatedXsl2Tiered => {
            format!("{} of {} guardians", fed.threshold, fed.guardians_total)
        }
    }
}

fn clean_host_label(url: &str) -> String {
    let stripped = url
        .trim()
        .strip_prefix("https://")
        .or_else(|| url.trim().strip_prefix("http://"))
        .unwrap_or(url.trim());
    stripped.trim_end_matches('/').to_string()
}

/// Center a single-column content area up to `max_w` pixels wide with zero horizontal overflow.
pub(crate) fn centered_column<R>(
    ui: &mut Ui,
    max_w: f32,
    add_contents: impl FnOnce(&mut Ui) -> R,
) -> R {
    let avail = ui.available_width().max(1.0);
    let col_w = avail.min(max_w);
    let pad = ((avail - col_w) * 0.5).floor().max(0.0);
    let mut out = None;
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        if pad > 0.0 {
            ui.add_space(pad);
        }
        ui.allocate_ui_with_layout(Vec2::new(col_w, 0.0), Layout::top_down(Align::LEFT), |ui| {
            ui.set_min_width(col_w);
            ui.set_max_width(col_w);
            out = Some(add_contents(ui));
        });
    });
    out.expect("centered_column closure always runs")
}

/// Quiet, borderless clickable disclosure toggle using procedural chevron icons
/// (zero Unicode triangle glyphs that can render as tofu boxes).
fn subtle_disclosure(ui: &mut Ui, p: &Palette, label: &str, open: &mut bool) {
    let font = FontId::new(12.5, font_semibold());
    let icon_sz = 13.0_f32;
    let gap = 5.0_f32;
    let avail = ui.available_width().max(1.0);
    let max_text_w = (avail - icon_sz - gap).max(1.0);
    let galley = ui
        .painter()
        .layout(label.to_owned(), font, Color32::PLACEHOLDER, max_text_w);
    let desired = Vec2::new(
        (icon_sz + gap + galley.size().x).min(avail),
        galley.size().y.max(18.0),
    );
    let (rect, resp) = ui.allocate_exact_size(desired, Sense::click());
    let resp = resp.on_hover_cursor(CursorIcon::PointingHand);
    let col = if resp.hovered() {
        p.text_primary
    } else {
        p.text_secondary
    };
    let icon_rect = egui::Rect::from_center_size(
        Pos2::new(rect.min.x + icon_sz * 0.5, rect.center().y),
        Vec2::splat(icon_sz),
    );
    paint_icon(
        ui.painter(),
        icon_rect,
        if *open {
            Icon::ChevronDown
        } else {
            Icon::ChevronRight
        },
        col,
    );
    let text_pos = Pos2::new(
        rect.min.x + icon_sz + gap,
        rect.center().y - galley.size().y * 0.5,
    );
    ui.painter().galley(text_pos, galley, col);
    if resp.clicked() {
        *open = !*open;
    }
}

fn address_matches_target(
    candidate: &str,
    target_norm: &str,
    target_parsed: Option<(u8, Hash32)>,
    target_legacy: Option<&str>,
    target_bech32m: Option<&str>,
) -> bool {
    let trimmed = candidate.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.eq_ignore_ascii_case(target_norm) {
        return true;
    }
    if target_legacy.is_some_and(|leg| trimmed.eq_ignore_ascii_case(leg)) {
        return true;
    }
    if target_bech32m.is_some_and(|b| trimmed.eq_ignore_ascii_case(b)) {
        return true;
    }
    if let (Some((t_ver, t_hash)), Ok((c_ver, c_hash))) = (target_parsed, parse_address(trimmed)) {
        return c_ver == t_ver && c_hash == t_hash;
    }
    false
}

pub(crate) fn tx_status_is_invalidated(status: Option<&String>) -> bool {
    status.is_some_and(|s| s == "abandoned" || s == "dropped_reorg" || s.starts_with("replaced:"))
}

/// Classification of local / on-chain L1 payment evidence for an eCash deposit quote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DepositL1PaymentState {
    /// No local or on-chain L1 payment found for this deposit.
    None,
    /// A live (mint-recognized, local mempool, `chain_history`, confirmed in `tx_history`, or
    /// active in-session) L1 payment exists.
    Live(String),
    /// Unconfirmed local wallet tx(s) not currently present in the local node's mempool or
    /// `chain_history` (`dep.state == Unpaid`, `dep.l1_txid.is_none()`).
    ///
    /// Note: absence from the local node's in-memory/TTL-bound mempool does **not** guarantee
    /// the transaction was never broadcast — it may have been evicted, cleared across a node
    /// restart, or still be propagating/confirming on the network.
    OrphanedLocal(Vec<String>),
}

/// True iff `dep` has a non-zero `expiry_unix` in the past.
pub(crate) fn is_deposit_quote_expired(dep: &PendingDepositView) -> bool {
    if dep.expiry_unix == 0 {
        return false;
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    now > dep.expiry_unix
}

/// Render a calm, centered green checkmark circle for completed flows.
fn success_check_circle(ui: &mut Ui, p: &Palette) {
    let (r, _) = ui.allocate_exact_size(Vec2::splat(48.0), Sense::hover());
    ui.painter()
        .circle_filled(r.center(), 23.0, p.tint(p.success));
    ui.painter()
        .circle_stroke(r.center(), 23.0, Stroke::new(1.2, p.tint_border(p.success)));
    paint_icon(
        ui.painter(),
        egui::Rect::from_center_size(r.center(), Vec2::splat(22.0)),
        Icon::Check,
        p.success,
    );
}

/// Relative plain-English age label for an unclaimed payment.
fn format_age_plain(created_unix: u64) -> String {
    if created_unix == 0 {
        return "just now".into();
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    if now <= created_unix {
        return "just now".into();
    }
    let diff = now - created_unix;
    if diff < 60 {
        "just now".into()
    } else if diff < 3600 {
        let m = diff / 60;
        format!("{m} min{} ago", if m == 1 { "" } else { "s" })
    } else if diff < 86_400 {
        let h = diff / 3600;
        format!("{h} hr{} ago", if h == 1 { "" } else { "s" })
    } else {
        fmt_time(created_unix)
    }
}

struct InlineDepositPreview {
    ver: u8,
    hash: Hash32,
    selected_utxos: Vec<(OutPoint, Utxo)>,
    preview: TxBuildPreview,
    fee_rate: u64,
}

impl ScrupleApp {
    // ------------------------------------------------------------ shared guards & banners

    /// Returns `true` if a guard card was rendered and the caller should return early.
    pub(crate) fn render_ecash_guards(&mut self, ui: &mut Ui, p: &Palette) -> bool {
        if !self.is_wallet_open() {
            centered_column(ui, CENTERED_CARD_MAX_W, |ui| {
                self.render_spending_no_wallet(ui, p);
            });
            return true;
        }
        if self.ecash.missing_mnemonic {
            centered_column(ui, CENTERED_CARD_MAX_W, |ui| {
                self.render_spending_missing_mnemonic(ui, p);
            });
            return true;
        }
        false
    }

    fn render_spending_no_wallet(&mut self, ui: &mut Ui, p: &Palette) {
        card(ui, p, |ui| {
            ui.vertical_centered(|ui| {
                ui.add_space(16.0);
                let (ic_r, _) = ui.allocate_exact_size(Vec2::splat(36.0), Sense::hover());
                paint_icon(ui.painter(), ic_r, Icon::Wallet, p.accent);
                ui.add_space(10.0);
                ui.label(
                    RichText::new("Open a wallet to get started")
                        .font(FontId::new(17.5, font_bold()))
                        .color(p.text_primary),
                );
                ui.add_space(6.0);
                ui.add(
                    egui::Label::new(
                        RichText::new(
                            "Your Spending and Saving accounts share one 24-word recovery phrase.",
                        )
                        .font(FontId::new(13.0, FontFamily::Proportional))
                        .color(p.text_secondary),
                    )
                    .wrap(),
                );
                ui.add_space(16.0);
                ui.horizontal_wrapped(|ui| {
                    let direct = self
                        .explicit_wallet_path
                        .as_ref()
                        .filter(|path| !path.exists())
                        .cloned();
                    if action_button(
                        ui,
                        p,
                        "Create Wallet",
                        Some(Icon::Plus),
                        ButtonTone::Primary,
                        true,
                        false,
                    )
                    .clicked()
                    {
                        self.open_create_dialog(direct.clone());
                    }
                    if action_button(
                        ui,
                        p,
                        "Import Backup Phrase",
                        Some(Icon::Import),
                        ButtonTone::Secondary,
                        true,
                        false,
                    )
                    .clicked()
                    {
                        self.open_import_dialog(direct);
                    }
                });
                ui.add_space(12.0);
            });
        });
    }

    fn render_spending_missing_mnemonic(&mut self, ui: &mut Ui, p: &Palette) {
        card(ui, p, |ui| {
            ui.vertical_centered(|ui| {
                ui.add_space(14.0);
                ui.label(
                    RichText::new("24-Word Backup Phrase Needed")
                        .font(FontId::new(17.5, font_bold()))
                        .color(p.text_primary),
                );
                ui.add_space(6.0);
                ui.add(
                    egui::Label::new(
                        RichText::new(
                            "This older wallet file doesn't have a 24-word recovery phrase. Create or import a standard wallet to use Spending.",
                        )
                        .font(FontId::new(13.0, FontFamily::Proportional))
                        .color(p.text_secondary),
                    )
                    .wrap(),
                );
                ui.add_space(16.0);
                ui.horizontal_wrapped(|ui| {
                    if action_button(
                        ui,
                        p,
                        "Create Wallet",
                        Some(Icon::Plus),
                        ButtonTone::Primary,
                        true,
                        false,
                    )
                    .clicked()
                    {
                        self.open_create_dialog(None);
                    }
                    if action_button(
                        ui,
                        p,
                        "Import Backup Phrase",
                        Some(Icon::Import),
                        ButtonTone::Secondary,
                        true,
                        false,
                    )
                    .clicked()
                    {
                        self.open_import_dialog(None);
                    }
                });
                ui.add_space(10.0);
            });
        });
    }

    fn render_ecash_connection_banners(&mut self, ui: &mut Ui, p: &Palette) {
        if let Some(err) = self.ecash.open_error.clone() {
            self.render_ecash_banner(
                ui,
                p,
                p.danger,
                "Spending temporarily unavailable",
                &err,
                Some(("Retry", Icon::Refresh)),
                |app| app.reopen_ecash_for_active_wallet(None),
            );
        }
        if let Some(msg) = self.ecash.offline_banner.clone() {
            self.render_ecash_banner(
                ui,
                p,
                p.warning,
                "Mint offline",
                &msg,
                Some(("Retry", Icon::Refresh)),
                |app| {
                    app.ecash.send_command(
                        EcashCommand::RetryDefaultMint,
                        Some("Reconnecting to mint…"),
                    );
                },
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn render_ecash_banner(
        &mut self,
        ui: &mut Ui,
        p: &Palette,
        color: Color32,
        title: &str,
        body: &str,
        cta: Option<(&str, Icon)>,
        on_cta: impl FnOnce(&mut Self),
    ) {
        let mut clicked = false;
        egui::Frame::new()
            .fill(p.tint(color))
            .stroke(Stroke::new(1.0, p.tint_border(color)))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(Margin::symmetric(14, 10))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                toolbar_row(
                    ui,
                    24.0,
                    110.0,
                    |ui| {
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 2.0;
                            ui.label(
                                RichText::new(title)
                                    .font(FontId::new(12.5, font_bold()))
                                    .color(color),
                            );
                            ui.add(
                                egui::Label::new(
                                    RichText::new(body)
                                        .font(FontId::new(12.0, FontFamily::Proportional))
                                        .color(p.text_primary),
                                )
                                .wrap(),
                            );
                        });
                    },
                    |ui| {
                        if let Some((lbl, ic)) = cta {
                            if small_pill_button(ui, p, lbl, Some(ic), Some(color)).clicked() {
                                clicked = true;
                            }
                        }
                    },
                );
            });
        if clicked {
            on_cta(self);
        }
    }

    fn render_no_mint_card(&mut self, ui: &mut Ui, p: &Palette) {
        let busy = self.ecash.busy_label.is_some();
        card(ui, p, |ui| {
            ui.vertical_centered(|ui| {
                ui.add_space(14.0);
                ui.label(
                    RichText::new("No mint connected yet")
                        .font(FontId::new(16.5, font_bold()))
                        .color(p.text_primary),
                );
                ui.add_space(6.0);
                ui.add(
                    egui::Label::new(
                        RichText::new(
                            "Connect to a mint to start sending and receiving instant cash.",
                        )
                        .font(FontId::new(13.0, FontFamily::Proportional))
                        .color(p.text_secondary),
                    )
                    .wrap(),
                );
                ui.add_space(16.0);
                let default_mint = self.network.default_mint();
                if let Some(mint) = default_mint {
                    let btn_label = format!("Connect {}", mint.name);
                    if action_button(
                        ui,
                        p,
                        &btn_label,
                        Some(Icon::Bolt),
                        ButtonTone::Primary,
                        !busy,
                        false,
                    )
                    .clicked()
                    {
                        let busy_msg = format!("Connecting to {}…", mint.name);
                        self.ecash
                            .send_command(EcashCommand::ReAddDefaultMint, Some(&busy_msg));
                    }
                    ui.add_space(6.0);
                }
                if action_button(
                    ui,
                    p,
                    "Manage Mints",
                    Some(Icon::Bank),
                    if default_mint.is_some() {
                        ButtonTone::Subtle
                    } else {
                        ButtonTone::Primary
                    },
                    !busy,
                    false,
                )
                .clicked()
                {
                    self.tab = Tab::Mints;
                }
                ui.add_space(10.0);
            });
        });
    }

    // ------------------------------------------------------------ Send (Spending)

    /// Pre-fill Send → Spending from a scanned `scruple-ecash:` payment request QR.
    pub(crate) fn apply_ecash_payment_request(&mut self, req: &ParsedEcashRequest) {
        self.ecash.send_amount = format_xsl_plain(req.amount_grains);
        self.ecash.send_memo = req.memo.clone().unwrap_or_default();
        let exact_id = self.ecash.snapshot.as_ref().and_then(|s| {
            s.federations
                .iter()
                .find(|f| f.federation_id.eq_ignore_ascii_case(&req.fed_id))
                .map(|f| f.federation_id.clone())
        });
        if let Some(exact_id) = exact_id {
            self.ecash.send_fed_id = Some(exact_id);
            self.ecash.send_unjoined_request = None;
            self.set_ok(format!(
                "Scanned payment request ({}) ✓",
                fmt_xsl_clean(req.amount_grains)
            ));
        } else {
            self.ecash.send_fed_id = None;
            self.ecash.send_unjoined_request = Some(req.clone());
            if let Some(url) = &req.mint_url {
                self.set_err(format!(
                    "Requested mint ({}) isn't joined yet — sending paused until you add it or clear the request.",
                    clean_host_label(url),
                ));
            } else {
                self.set_err(format!(
                    "Requested mint ({}) isn't joined yet — sending paused until you add it in Mints or clear the request.",
                    short(&req.fed_id, 8),
                ));
            }
        }
    }

    /// Strict 3-state Send Spending view: Compose -> Working -> Payment Ready.
    /// Never shows Compose and Ready together; never shows Receive here.
    pub(crate) fn render_send_spending(&mut self, ui: &mut Ui, p: &Palette) {
        // Poll optional payment-request QR scanner while on Compose
        if !self.ecash.send_in_flight && self.ecash.last_sent_token.is_none() {
            if let Some(raw_qr) = self.ecash.send_req_scanner.poll_payload(true) {
                if let Some(req) = parse_ecash_request_qr(&raw_qr) {
                    self.ecash.send_req_scanner.stop();
                    self.apply_ecash_payment_request(&req);
                } else if decode_token_preview(&raw_qr).is_ok() {
                    self.ecash.send_req_scanner.notice = Some(
                        "That's an eCash payment to receive — switch to Receive → Spending to claim it."
                            .into(),
                    );
                } else if parse_chain_payment_qr(&raw_qr, self.network).is_ok() {
                    self.ecash.send_req_scanner.notice = Some(
                        "That's an on-chain Saving address — switch to Send → Saving to pay it."
                            .into(),
                    );
                } else {
                    self.ecash.send_req_scanner.notice =
                        Some("Expected an eCash payment request QR (scruple-ecash:…).".into());
                }
            }
        }

        egui::ScrollArea::vertical()
            .id_salt("send_spending_scroll")
            .auto_shrink([false; 2])
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 14.0;
                ui.add_space(4.0);

                if self.render_ecash_guards(ui, p) {
                    ui.add_space(16.0);
                    return;
                }

                let ecash_snap = self.ecash.snapshot.clone();
                let feds: Vec<FederationSummary> = ecash_snap
                    .as_ref()
                    .map(|s| s.federations.clone())
                    .unwrap_or_default();

                centered_column(ui, CENTERED_CARD_MAX_W, |ui| {
                    ui.spacing_mut().item_spacing.y = 14.0;
                    self.render_ecash_connection_banners(ui, p);
                    self.render_interrupted_sends_banner(ui, p);

                    // STATE B — Working
                    if self.ecash.send_in_flight {
                        let msg = if self.ecash.send_reclaiming {
                            "Returning payment to your balance…"
                        } else {
                            "Preparing payment…"
                        };
                        card(ui, p, |ui| {
                            ui.vertical_centered(|ui| {
                                ui.add_space(40.0);
                                ui.add(egui::Spinner::new().size(28.0).color(p.accent));
                                ui.add_space(14.0);
                                ui.label(
                                    RichText::new(msg)
                                        .font(FontId::new(15.0, font_semibold()))
                                        .color(p.text_primary),
                                );
                                ui.add_space(8.0);
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(
                                            "Safely tracked — if interrupted, your payment recovers automatically into the Outbox.",
                                        )
                                        .font(FontId::new(12.0, FontFamily::Proportional))
                                        .color(p.text_muted),
                                    )
                                    .wrap(),
                                );
                                ui.add_space(36.0);
                            });
                        });
                        return;
                    }

                    // STATE C — Payment Ready (completely replaces Compose)
                    if let Some(sent) = self.ecash.last_sent_token.clone() {
                        let mut open_large_qr = false;
                        card(ui, p, |ui| {
                            ui.spacing_mut().item_spacing.y = 14.0;
                            ui.vertical_centered(|ui| {
                                ui.add_space(4.0);
                                ui.label(
                                    RichText::new(format!(
                                        "{} ready to send",
                                        fmt_xsl_clean(sent.amount_grains)
                                    ))
                                    .font(FontId::new(21.0, font_bold()))
                                    .color(p.text_primary),
                                );
                                if !sent.memo.is_empty() {
                                    ui.add_space(2.0);
                                    ui.label(
                                        RichText::new(&sent.memo)
                                            .font(FontId::new(13.0, FontFamily::Proportional))
                                            .color(p.text_secondary),
                                    );
                                }
                                ui.add_space(10.0);
                                let qr_px = (ui.available_width() - 48.0).clamp(180.0, 240.0);
                                let qr_res = adaptive_qr_card(
                                    ui,
                                    p,
                                    &sent.token,
                                    qr_px,
                                    self.ecash.send_qr_animated,
                                    Some("Click to enlarge QR code"),
                                );
                                if qr_res.clicked {
                                    open_large_qr = true;
                                }
                                ui.add_space(4.0);
                                if small_pill_button(
                                    ui,
                                    p,
                                    "Enlarge QR",
                                    Some(Icon::Qr),
                                    Some(p.accent),
                                )
                                .clicked()
                                {
                                    open_large_qr = true;
                                }
                                if sent.token.len() > ADAPTIVE_QR_ANIMATED_OPT_IN_CHARS
                                    && sent.token.len()
                                        <= scruple::multisig_qr::MAX_SINGLE_QR_CHARS
                                {
                                    ui.add_space(4.0);
                                    ui.checkbox(
                                        &mut self.ecash.send_qr_animated,
                                        "Animated QR mode (larger modules for desktop webcams)",
                                    );
                                }
                            });

                            let outbox_recovery_note = match self.active_wallet_subseed_index() {
                                Some(idx) => format!(
                                    "Saved in your Outbox (Activity) until claimed — closing this screen or switching tabs will not lose this payment. Unclaimed payments can also be recovered from your SIP-0003 sub-seed (slot #{idx}) or primary 24-word backup phrase."
                                ),
                                None => "Saved in your Outbox (Activity) until claimed — closing this screen or switching tabs will not lose this payment. Unclaimed payments can also be recovered from your 24-word backup phrase.".to_string(),
                            };
                            inset_well(ui, p, |ui| {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(outbox_recovery_note)
                                            .font(FontId::new(12.0, FontFamily::Proportional))
                                            .color(p.text_secondary),
                                    )
                                    .wrap(),
                                );
                            });

                            let copied = self.was_just_copied("last_sent_payment");
                            if action_button(
                                ui,
                                p,
                                if copied { "Copied" } else { "Copy Payment" },
                                Some(if copied { Icon::Check } else { Icon::Copy }),
                                ButtonTone::Primary,
                                true,
                                true,
                            )
                            .clicked()
                            {
                                ui.ctx().copy_text(sent.token.clone());
                                self.mark_copied("last_sent_payment");
                                self.set_ok("Payment copied to clipboard.");
                            }

                            subtle_disclosure(
                                ui,
                                p,
                                if self.ecash.send_show_code {
                                    "Hide payment code"
                                } else {
                                    "Show payment code"
                                },
                                &mut self.ecash.send_show_code,
                            );

                            if self.ecash.send_show_code {
                                let mut ro = Zeroizing::new(sent.token.clone());
                                inset_well(ui, p, |ui| {
                                    egui::ScrollArea::vertical()
                                        .id_salt("send_ready_code_scroll")
                                        .max_height(84.0)
                                        .show(ui, |ui| {
                                            ui.add(
                                                egui::TextEdit::multiline(&mut *ro)
                                                    .desired_width(f32::INFINITY)
                                                    .font(FontId::new(11.5, FontFamily::Monospace)),
                                            );
                                        });
                                });
                            }

                            hairline(ui, p);

                            let mut clicked_done = false;
                            let mut clicked_cancel = false;
                            let busy = self.ecash.busy_label.is_some();
                            toolbar_row(
                                ui,
                                34.0,
                                180.0,
                                |ui| {
                                    if action_button(
                                        ui,
                                        p,
                                        "Done",
                                        None,
                                        ButtonTone::Secondary,
                                        true,
                                        false,
                                    )
                                    .clicked()
                                    {
                                        clicked_done = true;
                                    }
                                },
                                |ui| {
                                    if action_button(
                                        ui,
                                        p,
                                        "Cancel & return to balance",
                                        None,
                                        ButtonTone::Subtle,
                                        !busy,
                                        false,
                                    )
                                    .clicked()
                                    {
                                        clicked_cancel = true;
                                    }
                                },
                            );
                            if clicked_done {
                                self.ecash.last_sent_token = None;
                                self.ecash.send_show_code = false;
                                self.ecash.send_qr_animated = false;
                            } else if clicked_cancel {
                                self.ecash.send_in_flight = true;
                                self.ecash.send_reclaiming = true;
                                self.ecash.send_command(
                                    EcashCommand::ReclaimOutgoing {
                                        outgoing_id: sent.outgoing_id.clone(),
                                    },
                                    Some("Returning payment to balance…"),
                                );
                            }
                        });
                        if open_large_qr {
                            self.dialog = Some(Dialog::EcashTokenQr {
                                amount_grains: sent.amount_grains,
                                memo: sent.memo.clone(),
                                token: Zeroizing::new(sent.token.clone()),
                                animated_mode: self.ecash.send_qr_animated,
                            });
                        }
                        return;
                    }

                    // STATE A — Compose
                    // Auto-resolve any pending unjoined payment request once that federation is joined.
                    if let Some(req) = self.ecash.send_unjoined_request.clone() {
                        if let Some(matched) = feds
                            .iter()
                            .find(|f| f.federation_id.eq_ignore_ascii_case(&req.fed_id))
                        {
                            self.ecash.send_fed_id = Some(matched.federation_id.clone());
                            self.ecash.send_unjoined_request = None;
                        }
                    }
                    let unjoined_req = self.ecash.send_unjoined_request.clone();

                    if feds.is_empty() {
                        if let Some(req) = unjoined_req {
                            let mut open_join_url: Option<String> = None;
                            let mut clear_req = false;
                            card(ui, p, |ui| {
                                ui.spacing_mut().item_spacing.y = 10.0;
                                ui.label(
                                    RichText::new("Requested mint not joined — sending blocked")
                                        .font(FontId::new(13.5, font_semibold()))
                                        .color(p.warning),
                                );
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(format!(
                                            "Scanned request for {} on federation {}. Join that mint first to pay this request.",
                                            fmt_xsl_clean(req.amount_grains),
                                            short(&req.fed_id, 12)
                                        ))
                                        .font(FontId::new(12.0, FontFamily::Proportional))
                                        .color(p.text_secondary),
                                    )
                                    .wrap(),
                                );
                                if let Some(url) = &req.mint_url {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(url)
                                                .font(FontId::new(11.5, FontFamily::Monospace))
                                                .color(p.text_primary),
                                        )
                                        .wrap(),
                                    );
                                }
                                ui.horizontal_wrapped(|ui| {
                                    ui.spacing_mut().item_spacing = Vec2::new(8.0, 6.0);
                                    if let Some(url) = &req.mint_url {
                                        if small_pill_button(
                                            ui,
                                            p,
                                            "Add Requested Mint",
                                            Some(Icon::Bank),
                                            Some(p.accent),
                                        )
                                        .clicked()
                                        {
                                            open_join_url = Some(url.clone());
                                        }
                                    }
                                    if small_pill_button(
                                        ui,
                                        p,
                                        "Clear Request",
                                        Some(Icon::Close),
                                        None,
                                    )
                                    .clicked()
                                    {
                                        clear_req = true;
                                    }
                                });
                            });
                            if let Some(url) = open_join_url {
                                self.open_join_mint_modal_with_urls(url);
                            } else if clear_req {
                                self.ecash.send_unjoined_request = None;
                                self.ecash.send_amount.clear();
                                self.ecash.send_memo.clear();
                            }
                        }
                        self.render_no_mint_card(ui, p);
                        return;
                    }

                    let (selected_id, fed): (Option<String>, Option<&FederationSummary>) =
                        if unjoined_req.is_some() {
                            // Never silently fall back to an unrelated mint while an unjoined request is active.
                            self.ecash.send_fed_id = None;
                            (None, None)
                        } else {
                            let id = self
                                .ecash
                                .send_fed_id
                                .clone()
                                .filter(|id| feds.iter().any(|f| &f.federation_id == id))
                                .unwrap_or_else(|| feds[0].federation_id.clone());
                            self.ecash.send_fed_id = Some(id.clone());
                            let found = feds.iter().find(|f| f.federation_id == id);
                            (Some(id), found)
                        };

                    let max_quote = fed
                        .and_then(|f| self.ecash.max_quotes.get(&f.federation_id))
                        .map(|q| q.send);
                    let max_send_now = fed
                        .map(|f| {
                            max_quote.map(|q| q.max_grains).unwrap_or_else(|| {
                                f.available_grains.saturating_sub(f.swap_fee_grains)
                            })
                        })
                        .unwrap_or(0);
                    let best_max = max_quote
                        .map(|q| q.max_after_consolidation_grains.max(q.max_grains))
                        .unwrap_or(max_send_now);

                    let mut toggle_send_req_cam = false;
                    let mut open_join_mint_url: Option<String> = None;
                    let mut open_mints_tab = false;
                    let mut clear_unjoined_req = false;
                    card(ui, p, |ui| {
                        ui.spacing_mut().item_spacing.y = 14.0;

                        if is_webcam_supported() {
                            toolbar_row(
                                ui,
                                24.0,
                                145.0,
                                |ui| {
                                    card_eyebrow(ui, p, "Instant eCash Payment");
                                },
                                |ui| {
                                    let cam_on = self.ecash.send_req_scanner.is_active();
                                    if small_pill_button(
                                        ui,
                                        p,
                                        if cam_on {
                                            "Stop Camera"
                                        } else {
                                            "Scan Request QR"
                                        },
                                        Some(Icon::Qr),
                                        Some(if cam_on { p.danger } else { p.accent }),
                                    )
                                    .on_hover_text(
                                        "Scan a scruple-ecash: payment request QR to pre-fill mint, amount, and note",
                                    )
                                    .clicked()
                                    {
                                        toggle_send_req_cam = true;
                                    }
                                },
                            );
                            if self.ecash.send_req_scanner.is_visible() {
                                render_inline_webcam_scanner(
                                    ui,
                                    p,
                                    &mut self.ecash.send_req_scanner,
                                    "ecash_send_req_qr",
                                    "Hold a ScruplePay eCash payment request QR (scruple-ecash:…) 6–12 inches from the camera.",
                                );
                            }
                        }

                        if let Some(req) = &unjoined_req {
                            egui::Frame::new()
                                .fill(p.tint(p.warning))
                                .stroke(Stroke::new(1.0, p.tint_border(p.warning)))
                                .corner_radius(CornerRadius::same(8))
                                .inner_margin(Margin::symmetric(12, 10))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.spacing_mut().item_spacing.y = 6.0;
                                    ui.label(
                                        RichText::new(
                                            "Requested mint not joined — sending blocked",
                                        )
                                        .font(FontId::new(12.5, font_semibold()))
                                        .color(p.warning),
                                    );
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(format!(
                                                "This payment request requires federation {}, which isn't joined yet. Sending from another mint is blocked until you join it or clear the request.",
                                                short(&req.fed_id, 12)
                                            ))
                                            .font(FontId::new(12.0, FontFamily::Proportional))
                                            .color(p.text_secondary),
                                        )
                                        .wrap(),
                                    );
                                    if let Some(url) = &req.mint_url {
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(url)
                                                    .font(FontId::new(11.5, FontFamily::Monospace))
                                                    .color(p.text_primary),
                                            )
                                            .wrap(),
                                        );
                                    }
                                    ui.horizontal_wrapped(|ui| {
                                        ui.spacing_mut().item_spacing = Vec2::new(8.0, 6.0);
                                        if let Some(url) = &req.mint_url {
                                            if small_pill_button(
                                                ui,
                                                p,
                                                "Add Requested Mint",
                                                Some(Icon::Bank),
                                                Some(p.accent),
                                            )
                                            .clicked()
                                            {
                                                open_join_mint_url = Some(url.clone());
                                            }
                                        } else if small_pill_button(
                                            ui,
                                            p,
                                            "Open Mints",
                                            Some(Icon::Bank),
                                            Some(p.accent),
                                        )
                                        .clicked()
                                        {
                                            open_mints_tab = true;
                                        }
                                        if small_pill_button(
                                            ui,
                                            p,
                                            "Clear Request",
                                            Some(Icon::Close),
                                            None,
                                        )
                                        .clicked()
                                        {
                                            clear_unjoined_req = true;
                                        }
                                    });
                                });
                        }

                        // Mint picker / active mint indicator
                        if let Some(req) = &unjoined_req {
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 4.0;
                                card_eyebrow(ui, p, "From Mint");
                                let label = match &req.mint_url {
                                    Some(url) => {
                                        format!("Not joined · {}", clean_host_label(url))
                                    }
                                    None => format!("Not joined · {}", short(&req.fed_id, 10)),
                                };
                                ui.label(
                                    RichText::new(label)
                                        .font(FontId::new(13.0, font_semibold()))
                                        .color(p.warning),
                                );
                            });
                        } else if feds.len() > 1 {
                            if let (Some(sel_id), Some(active_fed)) = (&selected_id, fed) {
                                ui.vertical(|ui| {
                                    ui.spacing_mut().item_spacing.y = 6.0;
                                    card_eyebrow(ui, p, "From Mint");
                                    egui::ComboBox::from_id_salt("send_spending_mint_picker")
                                        .selected_text(format!(
                                            "{} ({})",
                                            active_fed.display_name,
                                            fmt_xsl_clean(active_fed.available_grains)
                                        ))
                                        .width(ui.available_width())
                                        .show_ui(ui, |ui| {
                                            for f in &feds {
                                                let lbl = format!(
                                                    "{} · {}",
                                                    f.display_name,
                                                    fmt_xsl_clean(f.available_grains)
                                                );
                                                if ui
                                                    .selectable_label(
                                                        &f.federation_id == sel_id,
                                                        lbl,
                                                    )
                                                    .clicked()
                                                {
                                                    self.ecash.send_fed_id =
                                                        Some(f.federation_id.clone());
                                                }
                                            }
                                        });
                                });
                            }
                        }

                        // Amount field + inline Max button
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 6.0;
                            card_eyebrow(ui, p, "Amount");
                            let max_btn_w = if fed.is_some() { 56.0_f32 } else { 0.0_f32 };
                            let input_w = (ui.available_width()
                                - max_btn_w
                                - if fed.is_some() { 8.0 } else { 0.0 })
                            .max(120.0);
                            ui.allocate_ui_with_layout(
                                Vec2::new(ui.available_width(), 44.0),
                                Layout::left_to_right(Align::Center),
                                |ui| {
                                    ui.spacing_mut().item_spacing.x = 8.0;
                                    ui.add(
                                        egui::TextEdit::singleline(&mut self.ecash.send_amount)
                                            .desired_width(input_w)
                                            .font(FontId::new(20.0, font_semibold()))
                                            .margin(Margin::symmetric(12, 10))
                                            .hint_text("0.00 XSL"),
                                    );
                                    if fed.is_some()
                                        && small_pill_button(ui, p, "Max", None, Some(p.accent))
                                            .on_hover_text(format!(
                                                "Send all available ({})",
                                                fmt_xsl_clean(best_max)
                                            ))
                                            .clicked()
                                        && best_max > 0
                                    {
                                        self.ecash.send_amount = format_xsl_plain(best_max);
                                    }
                                },
                            );
                            if let Some(active_fed) = fed {
                                ui.label(
                                    RichText::new(format!(
                                        "Available: {}",
                                        fmt_xsl_clean(active_fed.available_grains)
                                    ))
                                    .font(FontId::new(12.0, FontFamily::Proportional))
                                    .color(p.text_muted),
                                );
                            } else {
                                ui.label(
                                    RichText::new("Join the requested mint first to pay this request.")
                                        .font(FontId::new(12.0, FontFamily::Proportional))
                                        .color(p.text_muted),
                                );
                            }
                        });

                        // Optional Note field
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 6.0;
                            card_eyebrow(ui, p, "Note");
                            ui.add(
                                egui::TextEdit::singleline(&mut self.ecash.send_memo)
                                    .desired_width(f32::INFINITY)
                                    .margin(Margin::symmetric(12, 9))
                                    .hint_text("What's this for? (optional)"),
                            );
                        });

                        // Validation
                        let parsed_amt = if self.ecash.send_amount.trim().is_empty() {
                            None
                        } else {
                            Some(parse_scruples(&self.ecash.send_amount))
                        };
                        let mut validation_err: Option<String> = None;
                        let amt_grains = match &parsed_amt {
                            Some(Ok(g)) if *g == 0 => {
                                validation_err = Some("Enter an amount greater than 0.".into());
                                0
                            }
                            Some(Ok(g)) => {
                                if let Some(active_fed) = fed {
                                    if g.saturating_add(active_fed.swap_fee_grains)
                                        > active_fed.available_grains
                                    {
                                        validation_err = Some(format!(
                                            "Not enough in Spending (available: {}).",
                                            fmt_xsl_clean(active_fed.available_grains)
                                        ));
                                    }
                                }
                                *g
                            }
                            Some(Err(_)) => {
                                validation_err =
                                    Some("Enter a valid number, like 0.25 or 5.".into());
                                0
                            }
                            None => 0,
                        };
                        if self.ecash.send_memo.len() > MAX_MEMO_LEN {
                            validation_err = Some("Note is too long.".into());
                        }

                        // Quiet 1-line muted fee text (no inset box, no grains)
                        if let Some(active_fed) = fed {
                            ui.label(
                                RichText::new(fmt_fee_plain(active_fed.swap_fee_grains))
                                    .font(FontId::new(12.0, FontFamily::Proportional))
                                    .color(p.text_muted),
                            );
                        }

                        if let Some(err) = &validation_err {
                            ui.label(
                                RichText::new(err)
                                    .font(FontId::new(12.5, FontFamily::Proportional))
                                    .color(p.danger),
                            );
                        }

                        let busy = self.ecash.busy_label.is_some();
                        let can_send = !busy
                            && fed.is_some()
                            && unjoined_req.is_none()
                            && amt_grains > 0
                            && validation_err.is_none();
                        if action_button(
                            ui,
                            p,
                            "Create Payment",
                            Some(Icon::Send),
                            ButtonTone::Primary,
                            can_send,
                            true,
                        )
                        .clicked()
                        {
                            if let Some(active_fed) = fed {
                                let memo = self.ecash.send_memo.trim().to_string();
                                self.ecash.send_in_flight = true;
                                self.ecash.send_reclaiming = false;
                                self.ecash.send_command(
                                    EcashCommand::SendToken {
                                        fed_id: active_fed.federation_id.clone(),
                                        amount_grains: amt_grains,
                                        memo: if memo.is_empty() { None } else { Some(memo) },
                                    },
                                    Some("Preparing payment…"),
                                );
                            }
                        }

                        ui.add(
                            egui::Label::new(
                                RichText::new(
                                    "Created payments show a scannable QR code and are saved in your Outbox until claimed so you can re-share or reclaim them anytime.",
                                )
                                .font(FontId::new(11.5, FontFamily::Proportional))
                                .color(p.text_muted),
                            )
                            .wrap(),
                        );
                    });

                    if let Some(url) = open_join_mint_url {
                        self.open_join_mint_modal_with_urls(url);
                    } else if open_mints_tab {
                        self.tab = Tab::Mints;
                    } else if clear_unjoined_req {
                        self.ecash.send_unjoined_request = None;
                        self.ecash.send_amount.clear();
                        self.ecash.send_memo.clear();
                    }

                    if toggle_send_req_cam {
                        if self.ecash.send_req_scanner.is_active() {
                            self.ecash.send_req_scanner.stop();
                        } else {
                            self.stop_all_webcams();
                            self.ecash.send_req_scanner.start(Some(ui.ctx().clone()));
                        }
                    }

                    let unclaimed_cnt = self.ecash.unclaimed_outgoing_count();
                    if unclaimed_cnt > 0 {
                        let unclaimed_amt = self.ecash.unclaimed_outgoing_grains();
                        ui.vertical_centered(|ui| {
                            let resp = ui
                                .add(
                                    egui::Label::new(
                                        RichText::new(format!(
                                            "{unclaimed_cnt} unclaimed payment{} in Outbox ({}) →",
                                            if unclaimed_cnt == 1 { "" } else { "s" },
                                            fmt_xsl_clean(unclaimed_amt)
                                        ))
                                        .font(FontId::new(12.5, font_semibold()))
                                        .color(p.accent),
                                    )
                                    .sense(Sense::click()),
                                )
                                .on_hover_cursor(CursorIcon::PointingHand);
                            if resp.clicked() {
                                self.ecash.activity_filter = ActivityPocketFilter::Spending;
                                self.tab = Tab::Activity;
                            }
                        });
                    }
                });

                ui.add_space(16.0);
            });
    }

    // ------------------------------------------------------------ Receive (Spending)

    /// Handle a QR payload scanned while on Receive → Spending (accepts single or animated chunked
    /// `scashA...` bearer tokens and surfaces helpful cross-type guidance for other Scruple QRs).
    pub(crate) fn apply_receive_ecash_qr(&mut self, qr_text: &str) -> bool {
        let trimmed = qr_text.trim();
        if decode_token_preview(trimmed).is_ok() {
            self.ecash.receive_input = trimmed.to_string();
            self.ecash.receive_auto_join = false;
            self.ecash.receive_scanned_wrong_type = None;
            self.ecash.receive_scanner.stop();
            self.set_ok("Scanned eCash payment ✓");
            true
        } else {
            let hint = classify_non_ecash_qr(trimmed, self.network);
            self.ecash.receive_scanner.notice = Some(hint.user_message());
            self.ecash.receive_scanned_wrong_type = Some(hint);
            false
        }
    }

    /// Strict 4-state Receive Spending view:
    /// Paste/Scan -> Preview & Confirm -> Working -> Received.
    pub(crate) fn render_receive_spending(&mut self, ui: &mut Ui, p: &Palette) {
        // Fulfill one-click Paste button via egui::Event::Paste (bounded timeout so empty clipboard never lingers)
        if let Some(ts) = self.ecash.awaiting_paste {
            if ts.elapsed() > Duration::from_secs(1) {
                self.ecash.awaiting_paste = None;
            } else {
                let pasted = ui.input(|i| {
                    i.events.iter().find_map(|e| {
                        if let egui::Event::Paste(text) = e {
                            Some(text.clone())
                        } else {
                            None
                        }
                    })
                });
                if let Some(text) = pasted {
                    self.ecash.receive_input = text.trim().to_string();
                    self.ecash.receive_auto_join = false;
                    self.ecash.awaiting_paste = None;
                }
            }
        }

        // Poll active webcam QR scanner for incoming eCash payments (supports both static and animated chunked QRs)
        if let Some(qr_text) = self.ecash.receive_scanner.poll_payload(true) {
            self.apply_receive_ecash_qr(&qr_text);
        }

        egui::ScrollArea::vertical()
            .id_salt("receive_spending_scroll")
            .auto_shrink([false; 2])
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 14.0;
                ui.add_space(4.0);

                if self.render_ecash_guards(ui, p) {
                    ui.add_space(16.0);
                    return;
                }

                let ecash_snap = self.ecash.snapshot.clone();

                centered_column(ui, CENTERED_CARD_MAX_W, |ui| {
                    ui.spacing_mut().item_spacing.y = 14.0;
                    self.render_ecash_connection_banners(ui, p);

                    // STATE D — Received
                    if let Some(rec) = self.ecash.last_received.clone() {
                        card(ui, p, |ui| {
                            ui.vertical_centered(|ui| {
                                ui.add_space(22.0);
                                success_check_circle(ui, p);
                                ui.add_space(14.0);
                                ui.label(
                                    RichText::new(format!(
                                        "Received {}",
                                        fmt_xsl_clean(rec.amount_grains)
                                    ))
                                    .font(FontId::new(22.0, font_bold()))
                                    .color(p.text_primary),
                                );
                                if !rec.memo.is_empty() {
                                    ui.add_space(4.0);
                                    ui.label(
                                        RichText::new(&rec.memo)
                                            .font(FontId::new(13.5, FontFamily::Proportional))
                                            .color(p.text_secondary),
                                    );
                                }
                                ui.add_space(4.0);
                                ui.label(
                                    RichText::new(format!("Added to Spending · {}", rec.fed_name))
                                        .font(FontId::new(12.0, FontFamily::Proportional))
                                        .color(p.text_muted),
                                );
                                ui.add_space(20.0);
                                if action_button(
                                    ui,
                                    p,
                                    "Done",
                                    None,
                                    ButtonTone::Primary,
                                    true,
                                    true,
                                )
                                .clicked()
                                {
                                    self.ecash.last_received = None;
                                }
                                ui.add_space(6.0);
                            });
                        });
                        return;
                    }

                    // STATE C — Working
                    if self.ecash.receive_in_flight {
                        card(ui, p, |ui| {
                            ui.vertical_centered(|ui| {
                                ui.add_space(44.0);
                                ui.add(egui::Spinner::new().size(28.0).color(p.accent));
                                ui.add_space(14.0);
                                ui.label(
                                    RichText::new("Receiving payment…")
                                        .font(FontId::new(15.0, font_semibold()))
                                        .color(p.text_primary),
                                );
                                ui.add_space(44.0);
                            });
                        });
                        return;
                    }

                    // Check if user already pasted/scanned a valid payment code -> STATE B
                    let trimmed = self.ecash.receive_input.trim().to_string();
                    let preview_res = if trimmed.is_empty() {
                        None
                    } else {
                        Some(decode_token_preview(&trimmed))
                    };

                    if let Some(Ok(prev)) = preview_res {
                        // STATE B — Preview & Confirm
                        let known_mint = ecash_snap.as_ref().is_some_and(|s| {
                            s.federations.iter().any(|f| f.federation_id == prev.fed_id)
                        });
                        let mint_display = ecash_snap
                            .as_ref()
                            .and_then(|s| {
                                s.federations
                                    .iter()
                                    .find(|f| f.federation_id == prev.fed_id)
                                    .map(|f| f.display_name.clone())
                            })
                            .unwrap_or_else(|| {
                                if prev.gateway_url.is_empty() {
                                    short(&prev.fed_id, 8)
                                } else {
                                    clean_host_label(&prev.gateway_url)
                                }
                            });

                        card(ui, p, |ui| {
                            ui.spacing_mut().item_spacing.y = 14.0;
                            ui.vertical_centered(|ui| {
                                ui.add_space(12.0);
                                ui.label(
                                    RichText::new(fmt_xsl_clean(prev.total_amount_grains))
                                        .font(FontId::new(32.0, font_bold()))
                                        .color(p.text_primary),
                                );
                                if !prev.memo.is_empty() {
                                    ui.add_space(4.0);
                                    ui.label(
                                        RichText::new(&prev.memo)
                                            .font(FontId::new(14.0, FontFamily::Proportional))
                                            .color(p.text_secondary),
                                    );
                                }
                                ui.add_space(4.0);
                                ui.label(
                                    RichText::new(format!("via {mint_display}"))
                                        .font(FontId::new(12.0, FontFamily::Proportional))
                                        .color(p.text_muted),
                                );
                                ui.add_space(8.0);
                            });

                            let raw_gateway_url = prev.gateway_url.trim();
                            let has_gateway_url = !raw_gateway_url.is_empty();

                            if !known_mint {
                                egui::Frame::new()
                                    .fill(p.tint(p.warning))
                                    .stroke(Stroke::new(1.0, p.tint_border(p.warning)))
                                    .corner_radius(CornerRadius::same(8))
                                    .inner_margin(Margin::symmetric(12, 10))
                                    .show(ui, |ui| {
                                        ui.set_width(ui.available_width());
                                        ui.spacing_mut().item_spacing.y = 6.0;
                                        ui.label(
                                            RichText::new("Unknown mint — confirmation required")
                                                .font(FontId::new(12.5, font_semibold()))
                                                .color(p.warning),
                                        );
                                        if has_gateway_url {
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(
                                                        "This payment is from a federation you have not joined yet. No network request has been made. Verify the mint URL below before joining:",
                                                    )
                                                    .font(FontId::new(12.0, FontFamily::Proportional))
                                                    .color(p.text_secondary),
                                                )
                                                .wrap(),
                                            );
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(raw_gateway_url)
                                                        .font(FontId::new(11.5, FontFamily::Monospace))
                                                        .color(p.text_primary),
                                                )
                                                .wrap(),
                                            );
                                        } else {
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(
                                                        "This payment is from an unknown federation and does not include a mint URL. Add the federation manually in Mints before accepting.",
                                                    )
                                                    .font(FontId::new(12.0, FontFamily::Proportional))
                                                    .color(p.text_secondary),
                                                )
                                                .wrap(),
                                            );
                                        }
                                        ui.label(
                                            RichText::new(format!(
                                                "Federation ID: {}",
                                                short(&prev.fed_id, 12)
                                            ))
                                            .font(FontId::new(11.0, FontFamily::Monospace))
                                            .color(p.text_muted),
                                        )
                                        .on_hover_text(&prev.fed_id);
                                    });

                                if has_gateway_url {
                                    ui.checkbox(
                                        &mut self.ecash.receive_auto_join,
                                        format!(
                                            "I trust this mint URL and want to join {mint_display} to accept this payment"
                                        ),
                                    );
                                }
                            }

                            let is_htlc_locked = prev.has_htlc_lock();
                            if is_htlc_locked {
                                let lock_title = if prev.has_sha256_htlc_lock() {
                                    "SHA-256 HTLC payment (0x03) — preimage required"
                                } else {
                                    "HTLC-locked payment (0x02) — preimage required"
                                };
                                egui::Frame::new()
                                    .fill(p.tint(p.info))
                                    .stroke(Stroke::new(1.0, p.tint_border(p.info)))
                                    .corner_radius(CornerRadius::same(8))
                                    .inner_margin(Margin::symmetric(12, 10))
                                    .show(ui, |ui| {
                                        ui.set_width(ui.available_width());
                                        ui.spacing_mut().item_spacing.y = 4.0;
                                        ui.label(
                                            RichText::new(lock_title)
                                                .font(FontId::new(12.5, font_semibold()))
                                                .color(p.info),
                                        );
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(
                                                    "This payment is hash-time-locked and cannot be accepted as a plain bearer payment in the GUI. Use the CLI to claim it with the secret preimage (`scruple ecash htlc-claim --token <TOKEN> --preimage <HEX>`) or refund it after locktime expiry (`scruple ecash htlc-refund --token <TOKEN>`).",
                                                )
                                                .font(FontId::new(12.0, FontFamily::Proportional))
                                                .color(p.text_secondary),
                                            )
                                            .wrap(),
                                        );
                                    });
                            }

                            let busy = self.ecash.busy_label.is_some();
                            let can_claim = !busy
                                && !is_htlc_locked
                                && (known_mint || (has_gateway_url && self.ecash.receive_auto_join));
                            let accept_label = if known_mint {
                                format!("Accept {}", fmt_xsl_clean(prev.total_amount_grains))
                            } else {
                                format!(
                                    "Join Mint & Accept {}",
                                    fmt_xsl_clean(prev.total_amount_grains)
                                )
                            };
                            if action_button(
                                ui,
                                p,
                                &accept_label,
                                Some(Icon::Check),
                                ButtonTone::Primary,
                                can_claim,
                                true,
                            )
                            .clicked()
                            {
                                let tok = Zeroizing::new(trimmed.clone());
                                let auto_join = !known_mint && self.ecash.receive_auto_join;
                                self.ecash.receive_auto_join = false;
                                self.ecash.receive_in_flight = true;
                                self.ecash.send_command(
                                    EcashCommand::ReceiveToken {
                                        raw_token: tok,
                                        auto_join,
                                    },
                                    Some("Receiving payment…"),
                                );
                            }

                            ui.vertical_centered(|ui| {
                                if action_button(
                                    ui,
                                    p,
                                    "Cancel",
                                    None,
                                    ButtonTone::Subtle,
                                    true,
                                    false,
                                )
                                .clicked()
                                {
                                    self.ecash.receive_input.zeroize();
                                    self.ecash.receive_input.clear();
                                    self.ecash.receive_auto_join = false;
                                }
                            });
                        });
                        return;
                    }

                    // STATE A — Paste or Scan
                    card(ui, p, |ui| {
                        ui.spacing_mut().item_spacing.y = 14.0;
                        ui.add(
                            egui::Label::new(
                                RichText::new(
                                    "Paste a payment code from someone, or scan their QR code.",
                                )
                                .font(FontId::new(13.5, FontFamily::Proportional))
                                .color(p.text_secondary),
                            )
                            .wrap(),
                        );

                        ui.add(
                            egui::TextEdit::multiline(&mut self.ecash.receive_input)
                                .desired_width(f32::INFINITY)
                                .desired_rows(3)
                                .margin(Margin::symmetric(12, 10))
                                .hint_text("Paste payment code…"),
                        );

                        if matches!(preview_res, Some(Err(_))) {
                            toolbar_row(
                                ui,
                                22.0,
                                70.0,
                                |ui| {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(
                                                "That doesn't look like a valid payment code.",
                                            )
                                            .font(FontId::new(12.0, FontFamily::Proportional))
                                            .color(p.danger),
                                        )
                                        .wrap(),
                                    );
                                },
                                |ui| {
                                    if small_pill_button(ui, p, "Clear", Some(Icon::Close), None)
                                        .clicked()
                                    {
                                        self.ecash.receive_input.zeroize();
                                        self.ecash.receive_input.clear();
                                        self.ecash.receive_auto_join = false;
                                    }
                                },
                            );
                        }

                        let mut toggle_recv_cam = false;
                        let mut jump_send_chain: Option<crate::qr_uri::ParsedChainQr> = None;
                        let mut jump_send_ecash: Option<ParsedEcashRequest> = None;

                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing = Vec2::new(10.0, 8.0);
                            if action_button(
                                ui,
                                p,
                                "Paste",
                                Some(Icon::Copy),
                                ButtonTone::Secondary,
                                true,
                                false,
                            )
                            .clicked()
                            {
                                self.ecash.awaiting_paste = Some(Instant::now());
                                ui.ctx()
                                    .send_viewport_cmd(egui::ViewportCommand::RequestPaste);
                            }
                            if is_webcam_supported() {
                                let cam_on = self.ecash.receive_scanner.is_active();
                                if action_button(
                                    ui,
                                    p,
                                    if cam_on { "Stop Camera" } else { "Scan QR" },
                                    Some(Icon::Qr),
                                    if cam_on {
                                        ButtonTone::Danger
                                    } else {
                                        ButtonTone::Primary
                                    },
                                    true,
                                    false,
                                )
                                .on_hover_text(
                                    "Scan an eCash payment QR code (supports both static and animated QR codes)",
                                )
                                .clicked()
                                {
                                    toggle_recv_cam = true;
                                }
                            }
                        });

                        if self.ecash.receive_scanner.is_visible() {
                            render_inline_webcam_scanner(
                                ui,
                                p,
                                &mut self.ecash.receive_scanner,
                                "ecash_receive_qr",
                                "Hold the sender's eCash payment QR 6–12 inches from the camera (supports animated multi-frame QRs). Closes automatically once scanned.",
                            );
                            if let Some(hint) = self.ecash.receive_scanned_wrong_type.clone() {
                                match hint {
                                    NonEcashQrHint::ChainAddress(parsed)
                                        if small_pill_button(
                                            ui,
                                            p,
                                            "Switch to Send → Saving",
                                            Some(Icon::Send),
                                            Some(p.info),
                                        )
                                        .clicked() =>
                                    {
                                        jump_send_chain = Some(parsed);
                                    }
                                    NonEcashQrHint::EcashRequest(req)
                                        if small_pill_button(
                                            ui,
                                            p,
                                            "Switch to Send → Spending",
                                            Some(Icon::Bolt),
                                            Some(p.accent),
                                        )
                                        .clicked() =>
                                    {
                                        jump_send_ecash = Some(req);
                                    }
                                    _ => {}
                                }
                            }
                        }

                        if toggle_recv_cam {
                            if self.ecash.receive_scanner.is_active() {
                                self.ecash.receive_scanner.stop();
                                self.ecash.receive_scanned_wrong_type = None;
                            } else {
                                self.stop_all_webcams();
                                self.ecash.receive_scanner.start(Some(ui.ctx().clone()));
                            }
                        }
                        if let Some(parsed) = jump_send_chain {
                            self.stop_all_webcams();
                            self.view.send_to = parsed.address;
                            if let Some(amt) = parsed.amount_input {
                                self.view.send_amount = amt;
                                self.view.send_max = false;
                            }
                            self.ecash.send_pocket = MoneyPocket::Saving;
                            self.tab = Tab::Send;
                        } else if let Some(req) = jump_send_ecash {
                            self.stop_all_webcams();
                            self.apply_ecash_payment_request(&req);
                            self.ecash.send_pocket = MoneyPocket::Spending;
                            self.tab = Tab::Send;
                        }
                    });
                });

                ui.add_space(16.0);
            });
    }

    // ------------------------------------------------------------ Tab::Transfer (Move Money)

    /// Dedicated Saving <-> Spending transfer workspace modeled after simple banking transfers.
    pub(crate) fn tab_transfer(&mut self, ui: &mut Ui, l1_snap: &UiSnapshot, p: &Palette) {
        egui::ScrollArea::vertical()
            .id_salt("move_money_scroll")
            .auto_shrink([false; 2])
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 14.0;
                ui.add_space(4.0);

                if self.render_ecash_guards(ui, p) {
                    ui.add_space(16.0);
                    return;
                }

                let ecash_snap = self.ecash.snapshot.clone();
                let feds: Vec<FederationSummary> = ecash_snap
                    .as_ref()
                    .map(|s| s.federations.clone())
                    .unwrap_or_default();

                centered_column(ui, CENTERED_CARD_MAX_W, |ui| {
                    ui.spacing_mut().item_spacing.y = 14.0;
                    self.render_ecash_connection_banners(ui, p);

                    if feds.is_empty() {
                        self.render_no_mint_card(ui, p);
                        return;
                    }

                    // Determine focused in-progress transfer (if any)
                    let focused_deposit: Option<PendingDepositView> =
                        ecash_snap.as_ref().and_then(|es| {
                            self.ecash.active_deposit_quote_id.as_ref().and_then(|qid| {
                                es.pending_deposits
                                    .iter()
                                    .find(|d| {
                                        &d.quote_id == qid
                                            && self.is_deposit_visible_inflight(d, Some(l1_snap))
                                    })
                                    .cloned()
                            })
                        });
                    if self.ecash.active_deposit_quote_id.is_some() && focused_deposit.is_none() {
                        self.ecash.active_deposit_quote_id = None;
                        self.ecash.deposit_show_external = false;
                    }
                    let focused_withdrawal: Option<PendingWithdrawalView> =
                        ecash_snap.as_ref().and_then(|es| {
                            self.ecash
                                .active_withdrawal_quote_id
                                .as_ref()
                                .and_then(|qid| {
                                    es.pending_withdrawals
                                        .iter()
                                        .find(|w| &w.quote_id == qid)
                                        .cloned()
                                })
                        });

                    if let Some(done) = self.ecash.last_completed_transfer.clone() {
                        self.render_transfer_completed_card(ui, &done, p);
                    } else if self.ecash.transfer_in_flight {
                        let msg = match self.ecash.transfer_dir {
                            TransferDirection::Deposit => "Preparing transfer…",
                            TransferDirection::Withdraw => "Sending to Saving…",
                        };
                        card(ui, p, |ui| {
                            ui.vertical_centered(|ui| {
                                ui.add_space(44.0);
                                ui.add(egui::Spinner::new().size(28.0).color(p.accent));
                                ui.add_space(14.0);
                                ui.label(
                                    RichText::new(msg)
                                        .font(FontId::new(15.0, font_semibold()))
                                        .color(p.text_primary),
                                );
                                ui.add_space(44.0);
                            });
                        });
                    } else if let Some(dep) = &focused_deposit {
                        self.render_transfer_active_deposit_card(ui, l1_snap, dep, p);
                    } else if let Some(wd) = &focused_withdrawal {
                        self.render_transfer_active_withdrawal_card(ui, wd, p);
                    } else {
                        self.render_transfer_compose_card(ui, l1_snap, &feds, p);
                    }

                    // Other active in-flight transfers (ONLY shown if any exist)
                    let (visible_deps, visible_wds) =
                        self.visible_inflight_transfers(Some(l1_snap));
                    let focused_dep_id = focused_deposit.as_ref().map(|d| d.quote_id.as_str());
                    let focused_wd_id = focused_withdrawal.as_ref().map(|w| w.quote_id.as_str());
                    let other_deps: Vec<PendingDepositView> = visible_deps
                        .into_iter()
                        .filter(|d| focused_dep_id != Some(d.quote_id.as_str()))
                        .collect();
                    let other_wds: Vec<PendingWithdrawalView> = visible_wds
                        .into_iter()
                        .filter(|w| focused_wd_id != Some(w.quote_id.as_str()))
                        .collect();

                    if !other_deps.is_empty() || !other_wds.is_empty() {
                        self.render_inflight_transfer_rows_card(
                            ui,
                            l1_snap,
                            &other_deps,
                            &other_wds,
                            p,
                        );
                    }
                });

                ui.add_space(16.0);
            });
    }

    fn render_transfer_completed_card(
        &mut self,
        ui: &mut Ui,
        done: &crate::ecash::CompletedTransferNotice,
        p: &Palette,
    ) {
        let headline = match done.direction {
            TransferDirection::Deposit => {
                format!("Added {} to Spending", fmt_xsl_clean(done.amount_grains))
            }
            TransferDirection::Withdraw => {
                format!("Sent {} to Saving", fmt_xsl_clean(done.amount_grains))
            }
        };
        card(ui, p, |ui| {
            ui.vertical_centered(|ui| {
                ui.add_space(22.0);
                success_check_circle(ui, p);
                ui.add_space(14.0);
                ui.label(
                    RichText::new(headline)
                        .font(FontId::new(21.0, font_bold()))
                        .color(p.text_primary),
                );
                ui.add_space(18.0);
                if action_button(ui, p, "Done", None, ButtonTone::Primary, true, true).clicked() {
                    self.ecash.last_completed_transfer = None;
                }
                ui.add_space(6.0);
            });
        });
    }

    fn render_transfer_compose_card(
        &mut self,
        ui: &mut Ui,
        l1_snap: &UiSnapshot,
        feds: &[FederationSummary],
        p: &Palette,
    ) {
        let busy = self.ecash.busy_label.is_some();
        let dir = self.ecash.transfer_dir;
        let saving_spendable = l1_snap.wallet_balance.map(|b| b.spendable).unwrap_or(0);

        let selected_id = match dir {
            TransferDirection::Deposit => self
                .ecash
                .deposit_fed_id
                .clone()
                .filter(|id| feds.iter().any(|f| &f.federation_id == id))
                .unwrap_or_else(|| feds[0].federation_id.clone()),
            TransferDirection::Withdraw => self
                .ecash
                .withdraw_fed_id
                .clone()
                .filter(|id| feds.iter().any(|f| &f.federation_id == id))
                .unwrap_or_else(|| feds[0].federation_id.clone()),
        };
        match dir {
            TransferDirection::Deposit => self.ecash.deposit_fed_id = Some(selected_id.clone()),
            TransferDirection::Withdraw => self.ecash.withdraw_fed_id = Some(selected_id.clone()),
        }
        let fed = feds
            .iter()
            .find(|f| f.federation_id == selected_id)
            .cloned()
            .unwrap_or_else(|| feds[0].clone());

        card(ui, p, |ui| {
            ui.spacing_mut().item_spacing.y = 14.0;

            // Clean From / Swap / To header
            let (from_lbl, to_lbl, from_avail) = match dir {
                TransferDirection::Deposit => ("Saving", "Spending", saving_spendable),
                TransferDirection::Withdraw => ("Spending", "Saving", fed.available_grains),
            };

            inset_well(ui, p, |ui| {
                toolbar_row(
                    ui,
                    32.0,
                    90.0,
                    |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing = Vec2::new(8.0, 4.0);
                            ui.label(
                                RichText::new("From:")
                                    .font(FontId::new(13.0, FontFamily::Proportional))
                                    .color(p.text_muted),
                            );
                            ui.label(
                                RichText::new(from_lbl)
                                    .font(FontId::new(15.0, font_bold()))
                                    .color(p.text_primary),
                            );
                            ui.label(
                                RichText::new("→")
                                    .font(FontId::new(14.0, font_semibold()))
                                    .color(p.accent),
                            );
                            ui.label(
                                RichText::new("To:")
                                    .font(FontId::new(13.0, FontFamily::Proportional))
                                    .color(p.text_muted),
                            );
                            ui.label(
                                RichText::new(to_lbl)
                                    .font(FontId::new(15.0, font_bold()))
                                    .color(p.text_primary),
                            );
                        });
                    },
                    |ui| {
                        if small_pill_button(
                            ui,
                            p,
                            "Swap",
                            Some(Icon::ArrowLeftRight),
                            Some(p.accent),
                        )
                        .on_hover_text("Switch transfer direction")
                        .clicked()
                        {
                            self.ecash.transfer_dir = match dir {
                                TransferDirection::Deposit => TransferDirection::Withdraw,
                                TransferDirection::Withdraw => TransferDirection::Deposit,
                            };
                        }
                    },
                );
            });

            // Mint picker ONLY if more than one mint is joined
            if feds.len() > 1 {
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 6.0;
                    card_eyebrow(
                        ui,
                        p,
                        if dir == TransferDirection::Deposit {
                            "Spending Mint"
                        } else {
                            "From Mint"
                        },
                    );
                    egui::ComboBox::from_id_salt("move_money_mint_picker")
                        .selected_text(format!(
                            "{} ({})",
                            fed.display_name,
                            fmt_xsl_clean(fed.available_grains)
                        ))
                        .width(ui.available_width())
                        .show_ui(ui, |ui| {
                            for f in feds {
                                let lbl = format!(
                                    "{} · {}",
                                    f.display_name,
                                    fmt_xsl_clean(f.available_grains)
                                );
                                if ui
                                    .selectable_label(f.federation_id == selected_id, lbl)
                                    .clicked()
                                {
                                    match dir {
                                        TransferDirection::Deposit => {
                                            self.ecash.deposit_fed_id =
                                                Some(f.federation_id.clone());
                                        }
                                        TransferDirection::Withdraw => {
                                            self.ecash.withdraw_fed_id =
                                                Some(f.federation_id.clone());
                                        }
                                    }
                                }
                            }
                        });
                });
            }

            match dir {
                TransferDirection::Deposit => {
                    let min_dep = fed.min_mint_grains.max(DUST_FLOOR);
                    let remaining_cap = fed
                        .soft_balance_cap_grains
                        .saturating_sub(fed.available_grains);
                    let max_dep = {
                        // Reserve a modest buffer for the L1 fee so "Max" succeeds cleanly
                        let l1_safe = saving_spendable.saturating_sub(20_000);
                        if fed.max_mint_grains > 0 {
                            l1_safe.min(fed.max_mint_grains)
                        } else {
                            l1_safe
                        }
                    };

                    // Amount input + Max
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 6.0;
                        card_eyebrow(ui, p, "Amount");
                        let max_btn_w = 56.0_f32;
                        let input_w = (ui.available_width() - max_btn_w - 8.0).max(120.0);
                        ui.allocate_ui_with_layout(
                            Vec2::new(ui.available_width(), 44.0),
                            Layout::left_to_right(Align::Center),
                            |ui| {
                                ui.spacing_mut().item_spacing.x = 8.0;
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.ecash.deposit_amount)
                                        .desired_width(input_w)
                                        .font(FontId::new(20.0, font_semibold()))
                                        .margin(Margin::symmetric(12, 10))
                                        .hint_text("0.00 XSL"),
                                );
                                if small_pill_button(ui, p, "Max", None, Some(p.accent))
                                    .on_hover_text(format!(
                                        "Fill available Saving balance ({})",
                                        fmt_xsl_clean(max_dep)
                                    ))
                                    .clicked()
                                    && max_dep > 0
                                {
                                    self.ecash.deposit_amount = format_xsl_plain(max_dep);
                                }
                            },
                        );
                        ui.label(
                            RichText::new(format!(
                                "Available in Saving: {}",
                                fmt_xsl_clean(from_avail)
                            ))
                            .font(FontId::new(12.0, FontFamily::Proportional))
                            .color(p.text_muted),
                        );
                    });

                    let mut val_err: Option<String> = None;
                    let mut cap_warn: Option<String> = None;
                    let amt_grains = if self.ecash.deposit_amount.trim().is_empty() {
                        0
                    } else {
                        match parse_scruples(&self.ecash.deposit_amount) {
                            Ok(g) if g < min_dep => {
                                val_err = Some(format!(
                                    "Minimum transfer is {}.",
                                    fmt_xsl_clean(min_dep)
                                ));
                                g
                            }
                            Ok(g) if fed.max_mint_grains > 0 && g > fed.max_mint_grains => {
                                val_err = Some(format!(
                                    "Maximum single transfer is {}.",
                                    fmt_xsl_clean(fed.max_mint_grains)
                                ));
                                g
                            }
                            Ok(g) => {
                                if g > remaining_cap {
                                    cap_warn = Some(format!(
                                        "Above your {} Spending balance limit (you can adjust it in Mints).",
                                        fmt_xsl_clean(fed.soft_balance_cap_grains)
                                    ));
                                }
                                g
                            }
                            Err(_) => {
                                val_err = Some("Enter a valid number, like 1 or 0.5.".into());
                                0
                            }
                        }
                    };

                    let confs = fed.standard_confirmations.max(1);
                    ui.label(
                        RichText::new(format!(
                            "Usually arrives in ~{confs} block{}",
                            if confs == 1 { "" } else { "s" }
                        ))
                        .font(FontId::new(12.0, FontFamily::Proportional))
                        .color(p.text_muted),
                    );

                    if let Some(err) = &val_err {
                        ui.label(
                            RichText::new(err)
                                .font(FontId::new(12.5, FontFamily::Proportional))
                                .color(p.danger),
                        );
                    } else if let Some(warn) = &cap_warn {
                        ui.add(
                            egui::Label::new(
                                RichText::new(warn)
                                    .font(FontId::new(12.0, FontFamily::Proportional))
                                    .color(p.warning),
                            )
                            .wrap(),
                        );
                    }

                    let can_go = !busy && amt_grains >= min_dep && val_err.is_none();
                    if action_button(
                        ui,
                        p,
                        "Move to Spending",
                        Some(Icon::ArrowLeftRight),
                        ButtonTone::Primary,
                        can_go,
                        true,
                    )
                    .clicked()
                    {
                        self.ecash.transfer_in_flight = true;
                        self.ecash.send_command(
                            EcashCommand::CreateDepositQuote {
                                fed_id: fed.federation_id.clone(),
                                amount_grains: amt_grains,
                            },
                            Some("Preparing transfer…"),
                        );
                    }
                }

                TransferDirection::Withdraw => {
                    let wd_max_quote = self.ecash.max_quotes.get(&fed.federation_id).map(|q| {
                        match self.ecash.withdraw_speed {
                            MeltSpeed::Batched => q.withdraw_batched,
                            MeltSpeed::Immediate => q.withdraw_immediate,
                        }
                    });
                    let fee_reserve = wd_max_quote.map(|q| q.fee_grains).unwrap_or_else(|| {
                        match self.ecash.withdraw_speed {
                            MeltSpeed::Batched => fed.min_melt_fee_reserve_grains,
                            MeltSpeed::Immediate => {
                                fed.min_melt_fee_reserve_grains.saturating_mul(2)
                            }
                        }
                    });
                    let max_wd_now = wd_max_quote
                        .map(|q| q.max_grains)
                        .unwrap_or_else(|| fed.available_grains.saturating_sub(fee_reserve));
                    let max_wd_best = wd_max_quote
                        .map(|q| q.max_after_consolidation_grains.max(q.max_grains))
                        .unwrap_or(max_wd_now);

                    // Amount input + Max
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 6.0;
                        card_eyebrow(ui, p, "Amount");
                        let max_btn_w = 56.0_f32;
                        let input_w = (ui.available_width() - max_btn_w - 8.0).max(120.0);
                        ui.allocate_ui_with_layout(
                            Vec2::new(ui.available_width(), 44.0),
                            Layout::left_to_right(Align::Center),
                            |ui| {
                                ui.spacing_mut().item_spacing.x = 8.0;
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.ecash.withdraw_amount)
                                        .desired_width(input_w)
                                        .font(FontId::new(20.0, font_semibold()))
                                        .margin(Margin::symmetric(12, 10))
                                        .hint_text("0.00 XSL"),
                                );
                                if small_pill_button(ui, p, "Max", None, Some(p.accent))
                                    .on_hover_text(format!(
                                        "Move all available ({})",
                                        fmt_xsl_clean(max_wd_best)
                                    ))
                                    .clicked()
                                    && max_wd_best > 0
                                {
                                    self.ecash.withdraw_amount = format_xsl_plain(max_wd_best);
                                }
                            },
                        );
                        ui.label(
                            RichText::new(format!(
                                "Available in Spending: {}",
                                fmt_xsl_clean(from_avail)
                            ))
                            .font(FontId::new(12.0, FontFamily::Proportional))
                            .color(p.text_muted),
                        );
                    });

                    // Quiet destination summary + collapsible Options
                    let dest_text = match self.ecash.withdraw_dest_mode {
                        WithdrawDestMode::MySavingWallet => "To: Your Saving account".into(),
                        WithdrawDestMode::CustomAddress => {
                            let raw = self.ecash.withdraw_custom_addr.trim();
                            if raw.is_empty() {
                                "To: Different address (enter below)".into()
                            } else {
                                let display = crate::format_display_address(self.network, raw);
                                format!("To: {}", short(&display, 10))
                            }
                        }
                    };
                    ui.label(
                        RichText::new(dest_text)
                            .font(FontId::new(12.5, FontFamily::Proportional))
                            .color(p.text_secondary),
                    );

                    subtle_disclosure(ui, p, "Options", &mut self.ecash.withdraw_options_open);

                    let mut addr_err: Option<String> = None;
                    let mut custom_addr: Option<String> = None;
                    let mut is_legacy_custom_addr = false;
                    let dest_ready: bool;

                    // Handle Paste & Scan QR for custom withdrawal destination address
                    if self.ecash.withdraw_options_open
                        && self.ecash.withdraw_dest_mode == WithdrawDestMode::CustomAddress
                    {
                        if let Some(ts) = self.ecash.withdraw_awaiting_paste {
                            if ts.elapsed() > Duration::from_secs(1) {
                                self.ecash.withdraw_awaiting_paste = None;
                            } else {
                                let pasted = ui.input(|i| {
                                    i.events.iter().find_map(|e| {
                                        if let egui::Event::Paste(text) = e {
                                            Some(text.clone())
                                        } else {
                                            None
                                        }
                                    })
                                });
                                if let Some(text) = pasted {
                                    self.ecash.withdraw_awaiting_paste = None;
                                    match parse_chain_payment_qr(&text, self.network) {
                                        Ok(parsed) => {
                                            self.ecash.withdraw_custom_addr =
                                                format_address_bech32m(
                                                    self.network,
                                                    parsed.version,
                                                    &parsed.addr_hash,
                                                );
                                            if let Some(amt) = parsed.amount_input {
                                                self.ecash.withdraw_amount = amt;
                                            }
                                            self.set_ok("Pasted destination address ✓");
                                        }
                                        Err(e) => {
                                            self.ecash.withdraw_custom_addr =
                                                text.trim().to_string();
                                            self.set_err(e.user_message());
                                        }
                                    }
                                }
                            }
                        }

                        if let Some(raw_qr) = self.ecash.withdraw_addr_scanner.poll_payload(false) {
                            match parse_chain_payment_qr(&raw_qr, self.network) {
                                Ok(parsed) => {
                                    self.ecash.withdraw_custom_addr = format_address_bech32m(
                                        self.network,
                                        parsed.version,
                                        &parsed.addr_hash,
                                    );
                                    if let Some(amt) = parsed.amount_input {
                                        self.ecash.withdraw_amount = amt;
                                    }
                                    self.ecash.withdraw_addr_scanner.stop();
                                    self.set_ok("Scanned destination address ✓");
                                }
                                Err(e) => {
                                    self.ecash.withdraw_addr_scanner.notice =
                                        Some(e.user_message());
                                }
                            }
                        }

                        if let Some(parsed) = maybe_extract_chain_uri_input(
                            &self.ecash.withdraw_custom_addr,
                            self.network,
                        ) {
                            self.ecash.withdraw_custom_addr = format_address_bech32m(
                                self.network,
                                parsed.version,
                                &parsed.addr_hash,
                            );
                            if let Some(amt) = parsed.amount_input {
                                self.ecash.withdraw_amount = amt;
                            }
                        }
                    }

                    let mut toggle_wd_cam = false;
                    if self.ecash.withdraw_options_open {
                        inset_well(ui, p, |ui| {
                            ui.spacing_mut().item_spacing.y = 10.0;
                            let mut use_custom =
                                self.ecash.withdraw_dest_mode == WithdrawDestMode::CustomAddress;
                            if ui
                                .checkbox(&mut use_custom, "Send to a different address")
                                .changed()
                            {
                                self.ecash.withdraw_dest_mode = if use_custom {
                                    WithdrawDestMode::CustomAddress
                                } else {
                                    WithdrawDestMode::MySavingWallet
                                };
                            }
                            if use_custom {
                                let hrp_hint = match self.network {
                                    Network::Testnet => "txsl1…",
                                    Network::Devnet => "dxsl1…",
                                    Network::Mainnet => "xsl1…",
                                };
                                ui.add(
                                    egui::TextEdit::singleline(
                                        &mut self.ecash.withdraw_custom_addr,
                                    )
                                    .desired_width(f32::INFINITY)
                                    .font(FontId::new(12.5, FontFamily::Monospace))
                                    .margin(Margin::symmetric(10, 8))
                                    .hint_text(format!("Enter address ({hrp_hint})")),
                                );
                                ui.horizontal_wrapped(|ui| {
                                    ui.spacing_mut().item_spacing = Vec2::new(8.0, 6.0);
                                    if small_pill_button(ui, p, "Paste", Some(Icon::Copy), None)
                                        .clicked()
                                    {
                                        self.ecash.withdraw_awaiting_paste = Some(Instant::now());
                                        ui.ctx()
                                            .send_viewport_cmd(egui::ViewportCommand::RequestPaste);
                                    }
                                    if is_webcam_supported() {
                                        let cam_on = self.ecash.withdraw_addr_scanner.is_active();
                                        if small_pill_button(
                                            ui,
                                            p,
                                            if cam_on { "Stop Camera" } else { "Scan QR" },
                                            Some(Icon::Qr),
                                            Some(if cam_on { p.danger } else { p.accent }),
                                        )
                                        .clicked()
                                        {
                                            toggle_wd_cam = true;
                                        }
                                    }
                                    if !self.ecash.withdraw_custom_addr.trim().is_empty()
                                        && small_pill_button(
                                            ui,
                                            p,
                                            "Clear",
                                            Some(Icon::Close),
                                            None,
                                        )
                                        .clicked()
                                    {
                                        self.ecash.withdraw_custom_addr.clear();
                                    }
                                });
                                if self.ecash.withdraw_addr_scanner.is_visible() {
                                    render_inline_webcam_scanner(
                                        ui,
                                        p,
                                        &mut self.ecash.withdraw_addr_scanner,
                                        "ecash_withdraw_addr_qr",
                                        "Hold a Scruple on-chain address QR 6–12 inches from the camera.",
                                    );
                                }
                            }
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing = Vec2::new(10.0, 6.0);
                                ui.label(
                                    RichText::new("Priority")
                                        .font(FontId::new(12.5, font_semibold()))
                                        .color(p.text_secondary),
                                );
                                segmented_control(
                                    ui,
                                    p,
                                    &mut self.ecash.withdraw_speed,
                                    &[
                                        (MeltSpeed::Batched, "Standard"),
                                        (MeltSpeed::Immediate, "Fast"),
                                    ],
                                );
                            });
                        });
                    }
                    if toggle_wd_cam {
                        if self.ecash.withdraw_addr_scanner.is_active() {
                            self.ecash.withdraw_addr_scanner.stop();
                        } else {
                            self.stop_all_webcams();
                            self.ecash
                                .withdraw_addr_scanner
                                .start(Some(ui.ctx().clone()));
                        }
                    }

                    // Validate custom address even if Options was closed after typing
                    match self.ecash.withdraw_dest_mode {
                        WithdrawDestMode::MySavingWallet => {
                            dest_ready = self.is_wallet_open();
                            if !dest_ready {
                                addr_err = Some("Open a wallet first.".into());
                            }
                        }
                        WithdrawDestMode::CustomAddress => {
                            let raw = self.ecash.withdraw_custom_addr.trim();
                            if raw.is_empty() {
                                dest_ready = false;
                            } else {
                                match parse_address_for_network(raw, self.network) {
                                    Ok((ver, hash, is_legacy)) => {
                                        dest_ready = true;
                                        is_legacy_custom_addr = is_legacy;
                                        custom_addr =
                                            Some(format_address_bech32m(self.network, ver, &hash));
                                    }
                                    Err(e) if e.contains("address network mismatch") => {
                                        dest_ready = false;
                                        addr_err = Some(e);
                                    }
                                    Err(_) => {
                                        dest_ready = false;
                                        addr_err = Some("That address doesn't look valid.".into());
                                    }
                                }
                            }
                        }
                    }

                    let min_melt = fed.min_melt_grains.max(DUST_FLOOR);
                    let mut val_err = addr_err;
                    let amt_grains = if self.ecash.withdraw_amount.trim().is_empty() {
                        0
                    } else {
                        match parse_scruples(&self.ecash.withdraw_amount) {
                            Ok(g) if g < min_melt => {
                                val_err = Some(format!(
                                    "Minimum transfer is {}.",
                                    fmt_xsl_clean(min_melt)
                                ));
                                g
                            }
                            Ok(g) if fed.max_melt_grains > 0 && g > fed.max_melt_grains => {
                                val_err = Some(format!(
                                    "Maximum single transfer is {}.",
                                    fmt_xsl_clean(fed.max_melt_grains)
                                ));
                                g
                            }
                            Ok(g) if g.saturating_add(fee_reserve) > fed.available_grains => {
                                val_err = Some(format!(
                                    "Not enough in Spending (available: {}).",
                                    fmt_xsl_clean(fed.available_grains)
                                ));
                                g
                            }
                            Ok(g) => g,
                            Err(_) => {
                                val_err = Some("Enter a valid number, like 1 or 0.5.".into());
                                0
                            }
                        }
                    };

                    // Quiet 1-line fee summary
                    ui.label(
                        RichText::new(format!(
                            "Estimated {}",
                            fmt_fee_plain(fee_reserve).replacen("Fee:", "fee:", 1)
                        ))
                        .font(FontId::new(12.0, FontFamily::Proportional))
                        .color(p.text_muted),
                    );

                    if let Some(err) = &val_err {
                        ui.add(
                            egui::Label::new(
                                RichText::new(err)
                                    .font(FontId::new(12.5, FontFamily::Proportional))
                                    .color(p.danger),
                            )
                            .wrap(),
                        );
                    } else if is_legacy_custom_addr {
                        ui.add(
                            egui::Label::new(
                                RichText::new(
                                    "Legacy address format (no typo checksum) — withdrawal is supported, double-check carefully.",
                                )
                                .font(FontId::new(11.5, FontFamily::Proportional))
                                .color(p.warning),
                            )
                            .wrap(),
                        );
                    }

                    let can_wd = !busy && amt_grains >= min_melt && dest_ready && val_err.is_none();
                    if action_button(
                        ui,
                        p,
                        "Move to Saving",
                        Some(Icon::ArrowUpRight),
                        ButtonTone::Primary,
                        can_wd,
                        true,
                    )
                    .clicked()
                    {
                        let resolved_addr = match self.ecash.withdraw_dest_mode {
                            WithdrawDestMode::MySavingWallet => {
                                self.derive_and_persist_withdrawal_address(l1_snap)
                            }
                            WithdrawDestMode::CustomAddress => custom_addr
                                .ok_or_else(|| "Enter a valid destination address.".to_string()),
                        };
                        match resolved_addr {
                            Ok(target_addr) => {
                                self.ecash.transfer_in_flight = true;
                                self.ecash.send_command(
                                    EcashCommand::WithdrawMelt {
                                        fed_id: fed.federation_id.clone(),
                                        l1_address: target_addr,
                                        amount_grains: amt_grains,
                                        speed: self.ecash.withdraw_speed,
                                    },
                                    Some("Sending to Saving…"),
                                );
                            }
                            Err(e) => self.set_err(e),
                        }
                    }
                }
            }
        });
    }

    fn preview_deposit_l1_payment(
        &self,
        l1_snap: &UiSnapshot,
        dep: &PendingDepositView,
    ) -> Result<InlineDepositPreview, String> {
        let (ver, hash, is_legacy) = parse_address_for_network(&dep.address, self.network)
            .map_err(|e| format!("Invalid deposit address: {e}"))?;
        if is_legacy {
            return Err("Deposit address must be a standard Bech32m address.".into());
        }
        let fee_rate = MIN_RELAY_FEE_PER_BYTE;
        let guard = self.active_wallet.lock().unwrap();
        let aw = guard
            .as_ref()
            .ok_or_else(|| "Open a wallet first.".to_string())?;
        let (selected_utxos, preview) = aw
            .wallet
            .select_coins_for_fee_rate(
                &l1_snap.mature_utxos,
                ver,
                hash,
                Some(dep.amount_grains),
                fee_rate,
                None,
            )
            .map_err(|e| e.to_string())?;
        Ok(InlineDepositPreview {
            ver,
            hash,
            selected_utxos,
            preview,
            fee_rate,
        })
    }

    fn render_transfer_active_deposit_card(
        &mut self,
        ui: &mut Ui,
        l1_snap: &UiSnapshot,
        dep: &PendingDepositView,
        p: &Palette,
    ) {
        let busy = self.ecash.busy_label.is_some() || self.ecash.deposit_pay_in_flight;
        let payment_state = self.classify_deposit_l1_payment(dep, Some(l1_snap));
        let is_orphaned_local = matches!(payment_state, DepositL1PaymentState::OrphanedLocal(_));
        let live_txid = match &payment_state {
            DepositL1PaymentState::Live(txid) => Some(txid.clone()),
            _ => None,
        };
        let is_expired_unpaid = dep.state == MintQuoteState::Unpaid
            && matches!(payment_state, DepositL1PaymentState::None)
            && is_deposit_quote_expired(dep);
        let mut open_url: Option<String> = None;

        card(ui, p, |ui| {
            ui.spacing_mut().item_spacing.y = 14.0;

            if dep.state == MintQuoteState::Unpaid
                && matches!(payment_state, DepositL1PaymentState::None)
                && !is_expired_unpaid
            {
                ui.vertical_centered(|ui| {
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(format!(
                            "Move {} to Spending",
                            fmt_xsl_clean(dep.amount_grains)
                        ))
                        .font(FontId::new(20.0, font_bold()))
                        .color(p.text_primary),
                    );
                    ui.label(
                        RichText::new("Confirm to send from your Saving account")
                            .font(FontId::new(12.5, FontFamily::Proportional))
                            .color(p.text_secondary),
                    );
                });

                let connected_peers = l1_snap
                    .peer_infos
                    .len()
                    .max(self.ctx.connected_peer_count());
                let offline_no_peers = self.network != Network::Devnet && connected_peers == 0;

                let preview_res = self.preview_deposit_l1_payment(l1_snap, dep);
                let show_external_panel = match preview_res {
                    Ok(inl) => {
                        inset_well(ui, p, |ui| {
                            ui.spacing_mut().item_spacing.y = 8.0;
                            ui.horizontal(|ui| {
                                ui.label(RichText::new("Amount").color(p.text_secondary));
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    ui.label(
                                        RichText::new(fmt_xsl_clean(inl.preview.send_amount))
                                            .font(FontId::new(13.0, font_semibold()))
                                            .color(p.text_primary),
                                    );
                                });
                            });
                            hairline(ui, p);
                            ui.horizontal(|ui| {
                                ui.label(RichText::new("Network fee").color(p.text_secondary));
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    ui.label(
                                        RichText::new(fmt_xsl_clean(inl.preview.fee))
                                            .font(FontId::new(13.0, FontFamily::Proportional))
                                            .color(p.text_secondary),
                                    );
                                });
                            });
                            hairline(ui, p);
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new("Total from Saving")
                                        .font(FontId::new(13.0, font_semibold()))
                                        .color(p.text_primary),
                                );
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    ui.label(
                                        RichText::new(fmt_xsl_clean(
                                            inl.preview.send_amount.saturating_add(inl.preview.fee),
                                        ))
                                        .font(FontId::new(13.5, font_bold()))
                                        .color(p.text_primary),
                                    );
                                });
                            });
                        });

                        if offline_no_peers {
                            egui::Frame::new()
                                .fill(p.tint(p.warning))
                                .stroke(Stroke::new(1.0, p.tint_border(p.warning)))
                                .corner_radius(CornerRadius::same(8))
                                .inner_margin(Margin::symmetric(12, 9))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(
                                                "Your node has 0 connected peers — wait for peers to connect before moving money from Saving.",
                                            )
                                            .font(FontId::new(12.0, FontFamily::Proportional))
                                            .color(p.warning),
                                        )
                                        .wrap(),
                                    );
                                });
                        }

                        if action_button(
                            ui,
                            p,
                            "Confirm & Send from Saving",
                            Some(Icon::Send),
                            ButtonTone::Primary,
                            !busy && !offline_no_peers,
                            true,
                        )
                        .clicked()
                        {
                            self.execute_deposit_l1_payment(
                                dep.fed_id.clone(),
                                dep.quote_id.clone(),
                                dep.address.clone(),
                                inl.ver,
                                inl.hash,
                                inl.selected_utxos,
                                inl.preview.send_amount,
                                inl.fee_rate,
                                &l1_snap.used_addr_hashes,
                            );
                        }

                        // Quiet collapsible external deposit disclosure
                        subtle_disclosure(
                            ui,
                            p,
                            "Or deposit from an external wallet",
                            &mut self.ecash.deposit_show_external,
                        );
                        self.ecash.deposit_show_external
                    }
                    Err(_) => {
                        ui.add(
                            egui::Label::new(
                                RichText::new(
                                    "Your Saving account doesn't have enough spendable balance right now. You can still fund this transfer from another wallet below.",
                                )
                                .font(FontId::new(12.5, FontFamily::Proportional))
                                .color(p.text_secondary),
                            )
                            .wrap(),
                        );
                        true
                    }
                };

                let mut enlarge_dep_qr: Option<(String, String, u64)> = None;
                if show_external_panel {
                    let dep_addr_url = explorer::address_url(self.network, &dep.address);
                    let dep_addr_tip =
                        explorer::explorer_tooltip("deposit address", &dep_addr_url, self.network);
                    let dep_uri = format_chain_payment_uri(&dep.address, Some(dep.amount_grains));
                    inset_well(ui, p, |ui| {
                        ui.spacing_mut().item_spacing.y = 10.0;
                        ui.vertical_centered(|ui| {
                            let qr_px = (ui.available_width() - 40.0).clamp(150.0, 200.0);
                            if qr_card_clickable(
                                ui,
                                p,
                                &dep_uri,
                                qr_px,
                                "Click to enlarge deposit QR",
                            ) {
                                enlarge_dep_qr =
                                    Some((dep.address.clone(), dep_uri.clone(), dep.amount_grains));
                            }
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new(format!(
                                    "Scan to send {} to this deposit address (click QR to enlarge)",
                                    fmt_xsl_clean(dep.amount_grains)
                                ))
                                .font(FontId::new(11.5, FontFamily::Proportional))
                                .color(p.text_muted),
                            );
                        });
                        if explorer_link_wrap(
                            ui,
                            p,
                            &dep.address,
                            FontId::new(11.5, FontFamily::Monospace),
                            p.text_primary,
                            &dep_addr_tip,
                        )
                        .clicked()
                        {
                            open_url = Some(dep_addr_url);
                        }
                        let ckey = format!("tr_dep_{}", dep.quote_id);
                        let copied = self.was_just_copied(&ckey);
                        if action_button(
                            ui,
                            p,
                            if copied { "Copied" } else { "Copy Address" },
                            Some(if copied { Icon::Check } else { Icon::Copy }),
                            ButtonTone::Secondary,
                            true,
                            true,
                        )
                        .clicked()
                        {
                            ui.ctx().copy_text(dep.address.clone());
                            self.mark_copied(&ckey);
                            self.set_ok("Deposit address copied.");
                        }
                    });
                }
                if let Some((address, uri, amt)) = enlarge_dep_qr {
                    self.dialog = Some(Dialog::Qr {
                        address,
                        payment_uri: Some(uri),
                        amount_grains: Some(amt),
                    });
                }

                ui.vertical_centered(|ui| {
                    if action_button(ui, p, "Cancel", None, ButtonTone::Subtle, true, false)
                        .clicked()
                    {
                        self.cancel_unpaid_deposit_quote(dep, Some(l1_snap));
                    }
                });
            } else if is_orphaned_local {
                ui.vertical_centered(|ui| {
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(format!(
                            "Moving {} to Spending",
                            fmt_xsl_clean(dep.amount_grains)
                        ))
                        .font(FontId::new(20.0, font_bold()))
                        .color(p.text_primary),
                    );
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new("Not in local mempool")
                            .font(FontId::new(13.0, font_semibold()))
                            .color(p.warning),
                    );
                });

                inset_well(ui, p, |ui| {
                    ui.add(
                        egui::Label::new(
                            RichText::new(
                                "This unconfirmed transfer is not currently in your local node's mempool (it may have been evicted, cleared by a node restart, or never relayed — it could still confirm on the network). Abandoning only unlocks your local Saving UTXOs and does not cancel a broadcast transaction on the network; if it confirms later, it will still appear as confirmed.",
                            )
                            .font(FontId::new(12.5, FontFamily::Proportional))
                            .color(p.text_secondary),
                        )
                        .wrap(),
                    );
                });

                if action_button(
                    ui,
                    p,
                    "Abandon & Unlock",
                    Some(Icon::Repeat),
                    ButtonTone::Primary,
                    true,
                    true,
                )
                .on_hover_text(
                    "Unlock local Saving UTXOs and mark this unconfirmed transfer abandoned locally. Does not cancel a broadcast transaction on the network; if it confirms, it will still appear as confirmed.",
                )
                .clicked()
                {
                    self.abandon_orphaned_deposit(dep, Some(l1_snap));
                }
            } else if is_expired_unpaid {
                ui.vertical_centered(|ui| {
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(format!(
                            "Moving {} to Spending",
                            fmt_xsl_clean(dep.amount_grains)
                        ))
                        .font(FontId::new(20.0, font_bold()))
                        .color(p.text_primary),
                    );
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new("Transfer expired")
                            .font(FontId::new(13.0, FontFamily::Proportional))
                            .color(p.text_secondary),
                    );
                });

                ui.vertical_centered(|ui| {
                    if action_button(ui, p, "Dismiss", None, ButtonTone::Secondary, true, false)
                        .clicked()
                    {
                        self.cancel_unpaid_deposit_quote(dep, Some(l1_snap));
                    }
                });
            } else {
                let claim_failure = if dep.state == MintQuoteState::Paid {
                    self.ecash.failed_deposit_claims.get(&dep.quote_id).cloned()
                } else {
                    None
                };
                // Confirming on blockchain -> Adding to Spending -> Done!
                let req = dep.required_confirmations.max(1);
                let (step_lbl, frac, bar_col) = match dep.state {
                    MintQuoteState::SeenMempool => {
                        let base = 0.25_f32
                            + 0.45_f32 * (dep.confirmations as f32 / req as f32).clamp(0.0, 1.0);
                        (
                            format!(
                                "Confirming on blockchain… ({} of {} block{})",
                                dep.confirmations,
                                req,
                                if req == 1 { "" } else { "s" }
                            ),
                            base,
                            p.accent,
                        )
                    }
                    MintQuoteState::Paid => {
                        if claim_failure.is_some() {
                            ("Claim blocked — recovery required".into(), 0.85, p.danger)
                        } else {
                            ("Adding to Spending…".into(), 0.85, p.accent)
                        }
                    }
                    MintQuoteState::Issued => ("Done! Added to Spending".into(), 1.0, p.success),
                    MintQuoteState::Expired => ("Transfer expired".into(), 0.0, p.text_muted),
                    MintQuoteState::DoubleSpendDetected => {
                        ("Transfer cancelled".into(), 0.0, p.danger)
                    }
                    MintQuoteState::Unpaid => (
                        "Payment sent — confirming on blockchain…".into(),
                        0.20,
                        p.accent,
                    ),
                };

                ui.vertical_centered(|ui| {
                    ui.add_space(6.0);
                    if dep.state == MintQuoteState::Issued {
                        success_check_circle(ui, p);
                        ui.add_space(10.0);
                    }
                    ui.label(
                        RichText::new(format!(
                            "Moving {} to Spending",
                            fmt_xsl_clean(dep.amount_grains)
                        ))
                        .font(FontId::new(20.0, font_bold()))
                        .color(p.text_primary),
                    );
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(step_lbl)
                            .font(FontId::new(13.0, FontFamily::Proportional))
                            .color(if claim_failure.is_some() {
                                p.danger
                            } else {
                                p.text_secondary
                            }),
                    );
                    if let Some(err_msg) = &claim_failure {
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(err_msg)
                                .font(FontId::new(12.0, FontFamily::Proportional))
                                .color(p.danger),
                        );
                    }
                });

                progress_bar(ui, p, frac, bar_col, 7.0);

                if let Some(txid) = live_txid.as_deref() {
                    let tx_url = explorer::tx_url(self.network, txid);
                    let tx_tip = explorer::explorer_tooltip("transaction", &tx_url, self.network);
                    ui.vertical_centered(|ui| {
                        if explorer_link(
                            ui,
                            p,
                            &format!("View transaction {}", short(txid, 8)),
                            FontId::new(12.0, FontFamily::Monospace),
                            p.text_muted,
                            &tx_tip,
                        )
                        .clicked()
                        {
                            open_url = Some(tx_url);
                        }
                    });
                }

                if dep.state == MintQuoteState::Paid
                    && action_button(
                        ui,
                        p,
                        "Add to Spending Now",
                        Some(Icon::Check),
                        ButtonTone::Primary,
                        !busy,
                        true,
                    )
                    .clicked()
                {
                    self.ecash.send_command(
                        EcashCommand::ClaimDepositQuote {
                            fed_id: dep.fed_id.clone(),
                            quote_id: dep.quote_id.clone(),
                        },
                        Some("Adding to Spending…"),
                    );
                }

                ui.vertical_centered(|ui| {
                    let done_lbl = if dep.state == MintQuoteState::Issued {
                        "Done"
                    } else {
                        "Start another transfer"
                    };
                    if action_button(ui, p, done_lbl, None, ButtonTone::Secondary, true, false)
                        .clicked()
                    {
                        self.ecash.active_deposit_quote_id = None;
                    }
                });
            }
        });

        if let Some(url) = open_url {
            self.open_explorer_url(&url);
        }
    }

    fn render_transfer_active_withdrawal_card(
        &mut self,
        ui: &mut Ui,
        wd: &PendingWithdrawalView,
        p: &Palette,
    ) {
        let mut open_url: Option<String> = None;
        let (step_lbl, frac, bar_col) = match wd.state {
            MeltState::Unpaid | MeltState::Pending | MeltState::AwaitingRefill => {
                ("Processing…", 0.33, p.accent)
            }
            MeltState::Broadcast => ("Sent to Saving — confirming…", 0.72, p.accent),
            MeltState::Confirmed => ("Confirmed in Saving!", 1.0, p.success),
            MeltState::Refunded | MeltState::Expired => ("Returned to Spending", 0.0, p.text_muted),
        };

        card(ui, p, |ui| {
            ui.spacing_mut().item_spacing.y = 14.0;
            ui.vertical_centered(|ui| {
                ui.add_space(6.0);
                if wd.state == MeltState::Confirmed {
                    success_check_circle(ui, p);
                    ui.add_space(10.0);
                }
                ui.label(
                    RichText::new(format!(
                        "Moving {} to Saving",
                        fmt_xsl_clean(wd.amount_grains)
                    ))
                    .font(FontId::new(20.0, font_bold()))
                    .color(p.text_primary),
                );
                ui.add_space(4.0);
                ui.label(
                    RichText::new(step_lbl)
                        .font(FontId::new(13.0, FontFamily::Proportional))
                        .color(p.text_secondary),
                );
            });

            progress_bar(ui, p, frac, bar_col, 7.0);

            if wd.pending_change_grains > 0 && is_withdrawal_active(wd.state) {
                ui.vertical_centered(|ui| {
                    ui.add(
                        egui::Label::new(
                            RichText::new(format!(
                                "{} in change will return to Spending once confirmed.",
                                fmt_xsl_clean(wd.pending_change_grains)
                            ))
                            .font(FontId::new(12.0, FontFamily::Proportional))
                            .color(p.text_muted),
                        )
                        .wrap(),
                    );
                });
            }

            if let Some(txid) = wd.l1_txid.as_deref().filter(|t| !t.trim().is_empty()) {
                let tx_url = explorer::tx_url(self.network, txid);
                let tx_tip = explorer::explorer_tooltip("transaction", &tx_url, self.network);
                ui.vertical_centered(|ui| {
                    if explorer_link(
                        ui,
                        p,
                        &format!("View transaction {}", short(txid, 8)),
                        FontId::new(12.0, FontFamily::Monospace),
                        p.text_muted,
                        &tx_tip,
                    )
                    .clicked()
                    {
                        open_url = Some(tx_url);
                    }
                });
            }

            ui.vertical_centered(|ui| {
                let lbl = if wd.state == MeltState::Confirmed {
                    "Done"
                } else {
                    "Start another transfer"
                };
                if action_button(ui, p, lbl, None, ButtonTone::Secondary, true, false).clicked() {
                    self.ecash.active_withdrawal_quote_id = None;
                }
            });
        });

        if let Some(url) = open_url {
            self.open_explorer_url(&url);
        }
    }

    /// True iff `dep` is genuinely funded on L1 (either the mint already observed it as
    /// `SeenMempool`/`Paid`, or a live mempool/chain/confirmed/session L1 payment exists).
    /// Never counts unfunded `Unpaid` quotes or local txs absent from the local mempool as pending eCash.
    pub(crate) fn is_deposit_funded(
        &self,
        dep: &PendingDepositView,
        l1_snap: Option<&UiSnapshot>,
    ) -> bool {
        if !is_deposit_active(dep.state) {
            return false;
        }
        dep.state != MintQuoteState::Unpaid
            || matches!(
                self.classify_deposit_l1_payment(dep, l1_snap),
                DepositL1PaymentState::Live(_)
            )
    }

    /// True iff `dep` should be shown in `In-progress transfers` (active, and not an unfunded
    /// `Unpaid` quote that the user explicitly cancelled or dismissed). Unconfirmed local txs
    /// missing from the local mempool remain visible until confirmed or unlocked via `Abandon & Unlock`.
    pub(crate) fn is_deposit_visible_inflight(
        &self,
        dep: &PendingDepositView,
        l1_snap: Option<&UiSnapshot>,
    ) -> bool {
        if !is_deposit_active(dep.state) {
            return false;
        }
        if dep.state == MintQuoteState::Unpaid
            && matches!(
                self.classify_deposit_l1_payment(dep, l1_snap),
                DepositL1PaymentState::None
            )
            && self.ecash.dismissed_unpaid_quotes.contains(&dep.quote_id)
        {
            return false;
        }
        true
    }

    /// Visible active deposits and withdrawals for `Move Money`, `Activity`, and sidebar counts.
    pub(crate) fn visible_inflight_transfers(
        &self,
        l1_snap: Option<&UiSnapshot>,
    ) -> (Vec<PendingDepositView>, Vec<PendingWithdrawalView>) {
        let Some(es) = self.ecash.snapshot.as_ref() else {
            return (Vec::new(), Vec::new());
        };
        let deps = es
            .pending_deposits
            .iter()
            .filter(|d| self.is_deposit_visible_inflight(d, l1_snap))
            .cloned()
            .collect();
        let wds = es
            .pending_withdrawals
            .iter()
            .filter(|w| is_withdrawal_active(w.state))
            .cloned()
            .collect();
        (deps, wds)
    }

    /// Count of visible in-flight transfers (excludes cancelled/dismissed unfunded unpaid quotes).
    pub(crate) fn visible_inflight_transfer_count(&self, l1_snap: Option<&UiSnapshot>) -> usize {
        let (deps, wds) = self.visible_inflight_transfers(l1_snap);
        deps.len() + wds.len()
    }

    /// Total pending eCash grains for Portfolio display: includes ONLY genuinely funded deposits
    /// (`SeenMempool`/`Paid` or locally paid on L1), pending withdrawals, and returning change.
    /// Never counts unfunded `Unpaid` deposit quotes as pending money.
    pub(crate) fn funded_pending_ecash_grains(&self, l1_snap: Option<&UiSnapshot>) -> u64 {
        let Some(es) = self.ecash.snapshot.as_ref() else {
            return 0;
        };
        let funded_deposits = es
            .pending_deposits
            .iter()
            .filter(|d| self.is_deposit_funded(d, l1_snap))
            .fold(0u64, |acc, d| {
                let amt = if d.credited_grains > 0 {
                    d.credited_grains
                } else {
                    d.amount_grains
                };
                acc.saturating_add(amt)
            });
        funded_deposits
            .saturating_add(es.total_pending_change_grains)
            .saturating_add(es.total_pending_withdrawal_grains)
    }

    /// Cancel or dismiss an unfunded `Unpaid` deposit quote so it immediately vanishes from
    /// `Move Money` and `Activity` (automatically restored if the mint later sees payment).
    pub(crate) fn cancel_unpaid_deposit_quote(
        &mut self,
        dep: &PendingDepositView,
        l1_snap: Option<&UiSnapshot>,
    ) {
        if dep.state == MintQuoteState::Unpaid
            && matches!(
                self.classify_deposit_l1_payment(dep, l1_snap),
                DepositL1PaymentState::None
            )
        {
            self.ecash
                .dismissed_unpaid_quotes
                .insert(dep.quote_id.clone());
        }
        if self.ecash.active_deposit_quote_id.as_deref() == Some(dep.quote_id.as_str()) {
            self.ecash.active_deposit_quote_id = None;
        }
        self.ecash.deposit_show_external = false;
    }

    /// Locally abandon unconfirmed L1 transactions paying `dep.address` that are not currently in
    /// the local mempool, persist the wallet, unlock `pending_spent`, clear local deposit tracking
    /// maps, and dismiss `dep.quote_id`.
    ///
    /// Note: this only releases local locks and does not cancel an already-broadcast transaction
    /// on the network; if it confirms later, wallet reconciliation promotes it back to confirmed.
    pub(crate) fn abandon_orphaned_deposit(
        &mut self,
        dep: &PendingDepositView,
        l1_snap: Option<&UiSnapshot>,
    ) -> usize {
        let orphaned_txids = match self.classify_deposit_l1_payment(dep, l1_snap) {
            DepositL1PaymentState::OrphanedLocal(txids) if !txids.is_empty() => txids,
            _ => return 0,
        };

        let (abandoned, save_res) = {
            let mut guard = self.active_wallet.lock().unwrap();
            if let Some(aw) = guard.as_mut() {
                let n = aw.wallet.abandon_unconfirmed_txs(&orphaned_txids);
                let sr = if n > 0 { aw.save_locked() } else { Ok(()) };
                (n, sr)
            } else {
                (0, Ok(()))
            }
        };

        let mut addr_variants = vec![dep.address.clone()];
        if let Ok((ver, hash)) = parse_address_for_network(&dep.address, self.network)
            .map(|(ver, hash, _)| (ver, hash))
            .or_else(|_| parse_address(&dep.address))
        {
            addr_variants.push(format_address(ver, &hash));
            addr_variants.push(format_address_bech32m(self.network, ver, &hash));
        }

        self.ecash.clear_paid_deposit_tracking(
            &dep.quote_id,
            &dep.additional_quote_ids,
            &addr_variants,
            &orphaned_txids,
        );
        self.ecash
            .dismissed_unpaid_quotes
            .insert(dep.quote_id.clone());
        if self.ecash.active_deposit_quote_id.as_deref() == Some(dep.quote_id.as_str()) {
            self.ecash.active_deposit_quote_id = None;
        }
        self.ecash.deposit_show_external = false;
        self.mark_wallet_dirty();

        match save_res {
            Ok(()) => self.set_ok(
                "Unlocked local Saving balance (note: this does not cancel a broadcast transaction on the network; if it confirms, it will still appear as confirmed).",
            ),
            Err(e) => self.set_err(format!(
                "Unlocked local transfer state, but wallet save failed: {e}"
            )),
        }
        abandoned
    }

    /// Calm, read-only status rows for in-progress Saving <-> Spending transfers.
    /// Shared by both `Move Money` and `Activity`. Never renders a `View` button and never
    /// navigates away or re-opens `Confirm & Send from Saving`.
    fn render_inflight_transfer_rows_card(
        &mut self,
        ui: &mut Ui,
        l1_snap: &UiSnapshot,
        deps: &[PendingDepositView],
        wds: &[PendingWithdrawalView],
        p: &Palette,
    ) {
        let busy = self.ecash.busy_label.is_some();
        let mut open_url: Option<String> = None;
        let mut claim_req: Option<(String, String)> = None;
        let mut copy_addr: Option<(String, String)> = None;
        let mut dismiss_dep: Option<PendingDepositView> = None;
        let mut abandon_dep: Option<PendingDepositView> = None;

        compact_card(ui, p, |ui| {
            ui.spacing_mut().item_spacing.y = 8.0;
            card_eyebrow(ui, p, "In-progress transfers");

            for dep in deps {
                let payment_state = self.classify_deposit_l1_payment(dep, Some(l1_snap));
                let is_orphaned_local =
                    matches!(payment_state, DepositL1PaymentState::OrphanedLocal(_));
                let live_txid = match &payment_state {
                    DepositL1PaymentState::Live(txid) => Some(txid.as_str()),
                    _ => None,
                };
                let already_paid = live_txid.is_some();
                let is_expired_unpaid = dep.state == MintQuoteState::Unpaid
                    && !already_paid
                    && !is_orphaned_local
                    && is_deposit_quote_expired(dep);
                let req = dep.required_confirmations.max(1);
                let claim_failure = if dep.state == MintQuoteState::Paid {
                    self.ecash.failed_deposit_claims.get(&dep.quote_id).cloned()
                } else {
                    None
                };
                let (status, status_color) = if is_orphaned_local {
                    ("Not in local mempool".to_string(), p.warning)
                } else if is_expired_unpaid {
                    ("Expired".to_string(), p.text_muted)
                } else if claim_failure.is_some() {
                    ("Claim blocked (needs recovery)".to_string(), p.danger)
                } else {
                    let s = match dep.state {
                        MintQuoteState::SeenMempool => {
                            format!("Confirming ({}/{})", dep.confirmations, req)
                        }
                        MintQuoteState::Unpaid if already_paid => {
                            format!("Confirming (0/{req})")
                        }
                        MintQuoteState::Paid => "Adding to Spending…".into(),
                        MintQuoteState::Unpaid => "Awaiting external deposit".into(),
                        _ => "In progress".into(),
                    };
                    (s, p.text_muted)
                };
                let is_unpaid_external = dep.state == MintQuoteState::Unpaid
                    && !already_paid
                    && !is_orphaned_local
                    && !is_expired_unpaid;
                let min_right_w = if is_orphaned_local {
                    142.0
                } else if is_expired_unpaid {
                    76.0
                } else if is_unpaid_external {
                    176.0
                } else if dep.state == MintQuoteState::Paid && !busy {
                    if live_txid.is_some() {
                        152.0
                    } else {
                        72.0
                    }
                } else if live_txid.is_some() {
                    82.0
                } else {
                    0.0
                };

                inset_well(ui, p, |ui| {
                    toolbar_row(
                        ui,
                        24.0,
                        min_right_w,
                        |ui| {
                            ui.label(
                                RichText::new(format!(
                                    "{} → Spending",
                                    fmt_xsl_clean(dep.amount_grains)
                                ))
                                .font(FontId::new(13.0, font_semibold()))
                                .color(p.text_primary),
                            );
                            let status_resp = ui.label(
                                RichText::new(format!("· {status}"))
                                    .font(FontId::new(12.0, FontFamily::Proportional))
                                    .color(status_color),
                            );
                            if let Some(err_msg) = &claim_failure {
                                status_resp.on_hover_text(err_msg);
                            } else if is_orphaned_local {
                                status_resp.on_hover_text(
                                    "Not currently in your local node's mempool (may have been evicted, cleared by a restart, or still confirm on the network).",
                                );
                            }
                        },
                        |ui| {
                            if is_orphaned_local {
                                if small_pill_button(
                                    ui,
                                    p,
                                    "Abandon & Unlock",
                                    Some(Icon::Repeat),
                                    Some(p.warning),
                                )
                                .on_hover_text(
                                    "Unlock local Saving UTXOs and mark abandoned locally. Does not cancel a broadcast transaction on the network; if it confirms, it will still appear as confirmed.",
                                )
                                .clicked()
                                {
                                    abandon_dep = Some(dep.clone());
                                }
                            } else if is_expired_unpaid {
                                if small_pill_button(ui, p, "Dismiss", None, None)
                                    .on_hover_text("Hide this expired deposit request")
                                    .clicked()
                                {
                                    dismiss_dep = Some(dep.clone());
                                }
                            } else if is_unpaid_external {
                                if small_pill_button(ui, p, "Dismiss", None, None)
                                    .on_hover_text("Hide this unpaid deposit request")
                                    .clicked()
                                {
                                    dismiss_dep = Some(dep.clone());
                                }
                                let ckey = format!("inflight_dep_addr_{}", dep.quote_id);
                                let copied = self.was_just_copied(&ckey);
                                if small_pill_button(
                                    ui,
                                    p,
                                    if copied { "Copied" } else { "Copy Address" },
                                    Some(if copied { Icon::Check } else { Icon::Copy }),
                                    None,
                                )
                                .on_hover_text(&dep.address)
                                .clicked()
                                {
                                    copy_addr = Some((ckey, dep.address.clone()));
                                }
                            } else {
                                if let Some(txid) = live_txid {
                                    let tx_url = explorer::tx_url(self.network, txid);
                                    let tx_tip = explorer::explorer_tooltip(
                                        "transaction",
                                        &tx_url,
                                        self.network,
                                    );
                                    if explorer_link(
                                        ui,
                                        p,
                                        "Explorer",
                                        FontId::new(12.0, font_semibold()),
                                        p.accent,
                                        &tx_tip,
                                    )
                                    .clicked()
                                    {
                                        open_url = Some(tx_url);
                                    }
                                }
                                if dep.state == MintQuoteState::Paid
                                    && !busy
                                    && small_pill_button(
                                        ui,
                                        p,
                                        "Claim",
                                        Some(Icon::Check),
                                        Some(p.accent),
                                    )
                                    .clicked()
                                {
                                    claim_req = Some((dep.fed_id.clone(), dep.quote_id.clone()));
                                }
                            }
                        },
                    );
                });
            }

            for wd in wds {
                let known_txid = wd
                    .l1_txid
                    .as_deref()
                    .map(str::trim)
                    .filter(|t| !t.is_empty());
                let status = match wd.state {
                    MeltState::Broadcast => {
                        if wd.required_confirmations > 0 && wd.confirmations > 0 {
                            format!(
                                "Confirming ({}/{})",
                                wd.confirmations, wd.required_confirmations
                            )
                        } else {
                            "Confirming…".into()
                        }
                    }
                    _ => "Processing…".into(),
                };
                let min_right_w = if known_txid.is_some() { 82.0 } else { 0.0 };

                inset_well(ui, p, |ui| {
                    toolbar_row(
                        ui,
                        24.0,
                        min_right_w,
                        |ui| {
                            ui.label(
                                RichText::new(format!(
                                    "{} → Saving",
                                    fmt_xsl_clean(wd.amount_grains)
                                ))
                                .font(FontId::new(13.0, font_semibold()))
                                .color(p.text_primary),
                            );
                            ui.label(
                                RichText::new(format!("· {status}"))
                                    .font(FontId::new(12.0, FontFamily::Proportional))
                                    .color(p.text_muted),
                            );
                            if wd.pending_change_grains > 0 {
                                ui.label(
                                    RichText::new(format!(
                                        "· {} change returning",
                                        fmt_xsl_clean(wd.pending_change_grains)
                                    ))
                                    .font(FontId::new(11.5, FontFamily::Proportional))
                                    .color(p.text_muted),
                                );
                            }
                        },
                        |ui| {
                            if let Some(txid) = known_txid {
                                let tx_url = explorer::tx_url(self.network, txid);
                                let tx_tip = explorer::explorer_tooltip(
                                    "transaction",
                                    &tx_url,
                                    self.network,
                                );
                                if explorer_link(
                                    ui,
                                    p,
                                    "Explorer",
                                    FontId::new(12.0, font_semibold()),
                                    p.accent,
                                    &tx_tip,
                                )
                                .clicked()
                                {
                                    open_url = Some(tx_url);
                                }
                            }
                        },
                    );
                });
            }
        });

        if let Some(url) = open_url {
            self.open_explorer_url(&url);
        }
        if let Some((ckey, addr)) = copy_addr {
            ui.ctx().copy_text(addr);
            self.mark_copied(&ckey);
            self.set_ok("Deposit address copied.");
        }
        if let Some(dep) = dismiss_dep {
            self.cancel_unpaid_deposit_quote(&dep, Some(l1_snap));
        }
        if let Some(dep) = abandon_dep {
            self.abandon_orphaned_deposit(&dep, Some(l1_snap));
        }
        if let Some((fed_id, quote_id)) = claim_req {
            self.ecash.send_command(
                EcashCommand::ClaimDepositQuote { fed_id, quote_id },
                Some("Adding to Spending…"),
            );
        }
    }

    // ------------------------------------------------------------ Activity helpers

    /// Prominent recovery banner shown ONLY when interrupted write-ahead sends exist in
    /// `snap.pending_sends`. Surfaces each interrupted send and provides 1-click recovery.
    pub(crate) fn render_interrupted_sends_banner(&mut self, ui: &mut Ui, p: &Palette) {
        let pending_sends: Vec<PendingSendView> = self
            .ecash
            .snapshot
            .as_ref()
            .map(|es| es.pending_sends.clone())
            .unwrap_or_default();

        if pending_sends.is_empty() {
            return;
        }

        let busy = self.ecash.busy_label.is_some();
        let total_locked = self.ecash.pending_send_grains();
        let mut trigger_recover = false;

        egui::Frame::new()
            .fill(p.tint(p.warning))
            .stroke(Stroke::new(1.0, p.tint_border(p.warning)))
            .corner_radius(CornerRadius::same(12))
            .inner_margin(Margin::symmetric(14, 12))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.spacing_mut().item_spacing.y = 8.0;

                toolbar_row(
                    ui,
                    26.0,
                    120.0,
                    |ui| {
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 2.0;
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing = Vec2::new(8.0, 2.0);
                                ui.label(
                                    RichText::new(format!(
                                        "Interrupted payment{} awaiting recovery ({})",
                                        if pending_sends.len() == 1 { "" } else { "s" },
                                        pending_sends.len()
                                    ))
                                    .font(FontId::new(13.5, font_bold()))
                                    .color(p.warning),
                                );
                                if total_locked > 0 {
                                    pill_badge(ui, p, &fmt_xsl_clean(total_locked), p.warning);
                                }
                            });
                            ui.add(
                                egui::Label::new(
                                    RichText::new(
                                        "A send was interrupted before confirmation. Recover now to place the token in your Outbox or unlock your balance.",
                                    )
                                    .font(FontId::new(12.0, FontFamily::Proportional))
                                    .color(p.text_primary),
                                )
                                .wrap(),
                            );
                        });
                    },
                    |ui| {
                        if small_pill_button(
                            ui,
                            p,
                            "Recover Now",
                            Some(Icon::Refresh),
                            Some(p.warning),
                        )
                        .clicked()
                            && !busy
                        {
                            trigger_recover = true;
                        }
                    },
                );

                for (idx, ps) in pending_sends.iter().enumerate() {
                    if idx > 0 {
                        hairline(ui, p);
                    }
                    let fed_name = self.ecash.fed_name(&ps.fed_id);
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = Vec2::new(8.0, 2.0);
                        ui.label(
                            RichText::new(fmt_xsl_clean(ps.amount_grains))
                                .font(FontId::new(13.0, font_semibold()))
                                .color(p.text_primary),
                        );
                        ui.label(
                            RichText::new(format!("· {fed_name}"))
                                .font(FontId::new(12.0, FontFamily::Proportional))
                                .color(p.text_secondary),
                        );
                        if !ps.memo.is_empty() {
                            ui.label(
                                RichText::new(format!("· {}", short(&ps.memo, 18)))
                                    .font(FontId::new(12.0, FontFamily::Proportional))
                                    .color(p.text_secondary),
                            );
                        }
                    });
                }
            });

        if trigger_recover {
            self.ecash.send_command(
                EcashCommand::RecoverPending,
                Some("Recovering interrupted payment…"),
            );
        }
    }

    /// Calm banner reporting the result of a BIP-39 backup-phrase restore, especially when
    /// unclaimed outgoing sent tokens were restored into the Outbox (never auto-spendable).
    pub(crate) fn render_restore_notice_banner(
        &mut self,
        ui: &mut Ui,
        p: &Palette,
        show_open_outbox_btn: bool,
    ) {
        let Some(notice) = self.ecash.last_restore_notice.clone() else {
            return;
        };
        if !show_open_outbox_btn && notice.unclaimed_sent_tokens_restored == 0 {
            return;
        }

        let mut open_outbox = false;
        let mut dismiss = false;

        egui::Frame::new()
            .fill(p.tint(p.accent))
            .stroke(Stroke::new(1.0, p.tint_border(p.accent)))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(Margin::symmetric(14, 10))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                toolbar_row(
                    ui,
                    26.0,
                    if show_open_outbox_btn && notice.unclaimed_sent_tokens_restored > 0 {
                        175.0
                    } else {
                        76.0
                    },
                    |ui| {
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 3.0;
                            ui.label(
                                RichText::new(format!(
                                    "Backup phrase restore complete · {}",
                                    notice.fed_name
                                ))
                                .font(FontId::new(13.0, font_bold()))
                                .color(p.accent),
                            );
                            let mut parts = vec![format!(
                                "Spendable restored: {} ({} note{})",
                                fmt_xsl_clean(notice.restored_balance_grains),
                                notice.unspent_notes_restored,
                                if notice.unspent_notes_restored == 1 {
                                    ""
                                } else {
                                    "s"
                                }
                            )];
                            if notice.unclaimed_sent_tokens_restored > 0 {
                                parts.push(format!(
                                    "Outbox: {} unclaimed sent payment{} ({}) — kept separate from spendable balance until you reclaim them",
                                    notice.unclaimed_sent_tokens_restored,
                                    if notice.unclaimed_sent_tokens_restored == 1 {
                                        ""
                                    } else {
                                        "s"
                                    },
                                    fmt_xsl_clean(notice.unclaimed_sent_grains),
                                ));
                            }
                            ui.add(
                                egui::Label::new(
                                    RichText::new(parts.join(" · "))
                                        .font(FontId::new(12.0, FontFamily::Proportional))
                                        .color(p.text_primary),
                                )
                                .wrap(),
                            );
                        });
                    },
                    |ui| {
                        if show_open_outbox_btn
                            && notice.unclaimed_sent_tokens_restored > 0
                            && small_pill_button(
                                ui,
                                p,
                                "Open Outbox",
                                Some(Icon::ArrowUpRight),
                                Some(p.accent),
                            )
                            .clicked()
                        {
                            open_outbox = true;
                        }
                        if small_pill_button(ui, p, "Dismiss", None, None).clicked() {
                            dismiss = true;
                        }
                    },
                );
            });

        if open_outbox {
            self.ecash.activity_filter = ActivityPocketFilter::Spending;
            self.tab = Tab::Activity;
        }
        if dismiss {
            self.ecash.last_restore_notice = None;
        }
    }

    /// Desktop Sent Outbox card on Activity (`All` or `Spending`) shown whenever any unclaimed
    /// or resolved sent tokens exist. Supports Copy, View QR/Code, Check Status, 1-click Reclaim
    /// (for bearer tokens), and Dismiss (for resolved Claimed/Reclaimed records only).
    pub(crate) fn render_unclaimed_payments_banner(&mut self, ui: &mut Ui, p: &Palette) {
        let all_outgoing: Vec<OutgoingTokenRecord> = self
            .ecash
            .snapshot
            .as_ref()
            .map(|es| es.outgoing_tokens.clone())
            .unwrap_or_default();

        if all_outgoing.is_empty() {
            return;
        }

        let unclaimed: Vec<&OutgoingTokenRecord> = all_outgoing
            .iter()
            .filter(|t| t.status == OutgoingTokenStatus::Unclaimed)
            .collect();
        let resolved: Vec<&OutgoingTokenRecord> = all_outgoing
            .iter()
            .filter(|t| t.status != OutgoingTokenStatus::Unclaimed)
            .collect();

        let busy = self.ecash.busy_label.is_some();
        let unclaimed_grains: u64 = unclaimed
            .iter()
            .fold(0u64, |acc, t| acc.saturating_add(t.amount_grains));
        let mut check_status = false;
        let mut dismiss_id: Option<String> = None;

        compact_card(ui, p, |ui| {
            ui.spacing_mut().item_spacing.y = 8.0;

            toolbar_row(
                ui,
                26.0,
                115.0,
                |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = Vec2::new(8.0, 4.0);
                        let title = if unclaimed.is_empty() {
                            "Sent Outbox"
                        } else {
                            "Sent Outbox · Waiting to be claimed"
                        };
                        ui.label(
                            RichText::new(title)
                                .font(FontId::new(13.5, font_bold()))
                                .color(p.text_primary),
                        );
                        if unclaimed_grains > 0 {
                            pill_badge(ui, p, &fmt_xsl_clean(unclaimed_grains), p.warning);
                        }
                    });
                },
                |ui| {
                    if !unclaimed.is_empty()
                        && small_pill_button(
                            ui,
                            p,
                            "Check Status",
                            Some(Icon::Refresh),
                            Some(p.accent),
                        )
                        .on_hover_text(
                            "Check with mint guardians whether sent payments were claimed",
                        )
                        .clicked()
                        && !busy
                    {
                        check_status = true;
                    }
                },
            );

            for (idx, tok) in unclaimed.iter().enumerate() {
                if idx > 0 {
                    hairline(ui, p);
                }
                let fed_name = self.ecash.fed_name(&tok.fed_id);
                let is_restored = tok.id.starts_with("restored_");
                toolbar_row(
                    ui,
                    28.0,
                    220.0,
                    |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing = Vec2::new(6.0, 2.0);
                            ui.label(
                                RichText::new(fmt_xsl_clean(tok.amount_grains))
                                    .font(FontId::new(13.5, font_bold()))
                                    .color(p.text_primary),
                            );
                            if is_restored {
                                pill_badge(ui, p, "Restored", p.accent);
                            }
                            if tok.has_lock_descriptor {
                                pill_badge(ui, p, "Locked", p.info);
                            }
                            if !tok.memo.is_empty() {
                                ui.label(
                                    RichText::new(format!("· {}", short(&tok.memo, 18)))
                                        .font(FontId::new(12.5, FontFamily::Proportional))
                                        .color(p.text_secondary),
                                );
                            } else {
                                ui.label(
                                    RichText::new(format!("· {fed_name}"))
                                        .font(FontId::new(12.0, FontFamily::Proportional))
                                        .color(p.text_secondary),
                                );
                            }
                            ui.label(
                                RichText::new(format!("· {}", format_age_plain(tok.created_unix)))
                                    .font(FontId::new(12.0, FontFamily::Proportional))
                                    .color(p.text_muted),
                            );
                        });
                    },
                    |ui| {
                        let ckey = format!("act_out_{}", tok.id);
                        let copied = self.was_just_copied(&ckey);
                        if small_pill_button(
                            ui,
                            p,
                            if copied { "Copied" } else { "Copy" },
                            Some(if copied { Icon::Check } else { Icon::Copy }),
                            Some(p.accent),
                        )
                        .clicked()
                        {
                            ui.ctx().copy_text(tok.token.clone());
                            self.mark_copied(&ckey);
                            self.set_ok("Payment copied to clipboard.");
                        }
                        if small_pill_button(ui, p, "QR / Code", Some(Icon::Qr), None).clicked() {
                            self.ecash.modal = Some(EcashModal::OutgoingTokenQr {
                                outgoing_id: tok.id.clone(),
                                fed_name: fed_name.clone(),
                                amount_grains: tok.amount_grains,
                                memo: tok.memo.clone(),
                                token: Zeroizing::new(tok.token.clone()),
                                show_code: false,
                                animated_qr: false,
                                has_lock_descriptor: tok.has_lock_descriptor,
                                is_restored,
                            });
                        }
                        if !tok.has_lock_descriptor
                            && small_pill_button(
                                ui,
                                p,
                                "Reclaim",
                                Some(Icon::Repeat),
                                Some(p.warning),
                            )
                            .on_hover_text("Reclaim this unclaimed payment back into Spending")
                            .clicked()
                            && !busy
                        {
                            self.ecash.send_command(
                                EcashCommand::ReclaimOutgoing {
                                    outgoing_id: tok.id.clone(),
                                },
                                Some("Returning payment to balance…"),
                            );
                        }
                    },
                );
            }

            if !resolved.is_empty() {
                if !unclaimed.is_empty() {
                    hairline(ui, p);
                }
                subtle_disclosure(
                    ui,
                    p,
                    &format!("Resolved sent payments ({})", resolved.len()),
                    &mut self.ecash.outbox_show_resolved,
                );
                if self.ecash.outbox_show_resolved {
                    for (idx, tok) in resolved.iter().enumerate() {
                        if idx > 0 {
                            hairline(ui, p);
                        }
                        let fed_name = self.ecash.fed_name(&tok.fed_id);
                        let (status_lbl, status_col) = match tok.status {
                            OutgoingTokenStatus::Claimed => ("Claimed", p.success),
                            OutgoingTokenStatus::Reclaimed => ("Reclaimed", p.text_muted),
                            OutgoingTokenStatus::Unclaimed => ("Unclaimed", p.warning),
                        };
                        toolbar_row(
                            ui,
                            24.0,
                            82.0,
                            |ui| {
                                ui.horizontal_wrapped(|ui| {
                                    ui.spacing_mut().item_spacing = Vec2::new(6.0, 2.0);
                                    ui.label(
                                        RichText::new(fmt_xsl_clean(tok.amount_grains))
                                            .font(FontId::new(12.5, font_semibold()))
                                            .color(p.text_secondary),
                                    );
                                    pill_badge(ui, p, status_lbl, status_col);
                                    let label_extra = if !tok.memo.is_empty() {
                                        short(&tok.memo, 18)
                                    } else {
                                        fed_name
                                    };
                                    ui.label(
                                        RichText::new(format!("· {label_extra}"))
                                            .font(FontId::new(12.0, FontFamily::Proportional))
                                            .color(p.text_muted),
                                    );
                                });
                            },
                            |ui| {
                                if small_pill_button(ui, p, "Dismiss", None, None)
                                    .on_hover_text("Remove this resolved entry from the Outbox")
                                    .clicked()
                                    && !busy
                                {
                                    dismiss_id = Some(tok.id.clone());
                                }
                            },
                        );
                    }
                }
            }
        });

        if check_status {
            self.ecash.send_command(
                EcashCommand::CheckSentTokenStatuses,
                Some("Checking sent payment status…"),
            );
        } else if let Some(outgoing_id) = dismiss_id {
            self.ecash.send_command(
                EcashCommand::DismissOutgoing { outgoing_id },
                Some("Dismissing resolved payment…"),
            );
        }
    }

    /// Calm read-only status rows on Activity shown ONLY if visible Saving <-> Spending
    /// transfers exist. Never navigates away or hijacks `Tab::Transfer`.
    pub(crate) fn render_active_transfers_strip(
        &mut self,
        ui: &mut Ui,
        l1_snap: &UiSnapshot,
        p: &Palette,
    ) {
        let (deps, wds) = self.visible_inflight_transfers(Some(l1_snap));
        if deps.is_empty() && wds.is_empty() {
            return;
        }
        self.render_inflight_transfer_rows_card(ui, l1_snap, &deps, &wds, p);
    }

    // ------------------------------------------------------------ Tab::Mints

    /// Power-user federated mint manager kept clean and organized outside daily screens.
    pub(crate) fn tab_mints(&mut self, ui: &mut Ui, _snap: &UiSnapshot, p: &Palette) {
        egui::ScrollArea::vertical()
            .id_salt("mints_tab_scroll")
            .auto_shrink([false; 2])
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 14.0;

                if self.render_ecash_guards(ui, p) {
                    ui.add_space(16.0);
                    return;
                }

                self.render_ecash_connection_banners(ui, p);
                self.render_restore_notice_banner(ui, p, true);

                if let Some(label) = self.ecash.busy_label.clone() {
                    egui::Frame::new()
                        .fill(p.tint(p.accent))
                        .stroke(Stroke::new(1.0, p.tint_border(p.accent)))
                        .corner_radius(CornerRadius::same(10))
                        .inner_margin(Margin::symmetric(14, 9))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal(|ui| {
                                ui.add(egui::Spinner::new().size(15.0).color(p.accent));
                                ui.label(
                                    RichText::new(&label)
                                        .font(FontId::new(12.5, font_semibold()))
                                        .color(p.text_primary),
                                );
                            });
                        });
                }

                let busy = self.ecash.busy_label.is_some();
                let ecash_snap = self.ecash.snapshot.clone();
                let feds: Vec<FederationSummary> = ecash_snap
                    .as_ref()
                    .map(|s| s.federations.clone())
                    .unwrap_or_default();
                let has_default = feds.iter().any(|f| f.is_default);
                let default_dismissed = ecash_snap
                    .as_ref()
                    .is_some_and(|s| s.default_mint_dismissed);

                // Clean top toolbar
                let mints_backup_banner = match self.active_wallet_subseed_index() {
                    Some(idx) => format!(
                        "Your SIP-0003 sub-seed (slot #{idx}) backs up unspent funds and unclaimed sent payments across all mints (pending deposit quotes must be claimed first)."
                    ),
                    None => "Your 24-word recovery phrase backs up unspent funds and unclaimed sent payments across all mints (pending deposit quotes must be claimed first).".to_string(),
                };
                toolbar_row(
                    ui,
                    34.0,
                    200.0,
                    |ui| {
                        ui.add(
                            egui::Label::new(
                                RichText::new(mints_backup_banner)
                                    .font(FontId::new(12.5, FontFamily::Proportional))
                                    .color(p.text_secondary),
                            )
                            .wrap(),
                        );
                    },
                    |ui| {
                        if action_button(
                            ui,
                            p,
                            "Add Mint",
                            Some(Icon::Plus),
                            ButtonTone::Primary,
                            !busy,
                            false,
                        )
                        .clicked()
                        {
                            self.open_join_mint_modal();
                        }
                        if let Some(default_mint) = self.network.default_mint() {
                            if !has_default && (default_dismissed || feds.is_empty()) {
                                let btn_label = format!("Re-add {}", default_mint.name);
                                if action_button(
                                    ui,
                                    p,
                                    &btn_label,
                                    Some(Icon::Bolt),
                                    ButtonTone::Secondary,
                                    !busy,
                                    false,
                                )
                                .clicked()
                                {
                                    let busy_msg = format!("Connecting to {}…", default_mint.name);
                                    self.ecash.send_command(
                                        EcashCommand::ReAddDefaultMint,
                                        Some(&busy_msg),
                                    );
                                }
                            }
                        }
                    },
                );

                if feds.is_empty() {
                    card(ui, p, |ui| {
                        ui.vertical_centered(|ui| {
                            ui.add_space(18.0);
                            ui.label(
                                RichText::new("No mints connected")
                                    .font(FontId::new(15.5, font_bold()))
                                    .color(p.text_primary),
                            );
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new("Click + Add Mint above to connect to a mint.")
                                    .font(FontId::new(12.5, FontFamily::Proportional))
                                    .color(p.text_secondary),
                            );
                            ui.add_space(18.0);
                        });
                    });
                    ui.add_space(16.0);
                    return;
                }

                for fed in &feds {
                    self.render_mint_card(ui, fed, ecash_snap.as_ref(), p);
                }

                ui.add_space(16.0);
            });
    }

    fn render_mint_card(
        &mut self,
        ui: &mut Ui,
        fed: &FederationSummary,
        ecash_snap: Option<&EcashSnapshot>,
        p: &Palette,
    ) {
        let busy = self.ecash.busy_label.is_some();
        let mut expanded = self.ecash.expanded_mints.contains(&fed.federation_id);

        card(ui, p, |ui| {
            ui.spacing_mut().item_spacing.y = 12.0;

            // Serene summary row: Mint name/host, balance, at most 1 status label if needed
            toolbar_row(
                ui,
                32.0,
                160.0,
                |ui| {
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 3.0;
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing = Vec2::new(8.0, 4.0);
                            ui.label(
                                RichText::new(&fed.display_name)
                                    .font(FontId::new(16.0, font_bold()))
                                    .color(p.text_primary),
                            );
                            if fed.status == FederationStatus::Migrating {
                                pill_badge(ui, p, "Closing soon", p.danger);
                            } else if fed.retired_note_count > 0 {
                                pill_badge(ui, p, "Upgrade available", p.warning);
                            } else if fed.pending_send_count > 0 {
                                pill_badge(ui, p, "Interrupted send", p.warning);
                            } else if fed.unclaimed_sent_count > 0 {
                                pill_badge(
                                    ui,
                                    p,
                                    &format!("{} in Outbox", fed.unclaimed_sent_count),
                                    p.accent,
                                );
                            }
                        });
                        if let Some(first_url) = fed.guardian_urls.first() {
                            ui.label(
                                RichText::new(clean_host_label(first_url))
                                    .font(FontId::new(12.0, FontFamily::Proportional))
                                    .color(p.text_muted),
                            );
                        }
                    });
                },
                |ui| {
                    ui.label(
                        RichText::new(fmt_xsl_clean(fed.available_grains))
                            .font(FontId::new(20.0, font_bold()))
                            .color(p.text_primary),
                    );
                },
            );

            // Expandable "Details & settings" disclosure
            subtle_disclosure(ui, p, "Details & settings", &mut expanded);

            if expanded {
                hairline(ui, p);

                // Quorum, fees, and federation ID
                toolbar_row(
                    ui,
                    22.0,
                    110.0,
                    |ui| {
                        ui.label(
                            RichText::new(format!(
                                "{} · {}",
                                custody_quorum_label(fed),
                                fmt_fee_plain(fed.swap_fee_grains)
                            ))
                            .font(FontId::new(12.5, FontFamily::Proportional))
                            .color(p.text_secondary),
                        );
                    },
                    |ui| {
                        let ckey = format!("fed_id_{}", fed.federation_id);
                        let copied = self.was_just_copied(&ckey);
                        let short_id = short(&fed.federation_id, 6);
                        if small_pill_button(
                            ui,
                            p,
                            if copied { "Copied" } else { &short_id },
                            Some(if copied { Icon::Check } else { Icon::Copy }),
                            None,
                        )
                        .on_hover_text(format!("Copy federation ID:\n{}", fed.federation_id))
                        .clicked()
                        {
                            ui.ctx().copy_text(fed.federation_id.clone());
                            self.mark_copied(&ckey);
                        }
                    },
                );

                // Editable Balance Limit (Soft Cap)
                inset_well(ui, p, |ui| {
                    ui.spacing_mut().item_spacing.y = 8.0;
                    let draft = self
                        .ecash
                        .cap_drafts
                        .entry(fed.federation_id.clone())
                        .or_insert_with(|| format_xsl_plain(fed.soft_balance_cap_grains));
                    let mut save_cap: Option<u64> = None;
                    let mut cap_err: Option<String> = None;

                    toolbar_row(
                        ui,
                        26.0,
                        195.0,
                        |ui| {
                            ui.label(
                                RichText::new("Balance Limit")
                                    .font(FontId::new(12.5, font_semibold()))
                                    .color(p.text_primary),
                            );
                        },
                        |ui| {
                            if small_pill_button(ui, p, "Save", Some(Icon::Check), Some(p.accent))
                                .clicked()
                                && !busy
                            {
                                match parse_scruples(draft) {
                                    Ok(g) if g > 0 => save_cap = Some(g),
                                    Ok(_) => cap_err = Some("Balance limit must be > 0.".into()),
                                    Err(e) => cap_err = Some(e),
                                }
                            }
                            ui.label(RichText::new(TICKER).color(p.text_muted));
                            ui.add(
                                egui::TextEdit::singleline(draft)
                                    .desired_width(92.0)
                                    .font(egui::TextStyle::Monospace),
                            );
                        },
                    );
                    if let Some(err) = cap_err {
                        self.set_err(err);
                    }
                    if let Some(new_cap) = save_cap {
                        self.ecash.send_command(
                            EcashCommand::SetSoftCap {
                                fed_id: fed.federation_id.clone(),
                                cap_grains: new_cap,
                            },
                            Some("Saving balance limit…"),
                        );
                    }

                    let cap = fed.soft_balance_cap_grains.max(1);
                    let frac = (fed.available_grains as f32 / cap as f32).clamp(0.0, 1.0);
                    progress_bar(
                        ui,
                        p,
                        frac,
                        if frac >= 0.9 { p.warning } else { p.accent },
                        5.0,
                    );
                });

                // Guardian URLs
                if !fed.guardian_urls.is_empty() {
                    inset_well(ui, p, |ui| {
                        ui.spacing_mut().item_spacing.y = 4.0;
                        card_eyebrow(ui, p, "Guardians");
                        for (i, url) in fed.guardian_urls.iter().enumerate() {
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing = Vec2::new(6.0, 2.0);
                                ui.label(
                                    RichText::new(url.as_str())
                                        .font(FontId::new(11.5, FontFamily::Monospace))
                                        .color(p.text_secondary),
                                );
                                let ckey = format!("gurl_{}_{i}", fed.federation_id);
                                let copied = self.was_just_copied(&ckey);
                                if icon_button(
                                    ui,
                                    p,
                                    if copied { Icon::Check } else { Icon::Copy },
                                    20.0,
                                    "Copy guardian URL",
                                )
                                .clicked()
                                {
                                    ui.ctx().copy_text(url.clone());
                                    self.mark_copied(&ckey);
                                }
                            });
                        }
                    });
                }

                // Actions
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = Vec2::new(8.0, 6.0);
                    if action_button(
                        ui,
                        p,
                        "Sync",
                        Some(Icon::Refresh),
                        ButtonTone::Secondary,
                        !busy,
                        false,
                    )
                    .clicked()
                    {
                        self.ecash.send_command(
                            EcashCommand::SyncFederation {
                                fed_id: fed.federation_id.clone(),
                            },
                            Some("Syncing mint…"),
                        );
                    }
                    if action_button(
                        ui,
                        p,
                        "Recover from backup phrase",
                        Some(Icon::Import),
                        ButtonTone::Secondary,
                        !busy,
                        false,
                    )
                    .clicked()
                    {
                        self.ecash.send_command(
                            EcashCommand::RestoreFederation {
                                fed_id: fed.federation_id.clone(),
                                gap_limit: DEFAULT_RESTORE_GAP_LIMIT,
                            },
                            Some("Recovering balance from backup phrase…"),
                        );
                    }
                    if fed.retired_note_count > 0
                        && action_button(
                            ui,
                            p,
                            "Upgrade older coins",
                            Some(Icon::Refresh),
                            ButtonTone::Primary,
                            !busy,
                            false,
                        )
                        .clicked()
                    {
                        self.ecash.send_command(
                            EcashCommand::MigrateRetired {
                                fed_id: fed.federation_id.clone(),
                            },
                            Some("Upgrading older coins…"),
                        );
                    }
                    if fed.needs_consolidation
                        && action_button(
                            ui,
                            p,
                            "Consolidate notes",
                            Some(Icon::Repeat),
                            ButtonTone::Secondary,
                            !busy,
                            false,
                        )
                        .clicked()
                    {
                        self.ecash.send_command(
                            EcashCommand::ConsolidateNotes {
                                fed_id: fed.federation_id.clone(),
                            },
                            Some("Consolidating notes…"),
                        );
                    }
                    if action_button(
                        ui,
                        p,
                        "Leave Mint",
                        Some(Icon::Trash),
                        ButtonTone::Danger,
                        !busy,
                        false,
                    )
                    .clicked()
                    {
                        let (
                            pending_deposits,
                            pending_deposit_grains,
                            pending_withdrawals,
                            pending_sends,
                            pending_send_grains,
                            unclaimed_outgoing,
                            unclaimed_outgoing_grains,
                            legacy_unclaimed_outgoing,
                        ) = ecash_snap
                            .map(|es| {
                                let active_deps: Vec<&PendingDepositView> = es
                                    .pending_deposits
                                    .iter()
                                    .filter(|x| {
                                        x.fed_id == fed.federation_id && is_deposit_active(x.state)
                                    })
                                    .collect();
                                let d = active_deps.len();
                                let d_grains = active_deps.iter().fold(0u64, |acc, x| {
                                    let amt = if x.credited_grains > 0 {
                                        x.credited_grains
                                    } else {
                                        x.amount_grains
                                    };
                                    acc.saturating_add(amt)
                                });
                                let w = es
                                    .pending_withdrawals
                                    .iter()
                                    .filter(|x| {
                                        x.fed_id == fed.federation_id
                                            && is_withdrawal_active(x.state)
                                    })
                                    .count();
                                let fed_ps: Vec<&PendingSendView> = es
                                    .pending_sends
                                    .iter()
                                    .filter(|ps| ps.fed_id == fed.federation_id)
                                    .collect();
                                let ps = fed_ps.len();
                                let ps_grains = fed.pending_send_grains.max(
                                    fed_ps
                                        .iter()
                                        .fold(0u64, |acc, x| acc.saturating_add(x.amount_grains)),
                                );
                                let fed_unclaimed: Vec<&OutgoingTokenRecord> = es
                                    .outgoing_tokens
                                    .iter()
                                    .filter(|x| {
                                        x.fed_id == fed.federation_id
                                            && x.status == OutgoingTokenStatus::Unclaimed
                                    })
                                    .collect();
                                let u = fed_unclaimed.len();
                                let u_grains = fed_unclaimed
                                    .iter()
                                    .fold(0u64, |acc, x| acc.saturating_add(x.amount_grains));
                                let legacy_u = fed_unclaimed
                                    .iter()
                                    .filter(|x| x.send_counter.is_none())
                                    .count();
                                (d, d_grains, w, ps, ps_grains, u, u_grains, legacy_u)
                            })
                            .unwrap_or((0, 0, 0, 0, 0, 0, 0, 0));

                        self.ecash.modal = Some(EcashModal::LeaveMint {
                            fed_id: fed.federation_id.clone(),
                            display_name: fed.display_name.clone(),
                            available_grains: fed.available_grains,
                            pending_change_grains: fed.pending_change_grains,
                            pending_deposits,
                            pending_deposit_grains,
                            pending_withdrawals,
                            pending_sends,
                            pending_send_grains,
                            unclaimed_outgoing,
                            unclaimed_outgoing_grains,
                            legacy_unclaimed_outgoing,
                            confirm_understood: false,
                        });
                    }
                });
            }
        });

        if expanded {
            self.ecash.expanded_mints.insert(fed.federation_id.clone());
        } else {
            self.ecash.expanded_mints.remove(&fed.federation_id);
        }
    }

    // ------------------------------------------------------------ In-place L1 payment helpers

    /// Select or derive the next unused HD receive address (reusing an existing unlabeled or
    /// prior-unpaid `"eCash withdrawal"` address above `highest_used` instead of jumping to a
    /// stale cursor), label it `"eCash withdrawal"`, persist if changed, and return its
    /// network-scoped Bech32m representation.
    ///
    /// Strictly respects lock ordering: acquires `active_wallet` BEFORE `ctx.chain.try_lock()`,
    /// and drops `ctx.chain` BEFORE calling `aw.save_locked()`.
    fn derive_and_persist_withdrawal_address(
        &mut self,
        l1_snap: &UiSnapshot,
    ) -> Result<String, String> {
        let net = self.network;
        let known_used = &l1_snap.used_addr_hashes;
        let active_mining_hash = self
            .miner
            .active_payout()
            .and_then(|p| parse_address_for_network(&p.address, net).ok())
            .map(|(_, h, _)| h);
        let derived_res = {
            let mut guard = self.active_wallet.lock().unwrap();
            let aw = guard
                .as_mut()
                .ok_or_else(|| "Open or unlock a wallet first.".to_string())?;
            let (rec, mutated) = match self.ctx.chain.try_lock() {
                Ok(chain) => {
                    let mp_hashes: HashSet<Hash32> = chain
                        .mempool_txs()
                        .into_iter()
                        .flat_map(|tx| tx.outputs.into_iter().map(|o| o.addr_hash))
                        .collect();
                    let r = crate::wallet_store::resolve_unused_withdrawal_address(
                        &mut aw.wallet,
                        active_mining_hash,
                        |hash: &Hash32| {
                            known_used.contains(hash)
                                || mp_hashes.contains(hash)
                                || !chain.utxos_for_addresses(&[*hash]).is_empty()
                                || !chain.seen_addresses(&[*hash]).is_empty()
                        },
                    )
                    .map_err(|e| format!("Failed to derive withdrawal address: {e}"));
                    drop(chain);
                    r?
                }
                Err(_) => crate::wallet_store::resolve_unused_withdrawal_address(
                    &mut aw.wallet,
                    active_mining_hash,
                    |hash: &Hash32| known_used.contains(hash),
                )
                .map_err(|e| format!("Failed to derive withdrawal address: {e}"))?,
            };
            let hash = rec
                .addr_hash()
                .map_err(|e| format!("Invalid derived address hash: {e}"))?;
            let bech32m = format_address_bech32m(net, ADDR_VERSION_SQISIGN_L1, &hash);
            let label_changed = aw.wallet.get_label(&rec.address) != Some("eCash withdrawal");
            if label_changed {
                aw.wallet.set_label(rec.address.clone(), "eCash withdrawal");
            }
            if mutated || label_changed {
                aw.save_locked().map_err(|e| {
                    format!("Failed to save derived withdrawal address to wallet: {e}")
                })?;
            }
            Ok::<(String, bool), String>((bech32m, mutated || label_changed))
        };
        if let Ok((_, true)) = derived_res {
            self.mark_wallet_dirty();
        }
        derived_res.map(|(addr, _)| addr)
    }

    /// Check whether an L1 payment has already been broadcast to `target_address` across:
    /// 1. Local in-memory `ecash.paid_deposit_addresses` (normalized lowercase),
    /// 2. Active L1 wallet `pending_tx_raw` (decoded outputs) and persisted `tx_history` (`Sent`),
    /// 3. Local node mempool (`ctx.chain.try_lock()`),
    /// 4. L1 `UiSnapshot.chain_history` (confirmed & mempool outgoing txs, including CLI spends).
    pub(crate) fn find_existing_l1_payment_to_address(
        &self,
        target_address: &str,
    ) -> Option<String> {
        self.find_existing_l1_payment_to_address_inner(target_address, None)
    }

    /// Classify any L1 payment associated with `dep` as live, orphaned/unbroadcast local-only,
    /// or absent.
    ///
    /// - **Live**: mint already recognizes it (`dep.l1_txid` or `dep.state != Unpaid`), OR a
    ///   matching tx is in the local node mempool, OR in `UiSnapshot.chain_history`, OR confirmed
    ///   in `wallet.tx_history`, OR recorded in this session's `paid_deposit_*` maps without
    ///   being an unconfirmed-and-absent local wallet tx (and before quote expiry).
    /// - **OrphanedLocal**: `dep.state == Unpaid && dep.l1_txid.is_none()`, and every matched
    ///   non-invalidated local wallet tx (`pending_tx_raw` / `tx_history`) is unconfirmed AND
    ///   not currently in the local node mempool or `chain_history` (may have been evicted,
    ///   cleared across a restart, or never relayed, and may still confirm on the network).
    pub(crate) fn classify_deposit_l1_payment(
        &self,
        dep: &PendingDepositView,
        l1_snap: Option<&UiSnapshot>,
    ) -> DepositL1PaymentState {
        if let Some(txid) = dep
            .l1_txid
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty())
        {
            return DepositL1PaymentState::Live(txid.to_string());
        }

        let target_norm = normalize_deposit_address(&dep.address);
        let target_parsed: Option<(u8, Hash32)> = if target_norm.is_empty() {
            None
        } else {
            parse_address_for_network(&dep.address, self.network)
                .map(|(ver, hash, _)| (ver, hash))
                .or_else(|_| parse_address(&dep.address))
                .ok()
        };
        let target_legacy = target_parsed.map(|(ver, hash)| format_address(ver, &hash));
        let target_bech32m =
            target_parsed.map(|(ver, hash)| format_address_bech32m(self.network, ver, &hash));
        let target_hash_hex = target_parsed.map(|(_, hash)| hex::encode(hash));

        let session_txid: Option<String> =
            self.ecash
                .paid_deposit_quotes
                .get(&dep.quote_id)
                .cloned()
                .or_else(|| {
                    if target_norm.is_empty() {
                        return None;
                    }
                    self.ecash
                        .paid_deposit_addresses
                        .get(&target_norm)
                        .cloned()
                        .or_else(|| {
                            target_bech32m.as_deref().and_then(|b| {
                                self.ecash
                                    .paid_deposit_addresses
                                    .get(&normalize_deposit_address(b))
                                    .cloned()
                            })
                        })
                        .or_else(|| {
                            target_legacy.as_deref().and_then(|leg| {
                                self.ecash
                                    .paid_deposit_addresses
                                    .get(&normalize_deposit_address(leg))
                                    .cloned()
                            })
                        })
                        .or_else(|| {
                            self.ecash.paid_deposit_addresses.iter().find_map(
                                |(paid_addr, txid)| {
                                    if address_matches_target(
                                        paid_addr,
                                        &target_norm,
                                        target_parsed,
                                        target_legacy.as_deref(),
                                        target_bech32m.as_deref(),
                                    ) {
                                        Some(txid.clone())
                                    } else {
                                        None
                                    }
                                },
                            )
                        })
                });

        // Inspect active L1 wallet (`pending_tx_raw` and `tx_history`) before touching `ctx.chain`.
        let mut confirmed_local_txid: Option<String> = None;
        let mut unconfirmed_local_txids: Vec<String> = Vec::new();
        let mut unconfirmed_local_set: HashSet<String> = HashSet::new();
        let mut session_txid_invalidated = false;
        let mut session_txid_is_unconfirmed_local = false;
        {
            let guard = self.active_wallet.lock().unwrap();
            if let Some(aw) = guard.as_ref() {
                if let Some(stx) = session_txid.as_deref() {
                    if tx_status_is_invalidated(aw.wallet.tx_statuses.get(stx)) {
                        session_txid_invalidated = true;
                    } else if aw.wallet.pending_tx_raw.contains_key(stx)
                        || aw
                            .wallet
                            .tx_history
                            .iter()
                            .any(|e| !e.confirmed && e.txid_hex.eq_ignore_ascii_case(stx))
                    {
                        session_txid_is_unconfirmed_local = true;
                    }
                }

                let mut push_unconfirmed = |txid: &str| {
                    let norm = txid.to_ascii_lowercase();
                    if unconfirmed_local_set.insert(norm) {
                        unconfirmed_local_txids.push(txid.to_string());
                    }
                };

                if let Some((t_ver, t_hash)) = target_parsed {
                    let mut raw_keys: Vec<&String> = aw.wallet.pending_tx_raw.keys().collect();
                    raw_keys.sort();
                    for txid_hex in raw_keys {
                        if tx_status_is_invalidated(aw.wallet.tx_statuses.get(txid_hex)) {
                            continue;
                        }
                        if let Some(raw_hex) = aw.wallet.pending_tx_raw.get(txid_hex) {
                            if let Ok(raw_bytes) = hex::decode(raw_hex) {
                                if let Ok(tx) = Transaction::from_bytes(&raw_bytes) {
                                    if tx
                                        .outputs
                                        .iter()
                                        .any(|o| o.addr_version == t_ver && o.addr_hash == t_hash)
                                    {
                                        let is_confirmed = aw.wallet.tx_history.iter().any(|e| {
                                            e.confirmed && e.txid_hex.eq_ignore_ascii_case(txid_hex)
                                        });
                                        if is_confirmed {
                                            if confirmed_local_txid.is_none() {
                                                confirmed_local_txid = Some(txid_hex.clone());
                                            }
                                        } else {
                                            push_unconfirmed(txid_hex);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                if !target_norm.is_empty() {
                    for entry in aw.wallet.tx_history.iter().rev() {
                        if entry.direction != TxDirection::Sent {
                            continue;
                        }
                        if !entry.confirmed
                            && tx_status_is_invalidated(aw.wallet.tx_statuses.get(&entry.txid_hex))
                        {
                            continue;
                        }
                        if address_matches_target(
                            &entry.recipient_address,
                            &target_norm,
                            target_parsed,
                            target_legacy.as_deref(),
                            target_bech32m.as_deref(),
                        ) {
                            if entry.confirmed {
                                if confirmed_local_txid.is_none() {
                                    confirmed_local_txid = Some(entry.txid_hex.clone());
                                }
                            } else {
                                push_unconfirmed(&entry.txid_hex);
                            }
                        }
                    }
                }
            }
        }

        // Check local node mempool (live txs paying `dep.address` or matching any local txid).
        let mut mempool_match_txid: Option<String> = None;
        let mut mempool_txids: HashSet<String> = HashSet::new();
        if let Ok(chain) = self.ctx.chain.try_lock() {
            for tx in chain.mempool_txs() {
                let txid_hex = hex::encode(tx.txid());
                if mempool_match_txid.is_none() {
                    if let Some((t_ver, t_hash)) = target_parsed {
                        if tx
                            .outputs
                            .iter()
                            .any(|o| o.addr_version == t_ver && o.addr_hash == t_hash)
                        {
                            mempool_match_txid = Some(txid_hex.clone());
                        }
                    }
                }
                mempool_txids.insert(txid_hex);
            }
        }
        if let Some(txid) = mempool_match_txid {
            return DepositL1PaymentState::Live(txid);
        }

        // Check L1 `UiSnapshot.chain_history` (confirmed + mempool outgoing txs).
        let scan_chain_history = |rows: &[ChainTxHistoryRow]| -> (Option<String>, HashSet<String>) {
            let mut matched: Option<String> = None;
            let mut all_ids: HashSet<String> = HashSet::with_capacity(rows.len());
            for row in rows {
                all_ids.insert(row.txid_hex.to_ascii_lowercase());
                if matched.is_some() || row.kind != HistoryKind::Sent || target_norm.is_empty() {
                    continue;
                }
                if address_matches_target(
                    &row.counterparty,
                    &target_norm,
                    target_parsed,
                    target_legacy.as_deref(),
                    target_bech32m.as_deref(),
                ) || row.output_addrs.values().any(|addr| {
                    address_matches_target(
                        addr,
                        &target_norm,
                        target_parsed,
                        target_legacy.as_deref(),
                        target_bech32m.as_deref(),
                    )
                }) || target_hash_hex.as_deref().is_some_and(|th_hex| {
                    row.external_outputs.iter().any(|o| {
                        o.addr_hash.eq_ignore_ascii_case(th_hex)
                            && row.output_addrs.get(&o.out_index).is_none_or(|a| {
                                address_matches_target(
                                    a,
                                    &target_norm,
                                    target_parsed,
                                    target_legacy.as_deref(),
                                    target_bech32m.as_deref(),
                                )
                            })
                    })
                }) {
                    matched = Some(row.txid_hex.clone());
                }
            }
            (matched, all_ids)
        };

        let (chain_match_txid, chain_history_txids) = if let Some(snap) = l1_snap {
            scan_chain_history(&snap.chain_history)
        } else if let Ok(snap) = self.snapshot.try_lock() {
            scan_chain_history(&snap.chain_history)
        } else {
            (None, HashSet::new())
        };
        if let Some(txid) = chain_match_txid {
            return DepositL1PaymentState::Live(txid);
        }

        if let Some(txid) = confirmed_local_txid {
            return DepositL1PaymentState::Live(txid);
        }

        if let Some(live_local) = unconfirmed_local_txids.iter().find(|txid| {
            let norm = txid.to_ascii_lowercase();
            mempool_txids.contains(&norm) || chain_history_txids.contains(&norm)
        }) {
            return DepositL1PaymentState::Live(live_local.clone());
        }

        let valid_session_txid = session_txid.filter(|_| !session_txid_invalidated);
        if dep.state != MintQuoteState::Unpaid {
            if let Some(txid) =
                valid_session_txid.or_else(|| unconfirmed_local_txids.into_iter().next())
            {
                return DepositL1PaymentState::Live(txid);
            }
            return DepositL1PaymentState::None;
        }

        if let Some(stx) = valid_session_txid {
            if !session_txid_is_unconfirmed_local {
                if !is_deposit_quote_expired(dep) {
                    return DepositL1PaymentState::Live(stx);
                }
            } else {
                let norm = stx.to_ascii_lowercase();
                if unconfirmed_local_set.insert(norm) {
                    unconfirmed_local_txids.push(stx);
                }
            }
        }

        if !unconfirmed_local_txids.is_empty() {
            return DepositL1PaymentState::OrphanedLocal(unconfirmed_local_txids);
        }

        DepositL1PaymentState::None
    }

    /// Resolve any known L1 txid that has already paid `dep` (via mint quote metadata, local
    /// quote/address maps, L1 wallet history/pending raw txs, mempool, or chain history).
    #[cfg(test)]
    pub(crate) fn find_existing_l1_payment_for_deposit(
        &self,
        dep: &PendingDepositView,
        l1_snap: Option<&UiSnapshot>,
    ) -> Option<String> {
        match self.classify_deposit_l1_payment(dep, l1_snap) {
            DepositL1PaymentState::Live(txid) => Some(txid),
            DepositL1PaymentState::OrphanedLocal(txids) => txids.into_iter().next(),
            DepositL1PaymentState::None => None,
        }
    }

    fn find_existing_l1_payment_to_address_inner(
        &self,
        target_address: &str,
        l1_snap: Option<&UiSnapshot>,
    ) -> Option<String> {
        let target_norm = normalize_deposit_address(target_address);
        if target_norm.is_empty() {
            return None;
        }
        if let Some(txid) = self.ecash.paid_deposit_addresses.get(&target_norm) {
            return Some(txid.clone());
        }

        let target_parsed: Option<(u8, Hash32)> =
            parse_address_for_network(target_address, self.network)
                .map(|(ver, hash, _)| (ver, hash))
                .or_else(|_| parse_address(target_address))
                .ok();
        let target_legacy = target_parsed.map(|(ver, hash)| format_address(ver, &hash));
        let target_bech32m =
            target_parsed.map(|(ver, hash)| format_address_bech32m(self.network, ver, &hash));
        let target_hash_hex = target_parsed.map(|(_, hash)| hex::encode(hash));

        if let Some(b) = target_bech32m.as_deref() {
            if let Some(txid) = self
                .ecash
                .paid_deposit_addresses
                .get(&normalize_deposit_address(b))
            {
                return Some(txid.clone());
            }
        }
        if let Some(leg) = target_legacy.as_deref() {
            if let Some(txid) = self
                .ecash
                .paid_deposit_addresses
                .get(&normalize_deposit_address(leg))
            {
                return Some(txid.clone());
            }
        }
        for (paid_addr, txid) in &self.ecash.paid_deposit_addresses {
            if address_matches_target(
                paid_addr,
                &target_norm,
                target_parsed,
                target_legacy.as_deref(),
                target_bech32m.as_deref(),
            ) {
                return Some(txid.clone());
            }
        }

        // Check active L1 wallet's `pending_tx_raw` and `tx_history` (survives restarts!).
        {
            let guard = self.active_wallet.lock().unwrap();
            if let Some(aw) = guard.as_ref() {
                if let Some((t_ver, t_hash)) = target_parsed {
                    for (txid_hex, raw_hex) in &aw.wallet.pending_tx_raw {
                        if tx_status_is_invalidated(aw.wallet.tx_statuses.get(txid_hex)) {
                            continue;
                        }
                        if let Ok(raw_bytes) = hex::decode(raw_hex) {
                            if let Ok(tx) = Transaction::from_bytes(&raw_bytes) {
                                if tx
                                    .outputs
                                    .iter()
                                    .any(|o| o.addr_version == t_ver && o.addr_hash == t_hash)
                                {
                                    return Some(txid_hex.clone());
                                }
                            }
                        }
                    }
                }
                for entry in aw.wallet.tx_history.iter().rev() {
                    if entry.direction != TxDirection::Sent {
                        continue;
                    }
                    if !entry.confirmed
                        && tx_status_is_invalidated(aw.wallet.tx_statuses.get(&entry.txid_hex))
                    {
                        continue;
                    }
                    if address_matches_target(
                        &entry.recipient_address,
                        &target_norm,
                        target_parsed,
                        target_legacy.as_deref(),
                        target_bech32m.as_deref(),
                    ) {
                        return Some(entry.txid_hex.clone());
                    }
                }
            }
        }

        // Check local node mempool (catches CLI / external spends already in our mempool).
        if let Some((t_ver, t_hash)) = target_parsed {
            if let Ok(chain) = self.ctx.chain.try_lock() {
                for tx in chain.mempool_txs() {
                    if tx
                        .outputs
                        .iter()
                        .any(|o| o.addr_version == t_ver && o.addr_hash == t_hash)
                    {
                        return Some(hex::encode(tx.txid()));
                    }
                }
            }
        }

        // Check L1 `UiSnapshot.chain_history` (confirmed + mempool outgoing txs).
        let scan_chain_history = |rows: &[ChainTxHistoryRow]| -> Option<String> {
            for row in rows {
                if row.kind != HistoryKind::Sent {
                    continue;
                }
                if address_matches_target(
                    &row.counterparty,
                    &target_norm,
                    target_parsed,
                    target_legacy.as_deref(),
                    target_bech32m.as_deref(),
                ) {
                    return Some(row.txid_hex.clone());
                }
                if row.output_addrs.values().any(|addr| {
                    address_matches_target(
                        addr,
                        &target_norm,
                        target_parsed,
                        target_legacy.as_deref(),
                        target_bech32m.as_deref(),
                    )
                }) {
                    return Some(row.txid_hex.clone());
                }
                if let Some(th_hex) = target_hash_hex.as_deref() {
                    if row.external_outputs.iter().any(|o| {
                        o.addr_hash.eq_ignore_ascii_case(th_hex)
                            && row.output_addrs.get(&o.out_index).is_none_or(|a| {
                                address_matches_target(
                                    a,
                                    &target_norm,
                                    target_parsed,
                                    target_legacy.as_deref(),
                                    target_bech32m.as_deref(),
                                )
                            })
                    }) {
                        return Some(row.txid_hex.clone());
                    }
                }
            }
            None
        };

        if let Some(snap) = l1_snap {
            if let Some(txid) = scan_chain_history(&snap.chain_history) {
                return Some(txid);
            }
        } else if let Ok(snap) = self.snapshot.try_lock() {
            if let Some(txid) = scan_chain_history(&snap.chain_history) {
                return Some(txid);
            }
        }

        None
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn execute_deposit_l1_payment(
        &mut self,
        fed_id: String,
        quote_id: String,
        deposit_address: String,
        recipient_version: u8,
        recipient_hash: Hash32,
        selected_utxos: Vec<(OutPoint, Utxo)>,
        amount_grains: u64,
        fee_rate: u64,
        known_used: &HashSet<Hash32>,
    ) -> bool {
        if self.ecash.deposit_pay_in_flight {
            return false;
        }
        self.ecash.deposit_pay_in_flight = true;
        let broadcast = self.execute_deposit_l1_payment_inner(
            fed_id,
            quote_id,
            deposit_address,
            recipient_version,
            recipient_hash,
            selected_utxos,
            amount_grains,
            fee_rate,
            known_used,
        );
        self.ecash.deposit_pay_in_flight = false;
        broadcast
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_deposit_l1_payment_inner(
        &mut self,
        fed_id: String,
        quote_id: String,
        deposit_address: String,
        recipient_version: u8,
        recipient_hash: Hash32,
        selected_utxos: Vec<(OutPoint, Utxo)>,
        amount_grains: u64,
        fee_rate: u64,
        known_used: &HashSet<Hash32>,
    ) -> bool {
        let canonical_bech32m =
            format_address_bech32m(self.network, recipient_version, &recipient_hash);
        let addr_key = if deposit_address.trim().is_empty() {
            canonical_bech32m.clone()
        } else {
            deposit_address
        };

        // Defense-in-depth double-deposit guard BEFORE building, signing, or broadcasting.
        let existing_txid = self
            .ecash
            .paid_deposit_quotes
            .get(&quote_id)
            .cloned()
            .or_else(|| {
                self.ecash
                    .paid_deposit_addresses
                    .get(&normalize_deposit_address(&addr_key))
                    .cloned()
            })
            .or_else(|| self.find_existing_l1_payment_to_address(&addr_key))
            .or_else(|| self.find_existing_l1_payment_to_address(&canonical_bech32m));

        if let Some(existing) = existing_txid {
            self.ecash
                .record_paid_deposit(&quote_id, &addr_key, &existing);
            self.ecash
                .record_paid_deposit(&quote_id, &canonical_bech32m, &existing);
            self.ecash.active_deposit_quote_id = None;
            self.ecash.deposit_amount.clear();
            self.ecash.deposit_show_external = false;
            self.tab = Tab::Overview;
            self.set_ok("Already sent to this deposit address — waiting for confirmation.");
            self.ecash.send_command(
                EcashCommand::PollDepositQuote {
                    fed_id,
                    quote_id,
                    auto_claim: true,
                },
                None,
            );
            return false;
        }

        // Defense-in-depth 0-peer guard on Testnet/Mainnet: refuse to build, sign, or lock UTXOs
        // when the local node has 0 connected peers so an unbroadcast ghost tx is never created.
        // Local single-node Devnet remains allowed with 0 peers.
        if self.network != Network::Devnet && self.ctx.connected_peer_count() == 0 {
            self.set_err(
                "Your node has 0 connected peers — wait for peers to connect before moving money from Saving.",
            );
            return false;
        }

        enum DepositSubmitOutcome {
            Broadcast {
                tx: Box<Transaction>,
                txid_hex: String,
                sent_amt: u64,
                save_res: Result<(), String>,
            },
            AlreadyPaid(String),
            Error(String),
        }

        // Strict lock order: acquire `active_wallet` BEFORE `ctx.chain.try_lock()`,
        // release `ctx.chain` BEFORE `aw.save_locked()`, release `active_wallet` BEFORE `relay_tx`.
        let submit_outcome = {
            let mut guard = self.active_wallet.lock().unwrap();
            match guard.as_mut() {
                Some(aw) => match self.ctx.chain.try_lock() {
                    Ok(mut chain) => {
                        let mempool_txs = chain.mempool_txs();
                        if let Some(existing_mp_tx) = mempool_txs.iter().find(|tx| {
                            tx.outputs.iter().any(|o| {
                                o.addr_version == recipient_version && o.addr_hash == recipient_hash
                            })
                        }) {
                            DepositSubmitOutcome::AlreadyPaid(hex::encode(existing_mp_tx.txid()))
                        } else {
                            let mp_hashes: HashSet<Hash32> = mempool_txs
                                .into_iter()
                                .flat_map(|tx| tx.outputs.into_iter().map(|o| o.addr_hash))
                                .collect();
                            let built = aw
                                .wallet
                                .build_and_sign_tx_coin_control(
                                    &selected_utxos,
                                    recipient_version,
                                    recipient_hash,
                                    Some(amount_grains),
                                    fee_rate.max(MIN_RELAY_FEE_PER_BYTE),
                                    None,
                                    |hash: &Hash32| {
                                        known_used.contains(hash)
                                            || mp_hashes.contains(hash)
                                            || !chain.utxos_for_addresses(&[*hash]).is_empty()
                                            || !chain.seen_addresses(&[*hash]).is_empty()
                                    },
                                )
                                .map_err(|e| format!("Build failed: {e}"));
                            match built {
                                Ok((tx, built_preview)) => {
                                    let add_res = chain.add_to_mempool(tx.clone());
                                    drop(chain);
                                    match add_res {
                                        Ok((txid, paid_fee)) => {
                                            aw.wallet.record_pending_tx_to(
                                                &tx,
                                                recipient_version,
                                                recipient_hash,
                                                built_preview.send_amount,
                                                paid_fee,
                                            );
                                            let save_res = aw.save_locked();
                                            DepositSubmitOutcome::Broadcast {
                                                tx: Box::new(tx),
                                                txid_hex: hex::encode(txid),
                                                sent_amt: built_preview.send_amount,
                                                save_res,
                                            }
                                        }
                                        Err(e) => DepositSubmitOutcome::Error(format!(
                                            "Broadcast failed: {e}"
                                        )),
                                    }
                                }
                                Err(e) => DepositSubmitOutcome::Error(e),
                            }
                        }
                    }
                    Err(_) => DepositSubmitOutcome::Error(
                        "Node is busy validating blocks; try again in a moment.".into(),
                    ),
                },
                None => {
                    DepositSubmitOutcome::Error("Open or unlock a wallet before paying.".into())
                }
            }
        };

        match submit_outcome {
            DepositSubmitOutcome::Broadcast {
                tx,
                txid_hex,
                sent_amt,
                save_res,
            } => {
                self.ecash
                    .record_paid_deposit(&quote_id, &addr_key, &txid_hex);
                self.ecash
                    .record_paid_deposit(&quote_id, &canonical_bech32m, &txid_hex);
                self.ecash.active_deposit_quote_id = None;
                self.ecash.deposit_amount.clear();
                self.ecash.deposit_show_external = false;
                self.tab = Tab::Overview;

                self.mark_wallet_dirty();
                self.ctx.relay_tx(&tx, true);
                if let Err(e) = save_res {
                    self.set_err(format!("Transfer sent, but wallet save failed: {e}"));
                } else {
                    self.set_ok(format!(
                        "Sent {} to Spending — confirming now.",
                        fmt_xsl_clean(sent_amt)
                    ));
                }
                self.ecash.send_command(
                    EcashCommand::PollDepositQuote {
                        fed_id,
                        quote_id,
                        auto_claim: true,
                    },
                    None,
                );
                true
            }
            DepositSubmitOutcome::AlreadyPaid(existing) => {
                self.ecash
                    .record_paid_deposit(&quote_id, &addr_key, &existing);
                self.ecash
                    .record_paid_deposit(&quote_id, &canonical_bech32m, &existing);
                self.ecash.active_deposit_quote_id = None;
                self.ecash.deposit_amount.clear();
                self.ecash.deposit_show_external = false;
                self.tab = Tab::Overview;
                self.set_ok("Already sent to this deposit address — waiting for confirmation.");
                self.ecash.send_command(
                    EcashCommand::PollDepositQuote {
                        fed_id,
                        quote_id,
                        auto_claim: true,
                    },
                    None,
                );
                false
            }
            DepositSubmitOutcome::Error(e) => {
                self.set_err(e);
                false
            }
        }
    }

    pub(crate) fn open_join_mint_modal(&mut self) {
        self.open_join_mint_modal_with_urls(String::new());
    }

    pub(crate) fn open_join_mint_modal_with_urls(&mut self, urls_input: String) {
        self.ecash.modal = Some(EcashModal::JoinMint {
            urls_input,
            soft_cap_xsl: format_xsl_plain(DEFAULT_SOFT_BALANCE_CAP_GRAINS),
            restore_from_seed: false,
            error: None,
        });
    }

    // ------------------------------------------------------------ eCash Modals

    pub(crate) fn render_ecash_modals(&mut self, ctx: &egui::Context, p: &Palette) {
        if self.ecash.modal.is_none() {
            return;
        }
        let mut modal = self.ecash.modal.take().unwrap();
        let mut close = false;
        let busy = self.ecash.busy_label.is_some();

        let (id, title, subtitle, width): (&str, &str, Option<String>, f32) = match &modal {
            EcashModal::JoinMint { .. } => (
                "modal_ecash_join_mint",
                "Add Mint",
                Some("Enter one or more guardian URLs for the mint.".into()),
                480.0,
            ),
            EcashModal::LeaveMint { display_name, .. } => (
                "modal_ecash_leave_mint",
                "Leave Mint?",
                Some(display_name.clone()),
                480.0,
            ),
            EcashModal::OutgoingTokenQr { fed_name, .. } => (
                "modal_ecash_outgoing_qr",
                "Payment Waiting to Be Claimed",
                Some(fed_name.clone()),
                470.0,
            ),
            EcashModal::ActivityDetail { fed_name, .. } => (
                "modal_ecash_activity_detail",
                "Payment Details",
                Some(fed_name.clone()),
                460.0,
            ),
        };

        let dismissed = show_modal(ctx, p, id, title, subtitle.as_deref(), width, |ui| {
            match &mut modal {
                EcashModal::JoinMint {
                    urls_input,
                    soft_cap_xsl,
                    restore_from_seed,
                    error,
                } => {
                    // Fulfill Paste & Scan QR for mint URL(s)
                    if let Some(ts) = self.ecash.mint_awaiting_paste {
                        if ts.elapsed() > Duration::from_secs(1) {
                            self.ecash.mint_awaiting_paste = None;
                        } else {
                            let pasted = ui.input(|i| {
                                i.events.iter().find_map(|e| {
                                    if let egui::Event::Paste(text) = e {
                                        Some(text.clone())
                                    } else {
                                        None
                                    }
                                })
                            });
                            if let Some(text) = pasted {
                                self.ecash.mint_awaiting_paste = None;
                                if let Some(extracted) = parse_mint_urls_qr(&text) {
                                    *urls_input = extracted;
                                    *error = None;
                                } else {
                                    *urls_input = text.trim().to_string();
                                }
                            }
                        }
                    }
                    if let Some(raw_qr) = self.ecash.mint_url_scanner.poll_payload(false) {
                        if let Some(extracted) = parse_mint_urls_qr(&raw_qr) {
                            *urls_input = extracted;
                            *error = None;
                            self.ecash.mint_url_scanner.stop();
                            self.set_ok("Scanned mint URL ✓");
                        } else {
                            self.ecash.mint_url_scanner.notice =
                                Some("Expected a mint URL (https://…) QR code.".into());
                        }
                    }

                    let mut toggle_mint_cam = false;
                    ui.spacing_mut().item_spacing.y = 10.0;
                    card_eyebrow(ui, p, "Mint URL(s)");
                    let mint_hint = self
                        .network
                        .default_mint_url()
                        .unwrap_or(scruple::params::DEFAULT_MAINNET_MINT_URL);
                    ui.add(
                        egui::TextEdit::multiline(urls_input)
                            .desired_width(f32::INFINITY)
                            .desired_rows(3)
                            .font(egui::TextStyle::Monospace)
                            .hint_text(mint_hint),
                    );
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = Vec2::new(8.0, 6.0);
                        if small_pill_button(ui, p, "Paste", Some(Icon::Copy), None).clicked() {
                            self.ecash.mint_awaiting_paste = Some(Instant::now());
                            ui.ctx()
                                .send_viewport_cmd(egui::ViewportCommand::RequestPaste);
                        }
                        if is_webcam_supported() {
                            let cam_on = self.ecash.mint_url_scanner.is_active();
                            if small_pill_button(
                                ui,
                                p,
                                if cam_on { "Stop Camera" } else { "Scan QR" },
                                Some(Icon::Qr),
                                Some(if cam_on { p.danger } else { p.accent }),
                            )
                            .clicked()
                            {
                                toggle_mint_cam = true;
                            }
                        }
                    });
                    if self.ecash.mint_url_scanner.is_visible() {
                        render_inline_webcam_scanner(
                            ui,
                            p,
                            &mut self.ecash.mint_url_scanner,
                            "ecash_join_mint_qr",
                            "Hold a mint URL QR code 6–12 inches from the camera.",
                        );
                    }
                    if toggle_mint_cam {
                        if self.ecash.mint_url_scanner.is_active() {
                            self.ecash.mint_url_scanner.stop();
                        } else {
                            self.stop_all_webcams();
                            self.ecash.mint_url_scanner.start(Some(ui.ctx().clone()));
                        }
                    }

                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Balance Limit (XSL):").color(p.text_secondary));
                        ui.add(
                            egui::TextEdit::singleline(soft_cap_xsl)
                                .desired_width(120.0)
                                .font(egui::TextStyle::Monospace),
                        );
                    });

                    let restore_checkbox_label = match self.active_wallet_subseed_index() {
                        Some(idx) => {
                            format!("Recover previous balance from SIP-0003 sub-seed (slot #{idx})")
                        }
                        None => "Recover previous balance from 24-word backup phrase".to_string(),
                    };
                    ui.checkbox(restore_from_seed, restore_checkbox_label);

                    if let Some(err) = error {
                        ui.add(
                            egui::Label::new(RichText::new(err.as_str()).color(p.danger)).wrap(),
                        );
                    }

                    hairline(ui, p);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 8.0;
                        if action_button(
                            ui,
                            p,
                            if busy { "Connecting…" } else { "Add Mint" },
                            Some(Icon::Bank),
                            ButtonTone::Primary,
                            !busy,
                            false,
                        )
                        .clicked()
                        {
                            let urls = parse_mint_urls(urls_input);
                            if urls.is_empty() {
                                *error = Some("Enter at least one mint URL.".into());
                            } else {
                                let cap_res = if soft_cap_xsl.trim().is_empty() {
                                    Ok(Some(DEFAULT_SOFT_BALANCE_CAP_GRAINS))
                                } else {
                                    parse_scruples(soft_cap_xsl).and_then(|g| {
                                        if g == 0 {
                                            Err("Balance limit must be greater than 0.".into())
                                        } else {
                                            Ok(Some(g))
                                        }
                                    })
                                };
                                match cap_res {
                                    Ok(cap_opt) => {
                                        *error = None;
                                        self.ecash.send_command(
                                            EcashCommand::JoinFederation {
                                                urls,
                                                soft_cap_grains: cap_opt,
                                                restore: *restore_from_seed,
                                            },
                                            Some(if *restore_from_seed {
                                                "Connecting & recovering balance…"
                                            } else {
                                                "Connecting to mint…"
                                            }),
                                        );
                                    }
                                    Err(e) => *error = Some(e),
                                }
                            }
                        }
                        if action_button(ui, p, "Cancel", None, ButtonTone::Secondary, true, false)
                            .clicked()
                        {
                            close = true;
                        }
                    });
                }

                EcashModal::LeaveMint {
                    fed_id,
                    display_name,
                    available_grains,
                    pending_change_grains,
                    pending_deposits,
                    pending_deposit_grains,
                    pending_withdrawals,
                    pending_sends,
                    pending_send_grains,
                    unclaimed_outgoing,
                    unclaimed_outgoing_grains,
                    legacy_unclaimed_outgoing,
                    confirm_understood,
                } => {
                    ui.spacing_mut().item_spacing.y = 10.0;
                    let needs_explicit_confirm = *available_grains > 0
                        || *pending_change_grains > 0
                        || *pending_deposits > 0
                        || *pending_withdrawals > 0
                        || *pending_sends > 0
                        || *unclaimed_outgoing > 0;

                    egui::Frame::new()
                        .fill(p.tint(p.danger))
                        .stroke(Stroke::new(1.0, p.tint_border(p.danger)))
                        .corner_radius(CornerRadius::same(10))
                        .inner_margin(Margin::symmetric(12, 10))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.spacing_mut().item_spacing.y = 5.0;
                            ui.label(
                                RichText::new(format!(
                                    "Leaving {display_name} removes its local data:"
                                ))
                                .font(FontId::new(12.5, font_bold()))
                                .color(p.danger),
                            );
                            ui.label(
                                RichText::new(format!(
                                    "• Available balance: {}",
                                    fmt_xsl_clean(*available_grains)
                                ))
                                .font(FontId::new(12.5, FontFamily::Proportional))
                                .color(p.text_primary),
                            );
                            if *pending_change_grains > 0 {
                                ui.label(
                                    RichText::new(format!(
                                        "• Returning withdrawal change: {}",
                                        fmt_xsl_clean(*pending_change_grains)
                                    ))
                                    .font(FontId::new(12.5, FontFamily::Proportional))
                                    .color(p.text_primary),
                                );
                            }
                            if *pending_deposits > 0 {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(format!(
                                            "• Unclaimed pending deposits: {} ({}) — quote IDs are NOT auto-discovered from your 24-word seed alone! Claim them before leaving.",
                                            pending_deposits,
                                            fmt_xsl_clean(*pending_deposit_grains)
                                        ))
                                        .font(FontId::new(12.5, font_semibold()))
                                        .color(p.danger),
                                    )
                                    .wrap(),
                                );
                            }
                            if *pending_withdrawals > 0 {
                                ui.label(
                                    RichText::new(format!(
                                        "• Active withdrawals: {pending_withdrawals}"
                                    ))
                                    .font(FontId::new(12.5, FontFamily::Proportional))
                                    .color(p.text_primary),
                                );
                            }
                            if *pending_sends > 0 {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(format!(
                                            "• Interrupted pending sends: {} ({}) — run Recover Now / Sync before leaving so in-flight swaps finalize cleanly.",
                                            pending_sends,
                                            fmt_xsl_clean(*pending_send_grains)
                                        ))
                                        .font(FontId::new(12.5, font_semibold()))
                                        .color(p.warning),
                                    )
                                    .wrap(),
                                );
                            }
                            if *unclaimed_outgoing > 0 {
                                let legacy_note = if *legacy_unclaimed_outgoing > 0 {
                                    format!(
                                        " (includes {legacy_unclaimed_outgoing} legacy pre-upgrade payment(s) NOT recoverable from seed!)"
                                    )
                                } else {
                                    String::new()
                                };
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(format!(
                                            "• Unclaimed sent payments in Outbox: {} ({}){legacy_note}",
                                            unclaimed_outgoing,
                                            fmt_xsl_clean(*unclaimed_outgoing_grains)
                                        ))
                                        .font(FontId::new(12.5, font_semibold()))
                                        .color(if *legacy_unclaimed_outgoing > 0 {
                                            p.danger
                                        } else {
                                            p.warning
                                        }),
                                    )
                                    .wrap(),
                                );
                            }
                        });

                    inset_well(ui, p, |ui| {
                        ui.add(
                            egui::Label::new(
                                RichText::new(
                                    "Unspent balance and deterministic unclaimed sent payments can be recovered later from your 24-word backup phrase (re-join with restore while the mint is online). However, unclaimed L1 deposit quotes (quote IDs), interrupted pending sends, payment memos, and legacy pre-upgrade sent tokens are stored locally only.",
                                )
                                .font(FontId::new(12.0, FontFamily::Proportional))
                                .color(p.text_secondary),
                            )
                            .wrap(),
                        );
                    });

                    if needs_explicit_confirm {
                        ui.checkbox(
                            confirm_understood,
                            "I understand the risks above and want to remove this mint's local data",
                        );
                    }

                    hairline(ui, p);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 8.0;
                        let can_leave = !busy && (!needs_explicit_confirm || *confirm_understood);
                        if action_button(
                            ui,
                            p,
                            "Leave Mint",
                            Some(Icon::Trash),
                            ButtonTone::Danger,
                            can_leave,
                            false,
                        )
                        .clicked()
                        {
                            self.ecash.send_command(
                                EcashCommand::LeaveFederation {
                                    fed_id: fed_id.clone(),
                                },
                                Some("Leaving mint…"),
                            );
                            close = true;
                        }
                        if action_button(ui, p, "Cancel", None, ButtonTone::Secondary, true, false)
                            .clicked()
                        {
                            close = true;
                        }
                    });
                }

                EcashModal::OutgoingTokenQr {
                    outgoing_id,
                    amount_grains,
                    memo,
                    token,
                    show_code,
                    animated_qr,
                    has_lock_descriptor,
                    is_restored,
                    ..
                } => {
                    ui.spacing_mut().item_spacing.y = 12.0;
                    ui.vertical_centered(|ui| {
                        ui.label(
                            RichText::new(fmt_xsl_clean(*amount_grains))
                                .font(FontId::new(22.0, font_bold()))
                                .color(p.text_primary),
                        );
                        if *is_restored {
                            pill_badge(ui, p, "Restored from backup phrase", p.accent);
                        }
                        if !memo.is_empty() {
                            ui.label(
                                RichText::new(memo.as_str())
                                    .font(FontId::new(13.0, FontFamily::Proportional))
                                    .color(p.text_secondary),
                            );
                        }
                        ui.add_space(6.0);
                        adaptive_qr_card(ui, p, token.as_str(), 260.0, *animated_qr, None);
                        if token.len() > ADAPTIVE_QR_ANIMATED_OPT_IN_CHARS
                            && token.len() <= scruple::multisig_qr::MAX_SINGLE_QR_CHARS
                        {
                            ui.add_space(4.0);
                            ui.checkbox(
                                animated_qr,
                                "Animated QR mode (larger modules for desktop webcams)",
                            );
                        }
                    });

                    let copied = self.was_just_copied("modal_out_tok");
                    if action_button(
                        ui,
                        p,
                        if copied { "Copied" } else { "Copy Payment" },
                        Some(if copied { Icon::Check } else { Icon::Copy }),
                        ButtonTone::Primary,
                        true,
                        true,
                    )
                    .clicked()
                    {
                        ui.ctx().copy_text(token.as_str().to_string());
                        self.mark_copied("modal_out_tok");
                        self.set_ok("Payment copied to clipboard.");
                    }

                    subtle_disclosure(
                        ui,
                        p,
                        if *show_code {
                            "Hide payment code"
                        } else {
                            "Show payment code"
                        },
                        show_code,
                    );
                    if *show_code {
                        let mut ro = Zeroizing::new(token.as_str().to_string());
                        inset_well(ui, p, |ui| {
                            egui::ScrollArea::vertical()
                                .id_salt("modal_out_code_scroll")
                                .max_height(84.0)
                                .show(ui, |ui| {
                                    ui.add(
                                        egui::TextEdit::multiline(&mut *ro)
                                            .desired_width(f32::INFINITY)
                                            .font(FontId::new(11.5, FontFamily::Monospace)),
                                    );
                                });
                        });
                    }

                    if *has_lock_descriptor {
                        inset_well(ui, p, |ui| {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(
                                        "This payment is lock-protected (P2PK/HTLC) and cannot be reclaimed as a bearer token. After locktime expiry, refund it via CLI (`scruple ecash htlc-refund --token <TOKEN>`).",
                                    )
                                    .font(FontId::new(12.0, FontFamily::Proportional))
                                    .color(p.text_secondary),
                                )
                                .wrap(),
                            );
                        });
                    }

                    let mut modal_done = false;
                    let mut modal_check = false;
                    let mut modal_reclaim = false;
                    toolbar_row(
                        ui,
                        34.0,
                        220.0,
                        |ui| {
                            if action_button(
                                ui,
                                p,
                                "Done",
                                None,
                                ButtonTone::Secondary,
                                true,
                                false,
                            )
                            .clicked()
                            {
                                modal_done = true;
                            }
                            if action_button(
                                ui,
                                p,
                                "Check Status",
                                Some(Icon::Refresh),
                                ButtonTone::Subtle,
                                !busy,
                                false,
                            )
                            .clicked()
                            {
                                modal_check = true;
                            }
                        },
                        |ui| {
                            if !*has_lock_descriptor
                                && action_button(
                                    ui,
                                    p,
                                    "Reclaim to balance",
                                    Some(Icon::Repeat),
                                    ButtonTone::Subtle,
                                    !busy,
                                    false,
                                )
                                .clicked()
                            {
                                modal_reclaim = true;
                            }
                        },
                    );
                    if modal_done {
                        close = true;
                    } else if modal_check {
                        self.ecash.send_command(
                            EcashCommand::CheckSentTokenStatuses,
                            Some("Checking sent payment status…"),
                        );
                    } else if modal_reclaim {
                        self.ecash.send_command(
                            EcashCommand::ReclaimOutgoing {
                                outgoing_id: outgoing_id.clone(),
                            },
                            Some("Returning payment to balance…"),
                        );
                        close = true;
                    }
                }

                EcashModal::ActivityDetail { record, fed_name } => {
                    let (kind_lbl, _, col, is_credit) = ecash_activity_meta(record.kind, p);
                    let mut open_url: Option<String> = None;

                    inset_well(ui, p, |ui| {
                        ui.spacing_mut().item_spacing.y = 8.0;
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("Type").color(p.text_muted));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.label(
                                    RichText::new(kind_lbl)
                                        .font(FontId::new(13.0, font_semibold()))
                                        .color(p.text_primary),
                                );
                            });
                        });
                        hairline(ui, p);
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("Amount").color(p.text_muted));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                let sign = if is_credit { "+" } else { "-" };
                                ui.label(
                                    RichText::new(format!(
                                        "{sign}{}",
                                        fmt_xsl_clean(record.amount_grains)
                                    ))
                                    .font(FontId::new(14.0, font_bold()))
                                    .color(col),
                                );
                            });
                        });
                        hairline(ui, p);
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("Fee").color(p.text_muted));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                let fee_str = if record.fee_grains == 0 {
                                    "Free".into()
                                } else if record.fee_grains < 100 {
                                    format!("< 0.000001 {TICKER}")
                                } else {
                                    fmt_xsl_clean(record.fee_grains)
                                };
                                ui.label(
                                    RichText::new(fee_str)
                                        .font(FontId::new(12.5, FontFamily::Proportional))
                                        .color(p.text_primary),
                                );
                            });
                        });
                        hairline(ui, p);
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("Mint").color(p.text_muted));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.label(
                                    RichText::new(fed_name.as_str())
                                        .font(FontId::new(12.5, FontFamily::Proportional))
                                        .color(p.text_primary),
                                );
                            });
                        });
                        hairline(ui, p);
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("Date").color(p.text_muted));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.label(
                                    RichText::new(fmt_time(record.timestamp_unix))
                                        .font(FontId::new(12.5, FontFamily::Proportional))
                                        .color(p.text_primary),
                                );
                            });
                        });
                        if let Some(memo) = &record.memo {
                            if !memo.is_empty() {
                                hairline(ui, p);
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new("Note").color(p.text_muted));
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(memo.as_str()).color(p.text_primary),
                                            )
                                            .wrap(),
                                        );
                                    });
                                });
                            }
                        }
                        if let Some(txid) = &record.l1_txid {
                            hairline(ui, p);
                            ui.label(RichText::new("Blockchain Transaction").color(p.text_muted));
                            let url = explorer::tx_url(self.network, txid);
                            let tip = explorer::explorer_tooltip("transaction", &url, self.network);
                            ui.horizontal_wrapped(|ui| {
                                if explorer_link(
                                    ui,
                                    p,
                                    &short(txid, 14),
                                    FontId::new(11.5, FontFamily::Monospace),
                                    p.accent,
                                    &tip,
                                )
                                .clicked()
                                {
                                    open_url = Some(url);
                                }
                                if small_pill_button(ui, p, "Copy", Some(Icon::Copy), None)
                                    .clicked()
                                {
                                    ui.ctx().copy_text(txid.clone());
                                    self.set_ok("Transaction ID copied.");
                                }
                            });
                        }
                    });

                    ui.add_space(8.0);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if action_button(ui, p, "Close", None, ButtonTone::Secondary, true, false)
                            .clicked()
                        {
                            close = true;
                        }
                    });

                    if let Some(url) = open_url {
                        self.open_explorer_url(&url);
                    }
                }
            }
        });

        if close || dismissed {
            self.ecash.mint_url_scanner.stop();
            modal.zeroize_secrets();
            self.ecash.modal = None;
        } else {
            self.ecash.modal = Some(modal);
        }
    }
}
