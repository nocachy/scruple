//! Grandma-friendly Shared Vaults (Multisig) UI for `scruple-gui`:
//! - Saved Vaults hub (persisted inside the encrypted/locked wallet file)
//! - 4-step Guided "Create Shared Vault" wizard (2/3 Recommended, 2/2, 3/5, plus Custom)
//! - Safe `xslms1:` QR handshaking + optional 1-tap private-LAN callback + manual paste fallback
//! - Ephemeral BYOE Paper Backup generation + real 24-word cryptographic confirmation test
//! - Full compatibility with existing `PartialTx` propose / sign / merge / finalize flows

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use eframe::egui::{
    self, Align, Color32, CornerRadius, FontFamily, FontId, Layout, Margin, RichText, Stroke, Ui,
    Vec2,
};
use zeroize::Zeroize;

use scruple::crypto::{format_address, Hash32};
use scruple::multisig_qr::{bip39_prefix_suggestions, is_valid_bip39_word, CosignerRole};
use scruple::params::{
    ADDR_VERSION_MULTISIG_SQISIGN_L1, MAX_MULTISIG_KEYS, MIN_RELAY_FEE_PER_BYTE, SYMBOL, TICKER,
};
use scruple::wallet::{
    MultisigVault, VaultBackupConfig, HIGH_FEE_WARNING_GRAINS, HIGH_FEE_WARNING_PCT,
};

use crate::dialogs::{render_byoe_entropy_selector, render_mnemonic_two_columns};
use crate::ecash::MoneyPocket;
use crate::explorer;
use crate::icons::Icon;
use crate::multisig::{
    self, build_local_key_share, build_spend_celebration_for_hashes, compute_vault_balances_multi,
    detect_partial_tx_broadcast, format_output_addr_bech32m, spawn_vault_activity_scan, BackupMode,
    CosignerSlotKind, CreateBackupPhase, ExtraSlotKind, ImportBackupMode, MultisigState,
    RecoveryMode, SpendBroadcastStatus, VaultBalanceSummary, VaultPreset, VaultSyncKey, WizardStep,
};
use crate::pairing::DEFAULT_LAN_PAIR_PORT;
use crate::qr_uri::{maybe_extract_chain_uri_input, parse_chain_payment_qr};
use crate::snapshot::{ChainTxHistoryRow, HistoryKind, UiSnapshot};
use crate::theme::{font_bold, font_semibold, Palette};
use crate::ui_kit::{
    action_button, card, card_eyebrow, explorer_link, explorer_link_wrap, hairline, icon_button,
    inset_well, pill_badge, progress_bar, qr_card, scruple_label, segmented_control,
    small_pill_button, status_pill, tx_direction_icon, ButtonTone,
};
use crate::webcam_qr::{is_webcam_supported, render_inline_webcam_scanner};
use crate::{fmt_grains, fmt_xsl, fmt_xsl_sym, parse_scruples, short, Dialog, ScrupleApp, Tab};

type LocalKeyTuple = (Option<u32>, bool, String, String);

fn role_color(role: CosignerRole, p: &Palette) -> Color32 {
    match role {
        CosignerRole::Desktop => p.accent,
        CosignerRole::Phone => p.info,
        CosignerRole::OfflineBackup => p.warning,
        CosignerRole::Other => p.text_secondary,
    }
}

impl ScrupleApp {
    pub(crate) fn tab_multisig(&mut self, ui: &mut Ui, snap: &UiSnapshot, p: &Palette) {
        // Poll optional LAN pairing listener, background keypool jobs, & active webcam QR scanner.
        if self.multisig.wizard.active {
            if self.multisig.wizard.pool_derive_job.is_some() {
                ui.ctx().request_repaint_after(Duration::from_millis(80));
                match self
                    .multisig
                    .wizard
                    .poll_pool_derive_job(Some(ui.ctx().clone()))
                {
                    Ok(Some(msg)) => self.set_ok(msg),
                    Ok(None) => {}
                    Err(e) => self.multisig.wizard.error = Some(e),
                }
            }
            if self.multisig.wizard.step == WizardStep::PairDevices {
                match self
                    .multisig
                    .wizard
                    .poll_lan_pairing(Some(ui.ctx().clone()))
                {
                    Ok(Some(paired_label)) => {
                        self.set_ok(format!(
                            "Paired '{paired_label}' automatically over local Wi-Fi!"
                        ));
                    }
                    Ok(None) => {}
                    Err(e) => {
                        self.multisig.wizard.pair_error = Some(e);
                    }
                }
            }
            if let Ok(Some(scanned_label)) =
                self.multisig.wizard.poll_webcam_qr(Some(ui.ctx().clone()))
            {
                self.set_ok(format!("Scanned & verified '{scanned_label}' via webcam ✓"));
            }
        } else if self.multisig.recovery.active {
            if self.multisig.recovery.seed_job_rx.is_some() {
                ui.ctx().request_repaint_after(Duration::from_millis(120));
                if let Some(res) = self.multisig.recovery.poll_seed_recovery() {
                    match res {
                        Ok(()) => self.set_ok("Discovered vault from seed phrases — verify the Security Code and save!"),
                        Err(e) => self.set_err(e),
                    }
                }
            }
        } else {
            if let Ok(Some(msg)) = self.multisig.poll_cosign_webcam_qr(self.network) {
                self.set_ok(msg);
            }
            // Live detection: if the user signed & broadcast this pending vault spend from
            // their phone (or another cosigner), detect it as soon as the node sees the txid
            // in mempool or a block, close any open QR modal, celebrate, and return cleanly!
            if let Some(ptx) = self.multisig.partial_tx.as_ref() {
                ui.ctx().request_repaint_after(Duration::from_millis(250));
                let detected = self
                    .ctx
                    .chain
                    .try_lock()
                    .ok()
                    .and_then(|c| detect_partial_tx_broadcast(&c, ptx));
                if let Some(status) = detected {
                    let confirmed_height = match status {
                        SpendBroadcastStatus::InMempool => None,
                        SpendBroadcastStatus::Confirmed { height } => Some(height),
                    };
                    let own_hashes: HashSet<Hash32> = {
                        let guard = self.active_wallet.lock().unwrap();
                        guard
                            .as_ref()
                            .and_then(|aw| {
                                self.multisig.selected_vault_id.as_deref().and_then(|id| {
                                    aw.wallet.multisig_vaults.iter().find(|v| v.id == id)
                                })
                            })
                            .and_then(|v| v.all_descriptors_up_to(v.pool_size()).ok())
                            .map(|list| list.into_iter().map(|(_, h, _)| h).collect())
                            .unwrap_or_default()
                    };
                    let celebration = build_spend_celebration_for_hashes(
                        ptx,
                        self.network,
                        &own_hashes,
                        confirmed_height,
                        true,
                    );
                    let txid_short = short(&celebration.txid_hex, 10);
                    self.multisig.clear_partial_tx();
                    self.multisig.propose_to.clear();
                    self.multisig.propose_amount.clear();
                    self.multisig.show_send_form = false;
                    self.multisig.spend_success = Some(celebration);
                    self.multisig.last_vault_sync = None;
                    self.multisig.last_activity_key = None;
                    if matches!(self.dialog, Some(Dialog::MultisigSyncQr { .. })) {
                        self.dialog = None;
                    }
                    self.mark_wallet_dirty();
                    self.set_ok(format!(
                        "Vault spend received from phone & broadcast ({txid_short})!"
                    ));
                }
            }
        }

        let (wallet_open, saved_vaults, local_keys): (
            bool,
            Vec<MultisigVault>,
            Vec<LocalKeyTuple>,
        ) = {
            let guard = self.active_wallet.lock().unwrap();
            match guard.as_ref() {
                Some(aw) => (
                    true,
                    aw.wallet.multisig_vaults.clone(),
                    aw.wallet
                        .keys
                        .iter()
                        .map(|k| {
                            (
                                k.index,
                                k.is_change(),
                                k.address.clone(),
                                k.pubkey_hex.clone(),
                            )
                        })
                        .collect(),
                ),
                None => (false, Vec::new(), Vec::new()),
            }
        };

        // Auto-select the first saved vault if none is selected yet and not in the wizard.
        if wallet_open
            && !self.multisig.wizard.active
            && self.multisig.selected_vault_id.is_none()
            && self.multisig.derived_descriptor.is_none()
        {
            if let Some(first) = saved_vaults.first() {
                let _ = self.multisig.select_saved_vault(first, self.network);
            }
        }

        // Automatically sync confirmed + mempool-pending balances and activity for all saved vaults.
        if wallet_open && !self.multisig.wizard.active && !self.multisig.recovery.active {
            self.maybe_auto_refresh_vault_balances(snap, &saved_vaults);
            self.maybe_poll_and_refresh_vault_activity(ui, snap, &saved_vaults);
        }

        egui::ScrollArea::vertical()
            .id_salt("multisig_tab_scroll")
            .auto_shrink([false; 2])
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 14.0;

                if !wallet_open {
                    self.render_multisig_no_wallet_gate(ui, p);
                    return;
                }

                if self.multisig.wizard.active {
                    self.render_setup_wizard(ui, p);
                    ui.add_space(16.0);
                    return;
                }

                if self.multisig.recovery.active {
                    self.render_vault_recovery(ui, p);
                    ui.add_space(16.0);
                    return;
                }

                // Dashboard mode: Balance-first Vault Hero + Activity + Active Spend + Quiet Advanced
                self.render_vault_dashboard(ui, snap, p, &saved_vaults, &local_keys, wallet_open);
                ui.add_space(16.0);
            });
    }

    fn render_multisig_no_wallet_gate(&mut self, ui: &mut Ui, p: &Palette) {
        card(ui, p, |ui| {
            ui.vertical_centered(|ui| {
                ui.add_space(12.0);
                pill_badge(ui, p, "Shared Vaults", p.accent);
                ui.add_space(8.0);
                ui.label(
                    RichText::new("Open a PC Wallet First")
                        .font(FontId::new(18.0, font_bold()))
                        .color(p.text_primary),
                );
                ui.add_space(6.0);
                ui.label(
                    RichText::new(
                        "A Shared Vault protects your Scruple across multiple keys (such as this PC, your Android phone, and a written Paper Backup). Create or open a wallet on this PC first so it can hold your PC key.",
                    )
                    .font(FontId::new(13.0, FontFamily::Proportional))
                    .color(p.text_secondary),
                );
                ui.add_space(14.0);
                ui.horizontal(|ui| {
                    if action_button(
                        ui,
                        p,
                        "Create New Wallet",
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
                        "Import 24-Word Wallet",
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
                ui.add_space(12.0);
            });
        });
    }

    // -----------------------------------------------------------------------
    // Guided "Create Shared Vault" Wizard
    // -----------------------------------------------------------------------

    fn render_setup_wizard(&mut self, ui: &mut Ui, p: &Palette) {
        let mut cancel_wizard = false;

        // Top Step Indicator Card
        card(ui, p, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(8.0, 6.0);
                ui.label(
                    RichText::new("Create Shared Vault")
                        .font(FontId::new(16.0, font_bold()))
                        .color(p.text_primary),
                );
                ui.add_space(8.0);

                let show_step3 = self.multisig.wizard.preset != VaultPreset::TwoOfTwo
                    && (self.multisig.wizard.step == WizardStep::ChoosePreset
                        || self.multisig.wizard.has_paper_backup_slots());

                let steps: Vec<(WizardStep, &str)> = if show_step3 {
                    vec![
                        (WizardStep::ChoosePreset, "1. Choose Setup"),
                        (WizardStep::PairDevices, "2. Pair Phone"),
                        (WizardStep::PaperBackup, "3. Paper Backup"),
                        (WizardStep::VerifyAndSave, "4. Verify & Save"),
                    ]
                } else {
                    vec![
                        (WizardStep::ChoosePreset, "1. Choose Setup"),
                        (WizardStep::PairDevices, "2. Pair Phone"),
                        (WizardStep::VerifyAndSave, "3. Verify & Save"),
                    ]
                };

                let cur_rank = match self.multisig.wizard.step {
                    WizardStep::ChoosePreset => 0,
                    WizardStep::PairDevices => 1,
                    WizardStep::PaperBackup => 2,
                    WizardStep::VerifyAndSave => 3,
                };
                for (st, lbl) in steps {
                    let rank = match st {
                        WizardStep::ChoosePreset => 0,
                        WizardStep::PairDevices => 1,
                        WizardStep::PaperBackup => 2,
                        WizardStep::VerifyAndSave => 3,
                    };
                    let col = if rank == cur_rank {
                        p.accent
                    } else if rank < cur_rank {
                        p.success
                    } else {
                        p.text_muted
                    };
                    pill_badge(ui, p, lbl, col);
                }

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if small_pill_button(ui, p, "Cancel", None, Some(p.danger)).clicked() {
                        cancel_wizard = true;
                    }
                });
            });
        });

        if cancel_wizard {
            self.multisig.wizard.reset();
            self.set_ok("Vault setup canceled (any temporary backup keys erased from memory).");
            return;
        }

        // Smooth non-blocking progress card while deriving the 500-key pool / 2,500-key Paper Backup reserve.
        if let Some(job) = &self.multisig.wizard.pool_derive_job {
            let done = job.done.load(Ordering::Relaxed);
            let total = job.total.max(1);
            let frac = (done as f32 / total as f32).clamp(0.0, 1.0);
            card(ui, p, |ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(16.0);
                    ui.label(
                        RichText::new(&job.label)
                            .font(FontId::new(15.0, font_bold()))
                            .color(p.text_primary),
                    );
                    ui.add_space(8.0);
                    ui.label(
                        RichText::new(format!("{done} / {total} keys ({:.0}%)", frac * 100.0))
                            .font(FontId::new(12.5, FontFamily::Monospace))
                            .color(p.text_secondary),
                    );
                    ui.add_space(10.0);
                    progress_bar(ui, p, frac, p.accent, 8.0);
                    ui.add_space(16.0);
                });
            });
            return;
        }

        match self.multisig.wizard.step {
            WizardStep::ChoosePreset => self.render_wizard_step1_preset(ui, p),
            WizardStep::PairDevices => self.render_wizard_step2_pair(ui, p),
            WizardStep::PaperBackup => self.render_wizard_step3_backup(ui, p),
            WizardStep::VerifyAndSave => self.render_wizard_step4_verify(ui, p),
        }
    }

    fn render_wizard_step1_preset(&mut self, ui: &mut Ui, p: &Palette) {
        let mut start_step2 = false;

        card(ui, p, |ui| {
            ui.label(
                RichText::new("How should your vault be protected?")
                    .font(FontId::new(15.5, font_bold()))
                    .color(p.text_primary),
            );
            ui.add_space(4.0);
            ui.label(
                RichText::new(
                    "Pick a setup below. Most people choose 2 of 3 so everyday approvals are easy on PC + Phone while a written Paper Backup keeps you safe if a device is lost.",
                )
                .font(FontId::new(12.5, FontFamily::Proportional))
                .color(p.text_secondary),
            );
            ui.add_space(12.0);

            // Friendly vault name & PC label
            egui::Grid::new("wizard_name_grid")
                .num_columns(2)
                .spacing([14.0, 8.0])
                .show(ui, |ui| {
                    ui.label(
                        RichText::new("Vault Name")
                            .font(FontId::new(12.5, font_semibold()))
                            .color(p.text_secondary),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut self.multisig.wizard.vault_name)
                            .hint_text("e.g. Savings Vault")
                            .desired_width(280.0),
                    );
                    ui.end_row();

                    ui.label(
                        RichText::new("This PC Label")
                            .font(FontId::new(12.5, font_semibold()))
                            .color(p.text_secondary),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut self.multisig.wizard.pc_label)
                            .hint_text("Desktop PC")
                            .desired_width(280.0),
                    );
                    ui.end_row();
                });

            ui.add_space(14.0);

            // Preset cards: 2/3 (Recommended), 2/2, 3/5
            for preset in [
                VaultPreset::TwoOfThree,
                VaultPreset::TwoOfTwo,
                VaultPreset::ThreeOfFive,
            ] {
                let selected = self.multisig.wizard.preset == preset;
                let border_col = if selected { p.accent } else { p.border_subtle };
                let fill_col = if selected {
                    p.tint(p.accent)
                } else {
                    p.bg_inset
                };
                let resp = egui::Frame::new()
                    .fill(fill_col)
                    .stroke(Stroke::new(if selected { 1.6 } else { 1.0 }, border_col))
                    .corner_radius(CornerRadius::same(11))
                    .inner_margin(Margin::symmetric(14, 12))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new(preset.title())
                                    .font(FontId::new(14.0, font_bold()))
                                    .color(p.text_primary),
                            );
                            if preset == VaultPreset::TwoOfThree {
                                pill_badge(ui, p, "Recommended", p.success);
                            }
                            if selected {
                                pill_badge(ui, p, "Selected", p.accent);
                            }
                        });
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(preset.description())
                                .font(FontId::new(12.0, FontFamily::Proportional))
                                .color(p.text_secondary),
                        );
                        ui.add_space(6.0);
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = 6.0;
                            match preset {
                                VaultPreset::TwoOfThree => {
                                    pill_badge(ui, p, "1. This PC (Auto)", p.accent);
                                    pill_badge(ui, p, "2. Phone (QR Pair)", p.info);
                                    pill_badge(ui, p, "3. Paper Backup (Offline)", p.warning);
                                }
                                VaultPreset::TwoOfTwo => {
                                    pill_badge(ui, p, "1. This PC (Auto)", p.accent);
                                    pill_badge(ui, p, "2. Phone (QR Pair)", p.info);
                                }
                                VaultPreset::ThreeOfFive => {
                                    pill_badge(ui, p, "1. This PC (Auto)", p.accent);
                                    pill_badge(ui, p, "2. Phone (QR Pair)", p.info);
                                    pill_badge(
                                        ui,
                                        p,
                                        "+ 3 Extra Keys (Configurable)",
                                        p.text_secondary,
                                    );
                                }
                                VaultPreset::Custom => {}
                            }
                        });
                    })
                    .response
                    .interact(egui::Sense::click());
                if resp.clicked() {
                    self.multisig.wizard.select_preset(preset);
                }
                ui.add_space(8.0);
            }

            // Configurable 3 extra slots when 3 of 5 is chosen
            if self.multisig.wizard.preset == VaultPreset::ThreeOfFive {
                inset_well(ui, p, |ui| {
                    card_eyebrow(ui, p, "Configure Keys 3, 4 & 5");
                    ui.add_space(6.0);
                    for (idx, slot_kind) in self
                        .multisig
                        .wizard
                        .three_of_five_kinds
                        .iter_mut()
                        .enumerate()
                    {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new(format!("Key {}:", idx + 3))
                                    .font(FontId::new(12.5, font_semibold()))
                                    .color(p.text_primary),
                            );
                            segmented_control(
                                ui,
                                p,
                                slot_kind,
                                &[
                                    (ExtraSlotKind::Device, "Pair Device (Phone / PC)"),
                                    (ExtraSlotKind::PaperBackup, "Paper Backup (Offline)"),
                                ],
                            );
                        });
                        ui.add_space(4.0);
                    }
                });
                ui.add_space(8.0);
            }

            // Collapsible Advanced / Custom M-of-N escape hatch
            ui.collapsing(
                RichText::new("Advanced / Custom (M-of-N)")
                    .font(FontId::new(12.0, font_semibold()))
                    .color(p.text_muted),
                |ui| {
                    ui.add_space(6.0);
                    ui.horizontal_wrapped(|ui| {
                        let is_custom = self.multisig.wizard.preset == VaultPreset::Custom;
                        if small_pill_button(
                            ui,
                            p,
                            if is_custom {
                                "Using Custom M-of-N ✓"
                            } else {
                                "Use Custom M-of-N"
                            },
                            None,
                            if is_custom { Some(p.accent) } else { None },
                        )
                        .clicked()
                        {
                            self.multisig.wizard.select_preset(VaultPreset::Custom);
                            self.multisig.wizard.sync_custom_slots();
                        }
                        ui.label("Require:");
                        if ui
                            .add(
                                egui::DragValue::new(&mut self.multisig.wizard.custom_threshold)
                                    .range(1..=MAX_MULTISIG_KEYS as u8),
                            )
                            .changed()
                        {
                            self.multisig.wizard.select_preset(VaultPreset::Custom);
                            self.multisig.wizard.sync_custom_slots();
                        }
                        ui.label("of total keys:");
                        if ui
                            .add(
                                egui::DragValue::new(&mut self.multisig.wizard.custom_total)
                                    .range(2..=MAX_MULTISIG_KEYS as u8),
                            )
                            .changed()
                        {
                            self.multisig.wizard.select_preset(VaultPreset::Custom);
                            self.multisig.wizard.sync_custom_slots();
                        }
                    });
                    if self.multisig.wizard.preset == VaultPreset::Custom {
                        self.multisig.wizard.sync_custom_slots();
                        ui.add_space(6.0);
                        for (idx, slot_kind) in self
                            .multisig
                            .wizard
                            .custom_extra_kinds
                            .iter_mut()
                            .enumerate()
                        {
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(format!("Key {}:", idx + 2))
                                        .color(p.text_secondary),
                                );
                                segmented_control(
                                    ui,
                                    p,
                                    slot_kind,
                                    &[
                                        (ExtraSlotKind::Device, "Pair / Paste Key"),
                                        (ExtraSlotKind::PaperBackup, "Paper Backup"),
                                    ],
                                );
                            });
                        }
                    }
                },
            );

            ui.add_space(10.0);
            ui.checkbox(
                &mut self.multisig.wizard.enable_rotating_addresses,
                RichText::new(
                    "Private rotating addresses (fresh receive & change address every transaction — 500 pre-derived, recommended)",
                )
                .font(FontId::new(12.5, font_semibold()))
                .color(p.text_primary),
            );

            if let Some(err) = &self.multisig.wizard.error {
                ui.add_space(8.0);
                ui.label(RichText::new(err).color(p.danger));
            }

            ui.add_space(14.0);
            hairline(ui, p);
            ui.add_space(10.0);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if action_button(
                    ui,
                    p,
                    "Continue →",
                    Some(Icon::Multisig),
                    ButtonTone::Primary,
                    true,
                    false,
                )
                .clicked()
                {
                    start_step2 = true;
                }
            });
        });

        if start_step2 {
            type PcInitInfo = ([u8; 83], Option<zeroize::Zeroizing<[u8; 64]>>);
            let want_rotating = self.multisig.wizard.enable_rotating_addresses;
            let pc_info_res: Result<PcInitInfo, String> = {
                let mut guard = self.active_wallet.lock().unwrap();
                match guard.as_mut() {
                    Some(aw) => {
                        let before_len = aw.wallet.keys.len();
                        let pk_res = aw
                            .wallet
                            .ensure_primary_cosigner_key()
                            .map_err(|e| e.to_string())
                            .and_then(|rec| rec.pubkey_bytes().map_err(|e| e.to_string()));
                        let seed_opt = if want_rotating {
                            aw.wallet.master_seed_bytes().ok().flatten()
                        } else {
                            None
                        };
                        if pk_res.is_ok() && aw.wallet.keys.len() != before_len {
                            let _ = aw.save_locked();
                        }
                        pk_res.map(|pk| (pk, seed_opt))
                    }
                    None => Err("Open a wallet first.".into()),
                }
            };
            match pc_info_res {
                Ok((_pc_pk, Some(seed))) if want_rotating => {
                    self.multisig.wizard.start_pc_pool_derivation(
                        seed,
                        self.network,
                        Some(ui.ctx().clone()),
                    );
                }
                Ok((pc_pk, _)) => {
                    if let Err(e) = self.multisig.wizard.begin_from_preset(
                        self.network,
                        pc_pk,
                        Some(ui.ctx().clone()),
                    ) {
                        self.multisig.wizard.error = Some(e);
                    }
                }
                Err(e) => {
                    self.multisig.wizard.error = Some(e);
                }
            }
        }
    }

    fn render_webcam_scanner_box(
        &mut self,
        ui: &mut Ui,
        p: &Palette,
        start_button_label: &str,
        id_salt: &str,
    ) {
        if !is_webcam_supported() {
            return;
        }
        let is_running = self.multisig.wizard.webcam_scanner.is_some();
        let mut do_start = false;
        let mut do_stop = false;
        let mut do_refresh_cams = false;
        let mut switched_cam = false;

        inset_well(ui, p, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(8.0, 6.0);
                if is_running {
                    if action_button(
                        ui,
                        p,
                        "Stop Camera",
                        None,
                        ButtonTone::Secondary,
                        true,
                        false,
                    )
                    .clicked()
                    {
                        do_stop = true;
                    }
                    if let Some(sc) = self.multisig.wizard.webcam_scanner.as_ref() {
                        let res = sc.resolution_label();
                        pill_badge(ui, p, &format!("Camera Live · {res}"), p.success);
                        let decoded_n = sc.decoded_count();
                        if decoded_n > 0 {
                            pill_badge(ui, p, &format!("QR Lock · {decoded_n}"), p.accent);
                        }
                    }
                } else if action_button(
                    ui,
                    p,
                    start_button_label,
                    Some(Icon::Qr),
                    ButtonTone::Primary,
                    true,
                    false,
                )
                .clicked()
                {
                    do_start = true;
                }

                if self.multisig.wizard.cameras.len() > 1 {
                    let cur_idx = self
                        .multisig
                        .wizard
                        .selected_camera_idx
                        .min(self.multisig.wizard.cameras.len() - 1);
                    let sel_label = self.multisig.wizard.cameras[cur_idx].label.clone();
                    egui::ComboBox::from_id_salt(format!("cam_combo_{id_salt}"))
                        .selected_text(sel_label)
                        .show_ui(ui, |ui| {
                            for (idx, cam) in self.multisig.wizard.cameras.iter().enumerate() {
                                if ui
                                    .selectable_value(
                                        &mut self.multisig.wizard.selected_camera_idx,
                                        idx,
                                        &cam.label,
                                    )
                                    .changed()
                                {
                                    switched_cam = true;
                                }
                            }
                        });
                }
                if small_pill_button(ui, p, "Refresh Cameras", Some(Icon::Refresh), None).clicked()
                {
                    do_refresh_cams = true;
                }
            });

            if let Some(err) = &self.multisig.wizard.webcam_error {
                ui.add_space(6.0);
                ui.label(RichText::new(err).color(p.danger));
            }

            if let Some(scanner) = self.multisig.wizard.webcam_scanner.as_mut() {
                ui.add_space(10.0);
                if let Some(tex) = scanner.poll_preview(ui.ctx()) {
                    let tex_size = tex.resolution_vec2();
                    let disp_w = ui.available_width().clamp(240.0, 420.0);
                    let disp_h = if tex_size.x > 0.0 {
                        (disp_w * (tex_size.y / tex_size.x)).clamp(160.0, 320.0)
                    } else {
                        240.0
                    };
                    let (rect, _) =
                        ui.allocate_exact_size(Vec2::new(disp_w, disp_h), egui::Sense::hover());
                    ui.painter().image(
                        tex.id(),
                        rect,
                        egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                        Color32::WHITE,
                    );
                    // Draw a clean rounded border + center QR alignment corners.
                    ui.painter().rect_stroke(
                        rect,
                        CornerRadius::same(10),
                        Stroke::new(1.5, p.accent),
                        egui::StrokeKind::Inside,
                    );
                    let pad_x = rect.width() * 0.22;
                    let pad_y = rect.height() * 0.14;
                    let target = egui::Rect::from_min_max(
                        rect.min + Vec2::new(pad_x, pad_y),
                        rect.max - Vec2::new(pad_x, pad_y),
                    );
                    let corner = 18.0;
                    let stroke = Stroke::new(2.5, p.success);
                    let painter = ui.painter();
                    // Top-left
                    painter.line_segment(
                        [
                            target.left_top(),
                            target.left_top() + Vec2::new(corner, 0.0),
                        ],
                        stroke,
                    );
                    painter.line_segment(
                        [
                            target.left_top(),
                            target.left_top() + Vec2::new(0.0, corner),
                        ],
                        stroke,
                    );
                    // Top-right
                    painter.line_segment(
                        [
                            target.right_top(),
                            target.right_top() - Vec2::new(corner, 0.0),
                        ],
                        stroke,
                    );
                    painter.line_segment(
                        [
                            target.right_top(),
                            target.right_top() + Vec2::new(0.0, corner),
                        ],
                        stroke,
                    );
                    // Bottom-left
                    painter.line_segment(
                        [
                            target.left_bottom(),
                            target.left_bottom() + Vec2::new(corner, 0.0),
                        ],
                        stroke,
                    );
                    painter.line_segment(
                        [
                            target.left_bottom(),
                            target.left_bottom() - Vec2::new(0.0, corner),
                        ],
                        stroke,
                    );
                    // Bottom-right
                    painter.line_segment(
                        [
                            target.right_bottom(),
                            target.right_bottom() - Vec2::new(corner, 0.0),
                        ],
                        stroke,
                    );
                    painter.line_segment(
                        [
                            target.right_bottom(),
                            target.right_bottom() - Vec2::new(0.0, corner),
                        ],
                        stroke,
                    );
                } else {
                    ui.label(
                        RichText::new("Starting webcam…")
                            .font(FontId::new(12.5, FontFamily::Proportional))
                            .color(p.text_muted),
                    );
                }
                ui.add_space(6.0);
                if let Some((got, total)) = self.multisig.wizard.webcam_chunks.progress() {
                    let frac = (got as f32 / total.max(1) as f32).clamp(0.0, 1.0);
                    let pct = (frac * 100.0).round() as u32;
                    ui.add(
                        egui::ProgressBar::new(frac)
                            .text(format!(
                                "Scanning animated QR · {got} / {total} frames ({pct}%)"
                            ))
                            .desired_width(ui.available_width().clamp(240.0, 420.0)),
                    );
                    ui.add_space(4.0);
                }
                ui.label(
                    RichText::new(
                        "Hold phone steady 6–12 inches from camera (tap QR on phone to enlarge full-screen). Camera closes automatically once complete.",
                    )
                    .font(FontId::new(12.0, FontFamily::Proportional))
                    .color(p.text_secondary),
                );
            }
        });

        if do_refresh_cams {
            self.multisig.wizard.refresh_cameras();
        }
        if do_stop {
            self.multisig.wizard.stop_webcam();
        }
        if do_start || (switched_cam && is_running) {
            self.stop_all_webcams();
            self.multisig.wizard.start_webcam(Some(ui.ctx().clone()));
        }
    }

    fn render_wizard_step2_pair(&mut self, ui: &mut Ui, p: &Palette) {
        let mut go_back = false;
        let mut toggle_lan_fast: Option<bool> = None;
        let mut submit_paste = false;
        let mut copy_invite: Option<String> = None;
        let mut advance_next = false;

        card(ui, p, |ui| {
            // Slot progress pills
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(8.0, 6.0);
                for (i, slot) in self.multisig.wizard.slots.iter().enumerate() {
                    let paired = slot.pubkey.is_some();
                    let label = if paired {
                        format!("{} ✓", slot.label)
                    } else if i == self.multisig.wizard.active_device_slot
                        && slot.kind == CosignerSlotKind::RemoteDevice
                    {
                        format!("{} (Pairing…)", slot.label)
                    } else {
                        slot.label.clone()
                    };
                    let col = if paired {
                        p.success
                    } else if slot.kind == CosignerSlotKind::RemoteDevice {
                        p.info
                    } else {
                        p.text_muted
                    };
                    pill_badge(ui, p, &label, col);
                }
            });

            ui.add_space(12.0);

            if self.multisig.wizard.all_devices_paired() {
                egui::Frame::new()
                    .fill(p.tint(p.success))
                    .stroke(Stroke::new(1.0, p.tint_border(p.success)))
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(Margin::symmetric(14, 12))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(
                            RichText::new("All Devices Paired Successfully ✓")
                                .font(FontId::new(15.0, font_bold()))
                                .color(p.success),
                        );
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(
                                "Your phone's public key has been cryptographically verified for this session. No private keys were shared.",
                            )
                            .font(FontId::new(12.5, FontFamily::Proportional))
                            .color(p.text_secondary),
                        );
                    });
            } else {
                let active_label = self
                    .multisig
                    .wizard
                    .slots
                    .get(self.multisig.wizard.active_device_slot)
                    .map(|s| s.label.clone())
                    .unwrap_or_else(|| "Phone".into());

                ui.label(
                    RichText::new(format!("Pair '{active_label}' with Scruple Android"))
                        .font(FontId::new(15.5, font_bold()))
                        .color(p.text_primary),
                );
                ui.add_space(8.0);

                ui.horizontal_top(|ui| {
                    ui.spacing_mut().item_spacing.x = 18.0;
                    if let Some(invite_qr) = self.multisig.wizard.invite_qr.clone() {
                        ui.vertical(|ui| {
                            qr_card(ui, p, &invite_qr, 230.0);
                            ui.add_space(6.0);
                            if small_pill_button(
                                ui,
                                p,
                                "Copy Invite Code",
                                Some(Icon::Copy),
                                None,
                            )
                            .clicked()
                            {
                                copy_invite = Some(invite_qr);
                            }
                        });
                    }

                    ui.vertical(|ui| {
                        ui.label(
                            RichText::new("Follow these 3 simple steps:")
                                .font(FontId::new(13.5, font_semibold()))
                                .color(p.text_primary),
                        );
                        ui.add_space(6.0);
                        for step_txt in [
                            "1. Open Scruple on your Android phone and tap \"Pair Vault with PC\".",
                            "2. Scan this QR code on your phone, then tap \"Approve & Pair This Phone\".",
                            if is_webcam_supported() {
                                "3. Click \"Scan Phone QR with Webcam\" below and hold your phone's QR up to this PC."
                            } else {
                                "3. Copy the reply code shown on your phone and paste it below."
                            },
                        ] {
                            ui.label(
                                RichText::new(step_txt)
                                    .font(FontId::new(13.0, FontFamily::Proportional))
                                    .color(p.text_secondary),
                            );
                            ui.add_space(3.0);
                        }

                        ui.add_space(8.0);
                        if self.multisig.wizard.enable_lan_fast_pair {
                            if let Some(srv) = &self.multisig.wizard.lan_server {
                                egui::Frame::new()
                                    .fill(p.tint(p.success))
                                    .stroke(Stroke::new(1.0, p.tint_border(p.success)))
                                    .corner_radius(CornerRadius::same(8))
                                    .inner_margin(Margin::symmetric(10, 7))
                                    .show(ui, |ui| {
                                        ui.label(
                                            RichText::new(format!(
                                                "Local Wi-Fi Fast Pair active on port {} — allow LAN TCP {} in your firewall if needed.",
                                                srv.local_port(),
                                                srv.local_port()
                                            ))
                                            .font(FontId::new(12.0, FontFamily::Proportional))
                                            .color(p.success),
                                        );
                                    });
                            } else {
                                inset_well(ui, p, |ui| {
                                    ui.label(
                                        RichText::new(
                                            "No private local Wi-Fi detected — using direct QR / Webcam mode.",
                                        )
                                        .font(FontId::new(12.0, FontFamily::Proportional))
                                        .color(p.text_secondary),
                                    );
                                });
                            }
                        } else {
                            inset_well(ui, p, |ui| {
                                ui.label(
                                    RichText::new(
                                        "Direct QR Mode (works offline & through any firewall): no Wi-Fi ports required.",
                                    )
                                    .font(FontId::new(12.0, FontFamily::Proportional))
                                    .color(p.text_secondary),
                                );
                            });
                        }

                        ui.add_space(8.0);
                        let mut lan_fast = self.multisig.wizard.enable_lan_fast_pair;
                        if ui
                            .checkbox(
                                &mut lan_fast,
                                format!(
                                    "Optional: Enable Local Wi-Fi Fast Pair (requires LAN firewall port {DEFAULT_LAN_PAIR_PORT})"
                                ),
                            )
                            .changed()
                        {
                            toggle_lan_fast = Some(lan_fast);
                        }
                    });
                });

                ui.add_space(12.0);
                self.render_webcam_scanner_box(ui, p, "Scan Phone QR with Webcam", "step2_pair");

                ui.add_space(10.0);
                hairline(ui, p);
                ui.add_space(10.0);

                ui.label(
                    RichText::new(
                        "No webcam? Paste the reply code (xslms1:r: or xslms1:k:) from your phone below:",
                    )
                    .font(FontId::new(12.0, font_semibold()))
                    .color(p.text_secondary),
                );
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.multisig.wizard.paste_response_input)
                            .hint_text("Paste xslms1:r:… or xslms1:k:… code from your phone")
                            .font(egui::TextStyle::Monospace)
                            .desired_width(420.0),
                    );
                    if action_button(
                        ui,
                        p,
                        "Verify & Add Device",
                        Some(Icon::Check),
                        ButtonTone::Secondary,
                        !self.multisig.wizard.paste_response_input.trim().is_empty(),
                        false,
                    )
                    .clicked()
                    {
                        submit_paste = true;
                    }
                });

                if let Some(err) = &self.multisig.wizard.pair_error {
                    ui.add_space(6.0);
                    ui.label(RichText::new(err).color(p.danger));
                }
            }

            ui.add_space(14.0);
            hairline(ui, p);
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if action_button(ui, p, "← Back", None, ButtonTone::Secondary, true, false)
                    .clicked()
                {
                    go_back = true;
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let next_label = if self.multisig.wizard.has_paper_backup_slots() {
                        "Continue to Paper Backup →"
                    } else {
                        "Continue to Final Verification →"
                    };
                    if action_button(
                        ui,
                        p,
                        next_label,
                        Some(Icon::Check),
                        ButtonTone::Primary,
                        self.multisig.wizard.all_devices_paired(),
                        false,
                    )
                    .clicked()
                    {
                        advance_next = true;
                    }
                });
            });
        });

        if let Some(code) = copy_invite {
            ui.ctx().copy_text(code);
            self.set_ok("Copied public Invite code to clipboard.");
        }
        if let Some(enable_lan) = toggle_lan_fast {
            if let Err(e) = self
                .multisig
                .wizard
                .set_lan_fast_pair(enable_lan, Some(ui.ctx().clone()))
            {
                self.multisig.wizard.pair_error = Some(e);
            }
        }
        if submit_paste {
            let raw = self.multisig.wizard.paste_response_input.clone();
            match self
                .multisig
                .wizard
                .submit_pasted_device_code(&raw, Some(ui.ctx().clone()))
            {
                Ok(lbl) if lbl == crate::multisig::PHONE_FETCH_PENDING_LABEL => {
                    self.set_ok("Fetching pairing response from your phone over Wi-Fi\u{2026}")
                }
                Ok(lbl) => self.set_ok(format!("Verified and paired '{lbl}'!")),
                Err(e) => self.multisig.wizard.pair_error = Some(e),
            }
        }
        if go_back {
            self.multisig.wizard.clear_secrets_and_server();
            self.multisig.wizard.step = WizardStep::ChoosePreset;
        }
        if advance_next {
            if let Err(e) = self.multisig.wizard.advance_from_pairing() {
                self.multisig.wizard.pair_error = Some(e);
            }
        }
    }

    fn render_wizard_step3_backup(&mut self, ui: &mut Ui, p: &Palette) {
        let mut do_generate = false;
        let mut do_start_test = false;
        let mut do_back_to_words = false;
        let mut do_verify_test = false;
        let mut do_import_pubkey = false;
        let mut do_import_phrase = false;
        let mut go_back_step = false;

        let slot_label = self
            .multisig
            .wizard
            .backup_flow
            .as_ref()
            .and_then(|f| self.multisig.wizard.slots.get(f.slot_idx))
            .map(|s| s.label.clone())
            .unwrap_or_else(|| "Paper Backup".into());

        card(ui, p, |ui| {
            ui.horizontal_wrapped(|ui| {
                pill_badge(ui, p, &slot_label, p.warning);
                ui.label(
                    RichText::new("Offline Paper Backup Key")
                        .font(FontId::new(15.5, font_bold()))
                        .color(p.text_primary),
                );
            });
            ui.add_space(8.0);

            // Prominent non-persistence security callout
            egui::Frame::new()
                .fill(p.tint(p.warning))
                .stroke(Stroke::new(1.0, p.tint_border(p.warning)))
                .corner_radius(CornerRadius::same(9))
                .inner_margin(Margin::symmetric(12, 9))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(
                        RichText::new(
                            "NEVER saved to disk: this offline recovery key lives only in temporary memory while you write it down. Once you pass the backup check, its secret phrase is permanently erased from this computer.",
                        )
                        .font(FontId::new(12.0, font_semibold()))
                        .color(p.warning),
                    );
                });

            ui.add_space(12.0);

            if let Some(flow) = self.multisig.wizard.backup_flow.as_mut() {
                let mut mode = flow.mode;
                if segmented_control(
                    ui,
                    p,
                    &mut mode,
                    &[
                        (
                            BackupMode::CreateNew,
                            "Create New Paper Backup (Recommended)",
                        ),
                        (BackupMode::ImportExisting, "Use Existing Backup Key"),
                    ],
                ) {
                    flow.switch_mode(mode);
                }
                ui.add_space(12.0);

                match flow.mode {
                    BackupMode::CreateNew => match flow.create_phase {
                        CreateBackupPhase::Entropy => {
                            ui.label(
                                RichText::new("Choose randomness for your 24-word Paper Backup:")
                                    .font(FontId::new(13.0, font_semibold()))
                                    .color(p.text_primary),
                            );
                            ui.add_space(6.0);
                            let status = render_byoe_entropy_selector(
                                ui,
                                p,
                                &mut flow.byoe,
                                &mut flow.error,
                            );

                            if let Some(err) = &flow.error {
                                ui.add_space(6.0);
                                ui.label(RichText::new(err).color(p.danger));
                            }

                            ui.add_space(14.0);
                            hairline(ui, p);
                            ui.add_space(10.0);
                            ui.horizontal(|ui| {
                                if action_button(
                                    ui,
                                    p,
                                    "← Back",
                                    None,
                                    ButtonTone::Secondary,
                                    true,
                                    false,
                                )
                                .clicked()
                                {
                                    go_back_step = true;
                                }
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if action_button(
                                        ui,
                                        p,
                                        "Generate 24-Word Paper Backup",
                                        Some(Icon::Key),
                                        ButtonTone::Primary,
                                        status.ready,
                                        false,
                                    )
                                    .clicked()
                                    {
                                        do_generate = true;
                                    }
                                });
                            });
                        }

                        CreateBackupPhase::ShowWords => {
                            ui.label(
                                RichText::new(
                                    "Write down all 24 words in order on paper (clipboard copy is disabled):",
                                )
                                .font(FontId::new(13.5, font_semibold()))
                                .color(p.text_primary),
                            );
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new(
                                    "Store this paper somewhere safe and separate from your PC and phone. On the next screen we will test that your written backup really works.",
                                )
                                .font(FontId::new(12.0, FontFamily::Proportional))
                                .color(p.text_secondary),
                            );
                            ui.add_space(10.0);

                            if let Some(ephem) = &flow.ephemeral {
                                render_mnemonic_two_columns(ui, p, ephem.mnemonic_phrase());
                            }

                            ui.add_space(14.0);
                            hairline(ui, p);
                            ui.add_space(10.0);
                            ui.horizontal(|ui| {
                                if action_button(
                                    ui,
                                    p,
                                    "Regenerate",
                                    Some(Icon::Refresh),
                                    ButtonTone::Secondary,
                                    true,
                                    false,
                                )
                                .clicked()
                                {
                                    flow.ephemeral = None;
                                    flow.create_phase = CreateBackupPhase::Entropy;
                                }
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if action_button(
                                        ui,
                                        p,
                                        "I Wrote All 24 Words Down — Test My Backup →",
                                        Some(Icon::Check),
                                        ButtonTone::Primary,
                                        flow.ephemeral.is_some(),
                                        false,
                                    )
                                    .clicked()
                                    {
                                        do_start_test = true;
                                    }
                                });
                            });
                        }

                        CreateBackupPhase::ConfirmWords => {
                            ui.horizontal_wrapped(|ui| {
                                ui.label(
                                    RichText::new("Confirm Your Written Paper Backup")
                                        .font(FontId::new(14.0, font_bold()))
                                        .color(p.text_primary),
                                );
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    let toggle_lbl = if flow.confirm_single_mode {
                                        "Switch to 24 Numbered Boxes"
                                    } else {
                                        "Type as Single Phrase"
                                    };
                                    if small_pill_button(ui, p, toggle_lbl, None, None).clicked() {
                                        flow.confirm_single_mode = !flow.confirm_single_mode;
                                        flow.error = None;
                                    }
                                });
                            });
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new(
                                    "Re-enter the 24 words from your paper sheet. Scruple will re-derive the backup public key to prove your backup works, then permanently erase the words from PC memory.",
                                )
                                .font(FontId::new(12.0, FontFamily::Proportional))
                                .color(p.text_secondary),
                            );
                            ui.add_space(10.0);

                            if flow.confirm_single_mode {
                                ui.add(
                                    egui::TextEdit::multiline(&mut flow.confirm_phrase_input)
                                        .desired_width(f32::INFINITY)
                                        .desired_rows(4)
                                        .font(egui::TextStyle::Monospace)
                                        .hint_text("Enter all 24 words separated by spaces…"),
                                );
                                let words: Vec<&str> =
                                    flow.confirm_phrase_input.split_whitespace().collect();
                                let bad: Vec<&str> = words
                                    .iter()
                                    .copied()
                                    .filter(|w| !is_valid_bip39_word(w))
                                    .take(5)
                                    .collect();
                                ui.add_space(4.0);
                                ui.horizontal_wrapped(|ui| {
                                    let cnt_col = if words.len() == 24 && bad.is_empty() {
                                        p.success
                                    } else {
                                        p.text_muted
                                    };
                                    ui.label(
                                        RichText::new(format!("{} / 24 words", words.len()))
                                            .font(FontId::new(12.0, FontFamily::Monospace))
                                            .color(cnt_col),
                                    );
                                    if !bad.is_empty() {
                                        ui.label(
                                            RichText::new(format!(
                                                "Check spelling: {}",
                                                bad.join(", ")
                                            ))
                                            .font(FontId::new(12.0, FontFamily::Proportional))
                                            .color(p.warning),
                                        );
                                    }
                                });
                            } else {
                                let word_ids: [egui::Id; 24] = std::array::from_fn(|i| {
                                    ui.make_persistent_id(("ms_confirm_word", i))
                                });
                                let mut focus_next_idx: Option<usize> = None;
                                let mut submit_on_enter_last = false;
                                let enter_pressed = ui.input(|i| i.key_pressed(egui::Key::Enter));

                                // 2 wide side-by-side columns: Left 01..12, Right 13..24.
                                // Emitting 0..12 then 12..24 makes Tab naturally step down
                                // 01 -> 02 -> ... -> 12 -> 13 -> ... -> 24.
                                ui.columns(2, |cols| {
                                    for (col_idx, col_ui) in cols.iter_mut().enumerate() {
                                        let range = if col_idx == 0 { 0..12 } else { 12..24 };
                                        col_ui.spacing_mut().item_spacing.y = 6.0;
                                        for idx in range {
                                            let w = &mut flow.confirm_words[idx];
                                            let trimmed = w.trim();
                                            let valid = is_valid_bip39_word(trimmed);
                                            let num_col = if trimmed.is_empty() {
                                                p.text_muted
                                            } else if valid {
                                                p.success
                                            } else {
                                                p.warning
                                            };
                                            let word_id = word_ids[idx];
                                            col_ui.horizontal(|ui| {
                                                ui.spacing_mut().item_spacing.x = 8.0;
                                                ui.label(
                                                    RichText::new(format!("{:02}", idx + 1))
                                                        .font(FontId::new(
                                                            12.5,
                                                            FontFamily::Monospace,
                                                        ))
                                                        .color(num_col),
                                                );
                                                let avail = ui.available_width().max(150.0);
                                                let resp = ui.add(
                                                    egui::TextEdit::singleline(w)
                                                        .id(word_id)
                                                        .desired_width(avail)
                                                        .margin(Margin::symmetric(10, 6))
                                                        .font(egui::TextStyle::Monospace)
                                                        .hint_text(format!("Word #{}", idx + 1)),
                                                );
                                                if resp.has_focus() {
                                                    flow.active_confirm_word_idx = Some(idx);
                                                }
                                                if resp.lost_focus() && enter_pressed {
                                                    if idx < 23 {
                                                        focus_next_idx = Some(idx + 1);
                                                    } else {
                                                        submit_on_enter_last = true;
                                                    }
                                                }
                                            });
                                        }
                                    }
                                });

                                // Live BIP-39 prefix suggestions persisted across pointer-down blur
                                // so clicking a suggestion pill reliably completes the active box
                                // and advances focus straight down to the next word.
                                if let Some(idx) = flow.active_confirm_word_idx {
                                    let prefix = flow.confirm_words[idx].trim().to_string();
                                    if prefix.is_empty() || is_valid_bip39_word(&prefix) {
                                        flow.active_confirm_word_idx = None;
                                    } else {
                                        let suggs = bip39_prefix_suggestions(&prefix, 6);
                                        if !suggs.is_empty() {
                                            let mut picked: Option<&'static str> = None;
                                            ui.add_space(6.0);
                                            ui.horizontal_wrapped(|ui| {
                                                ui.label(
                                                    RichText::new(format!(
                                                        "Suggestions for #{:02}:",
                                                        idx + 1
                                                    ))
                                                    .font(FontId::new(11.5, font_semibold()))
                                                    .color(p.text_muted),
                                                );
                                                for s in suggs {
                                                    if small_pill_button(
                                                        ui,
                                                        p,
                                                        s,
                                                        None,
                                                        Some(p.accent),
                                                    )
                                                    .clicked()
                                                    {
                                                        picked = Some(s);
                                                    }
                                                }
                                            });
                                            if let Some(word) = picked {
                                                flow.confirm_words[idx] = word.to_string();
                                                if idx < 23 {
                                                    focus_next_idx = Some(idx + 1);
                                                } else {
                                                    flow.active_confirm_word_idx = None;
                                                }
                                            }
                                        }
                                    }
                                }

                                if let Some(next_idx) = focus_next_idx {
                                    ui.memory_mut(|m| {
                                        m.request_focus(word_ids[next_idx]);
                                    });
                                    flow.active_confirm_word_idx = Some(next_idx);
                                }

                                let valid_count = flow
                                    .confirm_words
                                    .iter()
                                    .filter(|w| is_valid_bip39_word(w))
                                    .count();
                                if submit_on_enter_last && valid_count == 24 {
                                    do_verify_test = true;
                                }
                                ui.add_space(6.0);
                                ui.label(
                                    RichText::new(format!(
                                        "{valid_count} / 24 valid BIP-39 words · Press Tab or Enter to move down"
                                    ))
                                    .font(FontId::new(12.0, FontFamily::Monospace))
                                    .color(if valid_count == 24 {
                                        p.success
                                    } else {
                                        p.text_muted
                                    }),
                                );
                            }

                            if let Some(err) = &flow.error {
                                ui.add_space(6.0);
                                ui.label(RichText::new(err).color(p.danger));
                            }

                            ui.add_space(14.0);
                            hairline(ui, p);
                            ui.add_space(10.0);
                            ui.horizontal(|ui| {
                                if action_button(
                                    ui,
                                    p,
                                    "← Go Back & View Words",
                                    None,
                                    ButtonTone::Secondary,
                                    true,
                                    false,
                                )
                                .clicked()
                                {
                                    do_back_to_words = true;
                                }
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    let ready_to_verify = if flow.confirm_single_mode {
                                        flow.confirm_phrase_input.split_whitespace().count() == 24
                                    } else {
                                        flow.confirm_words.iter().all(|w| is_valid_bip39_word(w))
                                    };
                                    if action_button(
                                        ui,
                                        p,
                                        "Verify Backup Key ✓",
                                        Some(Icon::Check),
                                        ButtonTone::Primary,
                                        ready_to_verify,
                                        false,
                                    )
                                    .clicked()
                                    {
                                        do_verify_test = true;
                                    }
                                });
                            });
                        }
                    },

                    BackupMode::ImportExisting => {
                        let mut im = flow.import_mode;
                        if segmented_control(
                            ui,
                            p,
                            &mut im,
                            &[
                                (
                                    ImportBackupMode::PubkeyOrKeyShare,
                                    "Public Key / Code (Recommended)",
                                ),
                                (
                                    ImportBackupMode::ExistingPhrase,
                                    "Existing 24-Word Phrase (Not Saved)",
                                ),
                            ],
                        ) {
                            flow.import_phrase_input.zeroize();
                            flow.import_mode = im;
                            flow.error = None;
                        }
                        ui.add_space(10.0);

                        match flow.import_mode {
                            ImportBackupMode::PubkeyOrKeyShare => {
                                ui.label(
                                    RichText::new(
                                        "Paste an existing backup public key (166-char hex) or Scruple key share code (xslms1:k:…):",
                                    )
                                    .color(p.text_secondary),
                                );
                                ui.add_space(4.0);
                                ui.add(
                                    egui::TextEdit::multiline(&mut flow.import_pubkey_input)
                                        .desired_width(f32::INFINITY)
                                        .desired_rows(3)
                                        .font(egui::TextStyle::Monospace)
                                        .hint_text("xslms1:k:… or 166-char hex public key"),
                                );
                            }
                            ImportBackupMode::ExistingPhrase => {
                                ui.label(
                                    RichText::new(
                                        "Enter your existing 24-word recovery phrase. Scruple will derive only its public key in temporary memory and immediately erase the phrase.",
                                    )
                                    .color(p.text_secondary),
                                );
                                ui.add_space(4.0);
                                ui.add(
                                    egui::TextEdit::multiline(&mut flow.import_phrase_input)
                                        .desired_width(f32::INFINITY)
                                        .desired_rows(3)
                                        .font(egui::TextStyle::Monospace)
                                        .hint_text("Enter existing 24-word recovery phrase…"),
                                );
                            }
                        }

                        if let Some(err) = &flow.error {
                            ui.add_space(6.0);
                            ui.label(RichText::new(err).color(p.danger));
                        }

                        ui.add_space(14.0);
                        hairline(ui, p);
                        ui.add_space(10.0);
                        ui.horizontal(|ui| {
                            if action_button(
                                ui,
                                p,
                                "← Back",
                                None,
                                ButtonTone::Secondary,
                                true,
                                false,
                            )
                            .clicked()
                            {
                                go_back_step = true;
                            }
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                let enabled = match flow.import_mode {
                                    ImportBackupMode::PubkeyOrKeyShare => {
                                        !flow.import_pubkey_input.trim().is_empty()
                                    }
                                    ImportBackupMode::ExistingPhrase => {
                                        !flow.import_phrase_input.trim().is_empty()
                                    }
                                };
                                if action_button(
                                    ui,
                                    p,
                                    "Use This Backup Key →",
                                    Some(Icon::Check),
                                    ButtonTone::Primary,
                                    enabled,
                                    false,
                                )
                                .clicked()
                                {
                                    match flow.import_mode {
                                        ImportBackupMode::PubkeyOrKeyShare => {
                                            do_import_pubkey = true;
                                        }
                                        ImportBackupMode::ExistingPhrase => {
                                            do_import_phrase = true;
                                        }
                                    }
                                }
                            });
                        });
                    }
                }
            }

            let show_import_webcam = self.multisig.wizard.backup_flow.as_ref().is_some_and(|f| {
                f.mode == BackupMode::ImportExisting
                    && f.import_mode == ImportBackupMode::PubkeyOrKeyShare
            });
            if show_import_webcam {
                ui.add_space(10.0);
                self.render_webcam_scanner_box(
                    ui,
                    p,
                    "Scan Key Share QR with Webcam",
                    "step3_import",
                );
            } else if self.multisig.wizard.webcam_scanner.is_some() {
                self.multisig.wizard.stop_webcam();
            }
        });

        if do_generate {
            if let Err(e) = self.multisig.wizard.generate_paper_backup_key() {
                if let Some(f) = self.multisig.wizard.backup_flow.as_mut() {
                    f.error = Some(e);
                }
            }
        }
        if do_start_test {
            if let Err(e) = self.multisig.wizard.start_paper_backup_test() {
                if let Some(f) = self.multisig.wizard.backup_flow.as_mut() {
                    f.error = Some(e);
                }
            }
        }
        if do_back_to_words {
            self.multisig.wizard.back_to_view_backup_words();
        }
        if do_verify_test {
            if let Ok(all_done) = self
                .multisig
                .wizard
                .verify_paper_backup_test_with_ctx(Some(ui.ctx().clone()))
            {
                if all_done {
                    self.set_ok("Paper Backup verified ✓ and permanently erased from PC memory!");
                } else if self.multisig.wizard.pool_derive_job.is_none() {
                    self.set_ok(
                        "Paper Backup verified ✓ and erased from memory. Configure your next Paper Backup key.",
                    );
                }
            }
        }
        if do_import_pubkey {
            match self.multisig.wizard.import_existing_backup_pubkey() {
                Ok(_) => self.set_ok("Existing backup public key validated and added."),
                Err(e) => {
                    if let Some(f) = self.multisig.wizard.backup_flow.as_mut() {
                        f.error = Some(e);
                    }
                }
            }
        }
        if do_import_phrase {
            match self
                .multisig
                .wizard
                .import_existing_backup_phrase_with_ctx(Some(ui.ctx().clone()))
            {
                Ok(_) => {
                    if self.multisig.wizard.pool_derive_job.is_none() {
                        self.set_ok(
                            "Derived backup public key and permanently erased phrase from PC memory.",
                        );
                    }
                }
                Err(e) => {
                    if let Some(f) = self.multisig.wizard.backup_flow.as_mut() {
                        f.error = Some(e);
                    }
                }
            }
        }
        if go_back_step {
            self.multisig.wizard.clear_secrets_and_server();
            self.multisig.wizard.step = WizardStep::PairDevices;
        }
    }

    fn render_wizard_step4_verify(&mut self, ui: &mut Ui, p: &Palette) {
        let mut copy_vault_qr: Option<String> = None;
        let mut do_save_vault = false;

        card(ui, p, |ui| {
            ui.label(
                RichText::new("Final Sync & Security Code Check")
                    .font(FontId::new(16.0, font_bold()))
                    .color(p.text_primary),
            );
            ui.add_space(4.0);
            ui.label(
                RichText::new(
                    "Scan this Final Vault QR on your Android phone, then confirm that the 8-digit Security Code matches on BOTH screens before saving.",
                )
                .font(FontId::new(12.5, FontFamily::Proportional))
                .color(p.text_secondary),
            );
            ui.add_space(12.0);

            // Prominent 8-digit Security Code banner
            if let Some(code) = self.multisig.wizard.final_security_code.clone() {
                egui::Frame::new()
                    .fill(p.tint(p.accent))
                    .stroke(Stroke::new(1.5, p.accent))
                    .corner_radius(CornerRadius::same(12))
                    .inner_margin(Margin::symmetric(16, 12))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.vertical_centered(|ui| {
                            ui.label(
                                RichText::new("DO THESE 8 NUMBERS MATCH ON BOTH DEVICES?")
                                    .font(FontId::new(11.0, font_semibold()))
                                    .color(p.text_secondary),
                            );
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new(code.replace('-', " - "))
                                    .font(FontId::new(28.0, FontFamily::Monospace))
                                    .color(p.accent),
                            );
                        });
                    });
            }

            ui.add_space(14.0);

            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = 18.0;
                if !self.multisig.wizard.final_qr_frames.is_empty() {
                    let frame_count = self.multisig.wizard.final_qr_frames.len();
                    if frame_count > 1 {
                        if self.multisig.wizard.final_qr_last_tick.elapsed()
                            >= Duration::from_millis(360)
                        {
                            self.multisig.wizard.final_qr_frame_idx =
                                (self.multisig.wizard.final_qr_frame_idx + 1) % frame_count;
                            self.multisig.wizard.final_qr_last_tick = Instant::now();
                        }
                        ui.ctx().request_repaint_after(Duration::from_millis(360));
                    }
                    let frame_idx = self.multisig.wizard.final_qr_frame_idx.min(frame_count - 1);
                    let cur_qr = self.multisig.wizard.final_qr_frames[frame_idx].clone();
                    let full_qr = self
                        .multisig
                        .wizard
                        .final_qr
                        .clone()
                        .unwrap_or_else(|| cur_qr.clone());
                    ui.vertical(|ui| {
                        qr_card(ui, p, &cur_qr, 250.0);
                        if frame_count > 1 {
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new(format!(
                                    "Animated QR · Frame {} / {frame_count}",
                                    frame_idx + 1
                                ))
                                .font(FontId::new(11.0, FontFamily::Monospace))
                                .color(p.text_muted),
                            );
                        }
                        let pushed = self
                            .multisig
                            .wizard
                            .lan_final_pushed_count
                            .load(std::sync::atomic::Ordering::Relaxed);
                        let served = self
                            .multisig
                            .wizard
                            .lan_vault_server
                            .as_ref()
                            .map(|s| s.served_count())
                            .unwrap_or(0);
                        let total_synced = pushed + served;
                        let has_handoff_targets =
                            !self.multisig.wizard.paired_phone_handoffs.is_empty();
                        if total_synced > 0 {
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new(format!(
                                    "Sent to phone automatically over Wi-Fi ✓ ({total_synced}×)"
                                ))
                                .font(FontId::new(11.5, font_semibold()))
                                .color(p.success),
                            );
                        } else if has_handoff_targets {
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new("Sending Final Vault to phone over Wi-Fi…")
                                    .font(FontId::new(11.5, font_semibold()))
                                    .color(p.info),
                            );
                            if let Ok(err_guard) = self.multisig.wizard.lan_final_push_error.lock()
                            {
                                if let Some(err_txt) = err_guard.as_deref() {
                                    ui.label(
                                        RichText::new(err_txt)
                                            .font(FontId::new(10.5, FontFamily::Proportional))
                                            .color(p.warning),
                                    );
                                }
                            }
                            if small_pill_button(
                                ui,
                                p,
                                "Send to Phone over Wi-Fi Now",
                                Some(Icon::Refresh),
                                Some(p.accent),
                            )
                            .clicked()
                            {
                                self.multisig
                                    .wizard
                                    .spawn_final_vault_phone_push(Some(ui.ctx().clone()));
                            }
                        } else if let Some(srv) = &self.multisig.wizard.lan_vault_server {
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new(format!("Wi-Fi sync ready ({})", srv.vault_url()))
                                    .font(FontId::new(11.0, font_semibold()))
                                    .color(p.info),
                            );
                        }
                        ui.add_space(6.0);
                        if small_pill_button(ui, p, "Copy Vault Sync Code", Some(Icon::Copy), None)
                            .clicked()
                        {
                            copy_vault_qr = Some(full_qr);
                        }
                    });
                }

                ui.vertical(|ui| {
                    let (m, n) = self.multisig.wizard.effective_threshold_and_total();
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(&self.multisig.wizard.vault_name)
                                .font(FontId::new(15.0, font_bold()))
                                .color(p.text_primary),
                        );
                        pill_badge(ui, p, &format!("{m} of {n}"), p.accent);
                    });
                    ui.add_space(8.0);
                    card_eyebrow(ui, p, "Vault Keys");
                    ui.add_space(4.0);
                    if let Some(payload) = &self.multisig.wizard.final_payload {
                        for c in &payload.cosigners {
                            ui.horizontal_wrapped(|ui| {
                                pill_badge(ui, p, c.role.display_name(), role_color(c.role, p));
                                ui.label(
                                    RichText::new(&c.label)
                                        .font(FontId::new(13.0, font_semibold()))
                                        .color(p.text_primary),
                                );
                                if c.role == CosignerRole::OfflineBackup {
                                    ui.label(
                                        RichText::new("(Verified & erased from PC ✓)")
                                            .font(FontId::new(11.5, FontFamily::Proportional))
                                            .color(p.success),
                                    );
                                }
                            });
                            ui.add_space(3.0);
                        }
                    }

                    if let Some(bech32m) = &self.multisig.wizard.final_bech32m {
                        ui.add_space(10.0);
                        card_eyebrow(ui, p, "Vault Receive Address");
                        ui.add_space(4.0);
                        inset_well(ui, p, |ui| {
                            ui.label(
                                RichText::new(bech32m)
                                    .font(FontId::new(11.5, FontFamily::Monospace))
                                    .color(p.text_primary),
                            );
                        });
                    }
                });
            });

            // Collapsible Technical Details (legacy hex address & pubkeys)
            ui.add_space(10.0);
            ui.collapsing(
                RichText::new("Advanced / Technical Details")
                    .font(FontId::new(11.5, font_semibold()))
                    .color(p.text_muted),
                |ui| {
                    if let Some(payload) = &self.multisig.wizard.final_payload {
                        if let Ok(hash) = payload.addr_hash() {
                            ui.label(
                                RichText::new(format!(
                                    "Legacy xsl2 address: {}",
                                    format_address(ADDR_VERSION_MULTISIG_SQISIGN_L1, &hash)
                                ))
                                .font(FontId::new(11.0, FontFamily::Monospace))
                                .color(p.text_muted),
                            );
                        }
                        for (idx, c) in payload.cosigners.iter().enumerate() {
                            ui.label(
                                RichText::new(format!(
                                    "Key #{idx} ({}): {}",
                                    c.label,
                                    short(&hex::encode(c.pubkey), 16)
                                ))
                                .font(FontId::new(11.0, FontFamily::Monospace))
                                .color(p.text_muted),
                            );
                        }
                    }
                },
            );

            if let Some(err) = &self.multisig.wizard.error {
                ui.add_space(6.0);
                ui.label(RichText::new(err).color(p.danger));
            }

            ui.add_space(14.0);
            hairline(ui, p);
            ui.add_space(10.0);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if action_button(
                    ui,
                    p,
                    "Codes Match — Save Vault ✓",
                    Some(Icon::Check),
                    ButtonTone::Primary,
                    self.multisig.wizard.final_payload.is_some(),
                    false,
                )
                .clicked()
                {
                    do_save_vault = true;
                }
            });
        });

        if let Some(txt) = copy_vault_qr {
            ui.ctx().copy_text(txt);
            self.set_ok("Copied Final Vault sync code to clipboard.");
        }

        if do_save_vault {
            match self.multisig.wizard.build_persisted_vault() {
                Ok(vault) => {
                    let save_res: Result<(), String> = {
                        let mut guard = self.active_wallet.lock().unwrap();
                        match guard.as_mut() {
                            Some(aw) => aw
                                .wallet
                                .upsert_multisig_vault(vault.clone())
                                .map_err(|e| e.to_string())
                                .and_then(|()| aw.save_locked()),
                            None => Err("No active wallet open.".into()),
                        }
                    };
                    match save_res {
                        Ok(()) => {
                            let name = vault.name.clone();
                            let _ = self.multisig.select_saved_vault(&vault, self.network);
                            self.multisig.wizard.reset();
                            self.multisig.last_vault_sync = None;
                            self.set_ok(format!("Saved Shared Vault '{name}' to your wallet!"));
                        }
                        Err(e) => {
                            self.multisig.wizard.error = Some(format!("Failed to save vault: {e}"));
                        }
                    }
                }
                Err(e) => {
                    self.multisig.wizard.error = Some(e);
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // Balance-First Shared Vault Dashboard
    // -----------------------------------------------------------------------

    fn render_vault_dashboard(
        &mut self,
        ui: &mut Ui,
        snap: &UiSnapshot,
        p: &Palette,
        saved_vaults: &[MultisigVault],
        local_keys: &[LocalKeyTuple],
        wallet_open: bool,
    ) {
        let mut open_wizard = false;
        let mut open_recovery = false;
        let mut share_my_key = false;
        let mut select_vault: Option<MultisigVault> = None;
        let mut toggle_webcam = false;

        // Empty state: one calm welcome card.
        if saved_vaults.is_empty() && self.multisig.derived_descriptor.is_none() {
            card(ui, p, |ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(16.0);
                    ui.label(
                        RichText::new("Shared Vault")
                            .font(FontId::new(20.0, font_bold()))
                            .color(p.text_primary),
                    );
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(
                            "Protect your Scruple across your PC, phone, and an optional paper backup.",
                        )
                        .font(FontId::new(13.0, FontFamily::Proportional))
                        .color(p.text_secondary),
                    );
                    ui.add_space(16.0);
                    ui.horizontal(|ui| {
                        let btn_row_w = 460.0_f32.min(ui.available_width());
                        let pad = ((ui.available_width() - btn_row_w) * 0.5).max(0.0);
                        ui.add_space(pad);
                        ui.spacing_mut().item_spacing.x = 8.0;
                        if action_button(
                            ui,
                            p,
                            "Create Shared Vault",
                            Some(Icon::Plus),
                            ButtonTone::Primary,
                            true,
                            false,
                        )
                        .clicked()
                        {
                            open_wizard = true;
                        }
                        if action_button(
                            ui,
                            p,
                            "Restore Vault",
                            Some(Icon::Import),
                            ButtonTone::Secondary,
                            true,
                            false,
                        )
                        .clicked()
                        {
                            open_recovery = true;
                        }
                        if action_button(
                            ui,
                            p,
                            "Share PC Key",
                            Some(Icon::Qr),
                            ButtonTone::Secondary,
                            true,
                            false,
                        )
                        .clicked()
                        {
                            share_my_key = true;
                        }
                    });
                    ui.add_space(14.0);
                });
            });
        } else {
            // Minimal top utility bar: vault switcher (only if >1 vault) + quiet right actions.
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(6.0, 6.0);
                if saved_vaults.len() > 1 {
                    for vault in saved_vaults {
                        let is_selected = self
                            .multisig
                            .selected_vault_id
                            .as_deref()
                            .is_some_and(|id| id == vault.id);
                        if small_pill_button(
                            ui,
                            p,
                            &vault.name,
                            None,
                            if is_selected { Some(p.accent) } else { None },
                        )
                        .clicked()
                            && !is_selected
                        {
                            select_vault = Some(vault.clone());
                        }
                    }
                } else {
                    card_eyebrow(ui, p, "Shared Vault");
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    if small_pill_button(ui, p, "New Vault", Some(Icon::Plus), None).clicked() {
                        open_wizard = true;
                    }
                    if small_pill_button(ui, p, "Restore", Some(Icon::Import), None).clicked() {
                        open_recovery = true;
                    }
                    if is_webcam_supported() {
                        let cam_lbl = if self.multisig.cosign_webcam_scanner.is_some() {
                            "Stop Scanner"
                        } else {
                            "Scan QR"
                        };
                        if small_pill_button(ui, p, cam_lbl, Some(Icon::Qr), None).clicked() {
                            toggle_webcam = true;
                        }
                    }
                });
            });

            if self.multisig.derived_descriptor.is_some() {
                self.render_active_vault_panel(ui, snap, p, saved_vaults, &mut share_my_key);
            }
        }

        // Celebratory animated checkmark card right after a vault spend is broadcast (auto-dismisses).
        if self.multisig.spend_success.is_some() {
            self.render_spend_celebration_card(ui, p);
        }

        // Only show the Spend / Cosign card when there is an active spend or webcam scan.
        if self.multisig.partial_tx.is_some()
            || self.multisig.cosign_webcam_scanner.is_some()
            || self.multisig.cosign_webcam_error.is_some()
        {
            self.render_cosign_panel(ui, p, wallet_open, saved_vaults, local_keys);
        }

        // Clean Vault Activity card (confirmed + mempool transactions across all rotating addresses).
        if self.multisig.derived_descriptor.is_some() {
            self.render_vault_activity_card(ui, p);
        }

        // Single quiet collapsed Advanced footer (no card clutter when collapsed).
        self.render_advanced_manual_section(ui, p, local_keys);

        if toggle_webcam {
            if self.multisig.cosign_webcam_scanner.is_some() {
                self.multisig.stop_cosign_webcam();
            } else {
                self.stop_all_webcams();
                self.multisig.start_cosign_webcam(Some(ui.ctx().clone()));
            }
        }
        if open_wizard {
            self.multisig.wizard.start(self.network);
        }
        if open_recovery {
            self.multisig.recovery.open();
        }
        if share_my_key {
            let res = {
                let mut guard = self.active_wallet.lock().unwrap();
                match guard.as_mut() {
                    Some(aw) => {
                        let before = aw.wallet.keys.len();
                        let label = format!("{} PC", aw.name);
                        let r = build_local_key_share(self.network, &mut aw.wallet, &label);
                        if r.is_ok() && aw.wallet.keys.len() != before {
                            let _ = aw.save_locked();
                        }
                        r
                    }
                    None => Err("Open a wallet first.".into()),
                }
            };
            match res {
                Ok(payload) => {
                    self.dialog = Some(Dialog::MultisigSyncQr {
                        title: "This PC's Cosigner Key".into(),
                        subtitle:
                            "Scan or copy this code on another Scruple device to add this PC as a cosigner."
                                .into(),
                        payload,
                        security_code: None,
                    });
                }
                Err(e) => self.set_err(format!("Failed to create key share: {e}")),
            }
        }
        if let Some(v) = select_vault {
            if let Err(e) = self.multisig.select_saved_vault(&v, self.network) {
                self.set_err(e);
            } else {
                self.refresh_vault_balances(snap, saved_vaults, false);
            }
        }
    }

    fn render_active_vault_panel(
        &mut self,
        ui: &mut Ui,
        snap: &UiSnapshot,
        p: &Palette,
        saved_vaults: &[MultisigVault],
        share_my_key: &mut bool,
    ) {
        let Some(vault_addr) = self.multisig.current_receive_address() else {
            return;
        };
        let active_meta = self
            .multisig
            .selected_vault_id
            .as_deref()
            .and_then(|id| saved_vaults.iter().find(|v| v.id == id))
            .cloned();

        let mut copy_req: Option<String> = None;
        let mut qr_req: Option<String> = None;
        let mut open_url: Option<String> = None;
        let mut jump_send_to: Option<String> = None;
        let mut sync_vault: Option<MultisigVault> = None;
        let mut delete_vault_id: Option<String> = None;
        let mut rotate_receive_addr = false;
        let mut export_config_save = false;
        let mut export_config_copy = false;
        let mut refresh_now = false;
        let mut status_update: Option<(bool, String)> = None;

        let vault_url = explorer::address_url(self.network, &vault_addr);
        let vault_tip = explorer::explorer_tooltip("multisig vault", &vault_url, self.network);

        let active_bal: VaultBalanceSummary = self
            .multisig
            .derived_descriptor
            .as_ref()
            .and_then(|d| d.addr_hash().ok())
            .and_then(|h| self.multisig.vault_balances.get(&h).copied())
            .unwrap_or_else(|| {
                let mature: u64 = self
                    .multisig
                    .vault_utxos
                    .iter()
                    .filter(|u| u.mature)
                    .map(|u| u.utxo.output.amount)
                    .sum();
                let immature: u64 = self
                    .multisig
                    .vault_utxos
                    .iter()
                    .filter(|u| !u.mature)
                    .map(|u| u.utxo.output.amount)
                    .sum();
                VaultBalanceSummary {
                    confirmed_mature: mature,
                    confirmed_immature: immature,
                    pending_change: 0,
                    pending_incoming: 0,
                    pending_outgoing: 0,
                    utxo_count: self.multisig.vault_utxos.len(),
                }
            });
        let mature_sum = active_bal.confirmed_mature;
        let unconfirmed_sum = active_bal.unconfirmed_total();
        let display_balance = active_bal.effective_balance();

        card(ui, p, |ui| {
            // 1. Calm Hero Header + Huge Balance (matching Overview tab)
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 4.0;

                    // Vault name + quiet policy subtitle (plain text, zero pill clutter)
                    let heading = active_meta
                        .as_ref()
                        .map(|v| v.name.as_str())
                        .unwrap_or("Shared Vault");
                    let policy_text = if let Some(meta) = &active_meta {
                        let names = meta
                            .cosigners
                            .iter()
                            .map(|c| c.label.as_str())
                            .collect::<Vec<_>>()
                            .join(", ");
                        format!("{} of {} · {}", meta.threshold, meta.cosigners.len(), names)
                    } else if let Some(desc) = &self.multisig.derived_descriptor {
                        format!("{} of {} multisig", desc.threshold, desc.pubkeys.len())
                    } else {
                        String::new()
                    };
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 10.0;
                        ui.label(
                            RichText::new(heading)
                                .font(FontId::new(16.0, font_bold()))
                                .color(p.text_primary),
                        );
                        if !policy_text.is_empty() {
                            ui.label(
                                RichText::new(policy_text)
                                    .font(FontId::new(12.0, FontFamily::Proportional))
                                    .color(p.text_muted),
                            );
                        }
                    });

                    ui.add_space(4.0);

                    // HERO BALANCE (34pt bold, front and center — deducts pending outgoing immediately!)
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 8.0;
                        scruple_label(
                            ui,
                            p,
                            &format!("{SYMBOL} {}", fmt_xsl(display_balance)),
                            FontId::new(34.0, font_bold()),
                            p.text_primary,
                        );
                        ui.label(
                            RichText::new(TICKER)
                                .font(FontId::new(18.0, font_semibold()))
                                .color(p.accent),
                        );
                    });

                    // Quiet single-line balance metadata + clear confirmed/unconfirmed breakdown
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 10.0;
                        if unconfirmed_sum > 0 || active_bal.pending_outgoing > 0 {
                            ui.label(
                                RichText::new(format!("{} confirmed", fmt_xsl_sym(mature_sum)))
                                    .font(FontId::new(12.0, FontFamily::Monospace))
                                    .color(p.text_muted),
                            );
                            if unconfirmed_sum > 0 {
                                ui.label(
                                    RichText::new(format!(
                                        "{} unconfirmed",
                                        fmt_xsl_sym(unconfirmed_sum)
                                    ))
                                    .font(FontId::new(12.0, font_semibold()))
                                    .color(p.warning),
                                );
                            }
                            if active_bal.pending_outgoing > 0 {
                                ui.label(
                                    RichText::new(format!(
                                        "-{} sending",
                                        fmt_xsl_sym(active_bal.pending_outgoing)
                                    ))
                                    .font(FontId::new(12.0, font_semibold()))
                                    .color(p.danger),
                                );
                            }
                        } else {
                            ui.label(
                                RichText::new(format!(
                                    "{} grains · {} coin{}",
                                    fmt_grains(display_balance),
                                    active_bal.utxo_count,
                                    if active_bal.utxo_count == 1 { "" } else { "s" }
                                ))
                                .font(FontId::new(12.0, FontFamily::Monospace))
                                .color(p.text_muted),
                            );
                        }
                        if active_bal.confirmed_immature > 0 {
                            ui.label(
                                RichText::new(format!(
                                    "{} immature",
                                    fmt_xsl_sym(active_bal.confirmed_immature)
                                ))
                                .font(FontId::new(12.0, font_semibold()))
                                .color(p.info),
                            );
                        }
                    });
                });

                // Right-aligned Primary Actions (Send + Receive, just like Overview!)
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    if action_button(
                        ui,
                        p,
                        "Receive",
                        Some(Icon::Receive),
                        ButtonTone::Secondary,
                        true,
                        false,
                    )
                    .clicked()
                    {
                        qr_req = Some(vault_addr.clone());
                    }
                    let send_label = if self.multisig.show_send_form {
                        "Cancel"
                    } else {
                        "Send"
                    };
                    if action_button(
                        ui,
                        p,
                        send_label,
                        if self.multisig.show_send_form {
                            None
                        } else {
                            Some(Icon::Send)
                        },
                        if self.multisig.show_send_form {
                            ButtonTone::Secondary
                        } else {
                            ButtonTone::Primary
                        },
                        mature_sum > 0 || self.multisig.show_send_form,
                        false,
                    )
                    .clicked()
                    {
                        self.multisig.show_send_form = !self.multisig.show_send_form;
                    }
                });
            });

            if let Some(e) = &self.multisig.vault_error {
                ui.add_space(6.0);
                ui.label(RichText::new(e).color(p.danger));
            }

            // 2. Clean Inline Send Form (only visible when user clicks Send)
            if self.multisig.show_send_form && mature_sum > 0 {
                if let Some(ts) = self.multisig.spend_awaiting_paste {
                    if ts.elapsed() > Duration::from_secs(1) {
                        self.multisig.spend_awaiting_paste = None;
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
                            self.multisig.spend_awaiting_paste = None;
                            match parse_chain_payment_qr(&text, self.network) {
                                Ok(parsed) => {
                                    self.multisig.propose_to = parsed.address;
                                    if let Some(amt) = parsed.amount_input {
                                        self.multisig.propose_amount = amt;
                                    }
                                    status_update =
                                        Some((false, "Pasted recipient address ✓".into()));
                                }
                                Err(e) => {
                                    self.multisig.propose_to = text.trim().to_string();
                                    status_update = Some((true, e.user_message()));
                                }
                            }
                        }
                    }
                }

                if let Some(raw_qr) = self.multisig.spend_to_scanner.poll_payload(false) {
                    match parse_chain_payment_qr(&raw_qr, self.network) {
                        Ok(parsed) => {
                            self.multisig.propose_to = parsed.address;
                            let amt_note = parsed.amount_input.clone();
                            if let Some(amt) = parsed.amount_input {
                                self.multisig.propose_amount = amt;
                            }
                            self.multisig.spend_to_scanner.stop();
                            status_update = Some((
                                false,
                                match amt_note {
                                    Some(a) => {
                                        format!(
                                            "Scanned recipient address & amount ({a} {TICKER}) ✓"
                                        )
                                    }
                                    None => "Scanned recipient address ✓".into(),
                                },
                            ));
                        }
                        Err(e) => {
                            self.multisig.spend_to_scanner.notice = Some(e.user_message());
                        }
                    }
                }

                if let Some(parsed) =
                    maybe_extract_chain_uri_input(&self.multisig.propose_to, self.network)
                {
                    self.multisig.propose_to = parsed.address;
                    if let Some(amt) = parsed.amount_input {
                        self.multisig.propose_amount = amt;
                    }
                }

                let mut toggle_vault_send_cam = false;
                ui.add_space(12.0);
                hairline(ui, p);
                ui.add_space(12.0);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = Vec2::new(8.0, 8.0);
                    ui.add(
                        egui::TextEdit::singleline(&mut self.multisig.propose_to)
                            .hint_text("Recipient address (xsl1…)")
                            .margin(Margin::symmetric(10, 7))
                            .desired_width(280.0),
                    );
                    if small_pill_button(ui, p, "Paste", Some(Icon::Copy), None).clicked() {
                        self.multisig.spend_awaiting_paste = Some(Instant::now());
                        ui.ctx()
                            .send_viewport_cmd(egui::ViewportCommand::RequestPaste);
                    }
                    if is_webcam_supported() {
                        let cam_on = self.multisig.spend_to_scanner.is_active();
                        if small_pill_button(
                            ui,
                            p,
                            if cam_on { "Stop Camera" } else { "Scan QR" },
                            Some(Icon::Qr),
                            Some(if cam_on { p.danger } else { p.accent }),
                        )
                        .clicked()
                        {
                            toggle_vault_send_cam = true;
                        }
                    }
                    ui.add(
                        egui::TextEdit::singleline(&mut self.multisig.propose_amount)
                            .hint_text("Amount (XSL)")
                            .margin(Margin::symmetric(10, 7))
                            .desired_width(110.0),
                    );
                    if action_button(
                        ui,
                        p,
                        "Continue to Sign",
                        Some(Icon::Send),
                        ButtonTone::Primary,
                        true,
                        false,
                    )
                    .clicked()
                    {
                        match parse_scruples(&self.multisig.propose_amount) {
                            Ok(amt) if amt > 0 => {
                                let to = self.multisig.propose_to.clone();
                                let rate = self.multisig.propose_fee_rate;
                                match self.multisig.propose_vault_spend_for_vault(
                                    active_meta.as_ref(),
                                    &to,
                                    amt,
                                    rate,
                                ) {
                                    Ok(fee) => {
                                        self.multisig.spend_to_scanner.stop();
                                        status_update = Some((
                                            false,
                                            format!(
                                                "Ready to sign (fee {} grains) — approve below to show phone QR.",
                                                fmt_grains(fee)
                                            ),
                                        ));
                                    }
                                    Err(e) => {
                                        status_update =
                                            Some((true, format!("Could not build spend: {e}")));
                                    }
                                }
                            }
                            _ => {
                                status_update =
                                    Some((true, "Enter a valid XSL amount to send.".into()));
                            }
                        }
                    }
                });
                if self.multisig.spend_to_scanner.is_visible() {
                    ui.add_space(8.0);
                    render_inline_webcam_scanner(
                        ui,
                        p,
                        &mut self.multisig.spend_to_scanner,
                        "vault_send_to_qr",
                        "Hold a Scruple address or payment request QR 6–12 inches from the camera.",
                    );
                }
                if toggle_vault_send_cam {
                    if self.multisig.spend_to_scanner.is_active() {
                        self.multisig.spend_to_scanner.stop();
                    } else {
                        self.stop_all_webcams();
                        self.multisig.spend_to_scanner.start(Some(ui.ctx().clone()));
                    }
                }
            }

            // 3. Quiet Utility Footer inside Hero Card (Deposit / Copy / Refresh / Details)
            ui.add_space(12.0);
            hairline(ui, p);
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                if small_pill_button(ui, p, "Deposit from PC", Some(Icon::Send), None).clicked() {
                    jump_send_to = Some(vault_addr.clone());
                }
                if small_pill_button(ui, p, "Copy Address", Some(Icon::Copy), None).clicked() {
                    copy_req = Some(vault_addr.clone());
                }
                if small_pill_button(ui, p, "Refresh", Some(Icon::Refresh), None).clicked() {
                    refresh_now = true;
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let details_lbl = if self.multisig.show_vault_details {
                        "Hide Details"
                    } else {
                        "Vault Details"
                    };
                    if small_pill_button(ui, p, details_lbl, None, None).clicked() {
                        self.multisig.show_vault_details = !self.multisig.show_vault_details;
                    }
                });
            });

            // 4. Collapsible Vault Details Drawer (tucked cleanly out of sight by default)
            if self.multisig.show_vault_details {
                ui.add_space(10.0);
                inset_well(ui, p, |ui| {
                    ui.spacing_mut().item_spacing.y = 8.0;
                    let is_rotating = active_meta.as_ref().is_some_and(MultisigVault::is_rotating);
                    ui.horizontal(|ui| {
                        let addr_title = if is_rotating {
                            format!(
                                "Current Receive Address (#{} · unused)",
                                self.multisig.active_receive_index
                            )
                        } else {
                            "Vault Address".to_string()
                        };
                        card_eyebrow(ui, p, &addr_title);
                        if is_rotating {
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if small_pill_button(
                                    ui,
                                    p,
                                    "New Address",
                                    Some(Icon::Refresh),
                                    None,
                                )
                                .clicked()
                                {
                                    rotate_receive_addr = true;
                                }
                            });
                        }
                    });
                    if explorer_link_wrap(
                        ui,
                        p,
                        &vault_addr,
                        FontId::new(12.0, FontFamily::Monospace),
                        p.text_primary,
                        &vault_tip,
                    )
                    .clicked()
                    {
                        open_url = Some(vault_url.clone());
                    }

                    if let Some(meta) = &active_meta {
                        if let Ok(code) = meta.security_code(self.network) {
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new("Security Code:")
                                        .font(FontId::new(12.0, FontFamily::Proportional))
                                        .color(p.text_muted),
                                );
                                ui.label(
                                    RichText::new(code)
                                        .font(FontId::new(12.5, FontFamily::Monospace))
                                        .color(p.text_primary),
                                );
                            });
                        }
                        if meta.is_rotating() {
                            let used_n = self.multisig.active_used_hashes.len();
                            let pool_n = meta.pool_size();
                            let res_n = meta.backup_reserve_size();
                            let pool_info = if res_n > 0 {
                                format!(
                                    "{used_n} / {pool_n} addresses used · +{res_n} backup reserve"
                                )
                            } else {
                                format!("{used_n} / {pool_n} addresses used")
                            };
                            ui.label(
                                RichText::new(pool_info)
                                    .font(FontId::new(11.5, FontFamily::Monospace))
                                    .color(p.text_muted),
                            );
                        }
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = 8.0;
                            ui.label(
                                RichText::new("Keys:")
                                    .font(FontId::new(12.0, FontFamily::Proportional))
                                    .color(p.text_muted),
                            );
                            for c in &meta.cosigners {
                                ui.label(
                                    RichText::new(&c.label)
                                        .font(FontId::new(12.0, font_semibold()))
                                        .color(role_color(c.role, p)),
                                );
                            }
                        });
                    }

                    ui.add_space(2.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 8.0;
                        if let Some(meta) = &active_meta {
                            if small_pill_button(
                                ui,
                                p,
                                "Backup Vault Config (.json)",
                                Some(Icon::Key),
                                Some(p.accent),
                            )
                            .clicked()
                            {
                                self.multisig.show_export_config =
                                    !self.multisig.show_export_config;
                            }
                            if small_pill_button(ui, p, "Sync to Phone QR", Some(Icon::Qr), None)
                                .clicked()
                            {
                                sync_vault = Some(meta.clone());
                            }
                        }
                        if small_pill_button(ui, p, "Share PC Key", Some(Icon::Qr), None).clicked()
                        {
                            *share_my_key = true;
                        }
                        if small_pill_button(ui, p, "Explorer", Some(Icon::ExternalLink), None)
                            .on_hover_text(&vault_tip)
                            .clicked()
                        {
                            open_url = Some(vault_url);
                        }
                        if let Some(meta) = &active_meta {
                            let confirm_del = self.multisig.pending_delete_vault_id.as_deref()
                                == Some(meta.id.as_str());
                            if confirm_del {
                                if small_pill_button(ui, p, "Confirm Remove", None, Some(p.danger))
                                    .clicked()
                                {
                                    delete_vault_id = Some(meta.id.clone());
                                }
                                if small_pill_button(ui, p, "Keep", None, None).clicked() {
                                    self.multisig.pending_delete_vault_id = None;
                                }
                            } else if small_pill_button(ui, p, "Remove Vault", None, Some(p.danger))
                                .clicked()
                            {
                                self.multisig.pending_delete_vault_id = Some(meta.id.clone());
                            }
                        }
                    });

                    // Inline zero-secret Vault Config Backup exporter (.scruple-vault.json)
                    if self.multisig.show_export_config && active_meta.is_some() {
                        ui.add_space(6.0);
                        hairline(ui, p);
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new(
                                "Public keys only (zero secrets). Save alongside your seed words so you can still recover if a device and its seed are lost.",
                            )
                            .font(FontId::new(11.5, FontFamily::Proportional))
                            .color(p.text_secondary),
                        );
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing = Vec2::new(8.0, 6.0);
                            ui.add(
                                egui::TextEdit::singleline(&mut self.multisig.export_config_path)
                                    .desired_width(300.0),
                            );
                            if small_pill_button(
                                ui,
                                p,
                                "Save .json",
                                Some(Icon::Check),
                                Some(p.accent),
                            )
                            .clicked()
                            {
                                export_config_save = true;
                            }
                            if small_pill_button(ui, p, "Copy JSON", Some(Icon::Copy), None)
                                .clicked()
                            {
                                export_config_copy = true;
                            }
                        });
                    }
                });
            }
        });

        if rotate_receive_addr {
            if let Some(meta) = &active_meta {
                let next_even = self.multisig.active_receive_index.saturating_add(2);
                let pool = meta.pool_size();
                if next_even < pool {
                    let save_res = {
                        let mut guard = self.active_wallet.lock().unwrap();
                        if let Some(aw) = guard.as_mut() {
                            if let Some(v) = aw
                                .wallet
                                .multisig_vaults
                                .iter_mut()
                                .find(|v| v.id == meta.id)
                            {
                                v.next_receive_index = next_even;
                            }
                            aw.save_locked()
                        } else {
                            Ok(())
                        }
                    };
                    if let Ok(addr) = meta.address_bech32m_at(self.network, next_even) {
                        self.multisig.active_receive_index = next_even;
                        self.multisig.active_receive_address = Some(addr);
                        if save_res.is_ok() {
                            self.set_ok(format!("Switched to fresh receive address #{next_even}."));
                        }
                    }
                } else {
                    self.set_err("Reached the end of this vault's address pool.");
                }
            }
        }
        if export_config_save {
            if let Some(meta) = &active_meta {
                let path = PathBuf::from(self.multisig.export_config_path.trim());
                match VaultBackupConfig::from_vault(self.network, meta)
                    .and_then(|cfg| cfg.save(&path))
                {
                    Ok(()) => {
                        self.multisig.show_export_config = false;
                        self.set_ok(format!(
                            "Saved public vault backup to {} (zero secrets).",
                            path.display()
                        ));
                    }
                    Err(e) => self.set_err(format!("Failed to save vault backup: {e}")),
                }
            }
        }
        if export_config_copy {
            if let Some(meta) = &active_meta {
                match VaultBackupConfig::from_vault(self.network, meta)
                    .and_then(|cfg| cfg.to_json_pretty())
                {
                    Ok(json) => {
                        ui.ctx().copy_text(json);
                        self.set_ok("Copied public vault config JSON to clipboard (zero secrets).");
                    }
                    Err(e) => self.set_err(format!("Failed to export vault config: {e}")),
                }
            }
        }

        if let Some(addr) = copy_req {
            ui.ctx().copy_text(addr);
            self.set_ok("Copied vault address to clipboard.");
        }
        if let Some(addr) = qr_req {
            self.dialog = Some(Dialog::Qr {
                address: addr,
                payment_uri: None,
                amount_grains: None,
            });
        }
        if let Some(url) = open_url {
            self.open_explorer_url(&url);
        }
        if let Some(addr) = jump_send_to {
            self.view.send_to = addr;
            self.ecash.send_pocket = MoneyPocket::Saving;
            self.tab = Tab::Send;
        }
        if let Some(v) = sync_vault {
            // Use the compact payload (omitting the 2,000-key Paper Backup reserve) so rotating
            // vault QR sync stays clean and animates via chunked QR frames when > 2,953 chars.
            match v
                .to_final_vault_payload_opts(self.network, [0u8; 8], false)
                .and_then(|p| p.encode())
            {
                Ok(payload) => {
                    let sec = v.security_code(self.network).ok();
                    self.dialog = Some(Dialog::MultisigSyncQr {
                        title: format!("Sync '{}'", v.name),
                        subtitle: if v.is_rotating() {
                            "On Scruple Android, tap 'Pair New Vault' to scan this animated QR, or paste Copy Code / Backup Config (.json) and verify the 8-digit Security Code."
                                .into()
                        } else {
                            "On Scruple Android, tap 'Pair New Vault' and verify the 8-digit Security Code matches."
                                .into()
                        },
                        payload,
                        security_code: sec,
                    });
                }
                Err(e) => self.set_err(format!("Failed to build Vault Sync QR: {e}")),
            }
        }
        if let Some(id) = delete_vault_id {
            let save_res: Result<bool, String> = {
                let mut guard = self.active_wallet.lock().unwrap();
                match guard.as_mut() {
                    Some(aw) => {
                        let removed = aw.wallet.remove_multisig_vault(&id);
                        if removed {
                            aw.save_locked().map(|()| true)
                        } else {
                            Ok(false)
                        }
                    }
                    None => Err("No wallet open.".into()),
                }
            };
            self.multisig.pending_delete_vault_id = None;
            if self.multisig.selected_vault_id.as_deref() == Some(id.as_str()) {
                self.multisig.selected_vault_id = None;
                self.multisig.derived_descriptor = None;
                self.multisig.derived_address = None;
                self.multisig.vault_utxos.clear();
                self.multisig.show_vault_details = false;
                self.multisig.show_send_form = false;
            }
            match save_res {
                Ok(true) => {
                    self.set_ok("Removed vault from this wallet (on-chain funds are unaffected).")
                }
                Ok(false) => {}
                Err(e) => self.set_err(format!("Failed to remove vault: {e}")),
            }
        }
        if refresh_now {
            self.refresh_vault_balances(snap, saved_vaults, true);
        }
        if let Some((is_err, msg)) = status_update {
            if is_err {
                self.set_err(msg);
            } else {
                self.set_ok(msg);
            }
        }
    }

    fn render_cosign_webcam_box(&mut self, ui: &mut Ui, p: &Palette) {
        if !is_webcam_supported() {
            return;
        }
        let is_running = self.multisig.cosign_webcam_scanner.is_some();
        if !is_running && self.multisig.cosign_webcam_error.is_none() {
            return;
        }
        let mut do_stop = false;
        let mut do_refresh_cams = false;
        let mut switched_cam = false;

        ui.add_space(8.0);
        inset_well(ui, p, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(8.0, 6.0);
                if is_running {
                    if action_button(
                        ui,
                        p,
                        "Stop Camera",
                        None,
                        ButtonTone::Secondary,
                        true,
                        false,
                    )
                    .clicked()
                    {
                        do_stop = true;
                    }
                    if let Some(sc) = self.multisig.cosign_webcam_scanner.as_ref() {
                        let res = sc.resolution_label();
                        pill_badge(ui, p, &format!("Scanning Cosign QR · {res}"), p.success);
                    }
                }
                if self.multisig.cosign_cameras.len() > 1 {
                    let cur_idx = self
                        .multisig
                        .cosign_selected_camera_idx
                        .min(self.multisig.cosign_cameras.len() - 1);
                    let sel_label = self.multisig.cosign_cameras[cur_idx].label.clone();
                    egui::ComboBox::from_id_salt("cosign_cam_combo")
                        .selected_text(sel_label)
                        .show_ui(ui, |ui| {
                            for (idx, cam) in self.multisig.cosign_cameras.iter().enumerate() {
                                if ui
                                    .selectable_value(
                                        &mut self.multisig.cosign_selected_camera_idx,
                                        idx,
                                        &cam.label,
                                    )
                                    .changed()
                                {
                                    switched_cam = true;
                                }
                            }
                        });
                }
                if is_running
                    && small_pill_button(ui, p, "Refresh Cameras", Some(Icon::Refresh), None)
                        .clicked()
                {
                    do_refresh_cams = true;
                }
            });

            if let Some(err) = &self.multisig.cosign_webcam_error {
                ui.add_space(6.0);
                ui.label(RichText::new(err).color(p.danger));
            }

            if let Some(scanner) = self.multisig.cosign_webcam_scanner.as_mut() {
                ui.add_space(8.0);
                if let Some(tex) = scanner.poll_preview(ui.ctx()) {
                    let tex_size = tex.resolution_vec2();
                    let disp_w = ui.available_width().clamp(240.0, 400.0);
                    let disp_h = if tex_size.x > 0.0 {
                        (disp_w * (tex_size.y / tex_size.x)).clamp(160.0, 300.0)
                    } else {
                        220.0
                    };
                    let (rect, _) =
                        ui.allocate_exact_size(Vec2::new(disp_w, disp_h), egui::Sense::hover());
                    ui.painter().image(
                        tex.id(),
                        rect,
                        egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                        Color32::WHITE,
                    );
                    ui.painter().rect_stroke(
                        rect,
                        CornerRadius::same(10),
                        Stroke::new(1.5, p.accent),
                        egui::StrokeKind::Inside,
                    );
                } else {
                    ui.label(
                        RichText::new("Starting webcam…")
                            .font(FontId::new(12.5, FontFamily::Proportional))
                            .color(p.text_muted),
                    );
                }
                ui.add_space(6.0);
                ui.label(
                    RichText::new(
                        "Hold your phone's signed spend QR steady in frame — signatures merge automatically.",
                    )
                    .font(FontId::new(12.0, FontFamily::Proportional))
                    .color(p.text_secondary),
                );
            }
        });

        if do_refresh_cams {
            self.multisig.refresh_cosign_cameras();
        }
        if do_stop {
            self.multisig.stop_cosign_webcam();
        }
        if switched_cam && is_running {
            self.stop_all_webcams();
            self.multisig.start_cosign_webcam(Some(ui.ctx().clone()));
        }
    }

    fn render_cosign_panel(
        &mut self,
        ui: &mut Ui,
        p: &Palette,
        wallet_open: bool,
        saved_vaults: &[MultisigVault],
        local_keys: &[LocalKeyTuple],
    ) {
        let mut status_update: Option<(bool, String)> = None;
        let mut copy_text_req: Option<String> = None;
        let mut open_url: Option<String> = None;
        let mut sign_active = false;
        let mut broadcast_final = false;
        let mut clear_partial = false;
        let mut toggle_webcam = false;
        let mut enlarge_qr_req: Option<(String, String, String)> = None;

        // Precompute cached `xslms1:p:...` payload if a PartialTx is loaded and QR display is needed.
        let cosign_qr_result: Option<Result<String, String>> = if self.multisig.partial_tx.is_some()
        {
            Some(
                self.multisig
                    .ensure_cosign_qr_payload(self.network)
                    .map(ToOwned::to_owned),
            )
        } else {
            None
        };

        card(ui, p, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                ui.label(
                    RichText::new("Pending Vault Spend")
                        .font(FontId::new(15.5, font_bold()))
                        .color(p.text_primary),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    if self.multisig.partial_tx.is_some()
                        && small_pill_button(ui, p, "Cancel", None, Some(p.danger)).clicked()
                    {
                        clear_partial = true;
                    }
                    if is_webcam_supported() {
                        let cam_label = if self.multisig.cosign_webcam_scanner.is_some() {
                            "Stop Scanner"
                        } else {
                            "Scan Signed QR"
                        };
                        if small_pill_button(ui, p, cam_label, Some(Icon::Qr), None).clicked() {
                            toggle_webcam = true;
                        }
                    }
                });
            });

            if let Some(summary_res) = self.multisig.summary() {
                ui.add_space(10.0);
                match summary_res {
                    Ok(sum) => {
                        let local_pk_set: std::collections::HashSet<String> = local_keys
                            .iter()
                            .map(|(_, _, _, pk)| pk.trim().to_ascii_lowercase())
                            .collect();

                        // Identify spent multisig input hashes and match against locally saved
                        // vaults' rotating address pools. NEVER seed `vault_all_hashes` from
                        // untrusted `ptx.multisig_descriptors`: a compromised proposing cosigner
                        // could otherwise attach an attacker-controlled `xsl2:` descriptor (or
                        // dust input) to spoof `"returns to vault"` and conceal vault theft.
                        let spent_ms_hashes: Vec<Hash32> = self
                            .multisig
                            .partial_tx
                            .as_ref()
                            .map(|ptx| {
                                ptx.spent_inputs
                                    .iter()
                                    .filter(|inp| {
                                        inp.utxo.output.addr_version
                                            == ADDR_VERSION_MULTISIG_SQISIGN_L1
                                    })
                                    .map(|inp| inp.utxo.output.addr_hash)
                                    .collect()
                            })
                            .unwrap_or_default();

                        let mut matched_vault: Option<&MultisigVault> = None;
                        let mut vault_all_hashes: std::collections::HashSet<Hash32> =
                            std::collections::HashSet::new();
                        for v in saved_vaults {
                            if let Ok(descs) = v.all_descriptors_up_to(v.pool_size()) {
                                let hits = spent_ms_hashes
                                    .iter()
                                    .any(|dh| descs.iter().any(|(_, h, _)| h == dh));
                                if hits {
                                    matched_vault = Some(v);
                                    for (_, h, _) in descs {
                                        vault_all_hashes.insert(h);
                                    }
                                    break;
                                }
                            } else if let Ok(id_bytes) = hex::decode(&v.id) {
                                if let Ok(id_hash) = Hash32::try_from(id_bytes.as_slice()) {
                                    if spent_ms_hashes.contains(&id_hash) {
                                        matched_vault = Some(v);
                                        vault_all_hashes.insert(id_hash);
                                        break;
                                    }
                                }
                            }
                        }

                        // Expand local pubkey set with this PC's rotated pool keys from `matched_vault`
                        // so `local_already_signed` accurately recognizes rotated `#k > 0` signatures.
                        let mut expanded_local_pks = local_pk_set.clone();
                        if let Some(vault) = matched_vault {
                            for c in &vault.cosigners {
                                let pk0_lc = c.pubkey_hex.trim().to_ascii_lowercase();
                                if local_pk_set.contains(&pk0_lc) {
                                    if let Ok(pool) = c.decode_pubkey_pool() {
                                        for pk in pool {
                                            expanded_local_pks.insert(hex::encode(pk));
                                        }
                                    }
                                }
                            }
                        }

                        let local_already_signed =
                            self.multisig.partial_tx.as_ref().is_some_and(|ptx| {
                                ptx.multisig_descriptors.iter().any(|d| {
                                    d.pubkeys.iter().any(|pk| {
                                        let h = hex::encode(pk);
                                        expanded_local_pks.contains(&h)
                                            && sum.valid_signer_pubkeys.contains(&h)
                                    })
                                })
                            });

                        let remaining_needed: usize = sum
                            .progress
                            .iter()
                            .map(|(_, valid, needed)| needed.saturating_sub(*valid))
                            .sum();

                        // Clean spend summary (no pill clutter!), showing every non-vault output
                        // explicitly with its full Bech32m address so nothing can be concealed.
                        if let Some(ptx) = self.multisig.partial_tx.as_ref() {
                            if matched_vault.is_none() {
                                ui.label(
                                    RichText::new(
                                        "⚠ No locally saved vault matched — all outputs are shown explicitly.",
                                    )
                                    .font(FontId::new(12.0, font_semibold()))
                                    .color(p.warning),
                                );
                                ui.add_space(4.0);
                            }
                            let mut change_sum = 0u64;
                            let mut external_sum = 0u64;
                            let mut total_out = 0u64;
                            for o in &ptx.outputs {
                                total_out = total_out.saturating_add(o.amount);
                                let is_vault_change = o.addr_version
                                    == ADDR_VERSION_MULTISIG_SQISIGN_L1
                                    && vault_all_hashes.contains(&o.addr_hash);
                                if is_vault_change {
                                    change_sum = change_sum.saturating_add(o.amount);
                                    continue;
                                }
                                external_sum = external_sum.saturating_add(o.amount);
                                let a = format_output_addr_bech32m(
                                    self.network,
                                    o.addr_version,
                                    &o.addr_hash,
                                );
                                let out_url = explorer::address_url(self.network, &a);
                                let out_tip = explorer::explorer_tooltip(
                                    "recipient address",
                                    &out_url,
                                    self.network,
                                );
                                ui.horizontal_wrapped(|ui| {
                                    ui.spacing_mut().item_spacing.x = 8.0;
                                    ui.label(
                                        RichText::new("Sending")
                                            .font(FontId::new(13.0, FontFamily::Proportional))
                                            .color(p.text_muted),
                                    );
                                    scruple_label(
                                        ui,
                                        p,
                                        &fmt_xsl_sym(o.amount),
                                        FontId::new(15.0, font_bold()),
                                        p.text_primary,
                                    );
                                    ui.label(RichText::new("to").color(p.text_muted));
                                    if explorer_link_wrap(
                                        ui,
                                        p,
                                        &a,
                                        FontId::new(11.5, FontFamily::Monospace),
                                        p.text_primary,
                                        &out_tip,
                                    )
                                    .clicked()
                                    {
                                        open_url = Some(out_url);
                                    }
                                });
                            }
                            ui.add_space(4.0);
                            let meta_line = if change_sum > 0 {
                                format!(
                                    "Fee {} grains · {} returns to vault",
                                    fmt_grains(sum.fee),
                                    fmt_xsl_sym(change_sum)
                                )
                            } else {
                                format!("Fee {} grains", fmt_grains(sum.fee))
                            };
                            ui.label(
                                RichText::new(meta_line)
                                    .font(FontId::new(12.0, FontFamily::Monospace))
                                    .color(p.text_muted),
                            );

                            let spend_base = if external_sum > 0 {
                                external_sum
                            } else {
                                total_out
                            };
                            let over_abs = sum.fee > HIGH_FEE_WARNING_GRAINS;
                            let over_pct = spend_base > 0
                                && u128::from(sum.fee) * 100
                                    > u128::from(spend_base) * u128::from(HIGH_FEE_WARNING_PCT);
                            if over_abs || over_pct {
                                ui.add_space(4.0);
                                ui.label(
                                    RichText::new(format!(
                                        "⚠ HIGH FEE: {} ({} grains) — verify all outputs before signing!",
                                        fmt_xsl_sym(sum.fee),
                                        fmt_grains(sum.fee)
                                    ))
                                    .font(FontId::new(12.5, font_semibold()))
                                    .color(p.danger),
                                );
                            }
                        }

                        // Clean approval progress line + single thin bar
                        ui.add_space(10.0);
                        for (_, valid, needed) in &sum.progress {
                            let ok = *needed > 0 && *valid >= *needed;
                            let frac = if *needed == 0 {
                                0.0
                            } else {
                                (*valid as f32 / *needed as f32).clamp(0.0, 1.0)
                            };
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing.x = 10.0;
                                ui.label(
                                    RichText::new(format!("{valid} of {needed} approvals"))
                                        .font(FontId::new(12.5, font_semibold()))
                                        .color(if ok { p.success } else { p.text_primary }),
                                );
                                if let Some(vault) = matched_vault {
                                    for c in &vault.cosigners {
                                        let signed = c
                                            .decode_pubkey_pool()
                                            .map(|pool| {
                                                pool.iter().any(|pk| {
                                                    sum.valid_signer_pubkeys
                                                        .contains(&hex::encode(pk))
                                                })
                                            })
                                            .unwrap_or_else(|_| {
                                                let pk_lc =
                                                    c.pubkey_hex.trim().to_ascii_lowercase();
                                                sum.valid_signer_pubkeys.contains(&pk_lc)
                                            });
                                        let txt = if signed {
                                            format!("✓ {}", c.label)
                                        } else {
                                            format!("○ {}", c.label)
                                        };
                                        ui.label(
                                            RichText::new(txt)
                                                .font(FontId::new(12.0, FontFamily::Proportional))
                                                .color(if signed {
                                                    p.success
                                                } else {
                                                    p.text_muted
                                                }),
                                        );
                                    }
                                }
                            });
                            ui.add_space(4.0);
                            progress_bar(ui, p, frac, if ok { p.success } else { p.accent }, 5.0);
                        }

                        ui.add_space(12.0);
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing = Vec2::new(8.0, 8.0);
                            if !local_already_signed {
                                let sign_tone = if !sum.ready_to_finalize {
                                    ButtonTone::Primary
                                } else {
                                    ButtonTone::Secondary
                                };
                                if action_button(
                                    ui,
                                    p,
                                    "Approve & Sign with This PC",
                                    Some(Icon::Multisig),
                                    sign_tone,
                                    wallet_open,
                                    false,
                                )
                                .clicked()
                                {
                                    sign_active = true;
                                }
                            }

                            if !sum.ready_to_finalize
                                && !self.multisig.show_cosign_qr
                                && action_button(
                                    ui,
                                    p,
                                    "Show Phone QR",
                                    Some(Icon::Qr),
                                    if local_already_signed {
                                        ButtonTone::Primary
                                    } else {
                                        ButtonTone::Secondary
                                    },
                                    true,
                                    false,
                                )
                                .clicked()
                            {
                                self.multisig.show_cosign_qr = true;
                            }

                            if sum.ready_to_finalize
                                && action_button(
                                    ui,
                                    p,
                                    "Broadcast Transaction",
                                    Some(Icon::Send),
                                    ButtonTone::Primary,
                                    true,
                                    false,
                                )
                                .clicked()
                            {
                                broadcast_final = true;
                            }
                        });

                        // Automatically display the scannable QR code right after PC signs!
                        if self.multisig.show_cosign_qr && !sum.ready_to_finalize {
                            ui.add_space(12.0);
                            inset_well(ui, p, |ui| {
                                let qr_heading = if remaining_needed <= 1 {
                                    "Scan with Your Phone to Sign & Broadcast"
                                } else {
                                    "Scan with Next Cosigner"
                                };
                                ui.label(
                                    RichText::new(qr_heading)
                                        .font(FontId::new(14.0, font_bold()))
                                        .color(p.text_primary),
                                );
                                ui.add_space(8.0);

                                match &cosign_qr_result {
                                    Some(Ok(payload))
                                        if MultisigState::cosign_qr_fits_single(payload) =>
                                    {
                                        ui.horizontal_top(|ui| {
                                            ui.spacing_mut().item_spacing.x = 16.0;
                                            qr_card(ui, p, payload, 260.0);

                                            ui.vertical(|ui| {
                                                ui.spacing_mut().item_spacing.y = 8.0;
                                                let instruction = if remaining_needed <= 1 {
                                                    "Open Scruple on your phone, tap Approve Spend, and scan this QR code to sign and broadcast."
                                                } else {
                                                    "Scan this QR with your phone or next cosigner to collect the remaining approvals."
                                                };
                                                ui.label(
                                                    RichText::new(instruction)
                                                        .font(FontId::new(
                                                            13.0,
                                                            FontFamily::Proportional,
                                                        ))
                                                        .color(p.text_secondary),
                                                );
                                                ui.add_space(4.0);
                                                ui.horizontal_wrapped(|ui| {
                                                    ui.spacing_mut().item_spacing =
                                                        Vec2::new(8.0, 6.0);
                                                    if small_pill_button(
                                                        ui,
                                                        p,
                                                        "Enlarge QR",
                                                        Some(Icon::Qr),
                                                        Some(p.accent),
                                                    )
                                                    .clicked()
                                                    {
                                                        enlarge_qr_req = Some((
                                                            qr_heading.to_string(),
                                                            "Scan with Scruple Android to sign & broadcast."
                                                                .to_string(),
                                                            payload.clone(),
                                                        ));
                                                    }
                                                    if small_pill_button(
                                                        ui,
                                                        p,
                                                        "Copy Code",
                                                        Some(Icon::Copy),
                                                        None,
                                                    )
                                                    .clicked()
                                                    {
                                                        copy_text_req = Some(payload.clone());
                                                        status_update = Some((
                                                            false,
                                                            "Copied cosign code to clipboard."
                                                                .into(),
                                                        ));
                                                    }
                                                });
                                            });
                                        });
                                    }
                                    Some(Ok(payload)) => {
                                        ui.label(
                                            RichText::new(format!(
                                                "Transaction too large for a single QR ({} chars). Copy the code instead.",
                                                payload.len()
                                            ))
                                            .color(p.warning),
                                        );
                                        ui.add_space(6.0);
                                        if small_pill_button(
                                            ui,
                                            p,
                                            "Copy Code",
                                            Some(Icon::Copy),
                                            Some(p.accent),
                                        )
                                        .clicked()
                                        {
                                            copy_text_req = Some(payload.clone());
                                            status_update = Some((
                                                false,
                                                "Copied cosign code to clipboard.".into(),
                                            ));
                                        }
                                    }
                                    Some(Err(e)) => {
                                        ui.label(
                                            RichText::new(format!(
                                                "Could not generate cosign QR: {e}"
                                            ))
                                            .color(p.danger),
                                        );
                                    }
                                    None => {}
                                }
                            });
                        }

                        // Emergency Paper Backup volatile-RAM cosign option (if phone is lost!)
                        if !sum.ready_to_finalize {
                            if let Some(vault_meta) = self
                                .multisig
                                .selected_vault_id
                                .as_deref()
                                .and_then(|id| saved_vaults.iter().find(|v| v.id == id))
                                .cloned()
                            {
                                ui.add_space(8.0);
                                let em_lbl = if self.multisig.show_emergency_sign {
                                    "Hide Paper Backup Cosign"
                                } else {
                                    "Lost phone? Sign with Paper Backup"
                                };
                                if small_pill_button(ui, p, em_lbl, None, Some(p.warning)).clicked()
                                {
                                    self.multisig.show_emergency_sign =
                                        !self.multisig.show_emergency_sign;
                                    if !self.multisig.show_emergency_sign {
                                        self.multisig.emergency_phrase_input.zeroize();
                                        self.multisig.emergency_sign_error = None;
                                    }
                                }
                                if self.multisig.show_emergency_sign {
                                    ui.add_space(6.0);
                                    inset_well(ui, p, |ui| {
                                        ui.label(
                                            RichText::new(
                                                "Enter your 24-word Paper Backup phrase to sign in volatile memory (never saved to disk; erased immediately after signing).",
                                            )
                                            .font(FontId::new(11.5, FontFamily::Proportional))
                                            .color(p.text_secondary),
                                        );
                                        ui.add_space(4.0);
                                        ui.add(
                                            egui::TextEdit::singleline(
                                                &mut self.multisig.emergency_phrase_input,
                                            )
                                            .password(true)
                                            .hint_text("24-word Paper Backup phrase…")
                                            .desired_width(ui.available_width()),
                                        );
                                        if let Some(err) = &self.multisig.emergency_sign_error {
                                            ui.label(RichText::new(err).color(p.danger));
                                        }
                                        ui.add_space(4.0);
                                        if action_button(
                                            ui,
                                            p,
                                            "Sign in RAM & Erase Phrase",
                                            Some(Icon::Check),
                                            ButtonTone::Primary,
                                            !self.multisig.emergency_phrase_input.trim().is_empty(),
                                            false,
                                        )
                                        .clicked()
                                        {
                                            match self.multisig.emergency_sign_loaded(&vault_meta) {
                                                Ok(n) => {
                                                    status_update = Some((
                                                        false,
                                                        format!(
                                                            "Signed with Paper Backup ({n} signature(s)) and erased phrase from RAM ✓"
                                                        ),
                                                    ));
                                                }
                                                Err(e) => {
                                                    self.multisig.emergency_sign_error = Some(e);
                                                }
                                            }
                                        }
                                    });
                                }
                            }
                        }
                    }
                    Err(e) => {
                        ui.label(RichText::new(e).color(p.danger));
                    }
                }
            }

            self.render_cosign_webcam_box(ui, p);
        });

        if toggle_webcam {
            if self.multisig.cosign_webcam_scanner.is_some() {
                self.multisig.stop_cosign_webcam();
            } else {
                self.stop_all_webcams();
                self.multisig.start_cosign_webcam(Some(ui.ctx().clone()));
            }
        }
        if clear_partial {
            self.multisig.clear_partial_tx();
            self.set_ok("Cleared pending vault spend.");
        }
        if let Some((title, subtitle, payload)) = enlarge_qr_req {
            self.dialog = Some(Dialog::MultisigSyncQr {
                title,
                subtitle,
                payload,
                security_code: None,
            });
        }
        if let Some(txt) = copy_text_req {
            ui.ctx().copy_text(txt);
        }
        if let Some(url) = open_url {
            self.open_explorer_url(&url);
        }
        if sign_active {
            let guard = self.active_wallet.lock().unwrap();
            if let Some(aw) = guard.as_ref() {
                match self.multisig.sign_loaded(&aw.wallet) {
                    Ok(added) => {
                        let ready = self
                            .multisig
                            .summary()
                            .and_then(Result::ok)
                            .is_some_and(|s| s.ready_to_finalize);
                        let msg = if ready {
                            format!(
                                "Added {added} SQIsign approval(s) from '{}' — ready to broadcast!",
                                aw.name
                            )
                        } else {
                            format!(
                                "Signed with '{}' — scan the QR code below with your phone to approve & broadcast!",
                                aw.name
                            )
                        };
                        status_update = Some((false, msg));
                    }
                    Err(e) => status_update = Some((true, format!("Sign failed: {e}"))),
                }
            }
        }
        if broadcast_final {
            if let Some(ptx) = self.multisig.partial_tx.as_ref() {
                match ptx.finalize() {
                    Ok(tx) => {
                        let txid = hex::encode(tx.txid());
                        let bytes = tx.to_bytes().len();
                        match self.ctx.chain.try_lock() {
                            Ok(mut c) => {
                                let res = c.add_to_mempool(tx.clone());
                                drop(c);
                                match res {
                                    Ok(_) => {
                                        let own_hashes: HashSet<Hash32> = {
                                            let guard = self.active_wallet.lock().unwrap();
                                            guard
                                                .as_ref()
                                                .map(|aw| aw.wallet.all_saved_vault_addr_hashes())
                                                .unwrap_or_default()
                                        };
                                        let celebration = build_spend_celebration_for_hashes(
                                            ptx,
                                            self.network,
                                            &own_hashes,
                                            None,
                                            false,
                                        );
                                        self.ctx.relay_tx(&tx, true);
                                        self.mark_wallet_dirty();
                                        self.multisig.clear_partial_tx();
                                        self.multisig.propose_to.clear();
                                        self.multisig.propose_amount.clear();
                                        self.multisig.show_send_form = false;
                                        self.multisig.spend_success = Some(celebration);
                                        self.multisig.last_vault_sync = None;
                                        status_update = Some((
                                            false,
                                            format!(
                                                "Finalized & broadcast vault tx {} ({bytes} B) via embedded node.",
                                                short(&txid, 10)
                                            ),
                                        ));
                                    }
                                    Err(e) => {
                                        status_update =
                                            Some((true, format!("Broadcast failed: {e}")));
                                    }
                                }
                            }
                            Err(_) => {
                                status_update = Some((
                                    true,
                                    "Node is busy validating blocks; try broadcasting again in a moment."
                                        .into(),
                                ));
                            }
                        }
                    }
                    Err(e) => status_update = Some((true, format!("Finalize failed: {e}"))),
                }
            }
        }
        if let Some((is_err, msg)) = status_update {
            if is_err {
                self.set_err(msg);
            } else {
                self.set_ok(msg);
            }
        }
    }

    /// Smooth 60fps animated checkmark celebration card when a vault spend is broadcast
    /// (detected live from phone or sent from desktop), then smoothly fades back to the clean vault.
    fn render_spend_celebration_card(&mut self, ui: &mut Ui, p: &Palette) {
        const TOTAL_SECS: f32 = 3.6;
        const FADE_START_SECS: f32 = 3.05;

        let Some(cel) = self.multisig.spend_success.clone() else {
            return;
        };
        let elapsed = cel.started_at.elapsed().as_secs_f32();
        if elapsed >= TOTAL_SECS {
            self.multisig.spend_success = None;
            return;
        }

        // Drive smooth 60fps animation until auto-dismiss completes.
        ui.ctx().request_repaint();

        let alpha = if elapsed > FADE_START_SECS {
            (1.0 - (elapsed - FADE_START_SECS) / (TOTAL_SECS - FADE_START_SECS)).clamp(0.0, 1.0)
        } else {
            (elapsed / 0.16).clamp(0.0, 1.0)
        };
        let mul_alpha = |c: Color32, extra: f32| -> Color32 {
            let a = ((c.a() as f32) * alpha * extra).round().clamp(0.0, 255.0) as u8;
            Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), a)
        };

        let mut dismiss_now = false;
        let mut open_url: Option<String> = None;

        egui::Frame::new()
            .fill(mul_alpha(p.bg_card, 1.0))
            .stroke(Stroke::new(1.2, mul_alpha(p.success, 0.55)))
            .corner_radius(CornerRadius::same(14))
            .inner_margin(Margin::symmetric(20, 20))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.vertical_centered(|ui| {
                    // Animated checkmark badge: expanding pulse ring + spring circle + stroke-drawn check.
                    let badge_box = 78.0;
                    let (rect, _) =
                        ui.allocate_exact_size(Vec2::splat(badge_box), egui::Sense::hover());
                    let center = rect.center();
                    let painter = ui.painter();

                    // 1. Expanding pulse ring (0.0s .. 0.85s)
                    let pulse_t = (elapsed / 0.85).clamp(0.0, 1.0);
                    let ease_out = 1.0 - (1.0 - pulse_t).powi(3);
                    if pulse_t < 1.0 {
                        let ring_r = 22.0 + 18.0 * ease_out;
                        let ring_a = (1.0 - pulse_t) * 0.45;
                        painter.circle_stroke(
                            center,
                            ring_r,
                            Stroke::new(2.2 * (1.0 - pulse_t * 0.5), mul_alpha(p.success, ring_a)),
                        );
                    }

                    // 2. Spring-scaled solid tint circle (0.0s .. 0.32s)
                    let circle_t = (elapsed / 0.32).clamp(0.0, 1.0);
                    let spring_scale = if circle_t < 1.0 {
                        // Gentle overshoot ease-out-back
                        let s = 1.5;
                        let u = circle_t - 1.0;
                        (1.0 + (s + 1.0) * u * u * u + s * u * u).clamp(0.0, 1.15)
                    } else {
                        1.0
                    };
                    let circle_r = 26.0 * spring_scale;
                    painter.circle_filled(center, circle_r, mul_alpha(p.success, 0.16));
                    painter.circle_stroke(
                        center,
                        circle_r,
                        Stroke::new(2.0, mul_alpha(p.success, 0.9)),
                    );

                    // 3. Smoothly stroke-drawn checkmark (0.18s .. 0.58s)
                    let check_t = ((elapsed - 0.18) / 0.40).clamp(0.0, 1.0);
                    if check_t > 0.0 {
                        let p0 = center + Vec2::new(-10.5, 0.5);
                        let p1 = center + Vec2::new(-3.0, 8.0);
                        let p2 = center + Vec2::new(11.5, -7.5);
                        let check_stroke = Stroke::new(3.2, mul_alpha(p.success, 1.0));

                        // Segment 1: p0 -> p1 (0.0 .. 0.38 of check_t)
                        let seg1 = (check_t / 0.38).clamp(0.0, 1.0);
                        let q1 = p0 + (p1 - p0) * seg1;
                        painter.line_segment([p0, q1], check_stroke);

                        // Segment 2: p1 -> p2 (0.38 .. 1.0 of check_t)
                        if check_t > 0.38 {
                            let seg2 = ((check_t - 0.38) / 0.62).clamp(0.0, 1.0);
                            let eased_seg2 = 1.0 - (1.0 - seg2).powi(2);
                            let q2 = p1 + (p2 - p1) * eased_seg2;
                            painter.line_segment([p1, q2], check_stroke);
                        }
                    }

                    ui.add_space(8.0);
                    ui.label(
                        RichText::new("Vault Spend Sent!")
                            .font(FontId::new(17.5, font_bold()))
                            .color(mul_alpha(p.text_primary, 1.0)),
                    );
                    ui.add_space(4.0);

                    let detail_line = match &cel.recipient_display {
                        Some(recip) => {
                            format!(
                                "{} sent to {}",
                                fmt_xsl_sym(cel.amount_grains),
                                short(recip, 14)
                            )
                        }
                        None => format!("{} broadcast", fmt_xsl_sym(cel.amount_grains)),
                    };
                    scruple_label(
                        ui,
                        p,
                        &detail_line,
                        FontId::new(13.5, font_semibold()),
                        mul_alpha(p.success, 1.0),
                    );
                    ui.add_space(4.0);

                    let source_line = match (cel.confirmed_height, cel.via_phone) {
                        (Some(h), true) => {
                            format!("Signed on phone · confirmed in block #{h}")
                        }
                        (Some(h), false) => format!("Confirmed in block #{h}"),
                        (None, true) => {
                            "Signed & broadcast from your phone — received by your node".into()
                        }
                        (None, false) => "Broadcast to the Scruple network".into(),
                    };
                    ui.label(
                        RichText::new(source_line)
                            .font(FontId::new(12.0, FontFamily::Proportional))
                            .color(mul_alpha(p.text_secondary, 1.0)),
                    );

                    ui.add_space(10.0);
                    let tx_url = explorer::tx_url(self.network, &cel.txid_hex);
                    let tx_tip = explorer::explorer_tooltip("transaction", &tx_url, self.network);
                    ui.horizontal(|ui| {
                        let row_w = 240.0_f32.min(ui.available_width());
                        let pad = ((ui.available_width() - row_w) * 0.5).max(0.0);
                        ui.add_space(pad);
                        ui.spacing_mut().item_spacing.x = 10.0;
                        if explorer_link(
                            ui,
                            p,
                            &format!("Tx {}", short(&cel.txid_hex, 10)),
                            FontId::new(11.5, FontFamily::Monospace),
                            mul_alpha(p.text_muted, 1.0),
                            &tx_tip,
                        )
                        .clicked()
                        {
                            open_url = Some(tx_url);
                        }
                        if small_pill_button(ui, p, "Done", Some(Icon::Check), Some(p.success))
                            .clicked()
                        {
                            dismiss_now = true;
                        }
                    });

                    // Subtle auto-return progress bar
                    ui.add_space(10.0);
                    let remaining_frac = (1.0 - elapsed / TOTAL_SECS).clamp(0.0, 1.0);
                    progress_bar(ui, p, remaining_frac, mul_alpha(p.success, 0.65), 3.0);
                });
            });

        if let Some(url) = open_url {
            self.open_explorer_url(&url);
        }
        if dismiss_now {
            self.multisig.spend_success = None;
        }
    }

    fn render_advanced_manual_section(
        &mut self,
        ui: &mut Ui,
        p: &Palette,
        local_keys: &[(Option<u32>, bool, String, String)],
    ) {
        let mut copy_req: Option<String> = None;
        let mut status_update: Option<(bool, String)> = None;

        ui.collapsing(
            RichText::new("Advanced (Load / Merge Cosign Files, Fee Rate & Manual Keys)")
                .font(FontId::new(12.0, font_semibold()))
                .color(p.text_muted),
            |ui| {
                ui.add_space(6.0);
                card(ui, p, |ui| {
                    card_eyebrow(ui, p, "Cosign Code / JSON / Files");
                    if let Some(Ok(sum)) = self.multisig.summary() {
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(format!(
                                "TxID: {} · Sighash: {}",
                                short(&sum.txid_hex, 12),
                                short(&sum.sighash_hex, 10)
                            ))
                            .font(FontId::new(11.0, FontFamily::Monospace))
                            .color(p.text_muted),
                        );
                    }
                    ui.add_space(6.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new("File:").color(p.text_secondary));
                        ui.add(
                            egui::TextEdit::singleline(&mut self.multisig.partial_file_path)
                                .hint_text("./partial-tx.json")
                                .desired_width(220.0),
                        );
                        if small_pill_button(ui, p, "Load File", Some(Icon::Import), None).clicked()
                        {
                            let path = PathBuf::from(self.multisig.partial_file_path.trim());
                            match self.multisig.load_partial_file(&path) {
                                Ok(()) => {
                                    status_update = Some((
                                        false,
                                        format!("Loaded PartialTx from {}", path.display()),
                                    ));
                                }
                                Err(e) => {
                                    self.multisig.partial_error = Some(e.clone());
                                    status_update =
                                        Some((true, format!("Load PartialTx failed: {e}")));
                                }
                            }
                        }
                        if small_pill_button(ui, p, "Parse Below", None, None).clicked() {
                            let raw = self.multisig.partial_json_input.clone();
                            match self.multisig.load_partial_input(&raw, Some(self.network)) {
                                Ok(()) => {
                                    status_update =
                                        Some((false, "Loaded & validated cosign request.".into()));
                                }
                                Err(e) => {
                                    self.multisig.partial_error = Some(e.clone());
                                    status_update = Some((true, format!("Invalid PartialTx: {e}")));
                                }
                            }
                        }
                        if self.multisig.partial_tx.is_some()
                            && small_pill_button(ui, p, "Copy JSON", Some(Icon::Copy), None)
                                .clicked()
                        {
                            copy_req = Some(self.multisig.partial_json_input.clone());
                            status_update =
                                Some((false, "Copied PartialTx JSON to clipboard.".into()));
                        }
                    });
                    ui.add_space(6.0);
                    ui.add(
                        egui::TextEdit::multiline(&mut self.multisig.partial_json_input)
                            .desired_width(f32::INFINITY)
                            .desired_rows(3)
                            .font(egui::TextStyle::Monospace)
                            .hint_text("Paste xslms1:p:… cosign code or PartialTx JSON…"),
                    );
                    if let Some(e) = &self.multisig.partial_error {
                        ui.add_space(4.0);
                        ui.label(RichText::new(e).color(p.danger));
                    }

                    ui.add_space(6.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new("Fee rate (gr/B):").color(p.text_muted));
                        ui.add(
                            egui::DragValue::new(&mut self.multisig.propose_fee_rate)
                                .range(MIN_RELAY_FEE_PER_BYTE..=1000),
                        );
                        ui.label(RichText::new("Save to:").color(p.text_muted));
                        ui.add(
                            egui::TextEdit::singleline(&mut self.multisig.save_file_path)
                                .desired_width(170.0),
                        );
                        if small_pill_button(ui, p, "Save File", None, None).clicked() {
                            if let Some(ptx) = self.multisig.partial_tx.as_ref() {
                                let path = PathBuf::from(self.multisig.save_file_path.trim());
                                match ptx.save(&path) {
                                    Ok(()) => {
                                        status_update = Some((
                                            false,
                                            format!("Saved PartialTx to {}", path.display()),
                                        ));
                                    }
                                    Err(e) => {
                                        status_update = Some((true, format!("Save failed: {e}")));
                                    }
                                }
                            }
                        }
                    });

                    ui.add_space(4.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.multisig.merge_json_input)
                                .hint_text("Paste cosigner xslms1:p:… code or JSON to merge…")
                                .desired_width(280.0),
                        );
                        if small_pill_button(ui, p, "Merge", None, None).clicked() {
                            let raw = self.multisig.merge_json_input.clone();
                            match self.multisig.merge_partial_input(&raw, Some(self.network)) {
                                Ok(n) => {
                                    self.multisig.merge_json_input.clear();
                                    status_update =
                                        Some((false, format!("Merged {n} new signature(s).")));
                                }
                                Err(e) => {
                                    status_update = Some((true, format!("Merge failed: {e}")));
                                }
                            }
                        }
                        ui.add(
                            egui::TextEdit::singleline(&mut self.multisig.merge_file_path)
                                .hint_text("./cosigner-partial.json")
                                .desired_width(170.0),
                        );
                        if small_pill_button(ui, p, "Merge File", None, None).clicked() {
                            let path = PathBuf::from(self.multisig.merge_file_path.trim());
                            match self.multisig.merge_file(&path) {
                                Ok(n) => {
                                    status_update = Some((
                                        false,
                                        format!(
                                            "Merged {n} new signature(s) from {}",
                                            path.display()
                                        ),
                                    ));
                                }
                                Err(e) => {
                                    status_update = Some((true, format!("Merge failed: {e}")));
                                }
                            }
                        }
                    });

                    ui.add_space(12.0);
                    hairline(ui, p);
                    ui.add_space(10.0);
                    card_eyebrow(ui, p, "Manual Hex Key Vault Derivation (Legacy)");
                    ui.add_space(6.0);
                    if !local_keys.is_empty() {
                        if self.multisig.local_key_idx >= local_keys.len() {
                            self.multisig.local_key_idx = 0;
                        }
                        let sel = &local_keys[self.multisig.local_key_idx];
                        ui.horizontal_wrapped(|ui| {
                            ui.label("Local key:");
                            egui::ComboBox::from_id_salt("ms_local_key_combo")
                                .selected_text(format!(
                                    "#{} ({})",
                                    sel.0
                                        .map(|i| i.to_string())
                                        .unwrap_or_else(|| "legacy".into()),
                                    short(&sel.2, 6)
                                ))
                                .show_ui(ui, |ui| {
                                    for (idx, k) in local_keys.iter().enumerate() {
                                        let lbl = format!(
                                            "#{} ({}) {}",
                                            k.0.map(|i| i.to_string())
                                                .unwrap_or_else(|| "legacy".into()),
                                            if k.1 { "change" } else { "recv" },
                                            short(&k.2, 6)
                                        );
                                        ui.selectable_value(
                                            &mut self.multisig.local_key_idx,
                                            idx,
                                            lbl,
                                        );
                                    }
                                });
                            let pk_hex = local_keys[self.multisig.local_key_idx].3.clone();
                            if small_pill_button(ui, p, "Copy Pubkey", Some(Icon::Copy), None)
                                .clicked()
                            {
                                copy_req = Some(pk_hex.clone());
                                status_update =
                                    Some((false, "Copied 83-byte SQIsign pubkey hex.".into()));
                            }
                            if small_pill_button(ui, p, "Add to List", Some(Icon::Plus), None)
                                .clicked()
                            {
                                self.multisig.append_pubkey_hex(&pk_hex);
                            }
                        });
                    }
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        ui.label("Threshold (M):");
                        ui.add(
                            egui::DragValue::new(&mut self.multisig.threshold)
                                .range(1..=MAX_MULTISIG_KEYS as u8),
                        );
                        let n_keys =
                            multisig::parse_pubkey_lines(&self.multisig.pubkeys_text).len();
                        ui.label(
                            RichText::new(format!(
                                "of {n_keys} pubkey(s) · max {MAX_MULTISIG_KEYS}"
                            ))
                            .color(p.text_muted),
                        );
                    });
                    ui.add_space(4.0);
                    ui.add(
                        egui::TextEdit::multiline(&mut self.multisig.pubkeys_text)
                            .desired_width(f32::INFINITY)
                            .desired_rows(3)
                            .font(egui::TextStyle::Monospace)
                            .hint_text("One 166-char hex SQIsign public key per line…"),
                    );
                    ui.add_space(6.0);
                    if action_button(
                        ui,
                        p,
                        "Derive Vault Address",
                        Some(Icon::Multisig),
                        ButtonTone::Secondary,
                        true,
                        false,
                    )
                    .clicked()
                    {
                        match self.multisig.derive_vault() {
                            Ok((desc, _)) => {
                                self.multisig.selected_vault_id = None;
                                if let Ok(h) = desc.addr_hash() {
                                    self.multisig.derived_address =
                                        Some(scruple::crypto::format_address_bech32m(
                                            self.network,
                                            ADDR_VERSION_MULTISIG_SQISIGN_L1,
                                            &h,
                                        ));
                                }
                                status_update = Some((
                                    false,
                                    format!(
                                        "Derived {}-of-{} vault.",
                                        desc.threshold,
                                        desc.pubkeys.len()
                                    ),
                                ));
                            }
                            Err(e) => {
                                status_update =
                                    Some((true, format!("Vault derivation error: {e}")));
                            }
                        }
                    }
                    if let Some(e) = &self.multisig.derive_error {
                        ui.label(RichText::new(e).color(p.danger));
                    }
                });
            },
        );

        if let Some(txt) = copy_req {
            ui.ctx().copy_text(txt);
        }
        if let Some((is_err, msg)) = status_update {
            if is_err {
                self.set_err(msg);
            } else {
                self.set_ok(msg);
            }
        }
    }

    fn render_vault_activity_card(&mut self, ui: &mut Ui, p: &Palette) {
        let mut open_tx: Option<ChainTxHistoryRow> = None;
        let mut open_url: Option<String> = None;

        card(ui, p, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("Vault Activity")
                        .font(FontId::new(14.5, font_bold()))
                        .color(p.text_primary),
                );
                if self.multisig.activity_loading {
                    ui.label(
                        RichText::new("Syncing…")
                            .font(FontId::new(11.5, FontFamily::Proportional))
                            .color(p.text_muted),
                    );
                }
            });
            ui.add_space(8.0);

            if self.multisig.active_activity.is_empty() {
                inset_well(ui, p, |ui| {
                    ui.vertical_centered(|ui| {
                        ui.add_space(8.0);
                        ui.label(
                            RichText::new(if self.multisig.activity_loading {
                                "Scanning vault transactions…"
                            } else {
                                "No vault transactions yet"
                            })
                            .font(FontId::new(12.5, font_semibold()))
                            .color(p.text_secondary),
                        );
                        ui.add_space(8.0);
                    });
                });
            } else {
                ui.spacing_mut().item_spacing.y = 4.0;
                for row in self.multisig.active_activity.iter().take(20) {
                    let (icon, kind_col) = match row.kind {
                        HistoryKind::Received => (Icon::ArrowDownLeft, p.success),
                        HistoryKind::Sent => (Icon::ArrowUpRight, p.danger),
                        HistoryKind::Mined => (Icon::Cpu, p.warning),
                        HistoryKind::SelfTransfer => (Icon::Repeat, p.info),
                    };
                    let mut ext_clicked = false;
                    let tx_url = explorer::tx_url(self.network, &row.txid_hex);
                    let tx_tip = explorer::explorer_tooltip("transaction", &tx_url, self.network);
                    let row_frame = egui::Frame::new()
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(Margin::symmetric(8, 6));
                    let resp = row_frame
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 10.0;
                                tx_direction_icon(ui, p, icon, kind_col);
                                ui.vertical(|ui| {
                                    ui.spacing_mut().item_spacing.y = 1.0;
                                    ui.horizontal(|ui| {
                                        ui.spacing_mut().item_spacing.x = 6.0;
                                        ui.label(
                                            RichText::new(row.kind.label())
                                                .font(FontId::new(13.0, font_semibold()))
                                                .color(p.text_primary),
                                        );
                                        if !row.confirmed {
                                            status_pill(ui, p, "Pending · 0 conf", p.warning, true);
                                        } else if let Some(h) = row.height {
                                            ui.label(
                                                RichText::new(format!("#{h}"))
                                                    .font(FontId::new(11.0, FontFamily::Monospace))
                                                    .color(p.text_muted),
                                            );
                                        }
                                    });
                                    ui.label(
                                        RichText::new(short(&row.txid_hex, 8))
                                            .font(FontId::new(11.0, FontFamily::Monospace))
                                            .color(p.text_muted),
                                    );
                                });
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    ui.spacing_mut().item_spacing.x = 6.0;
                                    if icon_button(ui, p, Icon::ExternalLink, 22.0, &tx_tip)
                                        .clicked()
                                    {
                                        ext_clicked = true;
                                        open_url = Some(tx_url.clone());
                                    }
                                    let amt_col = if row.net_amount > 0 {
                                        p.success
                                    } else if row.net_amount < 0 {
                                        p.danger
                                    } else {
                                        p.text_secondary
                                    };
                                    let sign = if row.net_amount > 0 {
                                        "+"
                                    } else if row.net_amount < 0 {
                                        "-"
                                    } else {
                                        ""
                                    };
                                    let abs_amt = row.net_amount.unsigned_abs();
                                    scruple_label(
                                        ui,
                                        p,
                                        &format!("{sign}{} {TICKER}", fmt_xsl(abs_amt)),
                                        FontId::new(13.0, font_semibold()),
                                        amt_col,
                                    );
                                });
                            });
                        })
                        .response
                        .interact(egui::Sense::click());
                    if resp.clicked() && !ext_clicked {
                        open_tx = Some(row.clone());
                    }
                }
            }
        });

        if let Some(url) = open_url {
            self.open_explorer_url(&url);
        }
        if let Some(tx_row) = open_tx {
            self.dialog = Some(Dialog::TxDetail {
                entry: Box::new(tx_row),
            });
        }
    }

    fn render_vault_recovery(&mut self, ui: &mut Ui, p: &Palette) {
        let mut cancel_recovery = false;
        let mut save_recovered: Option<MultisigVault> = None;
        let mut run_config_preview = false;
        let mut run_seed_recovery = false;

        card(ui, p, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("Restore Shared Vault")
                        .font(FontId::new(16.5, font_bold()))
                        .color(p.text_primary),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if small_pill_button(ui, p, "Close", None, None).clicked() {
                        cancel_recovery = true;
                    }
                });
            });
            ui.add_space(6.0);
            ui.label(
                RichText::new(
                    "Restore a vault from a public .scruple-vault.json backup (survives losing a key & its seed) OR purely from all N 24-word seed phrases.",
                )
                .font(FontId::new(12.5, FontFamily::Proportional))
                .color(p.text_secondary),
            );
            ui.add_space(10.0);

            let mut mode = self.multisig.recovery.mode;
            if segmented_control(
                ui,
                p,
                &mut mode,
                &[
                    (RecoveryMode::ConfigFile, "Vault Config File (.json)"),
                    (RecoveryMode::AllMnemonics, "All Seed Phrases"),
                ],
            ) {
                self.multisig.recovery.mode = mode;
                self.multisig.recovery.error = None;
                self.multisig.recovery.preview_vault = None;
            }
            ui.add_space(12.0);

            match self.multisig.recovery.mode {
                RecoveryMode::ConfigFile => {
                    ui.label(
                        RichText::new("Path to .scruple-vault.json")
                            .font(FontId::new(12.0, font_semibold()))
                            .color(p.text_secondary),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut self.multisig.recovery.config_file_path)
                            .hint_text("./vault-backup.scruple-vault.json")
                            .desired_width(ui.available_width()),
                    );
                    ui.add_space(8.0);
                    ui.label(
                        RichText::new("Or paste vault config JSON directly")
                            .font(FontId::new(12.0, font_semibold()))
                            .color(p.text_secondary),
                    );
                    ui.add(
                        egui::TextEdit::multiline(&mut self.multisig.recovery.config_json_input)
                            .desired_rows(4)
                            .desired_width(ui.available_width())
                            .font(FontId::new(11.0, FontFamily::Monospace)),
                    );
                    ui.add_space(8.0);
                    if action_button(
                        ui,
                        p,
                        "Verify Vault Config",
                        Some(Icon::Check),
                        ButtonTone::Primary,
                        true,
                        false,
                    )
                    .clicked()
                    {
                        run_config_preview = true;
                    }
                }
                RecoveryMode::AllMnemonics => {
                    let busy = self.multisig.recovery.seed_job_rx.is_some();
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 10.0;
                        ui.label("Vault Name:");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.multisig.recovery.seed_vault_name)
                                .desired_width(180.0),
                        );
                        ui.label("Required (M):");
                        if ui
                            .add(
                                egui::DragValue::new(&mut self.multisig.recovery.seed_threshold)
                                    .range(1..=MAX_MULTISIG_KEYS as u8),
                            )
                            .changed()
                        {
                            self.multisig.recovery.sync_seed_slots();
                        }
                        ui.label("Total Keys (N):");
                        if ui
                            .add(
                                egui::DragValue::new(&mut self.multisig.recovery.seed_total)
                                    .range(2..=MAX_MULTISIG_KEYS as u8),
                            )
                            .changed()
                        {
                            self.multisig.recovery.sync_seed_slots();
                        }
                    });
                    ui.add_space(6.0);
                    ui.checkbox(
                        &mut self.multisig.recovery.include_local_wallet_seed,
                        "Use this PC's currently open wallet as Cosigner #1",
                    );
                    ui.add_space(6.0);
                    self.multisig.recovery.sync_seed_slots();
                    let n = self.multisig.recovery.seed_total as usize;
                    for i in 0..n {
                        if i == 0 && self.multisig.recovery.include_local_wallet_seed {
                            continue;
                        }
                        let lbl = self
                            .multisig
                            .recovery
                            .seed_labels
                            .get(i)
                            .cloned()
                            .unwrap_or_else(|| format!("Cosigner {}", i + 1));
                        ui.label(
                            RichText::new(format!("Cosigner #{} ({lbl}) — 24-word phrase", i + 1))
                                .font(FontId::new(12.0, font_semibold()))
                                .color(p.text_secondary),
                        );
                        ui.add(
                            egui::TextEdit::singleline(&mut self.multisig.recovery.seed_phrases[i])
                                .password(true)
                                .hint_text("word1 word2 ... word24")
                                .desired_width(ui.available_width()),
                        );
                        ui.add_space(4.0);
                    }
                    ui.add_space(6.0);
                    if busy {
                        ui.label(
                            RichText::new(
                                "Deriving deterministic keys and scanning the blockchain for used addresses…",
                            )
                            .color(p.accent),
                        );
                    } else if action_button(
                        ui,
                        p,
                        "Recover & Scan Blockchain",
                        Some(Icon::Refresh),
                        ButtonTone::Primary,
                        true,
                        false,
                    )
                    .clicked()
                    {
                        run_seed_recovery = true;
                    }
                }
            }

            if let Some(err) = &self.multisig.recovery.error {
                ui.add_space(8.0);
                ui.label(RichText::new(err).color(p.danger));
            }

            if let Some(preview) = self.multisig.recovery.preview_vault.clone() {
                ui.add_space(12.0);
                inset_well(ui, p, |ui| {
                    ui.label(
                        RichText::new(format!(
                            "Ready to Restore: {} ({}-of-{})",
                            preview.name,
                            preview.threshold,
                            preview.cosigners.len()
                        ))
                        .font(FontId::new(14.0, font_bold()))
                        .color(p.success),
                    );
                    if let Ok(code) = preview.security_code(self.network) {
                        ui.label(
                            RichText::new(format!("Security Code: {code}"))
                                .font(FontId::new(13.0, FontFamily::Monospace))
                                .color(p.text_primary),
                        );
                    }
                    let extra = match self.multisig.recovery.preview_used_count {
                        Some(n) => format!(
                            "{} pre-derived addresses · {n} used address{} found on-chain",
                            preview.pool_size(),
                            if n == 1 { "" } else { "es" }
                        ),
                        None => format!("{} pre-derived addresses", preview.pool_size()),
                    };
                    ui.label(
                        RichText::new(extra)
                            .font(FontId::new(12.0, FontFamily::Monospace))
                            .color(p.text_secondary),
                    );
                    ui.add_space(8.0);
                    if action_button(
                        ui,
                        p,
                        "Save Restored Vault ✓",
                        Some(Icon::Check),
                        ButtonTone::Primary,
                        true,
                        false,
                    )
                    .clicked()
                    {
                        save_recovered = Some(preview);
                    }
                });
            }
        });

        if cancel_recovery {
            self.multisig.recovery.reset();
            return;
        }
        if run_config_preview {
            if let Err(e) = self.multisig.recovery.load_config_preview(self.network) {
                self.multisig.recovery.error = Some(e);
            }
        }
        if run_seed_recovery {
            let local_phrase = {
                let guard = self.active_wallet.lock().unwrap();
                guard
                    .as_ref()
                    .and_then(|aw| aw.wallet.recovery_mnemonic().ok().flatten())
            };
            if let Err(e) = self.multisig.recovery.start_seed_recovery(
                local_phrase,
                self.ctx.clone(),
                Some(ui.ctx().clone()),
            ) {
                self.multisig.recovery.error = Some(e);
            }
        }
        if let Some(vault) = save_recovered {
            let save_res: Result<(), String> = {
                let mut guard = self.active_wallet.lock().unwrap();
                match guard.as_mut() {
                    Some(aw) => aw
                        .wallet
                        .upsert_multisig_vault(vault.clone())
                        .map_err(|e| e.to_string())
                        .and_then(|()| aw.save_locked()),
                    None => Err("Open a wallet first.".into()),
                }
            };
            match save_res {
                Ok(()) => {
                    let name = vault.name.clone();
                    let _ = self.multisig.select_saved_vault(&vault, self.network);
                    self.multisig.recovery.reset();
                    self.multisig.last_vault_sync = None;
                    self.multisig.last_activity_key = None;
                    self.set_ok(format!("Restored Shared Vault '{name}' ✓"));
                }
                Err(e) => self.multisig.recovery.error = Some(e),
            }
        }
    }

    fn build_vault_sync_key(
        &self,
        snap: &UiSnapshot,
        saved_vaults: &[MultisigVault],
    ) -> VaultSyncKey {
        let active_hash = self
            .multisig
            .derived_descriptor
            .as_ref()
            .and_then(|d| d.addr_hash().ok());
        let vault_hashes: Vec<Hash32> = saved_vaults
            .iter()
            .filter_map(|v| v.addr_hash().ok())
            .collect();
        VaultSyncKey {
            height: snap.height,
            tip_hash: snap.tip_hash.clone(),
            mempool_len: snap.mempool_len,
            mempool_bytes: snap.mempool_bytes,
            active_hash,
            vault_hashes,
        }
    }

    fn maybe_auto_refresh_vault_balances(
        &mut self,
        snap: &UiSnapshot,
        saved_vaults: &[MultisigVault],
    ) {
        let key = self.build_vault_sync_key(snap, saved_vaults);
        if key.active_hash.is_none() && key.vault_hashes.is_empty() {
            return;
        }
        if self.multisig.last_vault_sync.as_ref() != Some(&key) {
            self.refresh_vault_balances(snap, saved_vaults, false);
        }
    }

    fn maybe_poll_and_refresh_vault_activity(
        &mut self,
        ui: &Ui,
        snap: &UiSnapshot,
        saved_vaults: &[MultisigVault],
    ) {
        let active_vault = self
            .multisig
            .selected_vault_id
            .as_deref()
            .and_then(|id| saved_vaults.iter().find(|v| v.id == id));

        // 1. Poll in-flight background activity scan.
        if let Some(rx) = self.multisig.activity_rx.as_ref() {
            match rx.try_recv() {
                Ok(res) => {
                    self.multisig.activity_rx = None;
                    self.multisig.activity_loading = false;
                    let matches_active = active_vault
                        .map(|v| v.id.as_str())
                        .or(self.multisig.derived_address.as_deref())
                        == Some(res.vault_id.as_str());
                    if matches_active {
                        self.multisig.active_activity = res.rows;
                        self.multisig.active_used_hashes.extend(res.used_hashes);
                        if let Some(v) = active_vault {
                            self.multisig
                                .refresh_active_receive_address(v, self.network);
                            // Persist auto-advanced receive/change indices when on-chain activity
                            // reveals higher used indices so reopening doesn't flash an old address.
                            let next_recv = self.multisig.active_receive_index;
                            let next_chg = v
                                .next_unused_change_index(&self.multisig.active_used_hashes)
                                .unwrap_or(v.next_change_index);
                            if v.is_rotating()
                                && (next_recv > v.next_receive_index
                                    || next_chg > v.next_change_index)
                            {
                                let vid = v.id.clone();
                                let mut changed = false;
                                if let Ok(mut guard) = self.active_wallet.lock() {
                                    if let Some(aw) = guard.as_mut() {
                                        if let Some(mv) = aw
                                            .wallet
                                            .multisig_vaults
                                            .iter_mut()
                                            .find(|mv| mv.id == vid)
                                        {
                                            if next_recv > mv.next_receive_index {
                                                mv.next_receive_index = next_recv;
                                                changed = true;
                                            }
                                            if next_chg > mv.next_change_index {
                                                mv.next_change_index = next_chg;
                                                changed = true;
                                            }
                                        }
                                    }
                                }
                                if changed {
                                    self.save_active_wallet();
                                }
                            }
                        }
                    }
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    ui.ctx().request_repaint_after(Duration::from_millis(120));
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.multisig.activity_rx = None;
                    self.multisig.activity_loading = false;
                }
            }
        }

        // 2. Spawn a fresh background scan whenever active vault, tip, or mempool changes.
        let vault_id = active_vault
            .map(|v| v.id.clone())
            .or_else(|| self.multisig.derived_address.clone());
        let Some(vid) = vault_id else {
            return;
        };
        let key = (
            vid.clone(),
            snap.height,
            snap.tip_hash.clone(),
            snap.mempool_len,
        );
        if self.multisig.last_activity_key.as_ref() != Some(&key) && !self.multisig.activity_loading
        {
            let hashes: HashSet<Hash32> = if let Some(v) = active_vault {
                v.all_descriptors_up_to(v.pool_size())
                    .map(|list| list.into_iter().map(|(_, h, _)| h).collect())
                    .unwrap_or_default()
            } else {
                self.multisig
                    .derived_descriptor
                    .as_ref()
                    .and_then(|d| d.addr_hash().ok())
                    .into_iter()
                    .collect()
            };
            self.multisig.last_activity_key = Some(key);
            self.multisig.activity_loading = true;
            self.multisig.activity_rx = Some(spawn_vault_activity_scan(
                self.ctx.clone(),
                vid,
                hashes,
                50,
                Some(ui.ctx().clone()),
            ));
        }
    }

    fn refresh_vault_balances(
        &mut self,
        snap: &UiSnapshot,
        saved_vaults: &[MultisigVault],
        notify: bool,
    ) {
        let key = self.build_vault_sync_key(snap, saved_vaults);
        if key.active_hash.is_none() && key.vault_hashes.is_empty() {
            return;
        }
        let active_id = self.multisig.selected_vault_id.as_deref();
        let fetch_res = match self.ctx.chain.try_lock() {
            Ok(c) => Ok(compute_vault_balances_multi(
                &c,
                saved_vaults,
                active_id,
                key.active_hash,
            )),
            Err(_) => {
                Err("Node is busy validating blocks; try refreshing again in a moment.".to_string())
            }
        };
        match fetch_res {
            Ok((balances, active_utxos, used_now)) => {
                let active_bal = key
                    .active_hash
                    .and_then(|h| balances.get(&h).copied())
                    .unwrap_or_default();
                self.multisig.vault_balances = balances;
                self.multisig.vault_utxos = active_utxos;
                self.multisig.active_used_hashes.extend(used_now);
                if let Some(v) = self
                    .multisig
                    .selected_vault_id
                    .as_deref()
                    .and_then(|id| saved_vaults.iter().find(|v| v.id == id))
                {
                    self.multisig
                        .refresh_active_receive_address(v, self.network);
                }
                self.multisig.vault_error = None;
                self.multisig.last_vault_sync = Some(key);
                if notify {
                    self.multisig.last_activity_key = None;
                    let unconf = active_bal.unconfirmed_total();
                    if unconf > 0 || active_bal.pending_outgoing > 0 {
                        self.set_ok(format!(
                            "Vault balance: {} ({} confirmed, {} unconfirmed).",
                            fmt_xsl_sym(active_bal.effective_balance()),
                            fmt_xsl_sym(active_bal.confirmed_mature),
                            fmt_xsl_sym(unconf),
                        ));
                    } else {
                        self.set_ok(format!(
                            "Vault balance: {} ({} coin{}).",
                            fmt_xsl_sym(active_bal.effective_balance()),
                            active_bal.utxo_count,
                            if active_bal.utxo_count == 1 { "" } else { "s" }
                        ));
                    }
                }
            }
            Err(msg) => {
                // Keep `last_vault_sync` unset/stale so auto-refresh retries cleanly next frame.
                if notify {
                    self.multisig.vault_error = Some(msg.clone());
                    self.set_err(msg);
                }
            }
        }
    }
}
