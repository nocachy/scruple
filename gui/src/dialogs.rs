//! Elevated modal dialogs with dimmed backdrop scrims for `scruple-gui`.

use std::collections::HashSet;

use eframe::egui::{
    self, Align, CornerRadius, FontFamily, FontId, Layout, Margin, RichText, Stroke,
};
use zeroize::{Zeroize, Zeroizing};

use scruple::crypto::Hash32;
use scruple::params::{ADDR_VERSION_MULTISIG_SQISIGN_L1, DUST_FLOOR, TICKER};
use scruple::wallet::DEFAULT_GAP_LIMIT;

use crate::byoe::{ByoeWizardState, EntropySource, TARGET_ENTROPY_BITS};
use crate::explorer;
use crate::fees::is_high_fee;
use crate::icons::Icon;
use crate::snapshot::HistoryKind;
use crate::theme::{font_bold, font_semibold, Palette};
use crate::ui_kit::{
    action_button, adaptive_qr_card, card_eyebrow, explorer_link, explorer_link_wrap, hairline,
    inset_well, pill_badge, progress_bar, qr_card, scruple_label, section_heading,
    segmented_control, show_modal, small_pill_button, ButtonTone,
    ADAPTIVE_QR_ANIMATED_OPT_IN_CHARS,
};
use crate::wallet_store::{self, ActiveWallet};
use crate::{
    fmt_grains, fmt_time, fmt_xsl_clean, fmt_xsl_signed, fmt_xsl_sym, outpoint_key, short, Dialog,
    ScrupleApp, Tab,
};

pub(crate) fn render_mnemonic_grid(ui: &mut egui::Ui, p: &Palette, id_salt: &str, mnemonic: &str) {
    let words: Vec<&str> = mnemonic.split_whitespace().collect();
    let cols = 4usize;
    let rows = words.len().div_ceil(cols).max(1);
    egui::Grid::new(id_salt)
        .num_columns(cols)
        .spacing([8.0, 8.0])
        .show(ui, |ui| {
            let chip_w = ((ui.available_width() - 24.0) / cols as f32).max(105.0);
            for row in 0..rows {
                for col in 0..cols {
                    let idx = col * rows + row;
                    if let Some(word) = words.get(idx) {
                        egui::Frame::new()
                            .fill(p.bg_inset)
                            .stroke(Stroke::new(1.0, p.border_subtle))
                            .corner_radius(CornerRadius::same(8))
                            .inner_margin(Margin::symmetric(9, 7))
                            .show(ui, |ui| {
                                ui.set_width((chip_w - 20.0).max(80.0));
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 6.0;
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(format!("{:02}", idx + 1))
                                                .font(FontId::new(11.0, FontFamily::Monospace))
                                                .color(p.text_muted),
                                        )
                                        .selectable(false),
                                    );
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(*word)
                                                .font(FontId::new(13.5, FontFamily::Monospace))
                                                .color(p.text_primary),
                                        )
                                        .selectable(false),
                                    );
                                });
                            });
                    }
                }
                ui.end_row();
            }
        });
}

/// Clean 2-column numbered 24-word recovery phrase display (`01..12` left, `13..24` right),
/// non-selectable so words cannot be copied accidentally. Matches the 2-column confirmation quiz.
pub(crate) fn render_mnemonic_two_columns(ui: &mut egui::Ui, p: &Palette, mnemonic: &str) {
    let words: Vec<&str> = mnemonic.split_whitespace().collect();
    let split = words.len().div_ceil(2);
    ui.columns(2, |cols| {
        for (col_idx, col_ui) in cols.iter_mut().enumerate() {
            let range = if col_idx == 0 {
                0..split.min(words.len())
            } else {
                split.min(words.len())..words.len()
            };
            col_ui.spacing_mut().item_spacing.y = 6.0;
            for idx in range {
                let word = words[idx];
                egui::Frame::new()
                    .fill(p.bg_inset)
                    .stroke(Stroke::new(1.0, p.border_subtle))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::symmetric(12, 7))
                    .show(col_ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 10.0;
                            ui.add(
                                egui::Label::new(
                                    RichText::new(format!("{:02}", idx + 1))
                                        .font(FontId::new(12.0, FontFamily::Monospace))
                                        .color(p.text_muted),
                                )
                                .selectable(false),
                            );
                            ui.add(
                                egui::Label::new(
                                    RichText::new(word)
                                        .font(FontId::new(14.5, FontFamily::Monospace))
                                        .color(p.text_primary),
                                )
                                .selectable(false),
                            );
                        });
                    });
            }
        }
    });
}

/// Reusable BYOE entropy collection widget shared between Create Wallet and Paper Backup generation.
pub(crate) fn render_byoe_entropy_selector(
    ui: &mut egui::Ui,
    p: &Palette,
    byoe: &mut ByoeWizardState,
    error: &mut Option<String>,
) -> crate::byoe::EntropyStatus {
    let mut src = byoe.source;
    if segmented_control(
        ui,
        p,
        &mut src,
        &[
            (EntropySource::OsRandom, "OS Random"),
            (EntropySource::DiceRolls, "Dice"),
            (EntropySource::CoinFlips, "Coins"),
            (EntropySource::RawHex, "Hex"),
            (EntropySource::FreeformText, "Text"),
        ],
    ) {
        byoe.switch_source(src);
        *error = None;
    }
    ui.add_space(10.0);

    match byoe.source {
        EntropySource::OsRandom => {
            inset_well(ui, p, |ui| {
                ui.label(
                    RichText::new(
                        "Generates 256 bits of cryptographic entropy directly from the OS CSPRNG.",
                    )
                    .color(p.text_secondary),
                );
            });
        }
        EntropySource::DiceRolls => {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 5.0;
                ui.label(RichText::new("Tap roll:").color(p.text_muted));
                for face in '1'..='6' {
                    if small_pill_button(ui, p, &face.to_string(), None, Some(p.accent)).clicked() {
                        byoe.input.push(face);
                    }
                }
                if small_pill_button(ui, p, "Undo", None, None).clicked() {
                    byoe.input.pop();
                }
                if small_pill_button(ui, p, "Clear", None, Some(p.danger)).clicked() {
                    byoe.clear_input();
                }
            });
            ui.add_space(6.0);
            ui.add(
                egui::TextEdit::multiline(&mut byoe.input)
                    .desired_width(f32::INFINITY)
                    .desired_rows(3)
                    .font(egui::TextStyle::Monospace)
                    .hint_text("Enter dice rolls 1–6 (spaces allowed, e.g. 426153…)"),
            );
        }
        EntropySource::CoinFlips => {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                ui.label(RichText::new("Tap flip:").color(p.text_muted));
                if small_pill_button(ui, p, "Heads (H)", None, Some(p.accent)).clicked() {
                    byoe.input.push('H');
                }
                if small_pill_button(ui, p, "Tails (T)", None, Some(p.info)).clicked() {
                    byoe.input.push('T');
                }
                if small_pill_button(ui, p, "Undo", None, None).clicked() {
                    byoe.input.pop();
                }
                if small_pill_button(ui, p, "Clear", None, Some(p.danger)).clicked() {
                    byoe.clear_input();
                }
            });
            ui.add_space(6.0);
            ui.add(
                egui::TextEdit::multiline(&mut byoe.input)
                    .desired_width(f32::INFINITY)
                    .desired_rows(3)
                    .font(egui::TextStyle::Monospace)
                    .hint_text("Enter coin flips H/T or 0/1 (spaces allowed)"),
            );
        }
        EntropySource::RawHex => {
            ui.add(
                egui::TextEdit::singleline(&mut byoe.input)
                    .desired_width(f32::INFINITY)
                    .font(egui::TextStyle::Monospace)
                    .hint_text("64 hexadecimal characters (32 bytes / 256 bits)"),
            );
        }
        EntropySource::FreeformText => {
            ui.add(
                egui::TextEdit::multiline(&mut byoe.input)
                    .desired_width(f32::INFINITY)
                    .desired_rows(3)
                    .hint_text(
                        "Enter high-entropy text (at least 32 bytes if OS RNG mixing is off)",
                    ),
            );
        }
    }

    if byoe.source != EntropySource::OsRandom {
        ui.add_space(6.0);
        ui.checkbox(&mut byoe.mix_os_rng, "Mix with OS Random (Recommended)");
        if !byoe.mix_os_rng {
            ui.label(
                RichText::new(
                    "Pure user-entropy mode: deterministic BIP-39 output (requires full 256-bit user entropy).",
                )
                .font(FontId::new(11.5, FontFamily::Proportional))
                .color(p.warning),
            );
        }
    }

    let status = byoe.status();
    ui.add_space(10.0);
    let prog = (status.bits / TARGET_ENTROPY_BITS).clamp(0.0, 1.0) as f32;
    let bar_col = if !status.valid {
        p.danger
    } else if status.ready {
        p.success
    } else {
        p.info
    };
    ui.horizontal(|ui| {
        ui.label(
            RichText::new(format!("{:.1} / 256 bits", status.bits))
                .font(FontId::new(11.5, FontFamily::Monospace))
                .color(bar_col),
        );
        ui.label(
            RichText::new(status.message.as_str())
                .font(FontId::new(11.5, FontFamily::Proportional))
                .color(p.text_secondary),
        );
    });
    progress_bar(ui, p, prog, bar_col, 7.0);
    status
}

/// SEC-11: error shown if the user tries to proceed with a blank passphrase unacknowledged.
pub(crate) const UNENCRYPTED_ACK_REQUIRED: &str =
    "Enter a passphrase, or tick the box acknowledging the wallet will be stored unencrypted.";

/// SEC-11: a wallet may be created/recovered only with a passphrase, or with a blank one that
/// the user has explicitly acknowledged will leave the keys unencrypted on disk.
pub(crate) fn blank_passphrase_ack_ok(passphrase: &str, ack_unencrypted: bool) -> bool {
    !passphrase.is_empty() || ack_unencrypted
}

/// SEC-11: prominent warning + explicit acknowledgment checkbox for blank passphrases.
fn render_unencrypted_ack(ui: &mut egui::Ui, p: &Palette, passphrase: &str, ack: &mut bool) {
    if !passphrase.is_empty() {
        *ack = false;
        return;
    }
    ui.add_space(10.0);
    egui::Frame::new()
        .fill(p.tint(p.warning))
        .stroke(Stroke::new(1.0, p.tint_border(p.warning)))
        .corner_radius(CornerRadius::same(9))
        .inner_margin(Margin::symmetric(12, 9))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(
                RichText::new(
                    "No passphrase: your private keys and recovery seed will be stored UNENCRYPTED on disk. Anyone (or any malware) able to read the wallet file can steal your funds.",
                )
                .font(FontId::new(12.0, font_semibold()))
                .color(p.warning),
            );
            ui.add_space(4.0);
            ui.checkbox(
                ack,
                "I understand and want to store this wallet without encryption",
            );
        });
}

/// SEC-32: render a full Bech32m address in 4-character groups for side-by-side verification
/// (e.g. `xsl1 qpzr y9x8 …`). Every character of the address is preserved.
pub(crate) fn group_address_for_display(addr: &str) -> String {
    let chars: Vec<char> = addr.trim().chars().collect();
    chars
        .chunks(4)
        .map(|c| c.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join(" ")
}

impl ScrupleApp {
    pub(crate) fn render_dialogs(
        &mut self,
        ctx: &egui::Context,
        known_used: &HashSet<Hash32>,
        p: &Palette,
    ) {
        if self.dialog.is_none() {
            return;
        }
        let mut dialog = self.dialog.take().unwrap();
        let mut next: Option<Dialog> = None;
        let mut close = false;

        let (id, title, subtitle, width): (&str, &str, Option<&str>, f32) = match &dialog {
            Dialog::Create { .. } => (
                "modal_create",
                "Create New Wallet",
                Some("Generate a 24-word SQIsign-L1 HD wallet using OS CSPRNG or Bring Your Own Entropy."),
                560.0,
            ),
            Dialog::Backup { name, .. } => (
                "modal_backup",
                "Backup Recovery Phrase",
                Some(if name.is_empty() {
                    "Write down all 24 words on paper in exact order."
                } else {
                    "Write down all 24 words on paper in exact order. Zeroized from screen memory when closed."
                }),
                540.0,
            ),
            Dialog::BackupSeed { confirmed, .. } => (
                "modal_backup_seed",
                "Backup Wallet Seed",
                Some(if *confirmed {
                    "Write down your recovery seed offline on paper. Zeroized immediately when closed."
                } else {
                    "Verify your intent before revealing sensitive recovery material on screen."
                }),
                540.0,
            ),
            Dialog::Import { .. } => (
                "modal_import",
                "Recover Wallet from 24 Words",
                Some("Restore a BIP-39 SQIsign HD wallet and rescan live UTXOs on the embedded node."),
                500.0,
            ),
            Dialog::Unlock { .. } => (
                "modal_unlock",
                "Unlock Encrypted Wallet",
                Some("Decrypt with Argon2id + ChaCha20-Poly1305 and acquire exclusive file lock."),
                420.0,
            ),
            Dialog::Encrypt { .. } => (
                "modal_encrypt",
                "Encrypt Wallet at Rest",
                Some("Protect the open wallet file with Argon2id key derivation + ChaCha20-Poly1305."),
                440.0,
            ),
            Dialog::ConfirmSend { .. } => (
                "modal_confirm_send",
                "Confirm & Sign Transaction",
                Some("2-step verification before signing with SQIsign-L1 and broadcasting via Dandelion++."),
                510.0,
            ),
            Dialog::DeleteWallet { .. } => (
                "modal_delete",
                "Delete Wallet File?",
                Some("This permanently removes the wallet file from disk."),
                440.0,
            ),
            Dialog::Qr { amount_grains, .. } => (
                "modal_qr",
                if amount_grains.is_some() {
                    "Payment Request QR"
                } else {
                    "Receive Address QR"
                },
                Some(if amount_grains.is_some() {
                    "Scan to fill both the Scruple address and requested amount."
                } else {
                    "Scan to copy this Scruple address."
                }),
                440.0,
            ),
            Dialog::EcashTokenQr { .. } => (
                "modal_ecash_token_qr",
                "eCash Payment QR",
                Some("Have the recipient scan this QR code with Scruple to claim immediately."),
                460.0,
            ),
            Dialog::MultisigSyncQr { payload, .. } => (
                "modal_multisig_sync_qr",
                "Scan with Scruple Android",
                Some("Share this public Scruple QR code — no private keys are ever included."),
                if payload.len() > 500 { 480.0 } else { 430.0 },
            ),
            Dialog::TxDetail { .. } => (
                "modal_tx_detail",
                "Transaction Details",
                Some("Complete inputs, outputs, confirmations, and raw hex."),
                560.0,
            ),
        };

        let dismissed = show_modal(ctx, p, id, title, subtitle, width, |ui| match &mut dialog {
            Dialog::Create {
                name,
                target_path,
                passphrase,
                confirm,
                byoe,
                ack_unencrypted,
                error,
            } => {
                egui::Grid::new("create_wallet_grid")
                    .num_columns(2)
                    .spacing([14.0, 10.0])
                    .show(ui, |ui| {
                        if let Some(path) = target_path {
                            ui.label(RichText::new("Wallet Path").color(p.text_secondary));
                            ui.label(
                                RichText::new(path.display().to_string())
                                    .font(FontId::new(12.0, FontFamily::Monospace))
                                    .color(p.text_primary),
                            );
                            ui.end_row();
                        } else {
                            ui.label(RichText::new("Wallet Name").color(p.text_secondary));
                            ui.add(
                                egui::TextEdit::singleline(name)
                                    .hint_text("e.g. main-vault")
                                    .desired_width(310.0),
                            );
                            ui.end_row();
                        }
                        ui.label(RichText::new("Passphrase").color(p.text_secondary));
                        ui.add(
                            egui::TextEdit::singleline(passphrase)
                                .password(true)
                                .hint_text("Optional Argon2id encryption")
                                .desired_width(310.0),
                        );
                        ui.end_row();
                        ui.label(RichText::new("Confirm").color(p.text_secondary));
                        ui.add(
                            egui::TextEdit::singleline(confirm)
                                .password(true)
                                .hint_text("Re-enter passphrase")
                                .desired_width(310.0),
                        );
                        ui.end_row();
                    });

                section_heading(ui, p, "Entropy Source (BYOE · 24-Word BIP-39)");
                let status = render_byoe_entropy_selector(ui, p, byoe, error);

                if let Some(e) = error {
                    ui.add_space(6.0);
                    ui.label(RichText::new(e.as_str()).color(p.danger));
                }

                render_unencrypted_ack(ui, p, passphrase, ack_unencrypted);
                let pass_ok = blank_passphrase_ack_ok(passphrase, *ack_unencrypted);

                ui.add_space(16.0);
                hairline(ui, p);
                ui.add_space(12.0);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    if action_button(
                        ui,
                        p,
                        "Create Wallet",
                        Some(Icon::Plus),
                        ButtonTone::Primary,
                        status.ready && pass_ok,
                        false,
                    )
                    .clicked()
                    {
                        if passphrase != confirm {
                            *error = Some("Passphrases do not match.".into());
                        } else if !blank_passphrase_ack_ok(passphrase, *ack_unencrypted) {
                            *error = Some(UNENCRYPTED_ACK_REQUIRED.into());
                        } else {
                            let pass = if passphrase.is_empty() {
                                None
                            } else {
                                Some(passphrase.as_str())
                            };
                            match byoe.derive_entropy() {
                                Ok(maybe_ent) => {
                                    let created = match (target_path.as_deref(), maybe_ent) {
                                        (Some(path), None) => {
                                            wallet_store::create_wallet_at_path_locked(path, pass)
                                        }
                                        (Some(path), Some(ent)) => {
                                            wallet_store::create_wallet_from_entropy_at_path_locked(
                                                path, ent, pass,
                                            )
                                        }
                                        (None, None) => wallet_store::create_wallet_locked(
                                            &self.wallets_dir,
                                            name,
                                            pass,
                                        ),
                                        (None, Some(ent)) => {
                                            wallet_store::create_wallet_from_entropy_locked(
                                                &self.wallets_dir,
                                                name,
                                                ent,
                                                pass,
                                            )
                                        }
                                    };
                                    match created {
                                        Ok((wallet, mnemonic, path, lock)) => {
                                            let final_name =
                                                wallet_store::wallet_name_from_path(&path);
                                            let saved_pass = if pass.is_some() {
                                                Some(Zeroizing::new(passphrase.clone()))
                                            } else {
                                                None
                                            };
                                            self.set_active_wallet(ActiveWallet {
                                                name: final_name.clone(),
                                                path,
                                                encrypted: pass.is_some(),
                                                passphrase: saved_pass,
                                                wallet,
                                                _lock: lock,
                                            });
                                            self.refresh_wallet_list();
                                            self.tab = Tab::Overview;
                                            self.set_ok(format!(
                                                "Created SQIsign HD wallet '{final_name}' — write down your 24-word recovery phrase!"
                                            ));
                                            next = Some(Dialog::Backup {
                                                name: final_name,
                                                mnemonic,
                                            });
                                        }
                                        Err(e) => *error = Some(e),
                                    }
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

            Dialog::Backup { name, mnemonic } => {
                // Security callout banner
                egui::Frame::new()
                    .fill(p.tint(p.warning))
                    .stroke(Stroke::new(1.0, p.tint_border(p.warning)))
                    .corner_radius(CornerRadius::same(9))
                    .inner_margin(Margin::symmetric(12, 9))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(
                            RichText::new(format!(
                                "Recovery phrase for '{name}' — clipboard copy is disabled for security. Zeroized permanently when closed."
                            ))
                            .font(FontId::new(12.0, font_semibold()))
                            .color(p.warning),
                        );
                    });

                ui.add_space(12.0);
                render_mnemonic_grid(ui, p, "backup_words_grid", mnemonic);

                ui.add_space(16.0);
                hairline(ui, p);
                ui.add_space(12.0);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if action_button(
                        ui,
                        p,
                        "I Have Written It Down Safely",
                        Some(Icon::Check),
                        ButtonTone::Primary,
                        true,
                        false,
                    )
                    .clicked()
                    {
                        close = true;
                    }
                });
            }

            Dialog::BackupSeed {
                name,
                path,
                requires_passphrase,
                passphrase_input,
                confirmed,
                revealed_mnemonic,
                revealed_master_seed_hex,
                revealed_subseed_token,
                show_master_seed_hex,
                is_hd,
                has_mnemonic,
                subseed_index,
                error,
            } => {
                if !*confirmed {
                    egui::Frame::new()
                        .fill(p.tint(p.warning))
                        .stroke(Stroke::new(1.0, p.tint_border(p.warning)))
                        .corner_radius(CornerRadius::same(9))
                        .inner_margin(Margin::symmetric(12, 10))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.label(
                                RichText::new(format!(
                                    "Security check for '{name}': anyone with your seed can spend all funds in this wallet. Make sure nobody is looking at your screen and no screen recorder is active."
                                ))
                                .font(FontId::new(12.0, font_semibold()))
                                .color(p.warning),
                            );
                        });

                    ui.add_space(12.0);
                    if let Some(sub_idx) = *subseed_index {
                        inset_well(ui, p, |ui| {
                            ui.label(
                                RichText::new(format!(
                                    "SIP-0003 sub-seed wallet (slot #{sub_idx}): this isolated child wallet intentionally does not store the primary 24-word recovery phrase. Verify below to inspect its backup file path or portable xslsubA… sub-seed envelope."
                                ))
                                .font(FontId::new(12.0, FontFamily::Proportional))
                                .color(p.text_secondary),
                            );
                        });
                        ui.add_space(10.0);
                    } else if !*has_mnemonic && *is_hd {
                        inset_well(ui, p, |ui| {
                            ui.label(
                                RichText::new(
                                    "Note: this wallet was created before 24-word recovery-phrase storage was added. You can still inspect its wallet file path and 64-byte HD master seed after verification.",
                                )
                                .font(FontId::new(12.0, FontFamily::Proportional))
                                .color(p.text_secondary),
                            );
                        });
                        ui.add_space(10.0);
                    }

                    let mut trigger_reveal = false;
                    if *requires_passphrase {
                        ui.label(
                            RichText::new("Re-enter wallet passphrase to reveal seed:")
                                .font(FontId::new(12.5, font_semibold()))
                                .color(p.text_primary),
                        );
                        ui.add_space(6.0);
                        let resp = ui.add(
                            egui::TextEdit::singleline(passphrase_input)
                                .password(true)
                                .hint_text("Enter wallet passphrase…")
                                .margin(Margin::symmetric(12, 9))
                                .desired_width(f32::INFINITY),
                        );
                        if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                            trigger_reveal = true;
                        }
                    } else {
                        inset_well(ui, p, |ui| {
                            ui.label(
                                RichText::new(
                                    "This wallet is not currently encrypted. Consider clicking Encrypt in the sidebar to protect your wallet file at rest with Argon2id + ChaCha20-Poly1305.",
                                )
                                .font(FontId::new(12.0, FontFamily::Proportional))
                                .color(p.text_secondary),
                            );
                        });
                    }

                    if let Some(e) = error {
                        ui.add_space(8.0);
                        ui.label(RichText::new(e.as_str()).color(p.danger));
                    }

                    ui.add_space(16.0);
                    hairline(ui, p);
                    ui.add_space(12.0);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 8.0;
                        let btn_label = if *requires_passphrase {
                            "Verify & Reveal Seed"
                        } else {
                            "Reveal Seed"
                        };
                        if action_button(
                            ui,
                            p,
                            btn_label,
                            Some(Icon::Key),
                            ButtonTone::Primary,
                            true,
                            false,
                        )
                        .clicked()
                        {
                            trigger_reveal = true;
                        }
                        if action_button(ui, p, "Cancel", None, ButtonTone::Secondary, true, false)
                            .clicked()
                        {
                            close = true;
                        }
                    });

                    if trigger_reveal {
                        let verify_res = {
                            let guard = self.active_wallet.lock().unwrap();
                            match guard.as_ref() {
                                Some(aw) => {
                                    if *requires_passphrase
                                        && aw.passphrase_str() != Some(passphrase_input.as_str())
                                    {
                                        Err("Incorrect wallet passphrase.".to_string())
                                    } else if aw.wallet.is_sub_seed() {
                                        match aw.wallet.sub_seed_token() {
                                            Ok(tok) => Ok((None, None, tok)),
                                            Err(e) => Err(e.to_string()),
                                        }
                                    } else {
                                        match aw.wallet.recovery_mnemonic() {
                                            Ok(mnem) => {
                                                let seed_hex = aw
                                                    .wallet
                                                    .master_seed_hex
                                                    .as_ref()
                                                    .map(|s| Zeroizing::new(s.clone()));
                                                Ok((mnem, seed_hex, None))
                                            }
                                            Err(e) => Err(e.to_string()),
                                        }
                                    }
                                }
                                None => Err("Wallet is no longer open.".to_string()),
                            }
                        };
                        passphrase_input.zeroize();
                        match verify_res {
                            Ok((mnem, seed_hex, subseed_tok)) => {
                                *revealed_mnemonic = mnem;
                                *revealed_master_seed_hex = seed_hex;
                                *revealed_subseed_token = subseed_tok;
                                *confirmed = true;
                                *error = None;
                            }
                            Err(e) => *error = Some(e),
                        }
                    }
                } else if let Some(mnem) = revealed_mnemonic.as_ref() {
                    let word_count = mnem.split_whitespace().count();
                    egui::Frame::new()
                        .fill(p.tint(p.warning))
                        .stroke(Stroke::new(1.0, p.tint_border(p.warning)))
                        .corner_radius(CornerRadius::same(9))
                        .inner_margin(Margin::symmetric(12, 9))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.label(
                                RichText::new(format!(
                                    "{word_count}-word recovery phrase for '{name}' — clipboard copy is disabled for security. Zeroized from memory when closed."
                                ))
                                .font(FontId::new(12.0, font_semibold()))
                                .color(p.warning),
                            );
                        });

                    ui.add_space(12.0);
                    render_mnemonic_grid(ui, p, "backup_seed_words_grid", mnem);

                    ui.add_space(16.0);
                    hairline(ui, p);
                    ui.add_space(12.0);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if action_button(
                            ui,
                            p,
                            "Done — Hide & Zeroize",
                            Some(Icon::Check),
                            ButtonTone::Primary,
                            true,
                            false,
                        )
                        .clicked()
                        {
                            close = true;
                        }
                    });
                } else if let Some(sub_idx) = *subseed_index {
                    egui::Frame::new()
                        .fill(p.tint(p.info))
                        .stroke(Stroke::new(1.0, p.tint_border(p.info)))
                        .corner_radius(CornerRadius::same(9))
                        .inner_margin(Margin::symmetric(12, 10))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.label(
                                RichText::new(format!(
                                    "SIP-0003 Sub-Seed Wallet (Slot #{sub_idx}): this isolated child wallet intentionally never stores your master 24-word recovery phrase. Re-derive slot #{sub_idx} from your primary wallet's 24-word recovery phrase to recover both Saving (L1) and Spending (eCash) funds."
                                ))
                                .font(FontId::new(12.0, FontFamily::Proportional))
                                .color(p.text_primary),
                            );
                        });

                    ui.add_space(12.0);
                    inset_well(ui, p, |ui| {
                        ui.spacing_mut().item_spacing.y = 6.0;
                        card_eyebrow(ui, p, "Recommended Backup Options");
                        ui.label(
                            RichText::new(format!(
                                "• Keep your primary wallet's 24-word recovery phrase safe — it deterministically re-derives slot #{sub_idx} (`scruple wallet derive-subseed --index {sub_idx}`).\n\
                                 • Back up the encrypted wallet file below to offline storage."
                            ))
                            .font(FontId::new(12.0, FontFamily::Proportional))
                            .color(p.text_secondary),
                        );
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(format!("Wallet file: {}", path.display()))
                                .font(FontId::new(11.5, FontFamily::Monospace))
                                .color(p.text_primary),
                        );
                    });

                    if let Some(sub_tok) = revealed_subseed_token.as_ref() {
                        ui.add_space(10.0);
                        ui.horizontal(|ui| {
                            if small_pill_button(
                                ui,
                                p,
                                if *show_master_seed_hex {
                                    "Hide Portable Sub-Seed Envelope (xslsubA…)"
                                } else {
                                    "Show Portable Sub-Seed Envelope (xslsubA…)"
                                },
                                Some(Icon::Key),
                                Some(p.warning),
                            )
                            .clicked()
                            {
                                *show_master_seed_hex = !*show_master_seed_hex;
                            }
                        });
                        if *show_master_seed_hex {
                            ui.add_space(6.0);
                            inset_well(ui, p, |ui| {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(sub_tok.as_str())
                                            .font(FontId::new(11.5, FontFamily::Monospace))
                                            .color(p.warning),
                                    )
                                    .wrap()
                                    .selectable(false),
                                );
                            });
                        }
                    }

                    ui.add_space(16.0);
                    hairline(ui, p);
                    ui.add_space(12.0);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if action_button(
                            ui,
                            p,
                            "Done — Hide & Zeroize",
                            Some(Icon::Check),
                            ButtonTone::Primary,
                            true,
                            false,
                        )
                        .clicked()
                        {
                            close = true;
                        }
                    });
                } else {
                    egui::Frame::new()
                        .fill(p.tint(p.info))
                        .stroke(Stroke::new(1.0, p.tint_border(p.info)))
                        .corner_radius(CornerRadius::same(9))
                        .inner_margin(Margin::symmetric(12, 10))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            let msg = if *is_hd {
                                "This wallet was created before 24-word recovery-phrase backup was added. Because BIP-39 converts the 24 words into the 64-byte HD master seed via a one-way PBKDF2 hash, the original words cannot be reconstructed from this wallet file."
                            } else {
                                "This is a legacy non-HD wallet without a deterministic recovery phrase."
                            };
                            ui.label(
                                RichText::new(msg)
                                    .font(FontId::new(12.0, FontFamily::Proportional))
                                    .color(p.text_primary),
                            );
                        });

                    ui.add_space(12.0);
                    inset_well(ui, p, |ui| {
                        ui.spacing_mut().item_spacing.y = 6.0;
                        card_eyebrow(ui, p, "Recommended Backup Options");
                        ui.label(
                            RichText::new(
                                "• Back up the encrypted wallet file below to offline storage.\n\
                                 • Or create a new wallet (which supports re-viewing its 24-word phrase anytime) and transfer your balance to it.",
                            )
                            .font(FontId::new(12.0, FontFamily::Proportional))
                            .color(p.text_secondary),
                        );
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(format!("Wallet file: {}", path.display()))
                                .font(FontId::new(11.5, FontFamily::Monospace))
                                .color(p.text_primary),
                        );
                    });

                    if let Some(seed_hex) = revealed_master_seed_hex.as_ref() {
                        ui.add_space(10.0);
                        ui.horizontal(|ui| {
                            if small_pill_button(
                                ui,
                                p,
                                if *show_master_seed_hex {
                                    "Hide 64-Byte HD Master Seed (Hex)"
                                } else {
                                    "Show 64-Byte HD Master Seed (Hex)"
                                },
                                Some(Icon::Key),
                                Some(p.warning),
                            )
                            .clicked()
                            {
                                *show_master_seed_hex = !*show_master_seed_hex;
                            }
                        });
                        if *show_master_seed_hex {
                            ui.add_space(6.0);
                            inset_well(ui, p, |ui| {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(seed_hex.as_str())
                                            .font(FontId::new(11.5, FontFamily::Monospace))
                                            .color(p.warning),
                                    )
                                    .wrap()
                                    .selectable(false),
                                );
                            });
                        }
                    }

                    ui.add_space(16.0);
                    hairline(ui, p);
                    ui.add_space(12.0);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if action_button(
                            ui,
                            p,
                            "Close",
                            Some(Icon::Check),
                            ButtonTone::Primary,
                            true,
                            false,
                        )
                        .clicked()
                        {
                            close = true;
                        }
                    });
                }
            }

            Dialog::Import {
                name,
                target_path,
                mnemonic,
                passphrase,
                confirm,
                ack_unencrypted,
                error,
            } => {
                egui::Grid::new("import_wallet_grid")
                    .num_columns(2)
                    .spacing([14.0, 10.0])
                    .show(ui, |ui| {
                        if let Some(path) = target_path {
                            ui.label(RichText::new("Wallet Path").color(p.text_secondary));
                            ui.monospace(path.display().to_string());
                            ui.end_row();
                        } else {
                            ui.label(RichText::new("Wallet Name").color(p.text_secondary));
                            ui.add(
                                egui::TextEdit::singleline(name)
                                    .hint_text("restored")
                                    .desired_width(290.0),
                            );
                            ui.end_row();
                        }
                        ui.label(RichText::new("Passphrase").color(p.text_secondary));
                        ui.add(
                            egui::TextEdit::singleline(passphrase)
                                .password(true)
                                .hint_text("Optional Argon2id encryption")
                                .desired_width(290.0),
                        );
                        ui.end_row();
                        ui.label(RichText::new("Confirm").color(p.text_secondary));
                        ui.add(
                            egui::TextEdit::singleline(confirm)
                                .password(true)
                                .desired_width(290.0),
                        );
                        ui.end_row();
                    });

                ui.add_space(10.0);
                card_eyebrow(ui, p, "24-Word BIP-39 Recovery Phrase");
                ui.add_space(4.0);
                ui.add(
                    egui::TextEdit::multiline(mnemonic)
                        .font(egui::TextStyle::Monospace)
                        .hint_text("Enter all 24 space-separated recovery words…")
                        .desired_width(f32::INFINITY)
                        .desired_rows(3),
                );
                if let Some(e) = error {
                    ui.add_space(6.0);
                    ui.label(RichText::new(e.as_str()).color(p.danger));
                }

                render_unencrypted_ack(ui, p, passphrase, ack_unencrypted);
                let pass_ok = blank_passphrase_ack_ok(passphrase, *ack_unencrypted);

                ui.add_space(16.0);
                hairline(ui, p);
                ui.add_space(12.0);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    if action_button(
                        ui,
                        p,
                        "Recover & Rescan UTXOs",
                        Some(Icon::Import),
                        ButtonTone::Primary,
                        pass_ok,
                        false,
                    )
                    .clicked()
                    {
                        if passphrase != confirm {
                            *error = Some("Passphrases do not match.".into());
                        } else if !blank_passphrase_ack_ok(passphrase, *ack_unencrypted) {
                            *error = Some(UNENCRYPTED_ACK_REQUIRED.into());
                        } else {
                            let pass = if passphrase.is_empty() {
                                None
                            } else {
                                Some(passphrase.as_str())
                            };
                            let imported = match target_path.as_deref() {
                                Some(path) => wallet_store::import_wallet_at_path_locked(
                                    path,
                                    mnemonic,
                                    pass,
                                    DEFAULT_GAP_LIMIT,
                                ),
                                None => wallet_store::import_wallet_locked(
                                    &self.wallets_dir,
                                    name,
                                    mnemonic,
                                    pass,
                                    DEFAULT_GAP_LIMIT,
                                ),
                            };
                            match imported {
                                Ok((mut wallet, path, lock)) => {
                                    let scan_summary = wallet_store::rescan_wallet_local(
                                        &self.ctx,
                                        &mut wallet,
                                        DEFAULT_GAP_LIMIT,
                                    );
                                    let _ = wallet_store::save_wallet(&wallet, &path, pass);
                                    let final_name = wallet_store::wallet_name_from_path(&path);
                                    let saved_pass = if pass.is_some() {
                                        Some(Zeroizing::new(passphrase.clone()))
                                    } else {
                                        None
                                    };
                                    self.set_active_wallet(ActiveWallet {
                                        name: final_name.clone(),
                                        path,
                                        encrypted: pass.is_some(),
                                        passphrase: saved_pass,
                                        wallet,
                                        _lock: lock,
                                    });
                                    self.refresh_wallet_list();
                                    self.tab = Tab::Overview;
                                    match scan_summary {
                                        Ok(outcome) => self.set_ok(format!(
                                            "Recovered '{final_name}' ({} UTXOs, {}){}.",
                                            outcome.summary.matched_utxos,
                                            fmt_xsl_sym(outcome.summary.total_balance),
                                            outcome.sync_suffix()
                                        )),
                                        Err(_) => self.set_ok(format!(
                                            "Recovered wallet '{final_name}' (node busy validating; click Rescan in a moment)."
                                        )),
                                    }
                                    close = true;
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

            Dialog::Unlock {
                name,
                path,
                passphrase,
                error,
            } => {
                ui.label(
                    RichText::new(format!("Passphrase for '{name}':"))
                        .font(FontId::new(13.0, font_semibold()))
                        .color(p.text_primary),
                );
                ui.add_space(6.0);
                let resp = ui.add(
                    egui::TextEdit::singleline(passphrase)
                        .password(true)
                        .hint_text("Enter wallet passphrase…")
                        .margin(Margin::symmetric(12, 9))
                        .desired_width(f32::INFINITY),
                );
                let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if let Some(e) = error {
                    ui.add_space(6.0);
                    ui.label(RichText::new(e.as_str()).color(p.danger));
                }

                ui.add_space(16.0);
                hairline(ui, p);
                ui.add_space(12.0);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    if action_button(
                        ui,
                        p,
                        "Unlock Wallet",
                        Some(Icon::Unlock),
                        ButtonTone::Primary,
                        true,
                        false,
                    )
                    .clicked()
                        || enter
                    {
                        let pass_z = Zeroizing::new(passphrase.clone());
                        match wallet_store::open_wallet_locked(path, Some(pass_z.as_str())) {
                            Ok((wallet, encrypted, lock)) => {
                                self.set_active_wallet(ActiveWallet {
                                    name: name.clone(),
                                    path: path.clone(),
                                    encrypted,
                                    passphrase: Some(pass_z),
                                    wallet,
                                    _lock: lock,
                                });
                                self.set_ok(format!(
                                    "Unlocked wallet '{name}' (exclusive lock held)."
                                ));
                                close = true;
                            }
                            Err(e) => *error = Some(e),
                        }
                    }
                    if action_button(ui, p, "Cancel", None, ButtonTone::Secondary, true, false)
                        .clicked()
                    {
                        close = true;
                    }
                });
            }

            Dialog::Encrypt {
                passphrase,
                confirm,
                error,
            } => {
                let pending_rekey_path: Option<std::path::PathBuf> = self
                    .active_wallet
                    .lock()
                    .ok()
                    .and_then(|g| g.as_ref().map(|aw| aw.path.clone()))
                    .filter(|path| scruple::ecash::session::has_pending_rekey(path));

                if let Some(ref pending_path) = pending_rekey_path {
                    let journal_path = scruple::wallet::wallet_rekey_journal_path(pending_path);
                    egui::Frame::new()
                        .fill(p.tint(p.warning))
                        .stroke(Stroke::new(1.0, p.tint_border(p.warning)))
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(Margin::symmetric(12, 10))
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new("Interrupted Encryption Detected")
                                    .font(FontId::new(12.5, font_semibold()))
                                    .color(p.warning),
                            );
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new(format!(
                                    "A previous passphrase change did not finish cleanly (recovery journal: {}). Recover it before applying a new passphrase.",
                                    journal_path.display()
                                ))
                                .font(FontId::proportional(12.0))
                                .color(p.text_primary),
                            );
                            ui.add_space(8.0);
                            if action_button(
                                ui,
                                p,
                                "Recover Interrupted Encryption",
                                Some(Icon::Lock),
                                ButtonTone::Secondary,
                                true,
                                false,
                            )
                            .clicked()
                            {
                                if !self
                                    .ecash
                                    .stop_worker_for_rekey(std::time::Duration::from_millis(400))
                                {
                                    *error = Some(
                                        "Spending (eCash) is busy with a network or proof operation; wait a moment and try recovery again."
                                            .into(),
                                    );
                                } else {
                                    let rec_res = recover_pending_rekey_for_ui(pending_path);
                                    self.reopen_ecash_for_active_wallet(None);
                                    self.refresh_wallet_list();
                                    match rec_res {
                                        Ok(PendingRekeyRecoveryOutcome::NoPendingMarker) => {
                                            *error = None;
                                            self.set_ok("No pending encryption recovery needed.");
                                        }
                                        Ok(PendingRekeyRecoveryOutcome::CleanedStaleStaging {
                                            message,
                                        }) => {
                                            *error = None;
                                            self.set_ok(message);
                                        }
                                        Ok(PendingRekeyRecoveryOutcome::RolledForward {
                                            message,
                                        }) => {
                                            *error = Some(message);
                                        }
                                        Err(e) => *error = Some(e),
                                    }
                                }
                            }
                        });
                    ui.add_space(12.0);
                }

                egui::Grid::new("encrypt_wallet_grid")
                    .num_columns(2)
                    .spacing([14.0, 10.0])
                    .show(ui, |ui| {
                        ui.label(RichText::new("Passphrase").color(p.text_secondary));
                        ui.add(
                            egui::TextEdit::singleline(passphrase)
                                .password(true)
                                .desired_width(240.0),
                        );
                        ui.end_row();
                        ui.label(RichText::new("Confirm").color(p.text_secondary));
                        ui.add(
                            egui::TextEdit::singleline(confirm)
                                .password(true)
                                .desired_width(240.0),
                        );
                        ui.end_row();
                    });
                if let Some(e) = error {
                    ui.add_space(6.0);
                    ui.label(RichText::new(e.as_str()).color(p.danger));
                }

                ui.add_space(16.0);
                hairline(ui, p);
                ui.add_space(12.0);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    if action_button(
                        ui,
                        p,
                        "Encrypt Wallet",
                        Some(Icon::Lock),
                        ButtonTone::Primary,
                        true,
                        false,
                    )
                    .clicked()
                    {
                        if passphrase.is_empty() {
                            *error = Some("Passphrase cannot be empty.".into());
                        } else if passphrase != confirm {
                            *error = Some("Passphrases do not match.".into());
                        } else if !self
                            .ecash
                            .stop_worker_for_rekey(std::time::Duration::from_millis(400))
                        {
                            *error = Some(
                                "Spending (eCash) is busy with a network or proof operation; wait a moment and try encrypting again."
                                    .into(),
                            );
                        } else {
                            let pass_z = Zeroizing::new(passphrase.clone());
                            let res = {
                                let mut guard = self.active_wallet.lock().unwrap();
                                match guard.as_mut() {
                                    Some(aw) => encrypt_active_wallet_atomic(aw, pass_z).map(|_| ()),
                                    None => Err("Open a wallet first.".into()),
                                }
                            };
                            // Always reopen eCash session using the active wallet's current passphrase.
                            self.reopen_ecash_for_active_wallet(None);
                            match res {
                                Ok(()) => {
                                    self.refresh_wallet_list();
                                    self.set_ok(
                                        "Wallet & Spending (eCash) encrypted with Argon2id + ChaCha20-Poly1305.",
                                    );
                                    close = true;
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

            Dialog::ConfirmSend {
                to,
                recipient_version,
                recipient_hash,
                selected_utxos,
                preview,
                send_max,
                fee_rate,
                coin_control,
                verified_step,
            } => {
                let addr_kind = if *recipient_version == ADDR_VERSION_MULTISIG_SQISIGN_L1 {
                    "M-of-N Multisig"
                } else {
                    "SQIsign Single-Sig"
                };
                let is_legacy_to = scruple::crypto::parse_address_for_network(to, self.network)
                    .is_ok_and(|(_, _, leg)| leg);
                let change_desc = if preview.change_amount > 0 {
                    fmt_xsl_sym(preview.change_amount)
                } else if preview.change_absorbed_as_fee > 0 {
                    format!(
                        "0 (sub-dust {} gr < {} gr → fee)",
                        fmt_grains(preview.change_absorbed_as_fee),
                        fmt_grains(DUST_FLOOR),
                    )
                } else {
                    "0 (zero-change sweep)".into()
                };
                let mode_desc = match (*coin_control, *send_max) {
                    (true, true) => "Coin Control + Send Max",
                    (true, false) => "Coin Control (selected UTXOs)",
                    (false, true) => "Auto-select + Send Max",
                    (false, false) => "Auto-select (largest-first)",
                };

                let rows = [
                    ("Address Type", addr_kind.into()),
                    ("Send Amount", fmt_xsl_sym(preview.send_amount)),
                    (
                        "Total Fee",
                        format!(
                            "{} gr ({})",
                            fmt_grains(preview.fee),
                            fmt_xsl_sym(preview.fee)
                        ),
                    ),
                    (
                        "Effective Rate",
                        format!(
                            "{:.2} gr/B (target {fee_rate} gr/B)",
                            preview.effective_fee_rate
                        ),
                    ),
                    (
                        "Tx Size",
                        format!(
                            "{} bytes ({} in → {} out)",
                            preview.exact_bytes, preview.input_count, preview.output_count
                        ),
                    ),
                    ("Change", change_desc),
                    ("Selection Mode", mode_desc.into()),
                    (
                        "Total Debited",
                        fmt_xsl_sym(preview.send_amount.saturating_add(preview.fee)),
                    ),
                ];

                // SEC-32: show the FULL recipient address (grouped for readability) so the user
                // can verify every character; no implicit external-browser link on click.
                // Intentional exception for pasted legacy addresses: echo the exact unchecksummed
                // characters the user pasted so they can verify against the sender's source, and
                // also display the canonical Bech32m equivalent alongside the checksum warning.
                let grouped_to = group_address_for_display(to);
                let canonical_bech32m = is_legacy_to.then(|| {
                    scruple::crypto::format_address_bech32m(
                        self.network,
                        *recipient_version,
                        recipient_hash,
                    )
                });
                inset_well(ui, p, |ui| {
                    ui.spacing_mut().item_spacing.y = 5.0;
                    ui.label(
                        RichText::new("Pay To — verify every character")
                            .font(FontId::new(12.5, FontFamily::Proportional))
                            .color(p.text_secondary),
                    );
                    ui.add(
                        egui::Label::new(
                            RichText::new(grouped_to.as_str())
                                .font(FontId::new(13.0, FontFamily::Monospace))
                                .color(p.text_primary),
                        )
                        .wrap(),
                    );
                    if let Some(ref bech) = canonical_bech32m {
                        ui.add(
                            egui::Label::new(
                                RichText::new(
                                    "Legacy unchecksummed format — verify every character carefully.",
                                )
                                .font(FontId::new(11.0, FontFamily::Proportional))
                                .color(p.warning),
                            )
                            .wrap(),
                        );
                        ui.add(
                            egui::Label::new(
                                RichText::new(format!("Bech32m equivalent: {bech}"))
                                    .font(FontId::new(11.0, FontFamily::Monospace))
                                    .color(p.text_muted),
                            )
                            .wrap(),
                        );
                    }
                });
                ui.add_space(8.0);

                inset_well(ui, p, |ui| {
                    ui.spacing_mut().item_spacing.y = 7.0;
                    for (i, (k, v)) in rows.iter().enumerate() {
                        let is_total = i + 1 == rows.len();
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(*k)
                                    .font(FontId::new(12.5, FontFamily::Proportional))
                                    .color(p.text_secondary),
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                scruple_label(
                                    ui,
                                    p,
                                    v,
                                    FontId::new(
                                        if is_total { 13.5 } else { 12.0 },
                                        if is_total {
                                            font_bold()
                                        } else {
                                            FontFamily::Monospace
                                        },
                                    ),
                                    if i == 1 { p.success } else { p.text_primary },
                                );
                            });
                        });
                        if i + 1 < rows.len() {
                            hairline(ui, p);
                        }
                    }
                });

                // SEC-18: prominent banner when the fee is unusually large for this send.
                if is_high_fee(preview.fee, preview.send_amount) {
                    ui.add_space(10.0);
                    egui::Frame::new()
                        .fill(p.tint(p.danger))
                        .stroke(Stroke::new(1.0, p.tint_border(p.danger)))
                        .corner_radius(CornerRadius::same(9))
                        .inner_margin(Margin::symmetric(12, 9))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.label(
                                RichText::new(format!(
                                    "High fee warning: this transaction pays {} in fees ({:.2} gr/B), which is more than 5% of the amount sent or above 0.01 {TICKER}. Double-check the fee rate before signing.",
                                    fmt_xsl_sym(preview.fee),
                                    preview.effective_fee_rate,
                                ))
                                .font(FontId::new(12.0, font_semibold()))
                                .color(p.danger),
                            );
                        });
                }

                ui.add_space(12.0);
                ui.checkbox(
                    verified_step,
                    "Step 2: I have verified the recipient address, amount, and network fee",
                );

                ui.add_space(16.0);
                hairline(ui, p);
                ui.add_space(12.0);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    if action_button(
                        ui,
                        p,
                        "Sign & Broadcast",
                        Some(Icon::Send),
                        ButtonTone::Primary,
                        *verified_step,
                        false,
                    )
                    .clicked()
                    {
                        let ver = *recipient_version;
                        let hash = *recipient_hash;
                        let utxos = selected_utxos.clone();
                        let amt_opt = if *send_max {
                            None
                        } else {
                            Some(preview.send_amount)
                        };
                        let rate = *fee_rate;
                        self.do_send_coin_control(ver, hash, utxos, amt_opt, rate, known_used);
                        close = true;
                    }
                    if action_button(ui, p, "Cancel", None, ButtonTone::Secondary, true, false)
                        .clicked()
                    {
                        close = true;
                    }
                });
            }

            Dialog::DeleteWallet { name, path } => {
                let is_open = self
                    .active_wallet
                    .lock()
                    .unwrap()
                    .as_ref()
                    .is_some_and(|aw| aw.path == *path);
                let ecash_dir = scruple::ecash::ecash_sidecar_dir(path);
                let ecash_dir_exists = ecash_dir.exists();
                let open_ecash_grains: u64 = if is_open {
                    self.ecash
                        .snapshot
                        .as_ref()
                        .map(|s| {
                            s.total_available_grains
                                .saturating_add(s.total_pending_change_grains)
                                .saturating_add(s.total_pending_deposit_grains)
                        })
                        .unwrap_or(0)
                } else {
                    0
                };
                let open_unclaimed_outgoing: usize = if is_open {
                    self.ecash
                        .snapshot
                        .as_ref()
                        .map(|s| {
                            s.outgoing_tokens
                                .iter()
                                .filter(|r| {
                                    r.status == scruple::ecash::OutgoingTokenStatus::Unclaimed
                                })
                                .count()
                        })
                        .unwrap_or(0)
                } else {
                    0
                };
                let open_legacy_unclaimed_outgoing: usize = if is_open {
                    self.ecash
                        .snapshot
                        .as_ref()
                        .map(|s| {
                            s.outgoing_tokens
                                .iter()
                                .filter(|r| {
                                    r.status == scruple::ecash::OutgoingTokenStatus::Unclaimed
                                        && r.send_counter.is_none()
                                })
                                .count()
                        })
                        .unwrap_or(0)
                } else {
                    0
                };
                let open_pending_deposits: usize = if is_open {
                    self.ecash
                        .snapshot
                        .as_ref()
                        .map(|s| {
                            s.pending_deposits
                                .iter()
                                .filter(|d| crate::ecash::is_deposit_active(d.state))
                                .count()
                        })
                        .unwrap_or(0)
                } else {
                    0
                };
                let open_pending_sends: usize = if is_open {
                    self.ecash.pending_send_count()
                } else {
                    0
                };

                ui.label(
                    RichText::new(format!(
                        "Are you sure you want to permanently delete '{name}'?\n\
                         Make sure your 24-word recovery phrase is safely backed up first."
                    ))
                    .color(p.text_primary),
                );
                if open_ecash_grains > 0
                    || open_unclaimed_outgoing > 0
                    || open_pending_deposits > 0
                    || open_pending_sends > 0
                {
                    ui.add_space(8.0);
                    let mut parts = Vec::new();
                    if open_ecash_grains > 0 {
                        parts.push(format!(
                            "{} in Spending (eCash)",
                            fmt_xsl_sym(open_ecash_grains)
                        ));
                    }
                    if open_pending_deposits > 0 {
                        parts.push(format!(
                            "{open_pending_deposits} pending deposit quote(s) (NOT auto-recoverable from seed alone)"
                        ));
                    }
                    if open_pending_sends > 0 {
                        parts.push(format!("{open_pending_sends} interrupted pending send(s)"));
                    }
                    if open_unclaimed_outgoing > 0 {
                        if open_legacy_unclaimed_outgoing > 0 {
                            parts.push(format!(
                                "{open_unclaimed_outgoing} unclaimed sent token(s) in Outbox (including {open_legacy_unclaimed_outgoing} legacy token(s) NOT recoverable from seed)"
                            ));
                        } else {
                            parts.push(format!(
                                "{open_unclaimed_outgoing} unclaimed sent token(s) in Outbox"
                            ));
                        }
                    }
                    ui.label(
                        RichText::new(format!(
                            "⚠ This wallet currently holds {}. Deleting it will also permanently \
                             remove its local eCash sidecar directory (pending deposit quote IDs, \
                             transaction history, and encrypted outbox token records — including \
                             any legacy/pre-upgrade bearer secrets that cannot be recovered from \
                             your 24-word seed).",
                            parts.join(", ")
                        ))
                        .font(FontId::new(12.5, font_semibold()))
                        .color(p.danger),
                    );
                } else if ecash_dir_exists {
                    ui.add_space(8.0);
                    ui.label(
                        RichText::new(
                            "This will also permanently delete the wallet's local eCash sidecar \
                             directory (.ecash/) containing pending deposit quote IDs, Spending \
                             history, and encrypted outbox token records (including any \
                             legacy/pre-upgrade bearer secrets not recoverable from your 24-word seed).",
                        )
                        .font(FontId::new(12.0, FontFamily::Proportional))
                        .color(p.warning),
                    );
                }
                ui.add_space(8.0);
                inset_well(ui, p, |ui| {
                    ui.label(
                        RichText::new(path.display().to_string())
                            .font(FontId::new(11.5, FontFamily::Monospace))
                            .color(p.text_muted),
                    );
                    if ecash_dir_exists {
                        ui.label(
                            RichText::new(ecash_dir.display().to_string())
                                .font(FontId::new(11.0, FontFamily::Monospace))
                                .color(p.text_muted),
                        );
                    }
                });

                ui.add_space(16.0);
                hairline(ui, p);
                ui.add_space(12.0);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    if action_button(
                        ui,
                        p,
                        "Delete Permanently",
                        Some(Icon::Trash),
                        ButtonTone::Danger,
                        true,
                        false,
                    )
                    .clicked()
                    {
                        if is_open {
                            if !self
                                .ecash
                                .stop_worker_for_rekey(std::time::Duration::from_secs(2))
                            {
                                self.set_err(
                                    "Cannot delete wallet while an eCash background operation is still running; wait a moment and try again.",
                                );
                                close = true;
                            } else {
                                self.close_active_wallet(false);
                                match wallet_store::delete_wallet_files(path) {
                                    Ok(()) => self.set_ok(format!("Deleted wallet '{name}'.")),
                                    Err(e) => self.set_err(format!("Delete failed: {e}")),
                                }
                                self.refresh_wallet_list();
                                close = true;
                            }
                        } else {
                            match wallet_store::delete_wallet_files(path) {
                                Ok(()) => self.set_ok(format!("Deleted wallet '{name}'.")),
                                Err(e) => self.set_err(format!("Delete failed: {e}")),
                            }
                            self.refresh_wallet_list();
                            close = true;
                        }
                    }
                    if action_button(ui, p, "Cancel", None, ButtonTone::Secondary, true, false)
                        .clicked()
                    {
                        close = true;
                    }
                });
            }

            Dialog::Qr {
                address,
                payment_uri,
                amount_grains,
            } => {
                let mut open_url: Option<String> = None;
                let addr_url = explorer::address_url(self.network, address);
                let addr_tip = explorer::explorer_tooltip("address", &addr_url, self.network);
                let qr_payload = payment_uri
                    .as_deref()
                    .unwrap_or(address.as_str())
                    .to_string();
                let payment_uri_clone = payment_uri.clone();
                ui.vertical_centered(|ui| {
                    if let Some(amt) = amount_grains {
                        pill_badge(
                            ui,
                            p,
                            &format!("Requesting {}", fmt_xsl_clean(*amt)),
                            p.accent,
                        );
                        ui.add_space(10.0);
                    }
                    qr_card(ui, p, &qr_payload, 300.0);
                    ui.add_space(12.0);
                    inset_well(ui, p, |ui| {
                        if explorer_link_wrap(
                            ui,
                            p,
                            address.as_str(),
                            FontId::new(11.5, FontFamily::Monospace),
                            p.text_primary,
                            &addr_tip,
                        )
                        .clicked()
                        {
                            open_url = Some(addr_url.clone());
                        }
                    });
                    ui.add_space(12.0);
                    if let Some(uri) = &payment_uri_clone {
                        let copied_uri = self.was_just_copied("modal_qr_uri");
                        if action_button(
                            ui,
                            p,
                            if copied_uri {
                                "Copied Payment Link"
                            } else {
                                "Copy Payment Link"
                            },
                            Some(if copied_uri { Icon::Check } else { Icon::Copy }),
                            ButtonTone::Primary,
                            true,
                            true,
                        )
                        .clicked()
                        {
                            ui.ctx().copy_text(uri.clone());
                            self.mark_copied("modal_qr_uri");
                            self.set_ok("Payment link copied to clipboard.");
                        }
                        ui.add_space(6.0);
                    }
                    let copied_addr = self.was_just_copied(address);
                    if action_button(
                        ui,
                        p,
                        if copied_addr {
                            "Copied Address"
                        } else {
                            "Copy Address"
                        },
                        Some(if copied_addr { Icon::Check } else { Icon::Copy }),
                        if payment_uri_clone.is_some() {
                            ButtonTone::Secondary
                        } else {
                            ButtonTone::Primary
                        },
                        true,
                        true,
                    )
                    .clicked()
                    {
                        ui.ctx().copy_text(address.clone());
                        self.mark_copied(address);
                        self.set_ok("Address copied to clipboard.");
                    }
                    ui.add_space(6.0);
                    if action_button(
                        ui,
                        p,
                        "View on Explorer",
                        Some(Icon::ExternalLink),
                        ButtonTone::Secondary,
                        true,
                        true,
                    )
                    .on_hover_text(&addr_tip)
                    .clicked()
                    {
                        open_url = Some(addr_url);
                    }
                });
                if let Some(url) = open_url {
                    self.open_explorer_url(&url);
                }
            }

            Dialog::EcashTokenQr {
                amount_grains,
                memo,
                token,
                animated_mode,
            } => {
                ui.vertical_centered(|ui| {
                    ui.label(
                        RichText::new(fmt_xsl_clean(*amount_grains))
                            .font(FontId::new(22.0, font_bold()))
                            .color(p.text_primary),
                    );
                    if !memo.is_empty() {
                        ui.add_space(2.0);
                        ui.label(
                            RichText::new(memo.as_str())
                                .font(FontId::new(13.0, FontFamily::Proportional))
                                .color(p.text_secondary),
                        );
                    }
                    ui.add_space(10.0);
                    adaptive_qr_card(ui, p, token.as_str(), 340.0, *animated_mode, None);
                    if token.len() > ADAPTIVE_QR_ANIMATED_OPT_IN_CHARS
                        && token.len() <= scruple::multisig_qr::MAX_SINGLE_QR_CHARS
                    {
                        ui.add_space(6.0);
                        if ui
                            .checkbox(
                                animated_mode,
                                "Animated QR mode (larger modules for desktop webcams)",
                            )
                            .changed()
                        {
                            self.ecash.send_qr_animated = *animated_mode;
                        }
                    }
                    ui.add_space(12.0);
                    let copied = self.was_just_copied("modal_ecash_qr_copy");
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
                        self.mark_copied("modal_ecash_qr_copy");
                        self.set_ok("Payment copied to clipboard.");
                    }
                    ui.add_space(6.0);
                    if action_button(ui, p, "Done", None, ButtonTone::Secondary, true, true)
                        .clicked()
                    {
                        close = true;
                    }
                });
            }

            Dialog::MultisigSyncQr {
                title: inner_title,
                subtitle: inner_subtitle,
                payload,
                security_code,
            } => {
                ui.vertical_centered(|ui| {
                    ui.label(
                        RichText::new(inner_title.as_str())
                            .font(FontId::new(15.0, font_bold()))
                            .color(p.text_primary),
                    );
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(inner_subtitle.as_str())
                            .font(FontId::new(12.0, FontFamily::Proportional))
                            .color(p.text_secondary),
                    );
                    ui.add_space(12.0);
                    if payload.len() <= scruple::multisig_qr::MAX_SINGLE_QR_CHARS {
                        let qr_px = if payload.len() > 500 { 340.0 } else { 250.0 };
                        qr_card(ui, p, payload, qr_px);
                    } else if let Ok(frames) = scruple::multisig_qr::encode_chunked_qr(
                        payload,
                        scruple::multisig_qr::DEFAULT_QR_CHUNK_CHARS,
                    ) {
                        let t = ui.input(|i| i.time);
                        let frame_idx = ((t / 0.36) as usize) % frames.len().max(1);
                        ui.ctx()
                            .request_repaint_after(std::time::Duration::from_millis(360));
                        qr_card(ui, p, &frames[frame_idx], 280.0);
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(format!(
                                "Animated QR · Frame {} / {} — for fastest sync, Copy Code below or use Backup Vault Config (.json)",
                                frame_idx + 1,
                                frames.len()
                            ))
                            .font(FontId::new(11.0, FontFamily::Proportional))
                            .color(p.text_muted),
                        );
                    } else {
                        ui.label(
                            RichText::new(
                                "Payload too large for QR — use Copy Code below or export .scruple-vault.json from Vault Details.",
                            )
                            .font(FontId::new(12.0, FontFamily::Proportional))
                            .color(p.warning),
                        );
                    }
                    if let Some(code) = security_code {
                        ui.add_space(12.0);
                        inset_well(ui, p, |ui| {
                            ui.vertical_centered(|ui| {
                                ui.label(
                                    RichText::new("VAULT SECURITY CODE")
                                        .font(FontId::new(10.5, font_semibold()))
                                        .color(p.text_muted),
                                );
                                ui.add_space(2.0);
                                ui.label(
                                    RichText::new(code.as_str())
                                        .font(FontId::new(22.0, FontFamily::Monospace))
                                        .color(p.accent),
                                );
                            });
                        });
                    }
                    ui.add_space(12.0);
                    if action_button(
                        ui,
                        p,
                        "Copy Code",
                        Some(Icon::Copy),
                        ButtonTone::Primary,
                        true,
                        true,
                    )
                    .clicked()
                    {
                        ui.ctx().copy_text(payload.clone());
                        self.set_ok("Copied public pairing code to clipboard.");
                    }
                    ui.add_space(6.0);
                    if action_button(ui, p, "Done", None, ButtonTone::Secondary, true, true)
                        .clicked()
                    {
                        close = true;
                    }
                });
            }

            Dialog::TxDetail { entry } => {
                let mut open_url: Option<String> = None;
                let kind_col = match entry.kind {
                    HistoryKind::Mined => p.warning,
                    HistoryKind::Received => p.success,
                    HistoryKind::Sent => p.danger,
                    HistoryKind::SelfTransfer => p.info,
                };
                let tx_explorer_url = explorer::tx_url(self.network, &entry.txid_hex);
                let tx_tip =
                    explorer::explorer_tooltip("transaction", &tx_explorer_url, self.network);
                egui::ScrollArea::vertical()
                    .id_salt("tx_detail_scroll")
                    .max_height(460.0)
                    .show(ui, |ui| {
                        inset_well(ui, p, |ui| {
                            egui::Grid::new("tx_detail_grid")
                                .num_columns(2)
                                .spacing([14.0, 8.0])
                                .show(ui, |ui| {
                                    ui.label(RichText::new("TxID").color(p.text_muted));
                                    ui.horizontal(|ui| {
                                        if explorer_link(
                                            ui,
                                            p,
                                            &short(&entry.txid_hex, 16),
                                            FontId::new(11.5, FontFamily::Monospace),
                                            p.text_primary,
                                            &tx_tip,
                                        )
                                        .clicked()
                                        {
                                            open_url = Some(tx_explorer_url.clone());
                                        }
                                        if small_pill_button(ui, p, "Copy", Some(Icon::Copy), None)
                                            .clicked()
                                        {
                                            ui.ctx().copy_text(entry.txid_hex.clone());
                                            self.set_ok("TxID copied.");
                                        }
                                    });
                                    ui.end_row();

                                    if !entry.wtxid_hex.is_empty() {
                                        ui.label(RichText::new("WtxID").color(p.text_muted));
                                        ui.horizontal(|ui| {
                                            ui.label(
                                                RichText::new(short(&entry.wtxid_hex, 18))
                                                    .font(FontId::new(11.5, FontFamily::Monospace)),
                                            );
                                            if small_pill_button(
                                                ui,
                                                p,
                                                "Copy",
                                                Some(Icon::Copy),
                                                None,
                                            )
                                            .clicked()
                                            {
                                                ui.ctx().copy_text(entry.wtxid_hex.clone());
                                                self.set_ok("WtxID copied.");
                                            }
                                        });
                                        ui.end_row();
                                    }

                                    ui.label(RichText::new("Type").color(p.text_muted));
                                    pill_badge(ui, p, entry.kind.label(), kind_col);
                                    ui.end_row();

                                    ui.label(RichText::new("Amount").color(p.text_muted));
                                    scruple_label(
                                        ui,
                                        p,
                                        &fmt_xsl_sym(entry.amount),
                                        FontId::new(12.5, FontFamily::Monospace),
                                        p.text_primary,
                                    );
                                    ui.end_row();

                                    ui.label(RichText::new("Net Movement").color(p.text_muted));
                                    scruple_label(
                                        ui,
                                        p,
                                        &format!("{} {TICKER}", fmt_xsl_signed(entry.net_amount)),
                                        FontId::new(12.5, FontFamily::Monospace),
                                        kind_col,
                                    );
                                    ui.end_row();

                                    ui.label(RichText::new("Fee").color(p.text_muted));
                                    scruple_label(
                                        ui,
                                        p,
                                        &format!(
                                            "{} grains ({})",
                                            fmt_grains(entry.fee),
                                            fmt_xsl_sym(entry.fee)
                                        ),
                                        FontId::new(12.0, FontFamily::Monospace),
                                        p.text_primary,
                                    );
                                    ui.end_row();

                                    if entry.bytes > 0 {
                                        ui.label(RichText::new("Size").color(p.text_muted));
                                        ui.monospace(format!("{} bytes", entry.bytes));
                                        ui.end_row();
                                    }

                                    ui.label(RichText::new("Block").color(p.text_muted));
                                    match entry.height {
                                        Some(h) => {
                                            let blk_url =
                                                explorer::block_height_url(self.network, h);
                                            let blk_tip = explorer::explorer_tooltip(
                                                &format!("block #{h}"),
                                                &blk_url,
                                                self.network,
                                            );
                                            ui.horizontal(|ui| {
                                                if explorer_link(
                                                    ui,
                                                    p,
                                                    &format!("#{h}"),
                                                    FontId::new(12.0, FontFamily::Monospace),
                                                    p.accent,
                                                    &blk_tip,
                                                )
                                                .clicked()
                                                {
                                                    open_url = Some(blk_url);
                                                }
                                                ui.label(
                                                    RichText::new(format!(
                                                        "· {} confs · {}",
                                                        entry.confirmations,
                                                        fmt_time(entry.timestamp)
                                                    ))
                                                    .color(p.text_secondary),
                                                );
                                            });
                                        }
                                        None if entry.confirmed => {
                                            ui.label("Confirmed (pruned)");
                                        }
                                        None => {
                                            ui.label("Unconfirmed (mempool)");
                                        }
                                    }
                                    ui.end_row();

                                    ui.label(RichText::new("Coinbase").color(p.text_muted));
                                    ui.label(if entry.coinbase { "Yes" } else { "No" });
                                    ui.end_row();
                                });
                        });

                        if !entry.wallet_inputs.is_empty() {
                            section_heading(ui, p, "Your Inputs");
                            for inp in &entry.wallet_inputs {
                                let blk_url =
                                    explorer::block_height_url(self.network, inp.outpoint.height);
                                let blk_tip = explorer::explorer_tooltip(
                                    &format!("block #{}", inp.outpoint.height),
                                    &blk_url,
                                    self.network,
                                );
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 10.0;
                                    if explorer_link(
                                        ui,
                                        p,
                                        &outpoint_key(&inp.outpoint),
                                        FontId::new(12.0, FontFamily::Monospace),
                                        p.text_secondary,
                                        &blk_tip,
                                    )
                                    .clicked()
                                    {
                                        open_url = Some(blk_url);
                                    }
                                    scruple_label(
                                        ui,
                                        p,
                                        &fmt_xsl_sym(inp.amount),
                                        FontId::new(12.0, FontFamily::Monospace),
                                        p.text_secondary,
                                    );
                                });
                            }
                        }
                        if !entry.wallet_outputs.is_empty() {
                            section_heading(ui, p, "Wallet Outputs");
                            for o in &entry.wallet_outputs {
                                let addr_opt = crate::format_history_output_addr(
                                    self.network,
                                    &entry.output_addrs,
                                    o.out_index,
                                );
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 10.0;
                                    ui.label(
                                        RichText::new(format!("#{}", o.out_index))
                                            .font(FontId::new(12.0, FontFamily::Monospace))
                                            .color(p.text_muted),
                                    );
                                    if let Some(addr) = &addr_opt {
                                        let addr_url = explorer::address_url(self.network, addr);
                                        let addr_tip = explorer::explorer_tooltip(
                                            "address",
                                            &addr_url,
                                            self.network,
                                        );
                                        if explorer_link(
                                            ui,
                                            p,
                                            &short(addr, 12),
                                            FontId::new(12.0, FontFamily::Monospace),
                                            p.success,
                                            &addr_tip,
                                        )
                                        .clicked()
                                        {
                                            open_url = Some(addr_url);
                                        }
                                    } else {
                                        ui.label(
                                            RichText::new(short(&o.addr_hash, 12))
                                                .font(FontId::new(12.0, FontFamily::Monospace))
                                                .color(p.text_muted),
                                        );
                                    }
                                    scruple_label(
                                        ui,
                                        p,
                                        &fmt_xsl_sym(o.amount),
                                        FontId::new(12.0, FontFamily::Monospace),
                                        p.success,
                                    );
                                });
                            }
                        }
                        if !entry.external_outputs.is_empty() {
                            section_heading(ui, p, "External Outputs");
                            for o in &entry.external_outputs {
                                let addr_opt = crate::format_history_output_addr(
                                    self.network,
                                    &entry.output_addrs,
                                    o.out_index,
                                );
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 10.0;
                                    ui.label(
                                        RichText::new(format!("#{}", o.out_index))
                                            .font(FontId::new(12.0, FontFamily::Monospace))
                                            .color(p.text_muted),
                                    );
                                    if let Some(addr) = &addr_opt {
                                        let addr_url = explorer::address_url(self.network, addr);
                                        let addr_tip = explorer::explorer_tooltip(
                                            "address",
                                            &addr_url,
                                            self.network,
                                        );
                                        if explorer_link(
                                            ui,
                                            p,
                                            &short(addr, 12),
                                            FontId::new(12.0, FontFamily::Monospace),
                                            p.text_secondary,
                                            &addr_tip,
                                        )
                                        .clicked()
                                        {
                                            open_url = Some(addr_url);
                                        }
                                    } else {
                                        ui.label(
                                            RichText::new(short(&o.addr_hash, 12))
                                                .font(FontId::new(12.0, FontFamily::Monospace))
                                                .color(p.text_muted),
                                        );
                                    }
                                    scruple_label(
                                        ui,
                                        p,
                                        &fmt_xsl_sym(o.amount),
                                        FontId::new(12.0, FontFamily::Monospace),
                                        p.text_secondary,
                                    );
                                });
                            }
                        }
                        ui.add_space(12.0);
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = 8.0;
                            if action_button(
                                ui,
                                p,
                                "View on Explorer",
                                Some(Icon::ExternalLink),
                                ButtonTone::Primary,
                                true,
                                false,
                            )
                            .on_hover_text(&tx_tip)
                            .clicked()
                            {
                                open_url = Some(tx_explorer_url);
                            }
                            if !entry.raw_hex.is_empty()
                                && action_button(
                                    ui,
                                    p,
                                    "Copy Raw Tx Hex",
                                    Some(Icon::Copy),
                                    ButtonTone::Secondary,
                                    true,
                                    false,
                                )
                                .clicked()
                            {
                                ui.ctx().copy_text(entry.raw_hex.clone());
                                self.set_ok("Raw transaction hex copied.");
                            }
                        });
                    });
                if let Some(url) = open_url {
                    self.open_explorer_url(&url);
                }
            }
        });

        if next.is_some() || close || dismissed {
            dialog.zeroize_secrets();
        }
        self.dialog = if let Some(d) = next {
            Some(d)
        } else if close || dismissed {
            None
        } else {
            Some(dialog)
        };
    }
}

/// Outcome of recovering an interrupted crash-atomic L1 + eCash passphrase rekey from the UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PendingRekeyRecoveryOutcome {
    NoPendingMarker,
    RolledForward { message: String },
    CleanedStaleStaging { message: String },
}

/// Inspect and recover any pending L1 + eCash rekey journal left behind by a prior crash,
/// returning user-facing recovery guidance.
pub(crate) fn recover_pending_rekey_for_ui(
    wallet_path: &std::path::Path,
) -> Result<PendingRekeyRecoveryOutcome, String> {
    if !scruple::ecash::session::has_pending_rekey(wallet_path) {
        return Ok(PendingRekeyRecoveryOutcome::NoPendingMarker);
    }
    match scruple::ecash::session::recover_pending_rekey(wallet_path) {
        Ok(scruple::wallet::RekeyRecoveryStatus::None) => {
            Ok(PendingRekeyRecoveryOutcome::NoPendingMarker)
        }
        Ok(scruple::wallet::RekeyRecoveryStatus::CleanedStaleStaging) => {
            Ok(PendingRekeyRecoveryOutcome::CleanedStaleStaging {
                message: "Cleaned up an interrupted pre-commit encryption attempt. Your wallet and Spending (eCash) remain safely on the previous passphrase; you can retry encrypting now.".into(),
            })
        }
        Ok(scruple::wallet::RekeyRecoveryStatus::RolledForward) => {
            Ok(PendingRekeyRecoveryOutcome::RolledForward {
                message: "Recovered an interrupted passphrase change: your wallet and Spending (eCash) files were rolled forward to the new passphrase. Close and reopen this wallet with the new passphrase before changing encryption again.".into(),
            })
        }
        Err(e) => {
            let journal = scruple::wallet::wallet_rekey_journal_path(wallet_path);
            Err(format!(
                "Failed to recover interrupted encryption ({e}). Keep the recovery journal at {} intact, close any other Scruple CLI/GUI instance using this wallet, and reopen the wallet or retry recovery.",
                journal.display()
            ))
        }
    }
}

/// Crash-atomically encrypt/rekey the active L1 wallet and all associated eCash sidecar
/// directories via the persistent rekey journal (`rekey_wallet_and_ecash_passphrase`).
pub(crate) fn encrypt_active_wallet_atomic(
    aw: &mut ActiveWallet,
    new_pass: Zeroizing<String>,
) -> Result<usize, String> {
    if scruple::ecash::session::has_pending_rekey(&aw.path) {
        match recover_pending_rekey_for_ui(&aw.path)? {
            PendingRekeyRecoveryOutcome::RolledForward { message } => {
                return Err(message);
            }
            PendingRekeyRecoveryOutcome::NoPendingMarker
            | PendingRekeyRecoveryOutcome::CleanedStaleStaging { .. } => {}
        }
    }

    let old_pass = aw.passphrase.clone();
    let old_pass_str = old_pass.as_deref().map(String::as_str);
    match scruple::ecash::session::rekey_wallet_and_ecash_passphrase(
        &aw.path,
        &aw.wallet,
        old_pass_str,
        Some(new_pass.as_str()),
    ) {
        Ok(rekeyed_dirs) => {
            aw.encrypted = true;
            aw.passphrase = Some(new_pass);
            Ok(rekeyed_dirs)
        }
        Err(e) => {
            if scruple::ecash::session::has_pending_rekey(&aw.path) {
                let journal = scruple::wallet::wallet_rekey_journal_path(&aw.path);
                Err(format!(
                    "Passphrase change was interrupted mid-commit: {e}. A recovery journal remains at {}. Close any other Scruple instance and click 'Recover Interrupted Encryption' (or reopen the wallet) to roll forward safely.",
                    journal.display()
                ))
            } else {
                Err(format!(
                    "Failed to encrypt wallet & Spending (eCash) storage (no changes committed): {e}"
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sec11_blank_passphrase_requires_explicit_ack() {
        assert!(!blank_passphrase_ack_ok("", false));
        assert!(blank_passphrase_ack_ok("", true));
        assert!(blank_passphrase_ack_ok("hunter2", false));
        assert!(blank_passphrase_ack_ok("hunter2", true));
    }

    #[test]
    fn sec32_full_address_grouping_preserves_every_character() {
        let addr = "xsl1qpzry9x8gf2tvdw0s3jn54khce6mua7lqpzry9x8gf2tvdw0s3jn54khce6m";
        let grouped = group_address_for_display(addr);
        assert_eq!(grouped.replace(' ', ""), addr);
        assert!(grouped.starts_with("xsl1 qpzr y9x8 "));
        assert!(grouped.split(' ').all(|g| g.chars().count() <= 4));
        assert_eq!(group_address_for_display("  abc  "), "abc");
        assert_eq!(group_address_for_display(""), "");
    }

    #[test]
    fn l2_encrypt_active_wallet_atomic_and_pending_journal_recovery_guidance() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let tmp_dir = std::env::temp_dir().join(format!(
            "scruple-gui-l2-test-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&tmp_dir).expect("create temp dir");
        let wallet_path = tmp_dir.join("gui-l2-test.json");
        let (wallet, _) = scruple::wallet::Wallet::create_new();
        wallet.save(&wallet_path).expect("save plaintext wallet");
        let lock = scruple::wallet::WalletFileLock::acquire(&wallet_path).expect("acquire lock");
        let mut aw = ActiveWallet {
            name: "gui-l2-test".into(),
            path: wallet_path.clone(),
            encrypted: false,
            passphrase: None,
            wallet,
            _lock: lock,
        };

        // 1. Clean atomic encryption succeeds, leaves no pending journal, and wallet unlocks with new pass.
        encrypt_active_wallet_atomic(&mut aw, Zeroizing::new("pass-one".into()))
            .expect("atomic encrypt");
        assert!(aw.encrypted);
        assert_eq!(aw.passphrase_str(), Some("pass-one"));
        assert!(!scruple::ecash::session::has_pending_rekey(&wallet_path));
        assert!(scruple::wallet::Wallet::is_encrypted_file(&wallet_path).unwrap());
        scruple::wallet::Wallet::load_encrypted(&wallet_path, "pass-one")
            .expect("decrypt with new passphrase");

        // 2. Simulate an interrupted pre-commit journal ("preparing") -> recover_pending_rekey_for_ui
        //    cleans stale staging and reports clear recovery guidance, allowing subsequent rekey.
        let journal_path = scruple::wallet::wallet_rekey_journal_path(&wallet_path);
        let stale_staged = tmp_dir.join(".gui-l2-test.json.rekey-new.stale");
        std::fs::write(&stale_staged, b"partial-write").unwrap();
        let preparing_json = serde_json::json!({
            "version": 1,
            "phase": "preparing",
            "entries": [{
                "staged_path": stale_staged,
                "target_path": wallet_path,
                "blake3_hex": hex::encode(scruple::crypto::blake3_domain(b"", b"partial-write")),
            }],
            "staging_dirs": []
        });
        std::fs::write(&journal_path, preparing_json.to_string()).unwrap();
        assert!(scruple::ecash::session::has_pending_rekey(&wallet_path));

        let outcome = recover_pending_rekey_for_ui(&wallet_path).expect("recover preparing");
        assert!(matches!(
            outcome,
            PendingRekeyRecoveryOutcome::CleanedStaleStaging { .. }
        ));
        assert!(!scruple::ecash::session::has_pending_rekey(&wallet_path));
        assert!(!stale_staged.exists());

        // 3. Simulate an interrupted post-commit journal ("committing") -> encrypt_active_wallet_atomic
        //    rolls forward and surfaces explicit reopen guidance instead of overwriting!
        let staged_new = tmp_dir.join(".gui-l2-test.json.rekey-new.committed");
        aw.wallet
            .save_encrypted(&staged_new, "pass-two")
            .expect("write staged encrypted wallet");
        let staged_bytes = std::fs::read(&staged_new).unwrap();
        let committing_json = serde_json::json!({
            "version": 1,
            "phase": "committing",
            "entries": [{
                "staged_path": staged_new,
                "target_path": wallet_path,
                "blake3_hex": hex::encode(scruple::crypto::blake3_domain(b"", &staged_bytes)),
            }],
            "staging_dirs": []
        });
        std::fs::write(&journal_path, committing_json.to_string()).unwrap();
        assert!(scruple::ecash::session::has_pending_rekey(&wallet_path));

        let err =
            encrypt_active_wallet_atomic(&mut aw, Zeroizing::new("pass-three".into())).unwrap_err();
        assert!(
            err.contains("rolled forward") && err.contains("reopen"),
            "expected clear reopen guidance on RolledForward, got: {err}"
        );
        assert!(!scruple::ecash::session::has_pending_rekey(&wallet_path));
        // Disk wallet was cleanly rolled forward to "pass-two" (not overwritten with "pass-three")!
        scruple::wallet::Wallet::load_encrypted(&wallet_path, "pass-two")
            .expect("wallet rolled forward to pass-two");

        drop(aw);
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
