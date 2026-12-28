//! Inline right-hand Master–Detail inspector panels for Transactions, Coins (UTXOs),
//! and HD Addresses in `scruple-gui`.

use std::collections::{HashMap, HashSet};

use eframe::egui::{self, Align, Color32, FontFamily, FontId, Layout, RichText, Ui, Vec2};

use scruple::crypto::format_address_bech32m;
use scruple::rpc::SpendableUtxo;

use crate::explorer;
use crate::icons::Icon;
use crate::ledger_ui::tabular_xsl_label;
use crate::snapshot::{ChainTxHistoryRow, HistoryKind};
use crate::theme::{font_bold, font_semibold, Palette};
use crate::ui_kit::{
    action_button, card, card_eyebrow, explorer_link, explorer_link_wrap, hairline, icon_button,
    inset_well, pill_badge, qr_card_clickable, section_heading, small_pill_button, status_pill,
    tx_direction_icon, ButtonTone,
};
use crate::{
    fmt_grains, fmt_time, format_history_output_addr, lookup_address_label, outpoint_key, short,
    Dialog, ScrupleApp, Tab,
};

pub(crate) enum CoinInspectorAction {
    None,
    Close,
    MutatedWallet { msg: String, jump_to_send: bool },
}

impl ScrupleApp {
    /// Right-hand Transaction Inspector panel replacing modal TX detail popups.
    /// Returns `true` when the user closes the inspector.
    pub(crate) fn render_tx_inspector(
        &mut self,
        ui: &mut Ui,
        entry: &ChainTxHistoryRow,
        labels: &HashMap<String, String>,
        maturity: u64,
        p: &Palette,
    ) -> bool {
        let mut close_req = false;
        let mut open_url: Option<String> = None;

        let (dir_icon, kind_col, kind_title) = match entry.kind {
            HistoryKind::Mined => (Icon::Cpu, p.warning, "Mined Block Reward"),
            HistoryKind::Received => (Icon::ArrowDownLeft, p.success, "Received Payment"),
            HistoryKind::Sent => (Icon::ArrowUpRight, p.danger, "Sent Transaction"),
            HistoryKind::SelfTransfer => (Icon::Repeat, p.info, "Self-Transfer / Consolidation"),
        };

        card(ui, p, |ui| {
            // Top bar: Type + Close
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                tx_direction_icon(ui, p, dir_icon, kind_col);
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 1.0;
                    card_eyebrow(ui, p, "Transaction Inspector");
                    ui.label(
                        RichText::new(kind_title)
                            .font(FontId::new(14.5, font_bold()))
                            .color(p.text_primary),
                    );
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if icon_button(ui, p, Icon::Close, 26.0, "Close inspector").clicked() {
                        close_req = true;
                    }
                });
            });

            ui.add_space(10.0);

            // Amount Hero + Status
            let (sign, amt_col) = if entry.net_amount > 0 {
                (Some('+'), p.success)
            } else if entry.net_amount < 0 {
                (Some('-'), p.danger)
            } else {
                (None, p.text_primary)
            };
            tabular_xsl_label(ui, p, entry.net_amount.unsigned_abs(), sign, amt_col, 19.0);
            ui.add_space(4.0);

            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                if !entry.confirmed {
                    status_pill(
                        ui,
                        p,
                        if entry.in_mempool {
                            "Mempool · 0 conf"
                        } else {
                            "Unconfirmed"
                        },
                        p.warning,
                        true,
                    );
                } else if entry.coinbase && entry.confirmations < maturity {
                    status_pill(
                        ui,
                        p,
                        &format!("Maturing {}/{}", entry.confirmations, maturity),
                        p.warning,
                        true,
                    );
                } else {
                    ui.label(
                        RichText::new(format!("Confirmed · {} confirmations", entry.confirmations))
                            .font(FontId::new(12.0, font_semibold()))
                            .color(p.success),
                    );
                }
            });

            ui.add_space(10.0);
            hairline(ui, p);
            ui.add_space(10.0);

            let tx_explorer_url = explorer::tx_url(self.network, &entry.txid_hex);
            let tx_tip = explorer::explorer_tooltip("transaction", &tx_explorer_url, self.network);

            egui::ScrollArea::vertical()
                .id_salt("tx_inspector_scroll")
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 10.0;

                    ui.spacing_mut().item_spacing.y = 6.0;
                    let kv = |ui: &mut Ui, k: &str, v: String, col: Color32| {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(k)
                                    .font(FontId::new(12.0, FontFamily::Proportional))
                                    .color(p.text_muted),
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.label(
                                    RichText::new(v)
                                        .font(FontId::new(12.0, FontFamily::Monospace))
                                        .color(col),
                                );
                            });
                        });
                    };

                    kv(ui, "Timestamp", fmt_time(entry.timestamp), p.text_primary);
                    hairline(ui, p);

                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new("Block")
                                .font(FontId::new(12.0, FontFamily::Proportional))
                                .color(p.text_muted),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            match entry.height {
                                Some(h) => {
                                    let blk_url = explorer::block_height_url(self.network, h);
                                    let blk_tip = explorer::explorer_tooltip(
                                        &format!("block #{h}"),
                                        &blk_url,
                                        self.network,
                                    );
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
                                }
                                None if entry.confirmed => {
                                    ui.label(
                                        RichText::new("Pruned")
                                            .font(FontId::new(12.0, FontFamily::Monospace))
                                            .color(p.text_muted),
                                    );
                                }
                                None => {
                                    ui.label(
                                        RichText::new("Mempool")
                                            .font(FontId::new(12.0, FontFamily::Monospace))
                                            .color(p.warning),
                                    );
                                }
                            }
                        });
                    });

                    if !(entry.coinbase && entry.fee == 0) {
                        hairline(ui, p);
                        let rate = if entry.bytes > 0 {
                            format!(" ({:.2} gr/B)", entry.fee as f64 / entry.bytes as f64)
                        } else {
                            String::new()
                        };
                        kv(
                            ui,
                            "Fee",
                            format!("{} gr{rate}", fmt_grains(entry.fee)),
                            p.text_secondary,
                        );
                    }
                    if entry.amount != entry.net_amount.unsigned_abs() {
                        hairline(ui, p);
                        kv(
                            ui,
                            "Gross Amount",
                            crate::fmt_xsl_sym(entry.amount),
                            p.text_secondary,
                        );
                    }
                    if entry.bytes > 0 {
                        hairline(ui, p);
                        kv(
                            ui,
                            "Size",
                            format!("{} bytes", entry.bytes),
                            p.text_secondary,
                        );
                    }
                    if !entry.wtxid_hex.is_empty() {
                        hairline(ui, p);
                        kv(ui, "WtxID", short(&entry.wtxid_hex, 10), p.text_muted);
                    }

                    // Full TxID
                    card_eyebrow(ui, p, "Transaction ID");
                    inset_well(ui, p, |ui| {
                        if explorer_link_wrap(
                            ui,
                            p,
                            &entry.txid_hex,
                            FontId::new(11.5, FontFamily::Monospace),
                            p.text_primary,
                            &tx_tip,
                        )
                        .clicked()
                        {
                            open_url = Some(tx_explorer_url.clone());
                        }
                    });

                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        let copied_tx = self.was_just_copied(&entry.txid_hex);
                        if small_pill_button(
                            ui,
                            p,
                            if copied_tx { "Copied" } else { "Copy TxID" },
                            Some(if copied_tx { Icon::Check } else { Icon::Copy }),
                            if copied_tx { Some(p.success) } else { None },
                        )
                        .clicked()
                        {
                            ui.ctx().copy_text(entry.txid_hex.clone());
                            self.mark_copied(&entry.txid_hex);
                            self.set_ok("TxID copied.");
                        }
                        if !entry.wtxid_hex.is_empty() {
                            let copied_wtx = self.was_just_copied(&entry.wtxid_hex);
                            if small_pill_button(
                                ui,
                                p,
                                if copied_wtx {
                                    "Copied WtxID"
                                } else {
                                    "Copy WtxID"
                                },
                                Some(if copied_wtx { Icon::Check } else { Icon::Copy }),
                                if copied_wtx { Some(p.success) } else { None },
                            )
                            .clicked()
                            {
                                ui.ctx().copy_text(entry.wtxid_hex.clone());
                                self.mark_copied(&entry.wtxid_hex);
                                self.set_ok("WtxID copied.");
                            }
                        }
                        if small_pill_button(
                            ui,
                            p,
                            "Explorer",
                            Some(Icon::ExternalLink),
                            Some(p.accent),
                        )
                        .on_hover_text(&tx_tip)
                        .clicked()
                        {
                            open_url = Some(tx_explorer_url);
                        }
                        if !entry.raw_hex.is_empty()
                            && small_pill_button(ui, p, "Raw Hex", Some(Icon::Copy), None).clicked()
                        {
                            ui.ctx().copy_text(entry.raw_hex.clone());
                            self.set_ok("Raw transaction hex copied.");
                        }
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
                                if explorer_link(
                                    ui,
                                    p,
                                    &outpoint_key(&inp.outpoint),
                                    FontId::new(11.5, FontFamily::Monospace),
                                    p.text_secondary,
                                    &blk_tip,
                                )
                                .clicked()
                                {
                                    open_url = Some(blk_url);
                                }
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    tabular_xsl_label(
                                        ui,
                                        p,
                                        inp.amount,
                                        None,
                                        p.text_secondary,
                                        11.5,
                                    );
                                });
                            });
                        }
                    }

                    if !entry.wallet_outputs.is_empty() {
                        section_heading(ui, p, "Wallet Outputs");
                        for o in &entry.wallet_outputs {
                            let addr_opt = format_history_output_addr(
                                self.network,
                                &entry.output_addrs,
                                o.out_index,
                            );
                            let addr_lbl = addr_opt
                                .as_deref()
                                .and_then(|addr| lookup_address_label(labels, self.network, addr));
                            ui.horizontal(|ui| {
                                ui.vertical(|ui| {
                                    ui.spacing_mut().item_spacing.y = 1.0;
                                    if let Some(l) = addr_lbl {
                                        ui.label(
                                            RichText::new(l)
                                                .font(FontId::new(11.5, font_semibold()))
                                                .color(p.text_primary),
                                        );
                                    }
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
                                            &short(addr, 10),
                                            FontId::new(11.5, FontFamily::Monospace),
                                            p.success,
                                            &addr_tip,
                                        )
                                        .clicked()
                                        {
                                            open_url = Some(addr_url);
                                        }
                                    } else {
                                        ui.label(
                                            RichText::new(short(&o.addr_hash, 10))
                                                .font(FontId::new(11.5, FontFamily::Monospace))
                                                .color(p.text_muted),
                                        );
                                    }
                                });
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    tabular_xsl_label(ui, p, o.amount, None, p.success, 11.5);
                                });
                            });
                        }
                    }

                    if !entry.external_outputs.is_empty() {
                        section_heading(ui, p, "External Outputs");
                        for o in &entry.external_outputs {
                            let addr_opt = format_history_output_addr(
                                self.network,
                                &entry.output_addrs,
                                o.out_index,
                            );
                            ui.horizontal(|ui| {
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
                                        &short(addr, 10),
                                        FontId::new(11.5, FontFamily::Monospace),
                                        p.text_secondary,
                                        &addr_tip,
                                    )
                                    .clicked()
                                    {
                                        open_url = Some(addr_url);
                                    }
                                } else {
                                    ui.label(
                                        RichText::new(short(&o.addr_hash, 10))
                                            .font(FontId::new(11.5, FontFamily::Monospace))
                                            .color(p.text_muted),
                                    );
                                }
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    tabular_xsl_label(
                                        ui,
                                        p,
                                        o.amount,
                                        None,
                                        p.text_secondary,
                                        11.5,
                                    );
                                });
                            });
                        }
                    }
                });
        });

        if let Some(url) = open_url {
            self.open_explorer_url(&url);
        }
        close_req
    }

    /// Right-hand Coin (UTXO) Inspector panel for labeling, freezing, and single-coin spending.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn render_coin_inspector(
        &mut self,
        ui: &mut Ui,
        s: &SpendableUtxo,
        frozen: bool,
        pending: bool,
        maturity: u64,
        next_height: u64,
        p: &Palette,
    ) -> CoinInspectorAction {
        let mut outcome = CoinInspectorAction::None;
        let mut open_url: Option<String> = None;
        let op = s.outpoint;
        let key = outpoint_key(&op);
        let addr_str = format_address_bech32m(
            self.network,
            s.utxo.output.addr_version,
            &s.utxo.output.addr_hash,
        );

        card(ui, p, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                tx_direction_icon(
                    ui,
                    p,
                    if frozen { Icon::Snowflake } else { Icon::Coins },
                    if frozen {
                        p.cyan
                    } else if !s.mature {
                        p.warning
                    } else {
                        p.accent
                    },
                );
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 1.0;
                    card_eyebrow(ui, p, "Coin Inspector");
                    ui.label(
                        RichText::new(format!("Outpoint {key}"))
                            .font(FontId::new(14.5, font_bold()))
                            .color(p.text_primary),
                    );
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if icon_button(ui, p, Icon::Close, 26.0, "Close inspector").clicked() {
                        outcome = CoinInspectorAction::Close;
                    }
                });
            });

            ui.add_space(8.0);
            let amt_col = if frozen {
                p.cyan
            } else if !s.mature {
                p.warning
            } else if pending {
                p.info
            } else {
                p.success
            };
            tabular_xsl_label(ui, p, s.utxo.output.amount, None, amt_col, 19.0);
            ui.label(
                RichText::new(format!("{} grains", fmt_grains(s.utxo.output.amount)))
                    .font(FontId::new(11.5, FontFamily::Monospace))
                    .color(p.text_muted),
            );
            ui.add_space(6.0);

            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                if frozen {
                    pill_badge(ui, p, "Frozen", p.cyan);
                }
                if !s.mature {
                    let rem = op
                        .height
                        .saturating_add(maturity)
                        .saturating_sub(next_height);
                    pill_badge(ui, p, &format!("Immature · {rem} blk left"), p.warning);
                }
                if pending {
                    pill_badge(ui, p, "Pending Spend", p.info);
                }
                if !frozen && s.mature && !pending {
                    ui.label(
                        RichText::new("Spendable")
                            .font(FontId::new(12.0, font_semibold()))
                            .color(p.success),
                    );
                }
                if s.utxo.is_coinbase {
                    pill_badge(ui, p, "Coinbase", p.text_secondary);
                }
            });

            ui.add_space(10.0);
            hairline(ui, p);
            ui.add_space(10.0);

            card_eyebrow(ui, p, "Coin Label (Saved Locally)");
            ui.add_space(4.0);
            if self.inline_label_cell(ui, &key, "Add a note for this UTXO…", f32::INFINITY) {
                outcome = CoinInspectorAction::MutatedWallet {
                    msg: format!("Updated label for {key}"),
                    jump_to_send: false,
                };
            }
            ui.add_space(10.0);

            let blk_url = explorer::block_height_url(self.network, op.height);
            let blk_tip = explorer::explorer_tooltip(
                &format!("block #{}", op.height),
                &blk_url,
                self.network,
            );
            let addr_url = explorer::address_url(self.network, &addr_str);
            let addr_tip = explorer::explorer_tooltip("address", &addr_url, self.network);

            ui.horizontal(|ui| {
                ui.label(RichText::new("Block").color(p.text_muted));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if explorer_link(
                        ui,
                        p,
                        &format!("#{}", op.height),
                        FontId::new(12.0, FontFamily::Monospace),
                        p.accent,
                        &blk_tip,
                    )
                    .clicked()
                    {
                        open_url = Some(blk_url);
                    }
                });
            });
            ui.add_space(6.0);
            card_eyebrow(ui, p, "Holding Address");
            ui.add_space(4.0);
            inset_well(ui, p, |ui| {
                if explorer_link_wrap(
                    ui,
                    p,
                    &addr_str,
                    FontId::new(11.5, FontFamily::Monospace),
                    p.text_primary,
                    &addr_tip,
                )
                .clicked()
                {
                    open_url = Some(addr_url);
                }
            });

            ui.add_space(12.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                let spendable = s.mature && !frozen && !pending;
                if action_button(
                    ui,
                    p,
                    "Spend Coin",
                    Some(Icon::Send),
                    ButtonTone::Primary,
                    spendable,
                    false,
                )
                .on_hover_text("Open Send tab in Coin Control mode spending this UTXO")
                .clicked()
                {
                    self.view.selected_coins = HashSet::from([op]);
                    self.view.use_selected_coins = true;
                    outcome = CoinInspectorAction::MutatedWallet {
                        msg: format!("Selected UTXO {key} for spending."),
                        jump_to_send: true,
                    };
                }

                let freeze_lbl = if frozen { "Unfreeze" } else { "Freeze" };
                if action_button(
                    ui,
                    p,
                    freeze_lbl,
                    Some(Icon::Snowflake),
                    ButtonTone::Secondary,
                    true,
                    false,
                )
                .clicked()
                {
                    {
                        let mut guard = self.active_wallet.lock().unwrap();
                        if let Some(aw) = guard.as_mut() {
                            if frozen {
                                aw.wallet.unfreeze_outpoint(&op);
                                outcome = CoinInspectorAction::MutatedWallet {
                                    msg: format!("Unfroze UTXO {key}"),
                                    jump_to_send: false,
                                };
                            } else {
                                aw.wallet.freeze_outpoint(op);
                                self.view.selected_coins.remove(&op);
                                outcome = CoinInspectorAction::MutatedWallet {
                                    msg: format!("Froze UTXO {key}"),
                                    jump_to_send: false,
                                };
                            }
                        }
                    }
                }
            });
        });

        if let Some(url) = open_url {
            self.open_explorer_url(&url);
        }
        outcome
    }

    /// Right-hand Address Inspector with scannable QR, label editor, and actions.
    /// Returns `(close_inspector, labels_changed)`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn render_address_inspector(
        &mut self,
        ui: &mut Ui,
        idx: Option<u32>,
        is_chg: bool,
        label_key: &str,
        display_address: &str,
        bal: u64,
        count: usize,
        used: bool,
        p: &Palette,
    ) -> (bool, bool) {
        let mut close_req = false;
        let mut labels_changed = false;
        let mut open_url: Option<String> = None;

        card(ui, p, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                tx_direction_icon(
                    ui,
                    p,
                    Icon::Addresses,
                    if is_chg { p.warning } else { p.accent },
                );
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 1.0;
                    card_eyebrow(ui, p, "Address Inspector");
                    let path_lbl = match (idx, is_chg) {
                        (Some(i), false) => format!("Receive HD #{i}"),
                        (Some(i), true) => format!("Change HD #{i}"),
                        (None, _) => "Imported Address".into(),
                    };
                    ui.label(
                        RichText::new(path_lbl)
                            .font(FontId::new(14.5, font_bold()))
                            .color(p.text_primary),
                    );
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if icon_button(ui, p, Icon::Close, 26.0, "Close inspector").clicked() {
                        close_req = true;
                    }
                });
            });

            let mut enlarge_qr = false;
            ui.add_space(10.0);
            ui.vertical_centered(|ui| {
                if qr_card_clickable(ui, p, display_address, 178.0, "Click to enlarge QR code") {
                    enlarge_qr = true;
                }
            });
            if enlarge_qr {
                self.dialog = Some(Dialog::Qr {
                    address: display_address.to_string(),
                    payment_uri: None,
                    amount_grains: None,
                });
            }
            ui.add_space(10.0);

            let addr_url = explorer::address_url(self.network, display_address);
            let addr_tip = explorer::explorer_tooltip("address", &addr_url, self.network);
            inset_well(ui, p, |ui| {
                if explorer_link_wrap(
                    ui,
                    p,
                    display_address,
                    FontId::new(11.5, FontFamily::Monospace),
                    p.text_primary,
                    &addr_tip,
                )
                .clicked()
                {
                    open_url = Some(addr_url.clone());
                }
            });

            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                let is_copied = self.was_just_copied(display_address);
                if action_button(
                    ui,
                    p,
                    if is_copied { "Copied" } else { "Copy Address" },
                    Some(if is_copied { Icon::Check } else { Icon::Copy }),
                    ButtonTone::Primary,
                    true,
                    false,
                )
                .clicked()
                {
                    ui.ctx().copy_text(display_address.to_owned());
                    self.mark_copied(display_address);
                    self.set_ok("Address copied to clipboard.");
                }
                if action_button(
                    ui,
                    p,
                    "Explorer",
                    Some(Icon::ExternalLink),
                    ButtonTone::Secondary,
                    true,
                    false,
                )
                .on_hover_text(&addr_tip)
                .clicked()
                {
                    open_url = Some(addr_url);
                }
            });

            ui.add_space(10.0);
            hairline(ui, p);
            ui.add_space(10.0);

            card_eyebrow(ui, p, "Address Label");
            ui.add_space(4.0);
            if self.inline_label_cell(
                ui,
                label_key,
                "Add label (e.g. Pool Payout)…",
                f32::INFINITY,
            ) {
                labels_changed = true;
            }

            ui.add_space(10.0);
            hairline(ui, p);
            ui.add_space(10.0);
            ui.spacing_mut().item_spacing.y = 6.0;
            ui.horizontal(|ui| {
                ui.label(RichText::new("Chain").color(p.text_muted));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(
                        RichText::new(match (idx, is_chg) {
                            (None, _) => "Imported (non-HD)",
                            (Some(_), true) => "Internal Change (odd)",
                            (Some(_), false) => "External Receive (even)",
                        })
                        .color(p.text_primary),
                    );
                });
            });
            hairline(ui, p);
            ui.horizontal(|ui| {
                ui.label(RichText::new("State").color(p.text_muted));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if used {
                        ui.label(RichText::new("Used on chain").color(p.text_secondary));
                    } else {
                        pill_badge(ui, p, "Fresh / Unused", p.success);
                    }
                });
            });
            hairline(ui, p);
            ui.horizontal(|ui| {
                ui.label(RichText::new("Balance").color(p.text_muted));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    tabular_xsl_label(
                        ui,
                        p,
                        bal,
                        None,
                        if bal > 0 { p.success } else { p.text_muted },
                        12.0,
                    );
                });
            });
            if count > 0 {
                hairline(ui, p);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Live UTXOs").color(p.text_muted));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(
                            RichText::new(format!("{count}"))
                                .font(FontId::new(12.0, FontFamily::Monospace))
                                .color(p.text_primary),
                        );
                    });
                });
            }

            if !is_chg {
                ui.add_space(10.0);
                let _ = Vec2::ZERO;
                if small_pill_button(ui, p, "Go to Receive Tab", Some(Icon::Receive), None)
                    .clicked()
                {
                    self.tab = Tab::Receive;
                }
            }
        });

        if let Some(url) = open_url {
            self.open_explorer_url(&url);
        }
        (close_req, labels_changed)
    }
}
