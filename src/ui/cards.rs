use eframe::egui::{self, Color32, CornerRadius, Margin, Pos2, Rect, RichText, Sense, Stroke, Ui, Vec2};

use crate::model::{AppState, RingBuffer};
use crate::ui::theme;

pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.1} GB", b / GB)
    } else if b >= MB {
        format!("{:.0} MB", b / MB)
    } else if b >= KB {
        format!("{:.0} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

pub fn format_bps(bps: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    let b = bps as f64;
    if b >= MB {
        format!("{:.1} MB/s", b / MB)
    } else if b >= KB {
        format!("{:.0} KB/s", b / KB)
    } else {
        format!("{bps} B/s")
    }
}

fn history_stats(history: &RingBuffer<f32, 60>) -> (f32, f32) {
    let mut peak = 0.0f32;
    let mut sum = 0.0f32;
    let mut count = 0usize;
    for val in history.iter_chrono() {
        peak = peak.max(val);
        sum += val;
        count += 1;
    }
    let avg = if count > 0 { sum / count as f32 } else { 0.0 };
    (avg, peak)
}

pub fn render_vital_cards(ui: &mut Ui, state: &AppState) {
    let v = &state.vitals;

    // Single continuous architectural strip (0px corners, top/bottom hairlines, vertical dividers)
    let strip = egui::Frame::NONE
        .fill(theme::BG_SURFACE)
        .corner_radius(CornerRadius::ZERO)
        .inner_margin(Margin::ZERO)
        .show(ui, |ui| {
            ui.columns(5, |cols| {
                // Cell 1: CPU & DPC
                let (cpu_val_color, cpu_fill_color) =
                    if v.cpu_pct >= 85.0 || v.dpc_irq_pct >= 12.0 {
                        (theme::STATUS_ERR, theme::STATUS_ERR)
                    } else if v.cpu_pct >= 60.0 {
                        (theme::STATUS_WARN, theme::STATUS_WARN)
                    } else {
                        (theme::TEXT_PRIMARY, theme::SERIES_NEUTRAL)
                    };
                let (cpu_avg, cpu_peak) = history_stats(&v.cpu_history);
                render_cell(
                    &mut cols[0],
                    "CPU",
                    &format!("{:.1}%", v.cpu_pct),
                    &format!("DPC {:.1}% · {} cores", v.dpc_irq_pct, v.logical_cpus),
                    &format!(
                        "Top: {}",
                        v.top_cpu_name
                            .as_deref()
                            .map(|n| format!("{n} ({:.1}%)", v.top_cpu_pct))
                            .unwrap_or_else(|| "Idle".to_owned())
                    ),
                    cpu_val_color,
                    cpu_fill_color,
                    v.cpu_pct,
                    cpu_peak,
                    100.0,
                    &format!("avg {cpu_avg:.0}%"),
                    &format!("peak {cpu_peak:.0}%"),
                    true,
                    "Total CPU across all processor groups. DPC/IRQ > 10% indicates driver or interrupt stalls.",
                );

                // Cell 2: Memory & Commit
                let mem_max = v.phys_used_pct.max(v.commit_pct);
                let (mem_val_color, mem_fill_color) = if mem_max >= 88.0 {
                    (theme::STATUS_ERR, theme::STATUS_ERR)
                } else if mem_max >= 75.0 {
                    (theme::STATUS_WARN, theme::STATUS_WARN)
                } else {
                    (theme::TEXT_PRIMARY, theme::SERIES_NEUTRAL)
                };
                let (mem_avg, mem_peak) = history_stats(&v.mem_history);
                let pages_str = v
                    .pages_per_sec
                    .map(|p| format!("{p:.0} pg/s"))
                    .unwrap_or_else(|| "pg/s N/A".to_owned());
                render_cell(
                    &mut cols[1],
                    "MEMORY",
                    &format!("{:.0}%", v.phys_used_pct),
                    &format!(
                        "{} / {}",
                        format_bytes(v.phys_used_bytes),
                        format_bytes(v.phys_total_bytes)
                    ),
                    &format!("Commit {:.0}% · {pages_str}", v.commit_pct),
                    mem_val_color,
                    mem_fill_color,
                    v.phys_used_pct,
                    mem_peak,
                    100.0,
                    &format!("avg {mem_avg:.0}%"),
                    &format!("peak {mem_peak:.0}%"),
                    true,
                    "Physical RAM in use, Windows Commit Charge (virtual memory backing), and hard paging rate.",
                );

                // Cell 3: Disk Latency & I/O
                let disk_active = v.disk_active_pct.unwrap_or(0.0);
                let disk_ms = v.disk_avg_ms.unwrap_or(0.0);
                let (disk_val_color, disk_fill_color) =
                    if disk_active >= 85.0 || disk_ms >= 25.0 {
                        (theme::STATUS_ERR, theme::STATUS_ERR)
                    } else if disk_active >= 60.0 || disk_ms >= 12.0 {
                        (theme::STATUS_WARN, theme::STATUS_WARN)
                    } else {
                        (theme::TEXT_PRIMARY, theme::SERIES_NEUTRAL)
                    };
                let (disk_avg, disk_peak) = history_stats(&v.disk_history);
                let disk_headline = if state.pdh_available {
                    match v.disk_active_pct {
                        Some(pct) => format!("{pct:.0}%"),
                        None => "--".to_owned(),
                    }
                } else {
                    "N/A".to_owned()
                };
                let disk_sub1 = format!(
                    "{:.1} ms · Queue {:.1}",
                    v.disk_avg_ms.unwrap_or(0.0),
                    v.disk_queue_len.unwrap_or(0.0)
                );
                let disk_sub2 = format!(
                    "R {} · W {}",
                    v.disk_read_bps
                        .map(format_bps)
                        .unwrap_or_else(|| "--".to_owned()),
                    v.disk_write_bps
                        .map(format_bps)
                        .unwrap_or_else(|| "--".to_owned())
                );
                render_cell(
                    &mut cols[2],
                    "DISK",
                    &disk_headline,
                    &disk_sub1,
                    &disk_sub2,
                    disk_val_color,
                    disk_fill_color,
                    disk_active,
                    disk_peak,
                    100.0,
                    &format!("avg {disk_avg:.0}%"),
                    &format!("peak {disk_peak:.0}%"),
                    true,
                    "PDH PhysicalDisk(_Total) averaged across physical drives. High latency (>20 ms) or queue (>2) causes UI freezes.",
                );

                // Cell 4: GPU & VRAM
                let gpu_pct = v.gpu_pct.unwrap_or(0.0);
                let (gpu_val_color, gpu_fill_color) = if gpu_pct >= 88.0 {
                    (theme::STATUS_ERR, theme::STATUS_ERR)
                } else if gpu_pct >= 65.0 {
                    (theme::STATUS_WARN, theme::STATUS_WARN)
                } else {
                    (theme::TEXT_PRIMARY, theme::SERIES_NEUTRAL)
                };
                let (gpu_avg, gpu_peak) = history_stats(&v.gpu_history);
                let gpu_headline = match v.gpu_pct {
                    Some(pct) => format!("{pct:.0}%"),
                    None => "N/A".to_owned(),
                };
                let vram_sub = format!(
                    "VRAM {} · Shared {}",
                    v.gpu_vram_used_bytes
                        .map(format_bytes)
                        .unwrap_or_else(|| "--".to_owned()),
                    v.gpu_shared_used_bytes
                        .map(format_bytes)
                        .unwrap_or_else(|| "--".to_owned())
                );
                let gpu_top_sub = format!(
                    "Top: {}",
                    v.top_gpu_name
                        .as_deref()
                        .map(|n| format!("{n} ({:.1}%)", v.top_gpu_pct))
                        .unwrap_or_else(|| "Idle".to_owned())
                );
                render_cell(
                    &mut cols[3],
                    "GPU",
                    &gpu_headline,
                    &vram_sub,
                    &gpu_top_sub,
                    gpu_val_color,
                    gpu_fill_color,
                    gpu_pct,
                    gpu_peak,
                    100.0,
                    &format!("avg {gpu_avg:.0}%"),
                    &format!("peak {gpu_peak:.0}%"),
                    true,
                    "PDH GPU Engine max utilization across 3D/Copy/Compute/Video engines + Dedicated & Shared GPU memory.",
                );

                // Cell 5: Responsiveness & Physical Network
                let (hung_val_color, net_fill_color) = if v.hung_window_count > 0 {
                    (theme::STATUS_ERR, theme::STATUS_ERR)
                } else {
                    (theme::TEXT_PRIMARY, theme::SERIES_NEUTRAL)
                };
                let rx_mbps = (v.net_rx_bps as f64 * 8.0) / 1_000_000.0;
                let tx_mbps = (v.net_tx_bps as f64 * 8.0) / 1_000_000.0;
                let net_now = (rx_mbps + tx_mbps) as f32;
                let (net_avg, net_peak) = history_stats(&v.net_history);
                let net_max = net_peak.max(net_now).max(10.0);
                render_cell(
                    &mut cols[4],
                    "UI & NET",
                    &format!("{} hung", v.hung_window_count),
                    &format!("Down {rx_mbps:.1} · Up {tx_mbps:.1} Mbps"),
                    if v.hung_window_count > 0 {
                        "Windows not pumping messages"
                    } else {
                        "All windows responsive"
                    },
                    hung_val_color,
                    net_fill_color,
                    net_now,
                    net_peak,
                    net_max,
                    &format!("avg {net_avg:.1} Mb"),
                    &format!("peak {net_peak:.1} Mb"),
                    false,
                    "Visible window responsiveness (excluding DWM Ghost windows) and physical hardware NIC throughput (excludes virtual/VPN adapters).",
                );
            });
        })
        .response;

    // Paint clean top & bottom single-pixel hairlines across the whole strip.
    let r = strip.rect;
    let stroke = Stroke::new(1.0, theme::BORDER_HAIRLINE);
    ui.painter().line_segment([r.left_top(), r.right_top()], stroke);
    ui.painter()
        .line_segment([r.left_bottom(), r.right_bottom()], stroke);
}

#[allow(clippy::too_many_arguments)]
fn render_cell(
    ui: &mut Ui,
    title: &str,
    big_val: &str,
    sub1: &str,
    sub2: &str,
    val_color: Color32,
    fill_color: Color32,
    current: f32,
    peak: f32,
    max_val: f32,
    left_caption: &str,
    right_caption: &str,
    right_divider: bool,
    tooltip: &str,
) {
    let resp = egui::Frame::NONE
        .fill(Color32::TRANSPARENT)
        .corner_radius(CornerRadius::ZERO)
        .inner_margin(Margin::symmetric(12, 10))
        .show(ui, |ui| {
            ui.set_min_height(92.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new(title).size(10.5).color(theme::TEXT_MUTED));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        RichText::new(big_val)
                            .monospace()
                            .size(17.0)
                            .strong()
                            .color(val_color),
                    );
                });
            });
            ui.add_space(2.0);
            ui.add(
                egui::Label::new(RichText::new(sub1).size(11.5).color(theme::TEXT_PRIMARY))
                    .truncate(),
            );
            ui.add(
                egui::Label::new(RichText::new(sub2).size(10.5).color(theme::TEXT_MUTED))
                    .truncate(),
            );
            ui.add_space(8.0);
            draw_meter_bar(ui, current, peak, max_val, fill_color);
            ui.add_space(3.0);
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(left_caption)
                        .monospace()
                        .size(9.5)
                        .color(theme::TEXT_MUTED),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        RichText::new(right_caption)
                            .monospace()
                            .size(9.5)
                            .color(theme::TEXT_SECONDARY),
                    );
                });
            });
        })
        .response;

    if right_divider {
        let r = resp.rect;
        ui.painter().line_segment(
            [r.right_top(), r.right_bottom()],
            Stroke::new(1.0, theme::BORDER_HAIRLINE),
        );
    }

    resp.on_hover_text(tooltip);
}

/// Sharp 0px horizontal usage meter with a 1px vertical peak-hold tick.
fn draw_meter_bar(ui: &mut Ui, current: f32, peak: f32, max_val: f32, fill_color: Color32) {
    let desired = Vec2::new(ui.available_width().max(40.0), 6.0);
    let (rect, _resp) = ui.allocate_exact_size(desired, Sense::hover());
    let painter = ui.painter_at(rect);

    let safe_max = max_val.max(0.001);
    let cur_norm = (current / safe_max).clamp(0.0, 1.0);
    let peak_norm = (peak / safe_max).clamp(0.0, 1.0);

    // Subtle track background
    painter.rect_filled(rect, CornerRadius::ZERO, Color32::from_rgb(31, 34, 40));

    // Current usage fill
    if cur_norm > 0.0 {
        let fill_w = (rect.width() * cur_norm).max(2.0);
        let fill_rect = Rect::from_min_max(
            rect.left_top(),
            Pos2::new(rect.left() + fill_w, rect.bottom()),
        );
        painter.rect_filled(fill_rect, CornerRadius::ZERO, fill_color);
    }

    // Crisp 1px peak-hold marker tick (slightly taller than the bar for instant reading)
    if peak_norm > 0.01 {
        let px = rect.left() + rect.width() * peak_norm;
        painter.line_segment(
            [Pos2::new(px, rect.top() - 2.0), Pos2::new(px, rect.bottom() + 2.0)],
            Stroke::new(1.5, theme::TEXT_PRIMARY),
        );
    }
}
