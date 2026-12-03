use eframe::egui::{self, Color32, CornerRadius, Pos2, RichText, Sense, Stroke, Ui, Vec2};

use rust_task_storage::model::{AppState, RingBuffer};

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

pub fn render_vital_cards(ui: &mut Ui, state: &AppState) {
    let v = &state.vitals;
    ui.columns(5, |cols| {
        // Card 1: CPU & DPC
        let cpu_color = if v.cpu_pct >= 85.0 || v.dpc_irq_pct >= 12.0 {
            Color32::from_rgb(239, 68, 68)
        } else if v.cpu_pct >= 60.0 {
            Color32::from_rgb(245, 158, 11)
        } else {
            Color32::from_rgb(56, 189, 248)
        };
        render_card(
            &mut cols[0],
            "CPU & DPC/IRQ",
            &format!("{:.1}%", v.cpu_pct),
            &format!("DPC/IRQ {:.1}%  |  {} cores", v.dpc_irq_pct, v.logical_cpus),
            &format!(
                "Top: {}",
                v.top_cpu_name
                    .as_deref()
                    .map(|n| format!("{n} ({:.1}%)", v.top_cpu_pct))
                    .unwrap_or_else(|| "Idle".to_owned())
            ),
            cpu_color,
            &v.cpu_history,
            100.0,
            Some(80.0),
            "Total CPU across all processor groups. DPC/IRQ > 10% indicates driver or interrupt stalls.",
        );

        // Card 2: Memory & Commit
        let mem_max = v.phys_used_pct.max(v.commit_pct);
        let mem_color = if mem_max >= 88.0 {
            Color32::from_rgb(239, 68, 68)
        } else if mem_max >= 75.0 {
            Color32::from_rgb(245, 158, 11)
        } else {
            Color32::from_rgb(168, 85, 247)
        };
        let pages_str = v
            .pages_per_sec
            .map(|p| format!("{p:.0} pages/s"))
            .unwrap_or_else(|| "pages/s N/A".to_owned());
        render_card(
            &mut cols[1],
            "Memory & Commit",
            &format!("{:.0}%", v.phys_used_pct),
            &format!(
                "{} / {}",
                format_bytes(v.phys_used_bytes),
                format_bytes(v.phys_total_bytes)
            ),
            &format!(
                "Commit {:.0}% ({}/{})  |  {pages_str}",
                v.commit_pct,
                format_bytes(v.commit_used_bytes),
                format_bytes(v.commit_limit_bytes)
            ),
            mem_color,
            &v.mem_history,
            100.0,
            Some(85.0),
            "Physical RAM in use + Windows Commit Charge (virtual memory backing) + hard paging rate.",
        );

        // Card 3: Disk Latency & I/O
        let disk_active = v.disk_active_pct.unwrap_or(0.0);
        let disk_ms = v.disk_avg_ms.unwrap_or(0.0);
        let disk_color = if disk_active >= 85.0 || disk_ms >= 25.0 {
            Color32::from_rgb(239, 68, 68)
        } else if disk_active >= 60.0 || disk_ms >= 12.0 {
            Color32::from_rgb(245, 158, 11)
        } else {
            Color32::from_rgb(34, 197, 94)
        };
        let disk_headline = if state.pdh_available {
            match v.disk_active_pct {
                Some(pct) => format!("{pct:.0}%"),
                None => "--".to_owned(),
            }
        } else {
            "N/A".to_owned()
        };
        let disk_sub1 = format!(
            "Lat {:.1} ms  |  Queue {:.1}",
            v.disk_avg_ms.unwrap_or(0.0),
            v.disk_queue_len.unwrap_or(0.0)
        );
        let disk_sub2 = format!(
            "R {}  W {}",
            v.disk_read_bps.map(format_bps).unwrap_or_else(|| "--".to_owned()),
            v.disk_write_bps.map(format_bps).unwrap_or_else(|| "--".to_owned())
        );
        render_card(
            &mut cols[2],
            "Disk (_Total)",
            &disk_headline,
            &disk_sub1,
            &disk_sub2,
            disk_color,
            &v.disk_history,
            100.0,
            Some(80.0),
            "PDH PhysicalDisk(_Total) averaged across physical drives. High latency (>20 ms) or queue (>2) causes UI freezes.",
        );

        // Card 4: GPU & VRAM
        let gpu_pct = v.gpu_pct.unwrap_or(0.0);
        let gpu_color = if gpu_pct >= 88.0 {
            Color32::from_rgb(239, 68, 68)
        } else if gpu_pct >= 65.0 {
            Color32::from_rgb(245, 158, 11)
        } else {
            Color32::from_rgb(236, 72, 153)
        };
        let gpu_headline = match v.gpu_pct {
            Some(pct) => format!("{pct:.0}%"),
            None => "N/A".to_owned(),
        };
        let vram_sub = format!(
            "VRAM {}  |  Shared {}",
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
        render_card(
            &mut cols[3],
            "GPU & VRAM",
            &gpu_headline,
            &vram_sub,
            &gpu_top_sub,
            gpu_color,
            &v.gpu_history,
            100.0,
            Some(85.0),
            "PDH GPU Engine max utilization across 3D/Copy/Compute/Video engines + Dedicated & Shared GPU memory.",
        );

        // Card 5: Responsiveness & Physical Network
        let hung_color = if v.hung_window_count > 0 {
            Color32::from_rgb(239, 68, 68)
        } else {
            Color32::from_rgb(20, 184, 166)
        };
        let rx_mbps = (v.net_rx_bps as f64 * 8.0) / 1_000_000.0;
        let tx_mbps = (v.net_tx_bps as f64 * 8.0) / 1_000_000.0;
        let net_max = v
            .net_history
            .iter_chrono()
            .fold(10.0f32, |acc, x| acc.max(x * 1.1));
        render_card(
            &mut cols[4],
            "UI & Physical Net",
            &format!("{} hung", v.hung_window_count),
            &format!("Down {rx_mbps:.1} Mbps  |  Up {tx_mbps:.1} Mbps"),
            if v.hung_window_count > 0 {
                "Windows not pumping messages"
            } else {
                "All visible windows responsive"
            },
            hung_color,
            &v.net_history,
            net_max,
            None,
            "Visible window responsiveness (excluding DWM Ghost windows) and physical hardware NIC throughput (excludes virtual/VPN adapters).",
        );
    });
}

#[allow(clippy::too_many_arguments)]
fn render_card(
    ui: &mut Ui,
    title: &str,
    big_val: &str,
    sub1: &str,
    sub2: &str,
    accent: Color32,
    history: &RingBuffer<f32, 60>,
    max_y: f32,
    threshold_y: Option<f32>,
    tooltip: &str,
) {
    let frame = egui::Frame::NONE
        .fill(Color32::from_rgb(28, 31, 38))
        .stroke(Stroke::new(1.0, Color32::from_rgb(48, 53, 64)))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(egui::Margin::same(10));

    let resp = frame
        .show(ui, |ui| {
            ui.set_min_height(98.0);
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(title)
                        .size(12.0)
                        .color(Color32::from_rgb(160, 170, 185)),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(RichText::new(big_val).size(18.0).strong().color(accent));
                });
            });
            ui.add_space(2.0);
            ui.label(
                RichText::new(sub1)
                    .size(11.5)
                    .color(Color32::from_rgb(215, 222, 232)),
            );
            ui.label(
                RichText::new(sub2)
                    .size(11.0)
                    .color(Color32::from_rgb(145, 155, 170)),
            );
            ui.add_space(4.0);
            draw_sparkline(ui, history, max_y, threshold_y, accent);
        })
        .response;

    resp.on_hover_text(tooltip);
}

fn draw_sparkline(
    ui: &mut Ui,
    history: &RingBuffer<f32, 60>,
    max_y: f32,
    threshold_y: Option<f32>,
    color: Color32,
) {
    let desired = Vec2::new(ui.available_width().max(40.0), 28.0);
    let (rect, _resp) = ui.allocate_exact_size(desired, Sense::hover());
    let painter = ui.painter_at(rect);

    painter.rect_filled(rect, 3.0, Color32::from_rgb(20, 22, 28));

    if let Some(th) = threshold_y {
        let norm = (th / max_y.max(1.0)).clamp(0.0, 1.0);
        let y = rect.bottom() - norm * rect.height();
        painter.line_segment(
            [Pos2::new(rect.left(), y), Pos2::new(rect.right(), y)],
            Stroke::new(1.0, Color32::from_rgba_unmultiplied(239, 68, 68, 90)),
        );
    }

    let len = history.len();
    if len < 2 {
        return;
    }

    let mut pts = Vec::with_capacity(len);
    let denom = (len - 1).max(1) as f32;
    let safe_max = max_y.max(0.001);
    for (i, val) in history.iter_chrono().enumerate() {
        let x = rect.left() + (i as f32 / denom) * rect.width();
        let norm = (val / safe_max).clamp(0.0, 1.0);
        let y = rect.bottom() - norm * (rect.height() - 2.0) - 1.0;
        pts.push(Pos2::new(x, y));
    }

    painter.add(egui::Shape::line(pts, Stroke::new(1.5, color)));
}
