use crate::theme;
use eframe::egui::{
    self, Align2, Color32, FontFamily, FontId, Pos2, Rect, Stroke, StrokeKind,
};
use serde::Deserialize;
use std::collections::VecDeque;
use std::io::{BufRead, BufReader};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// Number of 1-second samples in the visible graph window.
pub const HISTORY_LEN: usize = 60;
/// Minimum graph scale so background noise does not jump to full height.
pub const MIN_SCALE_BPS: f64 = 16.0 * 1024.0;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const RECONNECT_DELAY: Duration = Duration::from_secs(2);
const ZERO_INTERVAL: Duration = Duration::from_secs(1);

const KIB: f64 = 1024.0;
const MIB: f64 = KIB * 1024.0;
const GIB: f64 = MIB * 1024.0;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TrafficPoint {
    pub up: u64,
    pub down: u64,
}

#[derive(Deserialize)]
struct TrafficPayload {
    up: u64,
    down: u64,
}

/// Parses one line of Mihomo's `GET /traffic` stream.
/// Empty and malformed lines are ignored.
pub fn parse_traffic_line(line: &str) -> Option<TrafficPoint> {
    let trimmed = line.trim();
    if trimmed.is_empty() || !trimmed.starts_with('{') {
        return None;
    }
    let payload: TrafficPayload = serde_json::from_str(trimmed).ok()?;
    Some(TrafficPoint {
        up: payload.up,
        down: payload.down,
    })
}

/// Formats a transfer rate such as `0 B/s`, `12.4 KB/s`, `3.8 MB/s`.
pub fn format_speed(bytes_per_sec: u64) -> String {
    let value = bytes_per_sec as f64;
    if value < KIB {
        format!("{bytes_per_sec} B/s")
    } else if value < MIB {
        format!("{:.1} KB/s", value / KIB)
    } else if value < GIB {
        format!("{:.1} MB/s", value / MIB)
    } else {
        format!("{:.1} GB/s", value / GIB)
    }
}

/// Formats an accumulated volume over the graph window.
pub fn format_bytes(bytes: u64) -> String {
    let value = bytes as f64;
    if value < KIB {
        format!("{bytes} B")
    } else if value < MIB {
        format!("{:.1} KB", value / KIB)
    } else if value < GIB {
        format!("{:.1} MB", value / MIB)
    } else {
        format!("{:.1} GB", value / GIB)
    }
}

#[derive(Clone, Debug)]
pub struct TrafficHistory {
    points: VecDeque<TrafficPoint>,
    capacity: usize,
}

impl TrafficHistory {
    pub fn new(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        Self {
            points: VecDeque::with_capacity(capacity),
            capacity,
        }
    }

    pub fn push(&mut self, point: TrafficPoint) {
        while self.points.len() >= self.capacity {
            self.points.pop_front();
        }
        self.points.push_back(point);
    }

    fn latest(&self) -> TrafficPoint {
        self.points.back().copied().unwrap_or_default()
    }

    fn peak_down(&self) -> u64 {
        self.points.iter().map(|p| p.down).max().unwrap_or(0)
    }

    fn peak_up(&self) -> u64 {
        self.points.iter().map(|p| p.up).max().unwrap_or(0)
    }

    fn total_down(&self) -> u64 {
        self.points
            .iter()
            .fold(0u64, |acc, p| acc.saturating_add(p.down))
    }

    fn total_up(&self) -> u64 {
        self.points
            .iter()
            .fold(0u64, |acc, p| acc.saturating_add(p.up))
    }

    pub fn snapshot(&self, active: bool) -> TrafficSnapshot {
        TrafficSnapshot {
            points: self.points.iter().copied().collect(),
            active,
            current: self.latest(),
            peak_down: self.peak_down(),
            peak_up: self.peak_up(),
            total_down: self.total_down(),
            total_up: self.total_up(),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct TrafficSnapshot {
    pub points: Vec<TrafficPoint>,
    pub active: bool,
    pub current: TrafficPoint,
    pub peak_down: u64,
    pub peak_up: u64,
    pub total_down: u64,
    pub total_up: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TrafficConfig {
    controller_url: String,
    secret: String,
}

impl TrafficConfig {
    fn new(controller_url: &str, secret: &str) -> Self {
        let mut url = controller_url.trim().trim_end_matches('/').to_string();
        if !url.starts_with("http://") && !url.starts_with("https://") {
            url = format!("http://{url}");
        }
        Self {
            controller_url: url,
            secret: secret.to_string(),
        }
    }

    fn traffic_url(&self) -> String {
        format!("{}/traffic", self.controller_url)
    }
}

struct Inner {
    config: Option<TrafficConfig>,
    generation: u64,
    history: TrafficHistory,
    active: bool,
    ever_configured: bool,
}

struct Shared {
    inner: Mutex<Inner>,
    changed: Condvar,
}

impl Shared {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn generation(&self) -> u64 {
        self.lock().generation
    }

    fn current_config(&self) -> Option<(TrafficConfig, u64)> {
        let inner = self.lock();
        inner
            .config
            .clone()
            .map(|config| (config, inner.generation))
    }

    fn push_point(&self, generation: u64, point: TrafficPoint) -> bool {
        let mut inner = self.lock();
        if inner.generation != generation {
            return false;
        }
        inner.history.push(point);
        true
    }

    fn set_active(&self, generation: u64, active: bool) {
        let mut inner = self.lock();
        if inner.generation == generation {
            inner.active = active;
        }
    }

    fn ever_configured(&self) -> bool {
        self.lock().ever_configured
    }

    fn wait_for_change(&self, timeout: Duration) {
        let guard = self.lock();
        let _ = self.changed.wait_timeout(guard, timeout);
    }
}

/// Background collector for Mihomo's streaming `/traffic` endpoint.
pub struct TrafficMonitor {
    shared: Arc<Shared>,
}

impl TrafficMonitor {
    pub fn new() -> Self {
        let shared = Arc::new(Shared {
            inner: Mutex::new(Inner {
                config: None,
                generation: 0,
                history: TrafficHistory::new(HISTORY_LEN),
                active: false,
                ever_configured: false,
            }),
            changed: Condvar::new(),
        });
        let thread_shared = Arc::clone(&shared);
        let _ = std::thread::Builder::new()
            .name("traffic-monitor".into())
            .spawn(move || collector_loop(thread_shared));
        Self { shared }
    }

    /// Updates the controller endpoint and secret. Passing `None` pauses streaming
    /// and makes the collector zero-fill the graph until a controller is available again.
    pub fn set_controller(&self, controller: Option<(String, String)>) {
        let next = match controller {
            Some((url, secret)) if !url.trim().is_empty() => Some(TrafficConfig::new(&url, &secret)),
            _ => None,
        };
        let mut inner = self.shared.lock();
        if inner.config != next {
            inner.config = next;
            inner.generation = inner.generation.wrapping_add(1);
            if inner.config.is_some() {
                inner.ever_configured = true;
            } else {
                inner.active = false;
            }
            self.shared.changed.notify_all();
        }
    }

    pub fn snapshot(&self) -> TrafficSnapshot {
        let inner = self.shared.lock();
        inner.history.snapshot(inner.active)
    }
}

fn collector_loop(shared: Arc<Shared>) {
    let mut client: Option<reqwest::blocking::Client> = None;

    loop {
        let Some((config, generation)) = shared.current_config() else {
            if shared.ever_configured() {
                let generation = shared.generation();
                shared.set_active(generation, false);
                shared.push_point(generation, TrafficPoint::default());
                shared.wait_for_change(ZERO_INTERVAL);
            } else {
                shared.wait_for_change(Duration::from_secs(3600));
            }
            continue;
        };

        if client.is_none() {
            client = reqwest::blocking::Client::builder()
                .connect_timeout(CONNECT_TIMEOUT)
                .timeout(None)
                .build()
                .ok();
        }

        let Some(http) = client.as_ref() else {
            shared.set_active(generation, false);
            shared.push_point(generation, TrafficPoint::default());
            shared.wait_for_change(ZERO_INTERVAL);
            continue;
        };

        stream_traffic(http, &shared, &config, generation);

        // Config changed while streaming: reconnect immediately with the new endpoint/secret.
        if shared.generation() != generation {
            continue;
        }

        shared.set_active(generation, false);
        wait_reconnect(&shared, generation, RECONNECT_DELAY);
    }
}

fn stream_traffic(
    client: &reqwest::blocking::Client,
    shared: &Shared,
    config: &TrafficConfig,
    generation: u64,
) {
    let response = match client
        .get(config.traffic_url())
        .header(
            reqwest::header::AUTHORIZATION,
            format!("Bearer {}", config.secret),
        )
        .send()
    {
        Ok(response) if response.status().is_success() => response,
        _ => return,
    };

    if shared.generation() != generation {
        return;
    }
    shared.set_active(generation, true);

    let reader = BufReader::new(response);
    for line in reader.lines() {
        if shared.generation() != generation {
            return;
        }
        let Ok(line) = line else {
            return;
        };
        if let Some(point) = parse_traffic_line(&line)
            && !shared.push_point(generation, point)
        {
            return;
        }
    }
}

fn wait_reconnect(shared: &Shared, generation: u64, delay: Duration) {
    let started = Instant::now();
    let mut next_zero = Instant::now();
    while shared.generation() == generation && started.elapsed() < delay {
        if Instant::now() >= next_zero {
            shared.push_point(generation, TrafficPoint::default());
            next_zero = Instant::now() + ZERO_INTERVAL;
        }
        let remaining = delay.saturating_sub(started.elapsed());
        let step = remaining.min(Duration::from_millis(100));
        if step.is_zero() {
            break;
        }
        shared.wait_for_change(step);
    }
}

fn value_bricks(value: u64, scale: f64, max_bricks: usize) -> usize {
    if value == 0 || max_bricks == 0 {
        return 0;
    }
    let fraction = (value as f64 / scale).clamp(0.0, 1.0);
    let bricks = (fraction * max_bricks as f64).ceil() as usize;
    bricks.clamp(1, max_bricks)
}

fn paint_dashed_hline(painter: &egui::Painter, x0: f32, x1: f32, y: f32, color: Color32) {
    let mut x = x0;
    while x < x1 {
        let end = (x + 3.0).min(x1);
        painter.line_segment(
            [Pos2::new(x, y), Pos2::new(end, y)],
            Stroke::new(1.0, color),
        );
        x += 6.0;
    }
}

fn paint_mono(
    painter: &egui::Painter,
    pos: Pos2,
    text: impl ToString,
    size: f32,
    color: Color32,
) -> Rect {
    painter.text(
        pos,
        Align2::LEFT_TOP,
        text.to_string(),
        FontId::new(size, FontFamily::Monospace),
        color,
    )
}

/// Draws the compact btop/Mechanoonna-style `net` traffic card.
pub fn show_net_card(ui: &mut egui::Ui, snapshot: &TrafficSnapshot) {
    const CARD_HEIGHT: f32 = 72.0;
    const LEFT_WIDTH: f32 = 318.0;
    const BAR_W: f32 = 4.0;
    const BAR_GAP: f32 = 2.0;
    const BRICK_H: f32 = 3.0;
    const BRICK_GAP: f32 = 1.0;

    let width = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(egui::vec2(width, CARD_HEIGHT), egui::Sense::hover());
    let painter = ui.painter_at(rect);
    let corner = egui::CornerRadius::same(2);
    painter.rect_filled(rect, corner, theme::BG_EXTREME);
    painter.rect_stroke(
        rect,
        corner,
        Stroke::new(1.0, theme::BORDER_SUBTLE),
        StrokeKind::Inside,
    );

    let left_x = rect.left() + 10.0;
    let header_y = rect.top() + 6.0;
    let net_rect = paint_mono(&painter, Pos2::new(left_x, header_y), "net", 13.5, theme::ACCENT_BRIGHT);
    let status_x = net_rect.right() + 10.0;
    let status_color = if snapshot.active {
        theme::STATUS_OK
    } else {
        theme::FG_DIM
    };
    let dot_rect = paint_mono(&painter, Pos2::new(status_x, header_y + 1.0), "●", 10.0, status_color);
    let status_text = if snapshot.active { "live" } else { "idle" };
    paint_mono(
        &painter,
        Pos2::new(dot_rect.right() + 4.0, header_y + 1.0),
        status_text,
        10.5,
        theme::FG_MUTED,
    );
    paint_mono(
        &painter,
        Pos2::new(left_x + 132.0, header_y + 1.5),
        format!(
            "Σ↓ {}  Σ↑ {}",
            format_bytes(snapshot.total_down),
            format_bytes(snapshot.total_up)
        ),
        10.5,
        theme::FG_MUTED,
    );

    let rx_y = rect.top() + 25.0;
    let tx_y = rect.top() + 43.0;
    paint_mono(&painter, Pos2::new(left_x, rx_y), "▼ RX", 12.5, theme::ACCENT);
    paint_mono(
        &painter,
        Pos2::new(left_x + 58.0, rx_y),
        format_speed(snapshot.current.down),
        12.5,
        theme::FG_PRIMARY,
    );
    paint_mono(
        &painter,
        Pos2::new(left_x + 170.0, rx_y + 1.0),
        format!("pk {}", format_speed(snapshot.peak_down)),
        11.0,
        theme::FG_MUTED,
    );

    paint_mono(&painter, Pos2::new(left_x, tx_y), "▲ TX", 12.5, theme::ERROR);
    paint_mono(
        &painter,
        Pos2::new(left_x + 58.0, tx_y),
        format_speed(snapshot.current.up),
        12.5,
        theme::FG_PRIMARY,
    );
    paint_mono(
        &painter,
        Pos2::new(left_x + 170.0, tx_y + 1.0),
        format!("pk {}", format_speed(snapshot.peak_up)),
        11.0,
        theme::FG_MUTED,
    );

    let chart = Rect::from_min_max(
        Pos2::new(rect.left() + LEFT_WIDTH, rect.top() + 6.0),
        Pos2::new(rect.right() - 10.0, rect.bottom() - 6.0),
    );
    if chart.width() <= 8.0 || chart.height() <= 8.0 {
        return;
    }

    let mid_y = chart.center().y;
    let grid = theme::BG_WIDGET;
    for fraction in [0.0, 0.25, 0.5, 0.75, 1.0] {
        let y = chart.top() + chart.height() * fraction;
        let color = if fraction == 0.5 {
            theme::BORDER_SUBTLE
        } else {
            grid
        };
        paint_dashed_hline(&painter, chart.left(), chart.right(), y, color);
    }

    let scale = (snapshot.peak_down.max(snapshot.peak_up) as f64).max(MIN_SCALE_BPS);
    let pitch = BAR_W + BAR_GAP;
    let slots = (((chart.width() + BAR_GAP) / pitch).floor().max(1.0)) as usize;
    let half_height = (chart.height() * 0.5 - 1.0).max(0.0);
    let max_bricks = (((half_height + BRICK_GAP) / (BRICK_H + BRICK_GAP)).floor().max(1.0)) as usize;
    let top_baseline = mid_y - 1.0;
    let bottom_baseline = mid_y + 1.0;

    let points = &snapshot.points;
    let point_count = points.len();
    if point_count == 0 {
        return;
    }

    for slot in 0..slots {
        let point = if slots >= HISTORY_LEN {
            let second = (slot * HISTORY_LEN) / slots;
            let age = HISTORY_LEN - 1 - second;
            if age >= point_count {
                continue;
            }
            points[point_count - 1 - age]
        } else {
            let start = point_count.saturating_sub(slots);
            let index = start + slot;
            if index >= point_count {
                continue;
            }
            points[index]
        };

        let x = chart.left() + slot as f32 * pitch;
        let down_bricks = value_bricks(point.down, scale, max_bricks);
        for b in 0..down_bricks {
            let y_bottom = top_baseline - b as f32 * (BRICK_H + BRICK_GAP);
            let brick = Rect::from_min_max(
                Pos2::new(x, y_bottom - BRICK_H),
                Pos2::new(x + BAR_W, y_bottom),
            );
            let color = if b + 1 == down_bricks {
                theme::ACCENT_BRIGHT
            } else {
                theme::ACCENT
            };
            painter.rect_filled(brick, egui::CornerRadius::ZERO, color);
        }

        let up_bricks = value_bricks(point.up, scale, max_bricks);
        for b in 0..up_bricks {
            let y_top = bottom_baseline + b as f32 * (BRICK_H + BRICK_GAP);
            let brick = Rect::from_min_max(
                Pos2::new(x, y_top),
                Pos2::new(x + BAR_W, y_top + BRICK_H),
            );
            let color = if b + 1 == up_bricks {
                theme::ERROR_BRIGHT
            } else {
                theme::ERROR
            };
            painter.rect_filled(brick, egui::CornerRadius::ZERO, color);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_traffic_lines_and_ignores_empty_or_broken() {
        assert_eq!(
            parse_traffic_line(r#"{"up":123,"down":456}"#),
            Some(TrafficPoint { up: 123, down: 456 })
        );
        assert_eq!(
            parse_traffic_line("  {\"up\": 0, \"down\": 2048}  \r"),
            Some(TrafficPoint { up: 0, down: 2048 })
        );
        assert_eq!(parse_traffic_line(""), None);
        assert_eq!(parse_traffic_line("   "), None);
        assert_eq!(parse_traffic_line("not json"), None);
        assert_eq!(parse_traffic_line(r#"{"up":1}"#), None);
        assert_eq!(parse_traffic_line(r#"{"up":-1,"down":2}"#), None);
        assert_eq!(parse_traffic_line("[1,2]"), None);
    }

    #[test]
    fn ring_buffer_keeps_last_points_and_computes_peaks() {
        let mut history = TrafficHistory::new(HISTORY_LEN);
        for i in 0..100u64 {
            history.push(TrafficPoint {
                up: i,
                down: i * 2,
            });
        }
        assert_eq!(history.points.len(), HISTORY_LEN);
        assert_eq!(history.points.front().unwrap().up, 40);
        assert_eq!(history.points.back().unwrap().up, 99);
        assert_eq!(history.peak_up(), 99);
        assert_eq!(history.peak_down(), 198);
        assert_eq!(history.latest(), TrafficPoint { up: 99, down: 198 });
        assert_eq!(history.total_up(), (40..100u64).sum::<u64>());
        assert_eq!(history.total_down(), (40..100u64).map(|i| i * 2).sum::<u64>());

        let mut small = TrafficHistory::new(3);
        for i in 0..5u64 {
            small.push(TrafficPoint { up: i, down: 0 });
        }
        assert_eq!(small.points.len(), 3);
        assert_eq!(small.points.front().unwrap().up, 2);
        assert_eq!(small.points.back().unwrap().up, 4);

        let snapshot = small.snapshot(true);
        assert!(snapshot.active);
        assert_eq!(snapshot.points.len(), 3);
        assert_eq!(snapshot.peak_up, 4);
        assert_eq!(snapshot.current.up, 4);
        assert_eq!(snapshot.total_up, 2 + 3 + 4);
    }

    #[test]
    fn formats_speeds_and_volumes() {
        assert_eq!(format_speed(0), "0 B/s");
        assert_eq!(format_speed(512), "512 B/s");
        assert_eq!(format_speed(12_698), "12.4 KB/s");
        assert_eq!(format_speed(3_984_589), "3.8 MB/s");
        assert_eq!(format_speed(2 * 1024 * 1024 * 1024), "2.0 GB/s");

        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(12_698), "12.4 KB");
        assert_eq!(format_bytes(3_984_589), "3.8 MB");
    }
}
