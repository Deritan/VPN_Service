use eframe::egui;

pub const WINDOW_ICON_SIZE: u32 = 64;
pub const TRAY_ICON_SIZE: u32 = 32;

const GRAPHITE: [u8; 3] = [0x1c, 0x1b, 0x19];
const BRASS: [u8; 3] = [0xd4, 0xbd, 0x99];
const CREAM: [u8; 3] = [0xf0, 0xe4, 0xc5];
const MUTED_DARK_TASKBAR: [u8; 3] = [0xa8, 0x99, 0x84];
const MUTED_LIGHT_TASKBAR: [u8; 3] = [0x5a, 0x55, 0x4e];
const LIGHT_TASKBAR_ACCENT: [u8; 3] = [0xc5, 0x56, 0x4a];

fn blend(dst: &mut [f32; 4], color: [u8; 3], coverage: f32) {
    let sa = coverage.clamp(0.0, 1.0);
    if sa <= 0.0 {
        return;
    }
    let da = dst[3];
    let out_a = sa + da * (1.0 - sa);
    if out_a > 0.0 {
        for (channel, value) in color.iter().enumerate() {
            dst[channel] = (f32::from(*value) * sa + dst[channel] * da * (1.0 - sa)) / out_a;
        }
    }
    dst[3] = out_a;
}

fn flush_pixel(rgba: &mut Vec<u8>, pixel: [f32; 4]) {
    let a = (pixel[3] * 255.0).round().clamp(0.0, 255.0) as u8;
    if a == 0 {
        rgba.extend_from_slice(&[0, 0, 0, 0]);
    } else {
        rgba.extend_from_slice(&[
            pixel[0].round().clamp(0.0, 255.0) as u8,
            pixel[1].round().clamp(0.0, 255.0) as u8,
            pixel[2].round().clamp(0.0, 255.0) as u8,
            a,
        ]);
    }
}

fn chamfered_square_sdf(x: f32, y: f32, center: f32, half: f32, cut: f32) -> f32 {
    let ax = (x - center).abs();
    let ay = (y - center).abs();
    let d_box = (ax - half).max(ay - half);
    let d_diag = (ax + ay - (2.0 * half - cut)) * std::f32::consts::FRAC_1_SQRT_2;
    d_box.max(d_diag)
}

/// 64x64 RGBA icon for the window and taskbar: a chamfered graphite shield
/// with a thin brass border and a diamond router/node symbol in the center.
pub fn window_icon_rgba() -> Vec<u8> {
    let size = WINDOW_ICON_SIZE;
    let center = (size as f32 - 1.0) * 0.5;
    let mut rgba = Vec::with_capacity((size * size * 4) as usize);

    for y in 0..size {
        for x in 0..size {
            let px = x as f32;
            let py = y as f32;
            let mut pixel = [0.0_f32; 4];

            let sdf = chamfered_square_sdf(px, py, center, 29.0, 9.0);
            let outer_cov = (0.5 - sdf).clamp(0.0, 1.0);
            let inner_cov = (0.5 - (sdf + 2.0)).clamp(0.0, 1.0);
            let border_cov = (outer_cov - inner_cov).max(0.0);

            blend(&mut pixel, GRAPHITE, inner_cov);
            blend(&mut pixel, BRASS, border_cov);

            let dx = px - center;
            let dy = py - center;

            // Stylized diamond/chevron router outline.
            let diamond_distance =
                (dx.abs() + dy.abs() - 15.5).abs() * std::f32::consts::FRAC_1_SQRT_2;
            let ring_cov = (1.35 + 0.5 - diamond_distance).clamp(0.0, 1.0);
            blend(&mut pixel, BRASS, ring_cov);

            // Central node dot.
            let center_distance = (dx * dx + dy * dy).sqrt();
            let dot_cov = (4.2 + 0.5 - center_distance).clamp(0.0, 1.0);
            blend(&mut pixel, CREAM, dot_cov);

            flush_pixel(&mut rgba, pixel);
        }
    }
    rgba
}

/// 32x32 RGBA tray icon: minimalist diamond contour with a central node.
/// Enabled: filled brass accent (or graphite + terracotta accent on light taskbars).
/// Disabled: muted empty outline.
pub fn tray_icon_rgba(enabled: bool, light_taskbar: bool) -> Vec<u8> {
    let size = TRAY_ICON_SIZE;
    let center = (size as f32 - 1.0) * 0.5;
    let mut rgba = Vec::with_capacity((size * size * 4) as usize);

    for y in 0..size {
        for x in 0..size {
            let dx = x as f32 - center;
            let dy = y as f32 - center;
            let mut pixel = [0.0_f32; 4];

            let diamond_distance =
                (dx.abs() + dy.abs() - 11.0).abs() * std::f32::consts::FRAC_1_SQRT_2;
            let ring_cov = (1.5 + 0.5 - diamond_distance).clamp(0.0, 1.0);

            if enabled {
                if light_taskbar {
                    blend(&mut pixel, GRAPHITE, ring_cov);
                    let node_distance = (dx * dx + dy * dy).sqrt();
                    let node_cov = (3.0 + 0.5 - node_distance).clamp(0.0, 1.0);
                    blend(&mut pixel, LIGHT_TASKBAR_ACCENT, node_cov);
                } else {
                    blend(&mut pixel, BRASS, ring_cov);
                    let node_distance = (dx * dx + dy * dy).sqrt();
                    let node_cov = (3.0 + 0.5 - node_distance).clamp(0.0, 1.0);
                    blend(&mut pixel, BRASS, node_cov);
                }
            } else {
                let color = if light_taskbar {
                    MUTED_LIGHT_TASKBAR
                } else {
                    MUTED_DARK_TASKBAR
                };
                blend(&mut pixel, color, ring_cov);
            }

            flush_pixel(&mut rgba, pixel);
        }
    }
    rgba
}

/// Paints the compact 16x16 version of the Mechanoonna mark for the custom titlebar.
pub fn paint_mini_icon(painter: &egui::Painter, rect: egui::Rect) {
    let cut = 3.0;
    let min = rect.min;
    let max = rect.max;
    let shield = vec![
        egui::pos2(min.x + cut, min.y),
        egui::pos2(max.x - cut, min.y),
        egui::pos2(max.x, min.y + cut),
        egui::pos2(max.x, max.y - cut),
        egui::pos2(max.x - cut, max.y),
        egui::pos2(min.x + cut, max.y),
        egui::pos2(min.x, max.y - cut),
        egui::pos2(min.x, min.y + cut),
    ];
    painter.add(egui::Shape::convex_polygon(
        shield,
        egui::Color32::from_rgb(GRAPHITE[0], GRAPHITE[1], GRAPHITE[2]),
        egui::Stroke::new(1.0, egui::Color32::from_rgb(BRASS[0], BRASS[1], BRASS[2])),
    ));

    let center = rect.center();
    let radius = rect.width() * 0.27;
    let stroke = egui::Stroke::new(1.1, egui::Color32::from_rgb(BRASS[0], BRASS[1], BRASS[2]));
    let top = egui::pos2(center.x, center.y - radius);
    let right = egui::pos2(center.x + radius, center.y);
    let bottom = egui::pos2(center.x, center.y + radius);
    let left = egui::pos2(center.x - radius, center.y);
    painter.line_segment([top, right], stroke);
    painter.line_segment([right, bottom], stroke);
    painter.line_segment([bottom, left], stroke);
    painter.line_segment([left, top], stroke);
    painter.circle_filled(
        center,
        1.5,
        egui::Color32::from_rgb(CREAM[0], CREAM[1], CREAM[2]),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pixel_at(rgba: &[u8], size: u32, x: u32, y: u32) -> [u8; 4] {
        let idx = ((y * size + x) * 4) as usize;
        [rgba[idx], rgba[idx + 1], rgba[idx + 2], rgba[idx + 3]]
    }

    #[test]
    fn icons_are_mirror_symmetric() {
        for (size, rgba) in [
            (WINDOW_ICON_SIZE, window_icon_rgba()),
            (TRAY_ICON_SIZE, tray_icon_rgba(true, false)),
            (TRAY_ICON_SIZE, tray_icon_rgba(false, true)),
        ] {
            for y in 0..size {
                for x in 0..size {
                    let pixel = pixel_at(&rgba, size, x, y);
                    assert_eq!(pixel, pixel_at(&rgba, size, size - 1 - x, y));
                    assert_eq!(pixel, pixel_at(&rgba, size, x, size - 1 - y));
                }
            }
        }
    }

    #[test]
    fn window_icon_is_64x64_with_shield_border_and_center_node() {
        let icon = window_icon_rgba();
        assert_eq!(
            icon.len(),
            (WINDOW_ICON_SIZE * WINDOW_ICON_SIZE * 4) as usize
        );
        assert_eq!(pixel_at(&icon, WINDOW_ICON_SIZE, 0, 0)[3], 0);
        assert_eq!(
            pixel_at(&icon, WINDOW_ICON_SIZE, 32, 32),
            [CREAM[0], CREAM[1], CREAM[2], 255]
        );
        assert_eq!(
            pixel_at(&icon, WINDOW_ICON_SIZE, 32, 3),
            [BRASS[0], BRASS[1], BRASS[2], 255]
        );
        assert_eq!(
            pixel_at(&icon, WINDOW_ICON_SIZE, 32, 5),
            [GRAPHITE[0], GRAPHITE[1], GRAPHITE[2], 255]
        );
        // Diamond outline is visible between the border and the center.
        assert_eq!(
            pixel_at(&icon, WINDOW_ICON_SIZE, 32, 17),
            [BRASS[0], BRASS[1], BRASS[2], 255]
        );
    }

    #[test]
    fn tray_icon_is_32x32_and_differs_by_state_and_taskbar() {
        let dark_on = tray_icon_rgba(true, false);
        let dark_off = tray_icon_rgba(false, false);
        let light_on = tray_icon_rgba(true, true);
        let light_off = tray_icon_rgba(false, true);
        let expected_len = (TRAY_ICON_SIZE * TRAY_ICON_SIZE * 4) as usize;
        for icon in [&dark_on, &dark_off, &light_on, &light_off] {
            assert_eq!(icon.len(), expected_len);
            assert_eq!(pixel_at(icon, TRAY_ICON_SIZE, 0, 0)[3], 0);
        }

        assert_eq!(
            pixel_at(&dark_on, TRAY_ICON_SIZE, 16, 16),
            [BRASS[0], BRASS[1], BRASS[2], 255]
        );
        assert_eq!(pixel_at(&dark_off, TRAY_ICON_SIZE, 16, 16)[3], 0);
        assert_eq!(
            pixel_at(&dark_off, TRAY_ICON_SIZE, 16, 4),
            [MUTED_DARK_TASKBAR[0], MUTED_DARK_TASKBAR[1], MUTED_DARK_TASKBAR[2], 255]
        );

        assert_eq!(
            pixel_at(&light_on, TRAY_ICON_SIZE, 16, 16),
            [
                LIGHT_TASKBAR_ACCENT[0],
                LIGHT_TASKBAR_ACCENT[1],
                LIGHT_TASKBAR_ACCENT[2],
                255
            ]
        );
        assert_eq!(
            pixel_at(&light_on, TRAY_ICON_SIZE, 16, 4),
            [GRAPHITE[0], GRAPHITE[1], GRAPHITE[2], 255]
        );
        assert_eq!(pixel_at(&light_off, TRAY_ICON_SIZE, 16, 16)[3], 0);
        assert_eq!(
            pixel_at(&light_off, TRAY_ICON_SIZE, 16, 4),
            [
                MUTED_LIGHT_TASKBAR[0],
                MUTED_LIGHT_TASKBAR[1],
                MUTED_LIGHT_TASKBAR[2],
                255
            ]
        );

        assert_ne!(dark_on, dark_off);
        assert_ne!(light_on, light_off);
        assert_ne!(dark_on, light_on);
        assert_ne!(dark_off, light_off);
    }
}
