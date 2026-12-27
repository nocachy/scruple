//! Pure-Rust webcam QR scanner for `scruple-gui`.
//!
//! - Uses `rqrr` (`default-features = false`) for pure-Rust QR detection/decoding and
//!   `image` (`jpeg` feature / `zune-jpeg`) for Motion-JPEG decoding.
//! - On Linux, captures frames directly via V4L2 `libc::ioctl` MMAP streaming (zero
//!   `libv4l-dev`, `libclang`, `bindgen`, `zbar`, or `opencv` dependencies).
//! - Renders a horizontally mirrored live preview for natural phone alignment while decoding
//!   the unmirrored luma frame (with automatic mirrored fallback).
//! - Shuts down the camera stream, unmaps buffers, and closes the device immediately on scan,
//!   cancel, step exit, wallet switch, or `Drop`.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use eframe::egui::{
    self, Color32, ColorImage, CornerRadius, FontFamily, FontId, Pos2, RichText, Sense, Stroke,
    TextureHandle, TextureOptions, Ui, Vec2,
};
use scruple::multisig_qr::ChunkedQrAssembler;

use crate::icons::Icon;
use crate::theme::Palette;
use crate::ui_kit::{action_button, inset_well, pill_badge, small_pill_button, ButtonTone};

/// Maximum preview width uploaded to egui (keeps UI silky smooth while decoding at full res).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const PREVIEW_MAX_WIDTH: usize = 440;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CameraDeviceInfo {
    pub path: String,
    pub label: String,
    #[allow(dead_code)]
    pub is_rgb: bool,
}

/// Returns `true` on platforms with built-in live webcam capture support.
pub fn is_webcam_supported() -> bool {
    cfg!(target_os = "linux")
}

/// Enumerate available video capture cameras (RGB cameras sorted first).
pub fn list_cameras() -> Vec<CameraDeviceInfo> {
    #[cfg(target_os = "linux")]
    {
        linux_v4l2::list_cameras()
    }
    #[cfg(not(target_os = "linux"))]
    {
        Vec::new()
    }
}

/// Precomputed highlight-compression LUT (`v -> ((v / 255)^2.2 * 255)`) that darkens washed-out
/// bright pixels from overexposed phone OLED screens without floating-point work per pixel.
fn gamma_darken_lut() -> &'static [u8; 256] {
    static LUT: std::sync::OnceLock<[u8; 256]> = std::sync::OnceLock::new();
    LUT.get_or_init(|| {
        let mut table = [0u8; 256];
        for (i, slot) in table.iter_mut().enumerate() {
            let norm = (i as f32) / 255.0;
            *slot = (norm.powf(2.2) * 255.0).round().clamp(0.0, 255.0) as u8;
        }
        table
    })
}

fn try_rqrr_decode<F>(width: usize, height: usize, pixel_fn: F) -> Option<String>
where
    F: FnMut(usize, usize) -> u8,
{
    if width < 21 || height < 21 {
        return None;
    }
    let mut img = rqrr::PreparedImage::prepare_from_greyscale(width, height, pixel_fn);
    for grid in img.detect_grids() {
        if let Ok((_meta, content)) = grid.decode() {
            let trimmed = content.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

fn center_crop_bounds(width: usize, height: usize) -> (usize, usize, usize, usize) {
    // Middle 80% of the frame: keeps slightly off-center phones fully in view while trimming
    // room edges, ceiling lamps, and windows.
    let cw = ((width * 80) / 100).max(1).min(width);
    let ch = ((height * 80) / 100).max(1).min(height);
    let ox = (width - cw) / 2;
    let oy = (height - ch) / 2;
    (ox, oy, cw, ch)
}

/// 2×2 box-average downsampler: cuts pixel count 4× for fast `rqrr` passes while eliminating
/// phone OLED pentile subpixel moiré and MJPG compression ringing.
fn downsample_2x(width: usize, height: usize, luma: &[u8]) -> (usize, usize, Vec<u8>) {
    let dw = width / 2;
    let dh = height / 2;
    let mut out = Vec::with_capacity(dw * dh);
    for y in 0..dh {
        let r0 = (y * 2) * width;
        let r1 = (y * 2 + 1) * width;
        for x in 0..dw {
            let x0 = x * 2;
            let sum = u32::from(luma[r0 + x0])
                + u32::from(luma[r0 + x0 + 1])
                + u32::from(luma[r1 + x0])
                + u32::from(luma[r1 + x0 + 1]);
            out.push((sum >> 2) as u8);
        }
    }
    (dw, dh, out)
}

fn crop_luma(
    width: usize,
    _height: usize,
    luma: &[u8],
    ox: usize,
    oy: usize,
    cw: usize,
    ch: usize,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(cw * ch);
    for y in 0..ch {
        let start = (oy + y) * width + ox;
        out.extend_from_slice(&luma[start..start + cw]);
    }
    out
}

/// Unsharp-mask deblurring (`clamp(c + (c - blur3x3) * 2, 0, 255)`) that directly inverts the
/// optical Gaussian/box blur of fixed-focus laptop webcams when a phone is held close.
fn unsharp_3x3(width: usize, height: usize, src: &[u8]) -> Vec<u8> {
    if width < 3 || height < 3 {
        return src.to_vec();
    }
    let mut out = src.to_vec();
    for y in 1..(height - 1) {
        let up = (y - 1) * width;
        let row = y * width;
        let dn = (y + 1) * width;
        for x in 1..(width - 1) {
            let sum = i32::from(src[up + x - 1])
                + i32::from(src[up + x])
                + i32::from(src[up + x + 1])
                + i32::from(src[row + x - 1])
                + i32::from(src[row + x])
                + i32::from(src[row + x + 1])
                + i32::from(src[dn + x - 1])
                + i32::from(src[dn + x])
                + i32::from(src[dn + x + 1]);
            let blur = sum / 9;
            let c = i32::from(src[row + x]);
            let v = c + (c - blur) * 2;
            out[row + x] = v.clamp(0, 255) as u8;
        }
    }
    out
}

/// O(1)-per-pixel 2-D Bradley local-mean adaptive binarizer using a summed-area integral image.
/// Immune to uneven phone glare, screen tilt gradients, bright room windows, and OLED bloom.
fn adaptive_binarize_integral(
    width: usize,
    height: usize,
    src: &[u8],
    radius: usize,
    bias_pct: u32,
) -> Vec<u8> {
    let stride = width + 1;
    let mut sat = vec![0u64; stride * (height + 1)];
    for y in 0..height {
        let src_row = y * width;
        let prev_row = y * stride;
        let cur_row = (y + 1) * stride;
        let mut row_sum = 0u64;
        for x in 0..width {
            row_sum += u64::from(src[src_row + x]);
            sat[cur_row + x + 1] = sat[prev_row + x + 1] + row_sum;
        }
    }
    let mut out = vec![255u8; width * height];
    for y in 0..height {
        let y0 = y.saturating_sub(radius);
        let y1 = (y + radius + 1).min(height);
        let r0 = y0 * stride;
        let r1 = y1 * stride;
        let h_span = (y1 - y0) as u64;
        let dst_row = y * width;
        for x in 0..width {
            let x0 = x.saturating_sub(radius);
            let x1 = (x + radius + 1).min(width);
            let sum = sat[r1 + x1] + sat[r0 + x0] - sat[r1 + x0] - sat[r0 + x1];
            let area = h_span * ((x1 - x0) as u64);
            let v = u64::from(src[dst_row + x]);
            if v * 100 * area < sum * u64::from(bias_pct) {
                out[dst_row + x] = 0;
            }
        }
    }
    out
}

/// Detect a bright phone screen sitting inside a darker room, crop tightly around the bright
/// region (searching only the central 80% so ceiling lights / windows at the edges don't expand
/// the crop), and stretch the screen's own `[lo..hi]` intensity window + gamma-darken.
fn try_decode_bright_screen_autocrop(width: usize, height: usize, luma: &[u8]) -> Option<String> {
    // Restrict search to the central 80% of the frame so ceiling lamps/windows at borders are ignored.
    let margin_x = width / 10;
    let margin_y = height / 10;
    let search_x1 = width.saturating_sub(margin_x);
    let search_y1 = height.saturating_sub(margin_y);

    let mut global_max = 0u8;
    for y in (margin_y..search_y1).step_by(4) {
        let row = y * width;
        for x in (margin_x..search_x1).step_by(4) {
            let v = luma[row + x];
            if v > global_max {
                global_max = v;
            }
        }
    }
    if global_max < 150 {
        return None;
    }
    let bright_thresh = ((u16::from(global_max) * 70) / 100).max(135) as u8;

    let mut min_x = width;
    let mut max_x = 0usize;
    let mut min_y = height;
    let mut max_y = 0usize;
    for y in (margin_y..search_y1).step_by(4) {
        let row = y * width;
        for x in (margin_x..search_x1).step_by(4) {
            if luma[row + x] >= bright_thresh {
                if x < min_x {
                    min_x = x;
                }
                if x > max_x {
                    max_x = x;
                }
                if y < min_y {
                    min_y = y;
                }
                if y > max_y {
                    max_y = y;
                }
            }
        }
    }
    if max_x <= min_x || max_y <= min_y {
        return None;
    }

    let pad = 12usize;
    let ox = min_x.saturating_sub(pad);
    let oy = min_y.saturating_sub(pad);
    let ex = (max_x + pad + 1).min(width);
    let ey = (max_y + pad + 1).min(height);
    let cw = ex.saturating_sub(ox);
    let ch = ey.saturating_sub(oy);
    if cw < 64 || ch < 64 {
        return None;
    }

    // Build histogram of bright-screen pixels inside the crop (ignoring dark room corners)
    // to find the actual washed-out dark-module floor (`lo`) and white ceiling (`hi`).
    let screen_floor_cut = bright_thresh.saturating_sub(45);
    let mut hist = [0u32; 256];
    let mut total = 0u32;
    for y in (0..ch).step_by(2) {
        let row = (oy + y) * width;
        for x in (0..cw).step_by(2) {
            let v = luma[row + ox + x];
            if v >= screen_floor_cut {
                hist[v as usize] += 1;
                total += 1;
            }
        }
    }
    if total < 64 {
        return None;
    }
    let lo_target = (total / 20).max(1); // ~5th percentile of screen pixels
    let hi_target = ((total * 19) / 20).max(lo_target + 1); // ~95th percentile
    let mut acc = 0u32;
    let mut lo = screen_floor_cut;
    let mut hi = global_max;
    let mut found_lo = false;
    for (val, &cnt) in hist.iter().enumerate() {
        acc += cnt;
        if !found_lo && acc >= lo_target {
            lo = val as u8;
            found_lo = true;
        }
        if acc >= hi_target {
            hi = val as u8;
            break;
        }
    }
    let span = hi.saturating_sub(lo);
    if span < 10 {
        return None;
    }

    let lut = gamma_darken_lut();
    try_rqrr_decode(cw, ch, |x, y| {
        let raw = luma[(oy + y) * width + (ox + x)];
        let stretched =
            ((u32::from(raw.saturating_sub(lo)) * 255) / u32::from(span)).min(255) as u8;
        lut[stretched as usize]
    })
}

fn try_decode_center_crop_highlight_window(
    width: usize,
    height: usize,
    luma: &[u8],
) -> Option<String> {
    let (ox, oy, cw, ch) = center_crop_bounds(width, height);
    let lut = gamma_darken_lut();
    // Compress dark room (<128 -> 0) and expand upper half [128..255] -> [0..255] + gamma darken.
    try_rqrr_decode(cw, ch, |x, y| {
        let raw = luma[(oy + y) * width + (ox + x)];
        let expanded = raw.saturating_sub(128).saturating_mul(2);
        lut[expanded as usize]
    })
}

const NUM_DECODE_PASSES: usize = 8;

/// Compute an Otsu bimodal threshold strictly over bright-screen pixels (`>= min_luma`) so
/// a dark room background (`0..79`) never drags the threshold below washed-out dark QR modules.
fn otsu_threshold_above(src: &[u8], min_luma: u8) -> Option<u8> {
    let mut hist = [0u64; 256];
    let mut total = 0u64;
    let mut sum_all = 0u64;
    for &v in src.iter().step_by(2) {
        if v >= min_luma {
            hist[v as usize] += 1;
            total += 1;
            sum_all += u64::from(v);
        }
    }
    if total < 256 {
        return None;
    }
    let mut w_b = 0u64;
    let mut sum_b = 0u64;
    let mut best_var = 0.0f64;
    let mut best_t = min_luma;
    for (t, &cnt) in hist.iter().enumerate().take(255).skip(min_luma as usize) {
        w_b += cnt;
        if w_b == 0 {
            continue;
        }
        let w_f = total - w_b;
        if w_f == 0 {
            break;
        }
        sum_b += (t as u64) * cnt;
        let m_b = (sum_b as f64) / (w_b as f64);
        let m_f = ((sum_all - sum_b) as f64) / (w_f as f64);
        let diff = m_b - m_f;
        let var = (w_b as f64) * (w_f as f64) * diff * diff;
        if var > best_var {
            best_var = var;
            best_t = t as u8;
        }
    }
    if best_var <= 0.0 {
        None
    } else {
        Some(best_t)
    }
}

/// Run one specific QR decode pass (`0..NUM_DECODE_PASSES`).
fn run_decode_pass(pass: usize, width: usize, height: usize, luma: &[u8]) -> Option<String> {
    match pass {
        // Pass 0: 2× box-downsampled full frame (kills OLED moiré & MJPG ringing; ~3ms at 1080p)
        0 => {
            if width >= 900 && height >= 500 {
                let (dw, dh, small) = downsample_2x(width, height, luma);
                try_rqrr_decode(dw, dh, |x, y| small[y * dw + x])
            } else {
                try_rqrr_decode(width, height, |x, y| luma[y * width + x])
            }
        }
        // Pass 1: 2× downsampled center 80% crop + unsharp + 2-D adaptive threshold (~5ms)
        1 => {
            let (ox, oy, cw, ch) = center_crop_bounds(width, height);
            let crop = crop_luma(width, height, luma, ox, oy, cw, ch);
            let (tw, th, work) = if cw >= 700 && ch >= 450 {
                downsample_2x(cw, ch, &crop)
            } else {
                (cw, ch, crop)
            };
            let sharp = unsharp_3x3(tw, th, &work);
            let radius = (tw.min(th) / 20).clamp(12, 28);
            let bin = adaptive_binarize_integral(tw, th, &sharp, radius, 98);
            try_rqrr_decode(tw, th, |x, y| bin[y * tw + x])
        }
        // Pass 2: Full-res center 80% crop + bright-screen Otsu binarization (fast, zero halo,
        // immune to dark rooms & washed-out OLED dark modules!)
        2 => {
            let (ox, oy, cw, ch) = center_crop_bounds(width, height);
            let crop = crop_luma(width, height, luma, ox, oy, cw, ch);
            if let Some(t) = otsu_threshold_above(&crop, 85) {
                if let Some(s) =
                    try_rqrr_decode(cw, ch, |x, y| if crop[y * cw + x] <= t { 0 } else { 255 })
                {
                    return Some(s);
                }
            }
            try_rqrr_decode(cw, ch, |x, y| crop[y * cw + x])
        }
        // Pass 3: Full-res center 80% crop + unsharp deblur + 2-D adaptive threshold (radius >= 20
        // so 7×7 finder patterns stay solid even under fixed-focus near-field blur!)
        3 => {
            let (ox, oy, cw, ch) = center_crop_bounds(width, height);
            let crop = crop_luma(width, height, luma, ox, oy, cw, ch);
            let sharp = unsharp_3x3(cw, ch, &crop);
            let radius = (cw.min(ch) / 20).clamp(20, 38);
            let bin = adaptive_binarize_integral(cw, ch, &sharp, radius, 95);
            try_rqrr_decode(cw, ch, |x, y| bin[y * cw + x])
        }
        // Pass 4: Full-res center 80% crop + raw 2-D adaptive threshold (dense QRs with uneven glare)
        4 => {
            let (ox, oy, cw, ch) = center_crop_bounds(width, height);
            let crop = crop_luma(width, height, luma, ox, oy, cw, ch);
            let radius = (cw.min(ch) / 20).clamp(20, 38);
            let bin = adaptive_binarize_integral(cw, ch, &crop, radius, 99);
            try_rqrr_decode(cw, ch, |x, y| bin[y * cw + x])
        }
        // Pass 5: Bright phone-screen auto-crop (central 80% search) + [p5..p95] stretch + gamma
        5 => try_decode_bright_screen_autocrop(width, height, luma),
        // Pass 6: Center 80% crop highlight-window stretch + gamma darken
        6 => try_decode_center_crop_highlight_window(width, height, luma),
        // Pass 7: Full-res raw unmirrored + horizontally mirrored fallback (with adaptive mirror)
        _ => try_rqrr_decode(width, height, |x, y| luma[y * width + x])
            .or_else(|| try_rqrr_decode(width, height, |x, y| luma[y * width + (width - 1 - x)]))
            .or_else(|| {
                let (ox, oy, cw, ch) = center_crop_bounds(width, height);
                let crop = crop_luma(width, height, luma, ox, oy, cw, ch);
                let radius = (cw.min(ch) / 20).clamp(20, 38);
                let bin = adaptive_binarize_integral(cw, ch, &crop, radius, 98);
                try_rqrr_decode(cw, ch, |x, y| bin[y * cw + (cw - 1 - x)])
            }),
    }
}

/// Multi-pass QR decoder tuned for real laptop webcams reading bright/overexposed or slightly
/// soft phone OLED screens (tries all 8 enhancement & orientation passes).
#[allow(dead_code)]
pub fn decode_qr_from_luma(width: usize, height: usize, luma: &[u8]) -> Option<String> {
    if width == 0 || height == 0 || luma.len() < width.saturating_mul(height) {
        return None;
    }
    for pass in 0..NUM_DECODE_PASSES {
        if let Some(s) = run_decode_pass(pass, width, height, luma) {
            return Some(s);
        }
    }
    None
}

/// Frame-paced sticky multi-pass decoder used by the live webcam loop:
/// - Always tries `sticky_pass` (last lighting/focus mode that succeeded) FIRST so animated QR
///   frames decode in ~4–8ms once locked!
/// - Always runs the two ultra-fast half-res passes (`0` raw + `1` 2-D adaptive threshold).
/// - Rotates through the 6 full-res/rescue passes (`2..8`) one per frame so 1080p preview stays
///   silky smooth while every rescue pass runs ~5 times/second.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn decode_qr_for_live_frame_sticky(
    width: usize,
    height: usize,
    luma: &[u8],
    seq: u64,
    sticky_pass: &mut Option<usize>,
) -> Option<String> {
    if width == 0 || height == 0 || luma.len() < width.saturating_mul(height) {
        return None;
    }
    if let Some(p) = *sticky_pass {
        if let Some(s) = run_decode_pass(p, width, height, luma) {
            return Some(s);
        }
    }
    for p in [0usize, 1usize] {
        if *sticky_pass != Some(p) {
            if let Some(s) = run_decode_pass(p, width, height, luma) {
                *sticky_pass = Some(p);
                return Some(s);
            }
        }
    }
    let rescue = 2 + ((seq as usize) % (NUM_DECODE_PASSES - 2));
    if *sticky_pass != Some(rescue) {
        if let Some(s) = run_decode_pass(rescue, width, height, luma) {
            *sticky_pass = Some(rescue);
            return Some(s);
        }
    }
    None
}

#[cfg(test)]
fn decode_qr_for_live_frame(width: usize, height: usize, luma: &[u8], seq: u64) -> Option<String> {
    let mut sticky = None;
    decode_qr_for_live_frame_sticky(width, height, luma, seq, &mut sticky)
}

/// Extract full-resolution luma from a `YUYV` 4:2:2 buffer and build a downsampled,
/// horizontally mirrored `egui::ColorImage` preview.
///
/// `stride` is the V4L2 `bytesperline` (row pitch in bytes, which may include padding beyond
/// `width * 2`). Returns `None` (never panics) for odd/too-small widths, a stride shorter
/// than one row of pixels, or a buffer shorter than `height * stride`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn yuyv_to_luma_and_mirrored_preview(
    width: usize,
    height: usize,
    stride: usize,
    yuyv: &[u8],
    max_preview_w: usize,
) -> Option<(Vec<u8>, ColorImage)> {
    // YUYV packs pixel pairs as [Y0 U Y1 V]; an odd width would leave the last pixel without
    // its chroma pair and index past the row (`base + 3`).
    if width < 2 || !width.is_multiple_of(2) || height == 0 {
        return None;
    }
    let row_bytes = width.checked_mul(2)?;
    if stride < row_bytes {
        return None;
    }
    let needed = height.checked_mul(stride)?;
    if yuyv.len() < needed {
        return None;
    }

    let mut luma = Vec::with_capacity(width * height);
    for row in yuyv.chunks_exact(stride).take(height) {
        luma.extend(row[..row_bytes].iter().step_by(2));
    }

    let step = (width / max_preview_w.max(1)).max(1);
    let pw = (width / step).max(1);
    let ph = (height / step).max(1);
    let mut pixels = Vec::with_capacity(pw * ph);

    for py in 0..ph {
        let sy = (py * step).min(height - 1);
        let row_base = sy * stride;
        for px in 0..pw {
            // Mirror horizontally for intuitive alignment when holding a phone up to the screen.
            let sx = width - 1 - ((px * step).min(width - 1));
            let pair_x = sx & !1;
            let base = row_base + pair_x * 2;
            let y = if sx & 1 == 0 {
                yuyv[base] as i32
            } else {
                yuyv[base + 2] as i32
            };
            let u = yuyv[base + 1] as i32 - 128;
            let v = yuyv[base + 3] as i32 - 128;
            let r = (y + ((359 * v) >> 8)).clamp(0, 255) as u8;
            let g = (y - ((88 * u + 183 * v) >> 8)).clamp(0, 255) as u8;
            let b = (y + ((454 * u) >> 8)).clamp(0, 255) as u8;
            pixels.push(Color32::from_rgb(r, g, b));
        }
    }

    Some((luma, ColorImage::new([pw, ph], pixels)))
}

/// Decode a Motion-JPEG frame safely (never panics on truncated/corrupt frames), returning
/// `(width, height, unmirrored_luma, mirrored_preview)`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn mjpg_to_luma_and_mirrored_preview(
    mjpg: &[u8],
    max_preview_w: usize,
) -> Option<(usize, usize, Vec<u8>, ColorImage)> {
    if mjpg.len() < 4 {
        return None;
    }
    let dyn_img = image::load_from_memory_with_format(mjpg, image::ImageFormat::Jpeg).ok()?;
    let rgb = dyn_img.to_rgb8();
    let width = rgb.width() as usize;
    let height = rgb.height() as usize;
    if width == 0 || height == 0 {
        return None;
    }
    let raw = rgb.as_raw();
    let mut luma = Vec::with_capacity(width * height);
    for px in raw.as_chunks::<3>().0 {
        let y = ((77u32 * u32::from(px[0]) + 150u32 * u32::from(px[1]) + 29u32 * u32::from(px[2]))
            >> 8) as u8;
        luma.push(y);
    }

    let step = (width / max_preview_w.max(1)).max(1);
    let pw = (width / step).max(1);
    let ph = (height / step).max(1);
    let mut pixels = Vec::with_capacity(pw * ph);
    for py in 0..ph {
        let sy = (py * step).min(height - 1);
        for px in 0..pw {
            let sx = width - 1 - ((px * step).min(width - 1));
            let off = (sy * width + sx) * 3;
            pixels.push(Color32::from_rgb(raw[off], raw[off + 1], raw[off + 2]));
        }
    }

    Some((width, height, luma, ColorImage::new([pw, ph], pixels)))
}

/// Convert an 8-bit `GREY` frame into luma + mirrored preview.
///
/// `stride` is the V4L2 `bytesperline` (row pitch, `>= width`).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn grey_to_luma_and_mirrored_preview(
    width: usize,
    height: usize,
    stride: usize,
    grey: &[u8],
    max_preview_w: usize,
) -> Option<(Vec<u8>, ColorImage)> {
    if width == 0 || height == 0 || stride < width {
        return None;
    }
    let needed = height.checked_mul(stride)?;
    if grey.len() < needed {
        return None;
    }
    let mut luma = Vec::with_capacity(width.checked_mul(height)?);
    for row in grey.chunks_exact(stride).take(height) {
        luma.extend_from_slice(&row[..width]);
    }
    let step = (width / max_preview_w.max(1)).max(1);
    let pw = (width / step).max(1);
    let ph = (height / step).max(1);
    let mut pixels = Vec::with_capacity(pw * ph);
    for py in 0..ph {
        let sy = (py * step).min(height - 1);
        for px in 0..pw {
            let sx = width - 1 - ((px * step).min(width - 1));
            let y = luma[sy * width + sx];
            pixels.push(Color32::from_gray(y));
        }
    }
    Some((luma, ColorImage::new([pw, ph], pixels)))
}

struct SharedScannerState {
    latest_preview: Option<(u64, ColorImage)>,
    detected_qrs: VecDeque<String>,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    last_emitted_qr: Option<String>,
    decoded_count: u64,
    last_error: Option<String>,
    resolution_label: String,
}

/// Active live webcam QR scanner handle. Stops capturing and releases the device on `Drop`.
pub struct WebcamQrScanner {
    shared: Arc<Mutex<SharedScannerState>>,
    texture: Option<TextureHandle>,
    uploaded_seq: u64,
    #[cfg(target_os = "linux")]
    stop: Arc<std::sync::atomic::AtomicBool>,
    #[cfg(target_os = "linux")]
    handle: Option<std::thread::JoinHandle<()>>,
}

impl WebcamQrScanner {
    /// Start capturing and decoding QR codes from `device_path` (e.g. `"/dev/video0"`).
    pub fn start(device_path: &str, repaint_ctx: Option<egui::Context>) -> Result<Self, String> {
        #[cfg(target_os = "linux")]
        {
            linux_v4l2::start_scanner(device_path, repaint_ctx)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (device_path, repaint_ctx);
            Err("Live webcam scanning is currently built-in on Linux; paste the code from your phone below."
                .into())
        }
    }

    pub fn resolution_label(&self) -> String {
        self.shared
            .lock()
            .map(|g| g.resolution_label.clone())
            .unwrap_or_default()
    }

    /// Upload the newest preview frame (if any) into an egui texture and return its handle.
    pub fn poll_preview(&mut self, ctx: &egui::Context) -> Option<&TextureHandle> {
        let next_frame = self.shared.lock().ok().and_then(|mut g| {
            let seq = g.latest_preview.as_ref().map(|(s, _)| *s)?;
            if seq != self.uploaded_seq {
                g.latest_preview.take()
            } else {
                None
            }
        });
        if let Some((seq, img)) = next_frame {
            self.uploaded_seq = seq;
            match &mut self.texture {
                Some(tex) => tex.set(img, TextureOptions::LINEAR),
                None => {
                    self.texture = Some(ctx.load_texture(
                        "scruple_webcam_preview",
                        img,
                        TextureOptions::LINEAR,
                    ));
                }
            }
        }
        self.texture.as_ref()
    }

    /// Take the oldest queued decoded QR payload (if any), preserving animated QR frames in order.
    pub fn take_detected_qr(&self) -> Option<String> {
        self.shared
            .lock()
            .ok()
            .and_then(|mut g| g.detected_qrs.pop_front())
    }

    /// Number of distinct QR frames decoded during this camera session (for live UI feedback).
    pub fn decoded_count(&self) -> u64 {
        self.shared.lock().map(|g| g.decoded_count).unwrap_or(0)
    }

    /// Inspect any capture error reported by the background thread.
    pub fn last_error(&self) -> Option<String> {
        self.shared.lock().ok().and_then(|g| g.last_error.clone())
    }

    /// Stop capturing and close the camera device promptly.
    pub fn shutdown(&mut self) {
        #[cfg(target_os = "linux")]
        {
            self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }
}

impl Drop for WebcamQrScanner {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Reusable camera + optional animated-QR (`xslms1:c:`) reassembly state shared across
/// Send (Saving / Spending / Vaults), Receive (Spending), Move Money (Withdraw), and Add Mint.
#[derive(Default)]
pub struct QrScannerSession {
    pub cameras: Vec<CameraDeviceInfo>,
    pub selected_camera_idx: usize,
    pub scanner: Option<WebcamQrScanner>,
    pub chunks: ChunkedQrAssembler,
    pub error: Option<String>,
    pub notice: Option<String>,
}

impl QrScannerSession {
    pub fn is_active(&self) -> bool {
        self.scanner.is_some()
    }

    pub fn is_visible(&self) -> bool {
        self.scanner.is_some() || self.error.is_some() || self.notice.is_some()
    }

    /// Stop capturing, close the camera device immediately, and clear transient scanner state.
    pub fn stop(&mut self) {
        if let Some(mut sc) = self.scanner.take() {
            sc.shutdown();
        }
        self.chunks.reset();
        self.error = None;
        self.notice = None;
    }

    /// Re-enumerate system video capture devices while keeping the previously selected path if available.
    pub fn refresh_cameras(&mut self) {
        let prev_path = self
            .cameras
            .get(self.selected_camera_idx)
            .map(|c| c.path.clone());
        self.cameras = list_cameras();
        if let Some(prev) = prev_path {
            if let Some(idx) = self.cameras.iter().position(|c| c.path == prev) {
                self.selected_camera_idx = idx;
                return;
            }
        }
        if self.selected_camera_idx >= self.cameras.len() {
            self.selected_camera_idx = 0;
        }
    }

    /// Open and start streaming from the selected camera.
    pub fn start(&mut self, repaint_ctx: Option<egui::Context>) {
        self.stop();
        if self.cameras.is_empty() {
            self.refresh_cameras();
        }
        let Some(cam) = self
            .cameras
            .get(self.selected_camera_idx)
            .or_else(|| self.cameras.first())
        else {
            self.error = Some(
                "No webcam found. Connect a camera and click Refresh, or paste the code instead."
                    .into(),
            );
            return;
        };
        let path = cam.path.clone();
        match WebcamQrScanner::start(&path, repaint_ctx) {
            Ok(scanner) => {
                self.scanner = Some(scanner);
                self.error = None;
                self.notice = None;
            }
            Err(e) => {
                self.error = Some(e);
            }
        }
    }

    /// Poll for the next completed QR payload. When `accept_chunked` is `true`, transparently
    /// reassembles `xslms1:c:` animated QR frames and returns `Some(full_payload)` once complete.
    pub fn poll_payload(&mut self, accept_chunked: bool) -> Option<String> {
        let scanner = self.scanner.as_ref()?;
        if let Some(err) = scanner.last_error() {
            self.error = Some(err);
            if let Some(mut sc) = self.scanner.take() {
                sc.shutdown();
            }
            return None;
        }
        while let Some(raw) = scanner.take_detected_qr() {
            if accept_chunked && ChunkedQrAssembler::is_chunk_frame(&raw) {
                match self.chunks.feed(&raw) {
                    Ok(prog) => {
                        self.error = None;
                        if let Some(done) = prog.completed {
                            self.chunks.reset();
                            return Some(done);
                        }
                    }
                    Err(e) => {
                        self.error = Some(format!("Animated QR frame error: {e}"));
                    }
                }
            } else {
                return Some(raw);
            }
        }
        None
    }
}

impl Drop for QrScannerSession {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Paint a mirrored webcam preview with a clean rounded frame and corner viewfinder brackets.
fn paint_viewfinder_preview(ui: &mut Ui, p: &Palette, tex: &TextureHandle, max_w: f32) {
    let ts = tex.resolution_vec2();
    let dw = ui.available_width().clamp(200.0, max_w);
    let dh = if ts.x > 0.0 {
        (dw * (ts.y / ts.x)).clamp(150.0, 290.0)
    } else {
        220.0
    };
    ui.vertical_centered(|ui| {
        let (rect, _) = ui.allocate_exact_size(Vec2::new(dw, dh), Sense::hover());
        ui.painter().image(
            tex.id(),
            rect,
            egui::Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
            Color32::WHITE,
        );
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
        let corner = (target.width().min(target.height()) * 0.16).clamp(12.0, 20.0);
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
    });
}

/// Render a consistent, polished inline live webcam QR scanner box inside an `inset_well`.
/// Handles camera switching, Refresh Cameras, live viewfinder preview, animated-QR chunk progress,
/// error/hint banners, and Stop/Retry controls cleanly in place.
pub fn render_inline_webcam_scanner(
    ui: &mut Ui,
    p: &Palette,
    session: &mut QrScannerSession,
    id_salt: &str,
    helper_caption: &str,
) {
    if !session.is_visible() {
        return;
    }
    let mut do_stop = false;
    let mut do_restart = false;
    let mut do_refresh = false;

    inset_well(ui, p, |ui| {
        ui.spacing_mut().item_spacing.y = 8.0;

        // Top controls & status pills
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = Vec2::new(8.0, 6.0);
            if let Some(sc) = session.scanner.as_ref() {
                let res = sc.resolution_label();
                let live_lbl = if res.is_empty() {
                    "Camera Live".to_string()
                } else {
                    format!("Camera Live · {res}")
                };
                pill_badge(ui, p, &live_lbl, p.success);
                let decoded_n = sc.decoded_count();
                if decoded_n > 0 {
                    pill_badge(ui, p, &format!("QR Lock · {decoded_n}"), p.accent);
                }
            } else if session.error.is_some()
                && is_webcam_supported()
                && small_pill_button(ui, p, "Try Again", Some(Icon::Qr), Some(p.accent)).clicked()
            {
                do_restart = true;
            }

            if session.cameras.len() > 1 {
                let cur = session.selected_camera_idx.min(session.cameras.len() - 1);
                let lbl = session.cameras[cur].label.clone();
                egui::ComboBox::from_id_salt((id_salt, "cam_picker"))
                    .selected_text(lbl)
                    .show_ui(ui, |ui| {
                        for (i, cam) in session.cameras.iter().enumerate() {
                            if ui
                                .selectable_value(&mut session.selected_camera_idx, i, &cam.label)
                                .changed()
                            {
                                do_restart = true;
                            }
                        }
                    });
            }

            if is_webcam_supported()
                && small_pill_button(ui, p, "Refresh Cameras", Some(Icon::Refresh), None).clicked()
            {
                do_refresh = true;
            }

            if action_button(
                ui,
                p,
                if session.scanner.is_some() {
                    "Stop Camera"
                } else {
                    "Dismiss"
                },
                Some(Icon::Close),
                ButtonTone::Subtle,
                true,
                false,
            )
            .clicked()
            {
                do_stop = true;
            }
        });

        if let Some(err) = &session.error {
            ui.add(
                egui::Label::new(
                    RichText::new(err)
                        .font(FontId::new(12.0, FontFamily::Proportional))
                        .color(p.danger),
                )
                .wrap(),
            );
        }

        if let Some(notice) = &session.notice {
            ui.add(
                egui::Label::new(
                    RichText::new(notice)
                        .font(FontId::new(12.0, FontFamily::Proportional))
                        .color(p.warning),
                )
                .wrap(),
            );
        }

        if let Some(scanner) = session.scanner.as_mut() {
            if let Some(tex) = scanner.poll_preview(ui.ctx()) {
                paint_viewfinder_preview(ui, p, tex, 420.0);
            } else {
                ui.horizontal(|ui| {
                    ui.add(egui::Spinner::new().size(14.0).color(p.accent));
                    ui.label(
                        RichText::new("Starting webcam…")
                            .font(FontId::new(12.0, FontFamily::Proportional))
                            .color(p.text_muted),
                    );
                });
            }

            if let Some((got, total)) = session.chunks.progress() {
                let frac = (got as f32 / total.max(1) as f32).clamp(0.0, 1.0);
                let pct = (frac * 100.0).round() as u32;
                ui.add(
                    egui::ProgressBar::new(frac)
                        .text(format!(
                            "Scanning animated QR · {got} / {total} frames ({pct}%)"
                        ))
                        .desired_width(ui.available_width().clamp(200.0, 420.0)),
                );
            }

            ui.add(
                egui::Label::new(
                    RichText::new(helper_caption)
                        .font(FontId::new(11.5, FontFamily::Proportional))
                        .color(p.text_muted),
                )
                .wrap(),
            );
        }
    });

    if do_refresh {
        let was_active = session.is_active();
        session.refresh_cameras();
        if was_active || session.error.is_some() {
            do_restart = true;
        }
    }
    if do_stop {
        session.stop();
    } else if do_restart {
        session.start(Some(ui.ctx().clone()));
    }
}

// ---------------------------------------------------------------------------
// Pure-Rust Linux V4L2 MMAP Backend (zero C/bindgen/libv4l-dev dependencies)
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
mod linux_v4l2 {
    use super::*;
    use std::ffi::CString;
    use std::mem::{size_of, zeroed};
    use std::ptr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;

    const V4L2_BUF_TYPE_VIDEO_CAPTURE: u32 = 1;
    const V4L2_MEMORY_MMAP: u32 = 1;
    const V4L2_CAP_VIDEO_CAPTURE: u32 = 0x0000_0001;
    const V4L2_CAP_STREAMING: u32 = 0x0400_0000;
    const V4L2_CAP_DEVICE_CAPS: u32 = 0x8000_0000;

    const fn fourcc(a: u8, b: u8, c: u8, d: u8) -> u32 {
        (a as u32) | ((b as u32) << 8) | ((c as u32) << 16) | ((d as u32) << 24)
    }

    const PIX_MJPG: u32 = fourcc(b'M', b'J', b'P', b'G');
    const PIX_YUYV: u32 = fourcc(b'Y', b'U', b'Y', b'V');
    const PIX_GREY: u32 = fourcc(b'G', b'R', b'E', b'Y');

    const IOC_WRITE: u32 = 1;
    const IOC_READ: u32 = 2;
    const fn ioc(dir: u32, ty: u8, nr: u8, size: usize) -> libc::Ioctl {
        ((dir << 30) | ((size as u32) << 16) | ((ty as u32) << 8) | (nr as u32)) as libc::Ioctl
    }

    #[repr(C)]
    struct V4l2Capability {
        driver: [u8; 16],
        card: [u8; 32],
        bus_info: [u8; 32],
        version: u32,
        capabilities: u32,
        device_caps: u32,
        reserved: [u32; 3],
    }

    #[repr(C)]
    struct V4l2FmtDesc {
        index: u32,
        buf_type: u32,
        flags: u32,
        description: [u8; 32],
        pixelformat: u32,
        mbus_code: u32,
        reserved: [u32; 3],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct V4l2PixFormat {
        width: u32,
        height: u32,
        pixelformat: u32,
        field: u32,
        bytesperline: u32,
        sizeimage: u32,
        colorspace: u32,
        priv_data: u32,
        flags: u32,
        ycbcr_enc: u32,
        quantization: u32,
        xfer_func: u32,
    }

    #[repr(C)]
    union V4l2FormatUnion {
        pix: V4l2PixFormat,
        raw_data: [u8; 200],
        // Matches kernel pointer/u64 alignment in `union fmt` on 64-bit Linux (offset 8, total 208 B).
        _align: [usize; 25],
    }

    #[repr(C)]
    struct V4l2Format {
        buf_type: u32,
        fmt: V4l2FormatUnion,
    }

    #[repr(C)]
    struct V4l2RequestBuffers {
        count: u32,
        buf_type: u32,
        memory: u32,
        capabilities: u32,
        flags: u8,
        reserved: [u8; 3],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct V4l2Timecode {
        kind: u32,
        flags: u32,
        frames: u8,
        seconds: u8,
        minutes: u8,
        hours: u8,
        userbits: [u8; 4],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    union V4l2BufferM {
        offset: u32,
        userptr: usize,
        planes: *mut libc::c_void,
        fd: i32,
    }

    #[repr(C)]
    struct V4l2Buffer {
        index: u32,
        buf_type: u32,
        bytesused: u32,
        flags: u32,
        field: u32,
        timestamp: libc::timeval,
        timecode: V4l2Timecode,
        sequence: u32,
        memory: u32,
        m: V4l2BufferM,
        length: u32,
        reserved2: u32,
        request_fd: i32,
    }

    // Compile-time ABI assertions verified against `/usr/include/linux/videodev2.h`.
    const _: () = assert!(size_of::<V4l2Capability>() == 104);
    const _: () = assert!(size_of::<V4l2FmtDesc>() == 64);
    const _: () = assert!(size_of::<V4l2PixFormat>() == 48);
    const _: () = assert!(size_of::<V4l2RequestBuffers>() == 20);
    #[cfg(target_pointer_width = "64")]
    const _: () = assert!(size_of::<V4l2Format>() == 208);
    #[cfg(target_pointer_width = "64")]
    const _: () = assert!(size_of::<V4l2Buffer>() == 88);

    const VIDIOC_QUERYCAP: libc::Ioctl = ioc(IOC_READ, b'V', 0, size_of::<V4l2Capability>());
    const VIDIOC_ENUM_FMT: libc::Ioctl =
        ioc(IOC_READ | IOC_WRITE, b'V', 2, size_of::<V4l2FmtDesc>());
    const VIDIOC_S_FMT: libc::Ioctl = ioc(IOC_READ | IOC_WRITE, b'V', 5, size_of::<V4l2Format>());
    const VIDIOC_REQBUFS: libc::Ioctl = ioc(
        IOC_READ | IOC_WRITE,
        b'V',
        8,
        size_of::<V4l2RequestBuffers>(),
    );
    const VIDIOC_QUERYBUF: libc::Ioctl =
        ioc(IOC_READ | IOC_WRITE, b'V', 9, size_of::<V4l2Buffer>());
    const VIDIOC_QBUF: libc::Ioctl = ioc(IOC_READ | IOC_WRITE, b'V', 15, size_of::<V4l2Buffer>());
    const VIDIOC_DQBUF: libc::Ioctl = ioc(IOC_READ | IOC_WRITE, b'V', 17, size_of::<V4l2Buffer>());
    const VIDIOC_STREAMON: libc::Ioctl = ioc(IOC_WRITE, b'V', 18, size_of::<u32>());
    const VIDIOC_STREAMOFF: libc::Ioctl = ioc(IOC_WRITE, b'V', 19, size_of::<u32>());

    unsafe fn xioctl<T>(fd: libc::c_int, req: libc::Ioctl, arg: *mut T) -> Result<(), i32> {
        loop {
            let r = unsafe { libc::ioctl(fd, req, arg) };
            if r == 0 {
                return Ok(());
            }
            let err = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO);
            if err != libc::EINTR {
                return Err(err);
            }
        }
    }

    fn cstr_bytes_to_string(bytes: &[u8]) -> String {
        let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        String::from_utf8_lossy(&bytes[..end]).trim().to_string()
    }

    fn open_device(path: &str) -> Result<libc::c_int, String> {
        let cpath = CString::new(path).map_err(|_| format!("invalid device path {path:?}"))?;
        let fd = unsafe { libc::open(cpath.as_ptr(), libc::O_RDWR | libc::O_NONBLOCK) };
        if fd < 0 {
            let err = std::io::Error::last_os_error();
            return Err(format!("could not open {path}: {err}"));
        }
        Ok(fd)
    }

    fn probe_device(path: &str) -> Option<CameraDeviceInfo> {
        let fd = open_device(path).ok()?;
        let mut cap: V4l2Capability = unsafe { zeroed() };
        let ok = unsafe { xioctl(fd, VIDIOC_QUERYCAP, &mut cap) }.is_ok();
        if !ok {
            unsafe { libc::close(fd) };
            return None;
        }
        let eff_caps = if (cap.capabilities & V4L2_CAP_DEVICE_CAPS) != 0 {
            cap.device_caps
        } else {
            cap.capabilities
        };
        let required = V4L2_CAP_VIDEO_CAPTURE | V4L2_CAP_STREAMING;
        if (eff_caps & required) != required {
            unsafe { libc::close(fd) };
            return None;
        }

        let mut has_rgb = false;
        let mut has_grey = false;
        for idx in 0..32u32 {
            let mut f: V4l2FmtDesc = unsafe { zeroed() };
            f.index = idx;
            f.buf_type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
            if unsafe { xioctl(fd, VIDIOC_ENUM_FMT, &mut f) }.is_err() {
                break;
            }
            match f.pixelformat {
                PIX_MJPG | PIX_YUYV => has_rgb = true,
                PIX_GREY => has_grey = true,
                _ => {}
            }
        }
        unsafe { libc::close(fd) };

        if !has_rgb && !has_grey {
            return None;
        }
        let card = cstr_bytes_to_string(&cap.card);
        let suffix = if has_rgb { "" } else { " (IR)" };
        let label = if card.is_empty() {
            format!("{path}{suffix}")
        } else {
            format!("{card}{suffix} ({path})")
        };
        Some(CameraDeviceInfo {
            path: path.to_string(),
            label,
            is_rgb: has_rgb,
        })
    }

    pub fn list_cameras() -> Vec<CameraDeviceInfo> {
        let mut cams = Vec::new();
        for idx in 0..64 {
            let path = format!("/dev/video{idx}");
            if std::path::Path::new(&path).exists() {
                if let Some(info) = probe_device(&path) {
                    cams.push(info);
                }
            }
        }
        // Prefer RGB cameras (`MJPG`/`YUYV`) before monochrome/IR cameras.
        cams.sort_by(|a, b| b.is_rgb.cmp(&a.is_rgb).then_with(|| a.path.cmp(&b.path)));
        cams
    }

    struct MappedBuffer {
        ptr: *mut libc::c_void,
        len: usize,
    }

    struct V4l2StreamGuard {
        fd: libc::c_int,
        streaming: bool,
        buffers: Vec<MappedBuffer>,
    }

    impl Drop for V4l2StreamGuard {
        fn drop(&mut self) {
            if self.streaming {
                let mut ty = V4L2_BUF_TYPE_VIDEO_CAPTURE;
                let _ = unsafe { xioctl(self.fd, VIDIOC_STREAMOFF, &mut ty) };
                self.streaming = false;
            }
            for b in &self.buffers {
                if !b.ptr.is_null() && b.ptr != libc::MAP_FAILED && b.len > 0 {
                    unsafe {
                        libc::munmap(b.ptr, b.len);
                    }
                }
            }
            self.buffers.clear();
            if self.fd >= 0 {
                unsafe {
                    libc::close(self.fd);
                }
                self.fd = -1;
            }
        }
    }

    // SAFETY: `V4l2StreamGuard` owns the fd and mmap buffers exclusively and is moved
    // completely onto the single capture thread (never shared across threads).
    unsafe impl Send for V4l2StreamGuard {}

    /// Returns `(pixelformat, width, height, bytesperline)`; `bytesperline` falls back to the
    /// tightly packed row size when the driver reports 0.
    fn negotiate_format(fd: libc::c_int) -> Result<(u32, usize, usize, usize), String> {
        // Prefer 1080p MJPG first for crisp dense QR modules on laptop webcams, then fall back.
        let candidates = [
            (PIX_MJPG, 1920u32, 1080u32),
            (PIX_MJPG, 1280u32, 720u32),
            (PIX_YUYV, 1280u32, 720u32),
            (PIX_MJPG, 640u32, 480u32),
            (PIX_YUYV, 640u32, 480u32),
            (PIX_GREY, 640u32, 360u32),
        ];
        for (pixfmt, w, h) in candidates {
            let mut fmt: V4l2Format = unsafe { zeroed() };
            fmt.buf_type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
            fmt.fmt.pix.width = w;
            fmt.fmt.pix.height = h;
            fmt.fmt.pix.pixelformat = pixfmt;
            if unsafe { xioctl(fd, VIDIOC_S_FMT, &mut fmt) }.is_ok() {
                let actual = unsafe { fmt.fmt.pix };
                if matches!(actual.pixelformat, PIX_MJPG | PIX_YUYV | PIX_GREY)
                    && actual.width > 0
                    && actual.height > 0
                {
                    let width = actual.width as usize;
                    let packed = match actual.pixelformat {
                        PIX_YUYV => width.saturating_mul(2),
                        PIX_GREY => width,
                        _ => 0,
                    };
                    let stride = if actual.bytesperline == 0 {
                        packed
                    } else {
                        actual.bytesperline as usize
                    };
                    return Ok((actual.pixelformat, width, actual.height as usize, stride));
                }
            }
        }
        Err("Webcam does not support MJPG, YUYV, or GREY video capture".into())
    }

    pub fn start_scanner(
        device_path: &str,
        repaint_ctx: Option<egui::Context>,
    ) -> Result<WebcamQrScanner, String> {
        // Quick upfront probe so errors surface immediately to the UI before spawning the thread.
        let fd = open_device(device_path)?;
        let (pixfmt, width, height, stride) = match negotiate_format(fd) {
            Ok(v) => v,
            Err(e) => {
                unsafe { libc::close(fd) };
                return Err(e);
            }
        };

        let mut guard = V4l2StreamGuard {
            fd,
            streaming: false,
            buffers: Vec::new(),
        };

        let mut req: V4l2RequestBuffers = unsafe { zeroed() };
        req.count = 4;
        req.buf_type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
        req.memory = V4L2_MEMORY_MMAP;
        unsafe { xioctl(guard.fd, VIDIOC_REQBUFS, &mut req) }
            .map_err(|e| format!("VIDIOC_REQBUFS failed (errno {e})"))?;
        if req.count == 0 {
            return Err("Webcam driver refused MMAP capture buffers".into());
        }

        for idx in 0..req.count {
            let mut buf: V4l2Buffer = unsafe { zeroed() };
            buf.buf_type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
            buf.memory = V4L2_MEMORY_MMAP;
            buf.index = idx;
            unsafe { xioctl(guard.fd, VIDIOC_QUERYBUF, &mut buf) }
                .map_err(|e| format!("VIDIOC_QUERYBUF[{idx}] failed (errno {e})"))?;
            let len = buf.length as usize;
            let offset = unsafe { buf.m.offset } as libc::off_t;
            let ptr = unsafe {
                libc::mmap(
                    ptr::null_mut(),
                    len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED,
                    guard.fd,
                    offset,
                )
            };
            if ptr == libc::MAP_FAILED {
                return Err(format!(
                    "mmap capture buffer {idx} failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            guard.buffers.push(MappedBuffer { ptr, len });
        }

        for idx in 0..req.count {
            let mut buf: V4l2Buffer = unsafe { zeroed() };
            buf.buf_type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
            buf.memory = V4L2_MEMORY_MMAP;
            buf.index = idx;
            unsafe { xioctl(guard.fd, VIDIOC_QBUF, &mut buf) }
                .map_err(|e| format!("VIDIOC_QBUF[{idx}] failed (errno {e})"))?;
        }

        let mut stream_ty = V4L2_BUF_TYPE_VIDEO_CAPTURE;
        unsafe { xioctl(guard.fd, VIDIOC_STREAMON, &mut stream_ty) }
            .map_err(|e| format!("VIDIOC_STREAMON failed (errno {e})"))?;
        guard.streaming = true;

        let fmt_name = match pixfmt {
            PIX_MJPG => "MJPG",
            PIX_YUYV => "YUYV",
            PIX_GREY => "GREY",
            _ => "RAW",
        };
        let res_label = format!("{width}×{height} {fmt_name}");

        let shared = Arc::new(Mutex::new(SharedScannerState {
            latest_preview: None,
            detected_qrs: VecDeque::new(),
            last_emitted_qr: None,
            decoded_count: 0,
            last_error: None,
            resolution_label: res_label,
        }));
        let stop = Arc::new(AtomicBool::new(false));

        let shared_bg = Arc::clone(&shared);
        let stop_bg = Arc::clone(&stop);

        let handle = thread::Builder::new()
            .name("scruple-webcam-qr".into())
            .spawn(move || {
                let mut seq: u64 = 0;
                let mut sticky_pass: Option<usize> = None;

                while !stop_bg.load(Ordering::Relaxed) {
                    let mut pfd = libc::pollfd {
                        fd: guard.fd,
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    let pr = unsafe { libc::poll(&mut pfd, 1, 50) };
                    if pr < 0 {
                        let err = std::io::Error::last_os_error()
                            .raw_os_error()
                            .unwrap_or(libc::EIO);
                        if err == libc::EINTR {
                            continue;
                        }
                        if let Ok(mut g) = shared_bg.lock() {
                            g.last_error = Some(format!("Webcam poll error (errno {err})"));
                        }
                        break;
                    }
                    if pr == 0 {
                        continue;
                    }

                    let mut buf: V4l2Buffer = unsafe { zeroed() };
                    buf.buf_type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
                    buf.memory = V4L2_MEMORY_MMAP;
                    if let Err(err) = unsafe { xioctl(guard.fd, VIDIOC_DQBUF, &mut buf) } {
                        if err == libc::EAGAIN {
                            continue;
                        }
                        if let Ok(mut g) = shared_bg.lock() {
                            g.last_error = Some(format!("Webcam frame read error (errno {err})"));
                        }
                        break;
                    }

                    let idx = buf.index as usize;
                    let frame_result = if let Some(mb) = guard.buffers.get(idx) {
                        let used = (buf.bytesused as usize).min(mb.len);
                        let raw_slice =
                            unsafe { std::slice::from_raw_parts(mb.ptr as *const u8, used) };
                        match pixfmt {
                            PIX_MJPG => {
                                mjpg_to_luma_and_mirrored_preview(raw_slice, PREVIEW_MAX_WIDTH)
                            }
                            PIX_YUYV => yuyv_to_luma_and_mirrored_preview(
                                width,
                                height,
                                stride,
                                raw_slice,
                                PREVIEW_MAX_WIDTH,
                            )
                            .map(|(luma, img)| (width, height, luma, img)),
                            PIX_GREY => grey_to_luma_and_mirrored_preview(
                                width,
                                height,
                                stride,
                                raw_slice,
                                PREVIEW_MAX_WIDTH,
                            )
                            .map(|(luma, img)| (width, height, luma, img)),
                            _ => None,
                        }
                    } else {
                        None
                    };

                    // Always re-queue the V4L2 buffer before decoding QR so capture stays smooth.
                    let _ = unsafe { xioctl(guard.fd, VIDIOC_QBUF, &mut buf) };

                    if let Some((fw, fh, luma, preview)) = frame_result {
                        seq = seq.wrapping_add(1);
                        // Publish preview immediately before QR decode so 1080p preview stays smooth.
                        if let Ok(mut g) = shared_bg.lock() {
                            g.latest_preview = Some((seq, preview));
                        }
                        if let Some(ctx) = &repaint_ctx {
                            ctx.request_repaint();
                        }
                        if let Some(code) =
                            decode_qr_for_live_frame_sticky(fw, fh, &luma, seq, &mut sticky_pass)
                        {
                            if let Ok(mut g) = shared_bg.lock() {
                                let is_dup = g.last_emitted_qr.as_deref() == Some(code.as_str());
                                if !is_dup {
                                    g.last_emitted_qr = Some(code.clone());
                                    if g.detected_qrs.len() >= 64 {
                                        g.detected_qrs.pop_front();
                                    }
                                    g.detected_qrs.push_back(code);
                                    g.decoded_count = g.decoded_count.saturating_add(1);
                                }
                            }
                            if let Some(ctx) = &repaint_ctx {
                                ctx.request_repaint();
                            }
                        }
                    }
                }
                drop(guard);
            })
            .map_err(|e| format!("failed to spawn webcam thread: {e}"))?;

        Ok(WebcamQrScanner {
            shared,
            texture: None,
            uploaded_seq: 0,
            stop,
            handle: Some(handle),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn render_qr_luma(payload: &str, scale: usize, quiet: usize) -> (usize, usize, Vec<u8>) {
        let code = qrcode::QrCode::new(payload.as_bytes()).expect("encode qr");
        let w = code.width();
        let total = (w + quiet * 2) * scale;
        let mut luma = vec![255u8; total * total];
        for y in 0..w {
            for x in 0..w {
                if code[(x, y)] == qrcode::Color::Dark {
                    for dy in 0..scale {
                        for dx in 0..scale {
                            let px = (x + quiet) * scale + dx;
                            let py = (y + quiet) * scale + dy;
                            luma[py * total + px] = 16;
                        }
                    }
                }
            }
        }
        (total, total, luma)
    }

    #[test]
    fn decode_qr_from_luma_handles_normal_and_mirrored_xslms1_payload() {
        let golden_response = "xslms1:r:AQABI0VniavN7wEITXkgUGhvbmVj14dg7VR5iPZmEScJc9mSCxmUGj0fG0OAlf1fvoYCuCRtFlWiOC5SLRPne2AI2R9gwjmKDu2ZAGU1I64LwULseNBX302xzXoXQh0f_ABlRs8lAiTAs2Y9W73DaGFR_aSbdsU0zJXeb7wvD2SWlM8vked0h0EYUc7ZUYopg_Hde6L3I7_8YhFjV73ClEDd2G-XpsvyFPUHdtsWsyAmoAQTy5KQ-CYxT-X5sc55FHr3_YvFdPSZIFF2wK7pG8cHY-yvfn_jy09KjIr1sCunWb8tPxNQCvsWCtTmDy-J8gFhuSQZGnoZD29sM9iX6re49AdTboOd2J6VXxndOyxdUyXiBQUHo0VX-k1cG4Y";
        let (w, h, luma) = render_qr_luma(golden_response, 4, 4);

        // Normal orientation
        assert_eq!(
            decode_qr_from_luma(w, h, &luma).as_deref(),
            Some(golden_response)
        );

        // Horizontally mirrored orientation (fallback pass)
        let mut mirrored = vec![255u8; w * h];
        for y in 0..h {
            for x in 0..w {
                mirrored[y * w + (w - 1 - x)] = luma[y * w + x];
            }
        }
        assert_eq!(
            decode_qr_from_luma(w, h, &mirrored).as_deref(),
            Some(golden_response)
        );
    }

    #[test]
    fn decode_qr_from_luma_rescues_bright_overexposed_phone_in_dark_room() {
        let golden_response = "xslms1:r:AQABI0VniavN7wEITXkgUGhvbmVj14dg7VR5iPZmEScJc9mSCxmUGj0fG0OAlf1fvoYCuCRtFlWiOC5SLRPne2AI2R9gwjmKDu2ZAGU1I64LwULseNBX302xzXoXQh0f_ABlRs8lAiTAs2Y9W73DaGFR_aSbdsU0zJXeb7wvD2SWlM8vked0h0EYUc7ZUYopg_Hde6L3I7_8YhFjV73ClEDd2G-XpsvyFPUHdtsWsyAmoAQTy5KQ-CYxT-X5sc55FHr3_YvFdPSZIFF2wK7pG8cHY-yvfn_jy09KjIr1sCunWb8tPxNQCvsWCtTmDy-J8gFhuSQZGnoZD29sM9iX6re49AdTboOd2J6VXxndOyxdUyXiBQUHo0VX-k1cG4Y";

        // Simulate a 1920x1080 laptop webcam frame in a dark room (luma=18) with a small bright
        // overexposed phone screen in the center (white=255, washed-out dark modules=185).
        let frame_w = 1920usize;
        let frame_h = 1080usize;
        let mut frame = vec![18u8; frame_w * frame_h];

        let code = qrcode::QrCode::new(golden_response.as_bytes()).expect("encode qr");
        let qw = code.width();
        let scale = 4usize;
        let quiet = 4usize;
        let phone_size = (qw + quiet * 2) * scale;
        let ox = (frame_w - phone_size) / 2;
        let oy = (frame_h - phone_size) / 2;

        // Paint bright white phone screen background
        for y in 0..phone_size {
            for x in 0..phone_size {
                frame[(oy + y) * frame_w + (ox + x)] = 255;
            }
        }
        // Paint washed-out grey-black QR modules (overexposed OLED bloom)
        for my in 0..qw {
            for mx in 0..qw {
                if code[(mx, my)] == qrcode::Color::Dark {
                    for dy in 0..scale {
                        for dx in 0..scale {
                            let px = ox + (mx + quiet) * scale + dx;
                            let py = oy + (my + quiet) * scale + dy;
                            frame[py * frame_w + px] = 185;
                        }
                    }
                }
            }
        }

        assert_eq!(
            decode_qr_from_luma(frame_w, frame_h, &frame).as_deref(),
            Some(golden_response)
        );
        // Also verify frame-paced live decoder catches it within one rescue cycle!
        let mut live_hit = None;
        for seq in 0..8 {
            if let Some(s) = decode_qr_for_live_frame(frame_w, frame_h, &frame, seq) {
                live_hit = Some(s);
                break;
            }
        }
        assert_eq!(live_hit.as_deref(), Some(golden_response));
    }

    #[test]
    fn decode_qr_from_luma_handles_blurred_chunked_qr_next_to_bright_window() {
        let chunk_payload = format!(
            "xslms1:c:52fc:12/155:{}",
            "AgAQIDBAUGBwgAIDDVByaXZhdGUgVmF1bHQ".repeat(10)
        );
        let frame_w = 1280usize;
        let frame_h = 720usize;
        let mut frame = vec![24u8; frame_w * frame_h];

        // Paint a super-bright window/lamp in the top-left corner (luma=255) that used to break
        // global bright-screen autocrop bounding boxes.
        for y in 0..140 {
            for x in 0..240 {
                frame[y * frame_w + x] = 255;
            }
        }

        let code = qrcode::QrCode::new(chunk_payload.as_bytes()).expect("encode chunk qr");
        let qw = code.width();
        let scale = 4usize;
        let quiet = 4usize;
        let phone_size = (qw + quiet * 2) * scale;
        let ox = (frame_w - phone_size) / 2;
        let oy = (frame_h - phone_size) / 2;

        // Paint slightly uneven tilted phone backlight gradient (210..248) with washed dark modules (115..145)
        for y in 0..phone_size {
            for x in 0..phone_size {
                let grad = 215u8.saturating_add(((x * 32) / phone_size) as u8);
                frame[(oy + y) * frame_w + (ox + x)] = grad;
            }
        }
        for my in 0..qw {
            for mx in 0..qw {
                if code[(mx, my)] == qrcode::Color::Dark {
                    for dy in 0..scale {
                        for dx in 0..scale {
                            let px = ox + (mx + quiet) * scale + dx;
                            let py = oy + (my + quiet) * scale + dy;
                            let grad =
                                115u8.saturating_add((((mx * scale) * 28) / phone_size) as u8);
                            frame[py * frame_w + px] = grad;
                        }
                    }
                }
            }
        }

        // Apply mild 3×3 box blur simulating a fixed-focus laptop webcam held close to a phone
        let mut blurred = frame.clone();
        for y in 1..(frame_h - 1) {
            for x in 1..(frame_w - 1) {
                let mut sum = 0u32;
                for dy in -1isize..=1 {
                    for dx in -1isize..=1 {
                        let yy = (y as isize + dy) as usize;
                        let xx = (x as isize + dx) as usize;
                        sum += u32::from(frame[yy * frame_w + xx]);
                    }
                }
                blurred[y * frame_w + x] = (sum / 9) as u8;
            }
        }

        assert_eq!(
            decode_qr_from_luma(frame_w, frame_h, &blurred).as_deref(),
            Some(chunk_payload.as_str())
        );

        // Sticky live decoder must lock on quickly and decode the next frame on the sticky pass!
        let mut sticky = None;
        let mut locked = None;
        for seq in 0..8 {
            if let Some(s) =
                decode_qr_for_live_frame_sticky(frame_w, frame_h, &blurred, seq, &mut sticky)
            {
                locked = Some(s);
                break;
            }
        }
        assert_eq!(locked.as_deref(), Some(chunk_payload.as_str()));
        assert!(sticky.is_some());
    }

    #[test]
    fn yuyv_and_corrupt_mjpg_conversion_roundtrip_safely() {
        let (w, h, luma) = render_qr_luma("xslms1:test:hello", 4, 4);
        // Pack luma into synthetic YUYV 4:2:2 (U=128, V=128 neutral chroma).
        let mut yuyv = Vec::with_capacity(w * h * 2);
        for &y in &luma {
            yuyv.push(y);
            yuyv.push(128);
        }
        let (extracted, preview) =
            yuyv_to_luma_and_mirrored_preview(w, h, w * 2, &yuyv, 200).expect("yuyv decode");
        assert_eq!(extracted, luma);
        assert!(preview.resolution()[0] <= 200);
        assert_eq!(
            decode_qr_from_luma(w, h, &extracted).as_deref(),
            Some("xslms1:test:hello")
        );

        // Corrupt / truncated MJPG MUST return None and never panic.
        assert!(mjpg_to_luma_and_mirrored_preview(&[], 200).is_none());
        assert!(mjpg_to_luma_and_mirrored_preview(&[0xff, 0xd8, 0xff, 0x00, 0x12], 200).is_none());
    }

    #[test]
    fn sec27_yuyv_rejects_odd_width_and_short_stride_without_panicking() {
        // Odd width = 3: previously indexed `yuyv[base + 3]` out of bounds.
        let buf = vec![128u8; 3 * 2 * 4 + 64];
        for max_w in [1usize, 2, 3, 200] {
            assert!(yuyv_to_luma_and_mirrored_preview(3, 4, 6, &buf, max_w).is_none());
            assert!(yuyv_to_luma_and_mirrored_preview(5, 1, 10, &buf, max_w).is_none());
        }
        assert!(yuyv_to_luma_and_mirrored_preview(1, 4, 2, &buf, 200).is_none());
        // Stride shorter than width * 2.
        assert!(yuyv_to_luma_and_mirrored_preview(4, 2, 7, &buf, 200).is_none());
        // Buffer shorter than height * stride.
        assert!(yuyv_to_luma_and_mirrored_preview(4, 4, 16, &[0u8; 63], 200).is_none());
        // Overflowing dimensions are rejected, not wrapped.
        assert!(yuyv_to_luma_and_mirrored_preview(2, usize::MAX, usize::MAX, &buf, 200).is_none());
        // GREY: stride < width and short buffers are rejected.
        assert!(grey_to_luma_and_mirrored_preview(4, 2, 3, &buf, 200).is_none());
        assert!(grey_to_luma_and_mirrored_preview(4, 4, 8, &[0u8; 31], 200).is_none());
    }

    #[test]
    fn sec27_padded_bytesperline_stride_is_honoured() {
        let (w, h, luma) = render_qr_luma("xslms1:test:stride", 4, 4);
        // YUYV with 24 bytes of per-row padding filled with garbage.
        let stride = w * 2 + 24;
        let mut yuyv = Vec::with_capacity(stride * h);
        for row in luma.chunks_exact(w) {
            for &y in row {
                yuyv.push(y);
                yuyv.push(128);
            }
            yuyv.extend(std::iter::repeat_n(0xAAu8, 24));
        }
        let (extracted, preview) =
            yuyv_to_luma_and_mirrored_preview(w, h, stride, &yuyv, 200).expect("padded yuyv");
        assert_eq!(extracted, luma);
        assert!(preview.resolution()[0] <= 200);
        assert_eq!(
            decode_qr_from_luma(w, h, &extracted).as_deref(),
            Some("xslms1:test:stride")
        );

        // GREY with 13 bytes of per-row padding.
        let gstride = w + 13;
        let mut grey = Vec::with_capacity(gstride * h);
        for row in luma.chunks_exact(w) {
            grey.extend_from_slice(row);
            grey.extend(std::iter::repeat_n(0x55u8, 13));
        }
        let (gl, _) = grey_to_luma_and_mirrored_preview(w, h, gstride, &grey, 200).expect("grey");
        assert_eq!(gl, luma);
    }

    #[test]
    fn linux_v4l2_smoke_capture_when_camera_present() {
        let cams = list_cameras();
        if cams.is_empty() {
            // Headless CI without a webcam skips cleanly.
            return;
        }
        assert!(cams[0].is_rgb || !cams[0].path.is_empty());
        let mut scanner = WebcamQrScanner::start(&cams[0].path, None).expect("open V4L2 camera");
        assert!(!scanner.resolution_label().is_empty());

        // Wait up to 2 seconds for at least 1 real frame to decode into preview.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let mut got_frame = false;
        while std::time::Instant::now() < deadline {
            if let Ok(g) = scanner.shared.lock() {
                if let Some((seq, ref img)) = g.latest_preview {
                    if seq >= 1 && img.resolution()[0] > 0 && img.resolution()[1] > 0 {
                        got_frame = true;
                        break;
                    }
                }
                if let Some(ref e) = g.last_error {
                    panic!("camera capture error: {e}");
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(30));
        }
        scanner.shutdown();
        assert!(
            got_frame,
            "expected at least one decoded frame from {}",
            cams[0].path
        );
    }

    #[test]
    fn decode_qr_from_luma_roundtrips_chain_uri_and_animated_chunked_ecash_token() {
        use crate::qr_uri::{format_chain_payment_uri, parse_chain_payment_qr};
        use scruple::crypto::format_address_bech32m;
        use scruple::multisig_qr::{encode_chunked_qr, DEFAULT_QR_CHUNK_CHARS};
        use scruple::params::{Network, ADDR_VERSION_SQISIGN_L1};

        // 1. On-chain payment URI QR roundtrip through `qrcode` -> `decode_qr_from_luma` -> `parse_chain_payment_qr`
        let addr = format_address_bech32m(Network::Mainnet, ADDR_VERSION_SQISIGN_L1, &[0x5au8; 32]);
        let uri = format_chain_payment_uri(&addr, Some(275_000_000));
        let (w, h, luma) = render_qr_luma(&uri, 4, 4);
        let decoded = decode_qr_from_luma(w, h, &luma).expect("decode chain payment URI QR");
        let parsed = parse_chain_payment_qr(&decoded, Network::Mainnet).expect("parse chain URI");
        assert_eq!(parsed.address, addr);
        assert_eq!(parsed.amount_grains, Some(275_000_000));
        assert_eq!(parsed.amount_input.as_deref(), Some("2.75"));

        // 2. Oversized multi-note eCash token (> MAX_SINGLE_QR_CHARS) roundtrips cleanly via
        //    animated `xslms1:c:` chunked QR frames + `ChunkedQrAssembler`!
        let large_token = format!("scashA{}", "AbCdEf0123456789-_".repeat(190));
        assert!(large_token.len() > scruple::multisig_qr::MAX_SINGLE_QR_CHARS);
        let frames =
            encode_chunked_qr(&large_token, DEFAULT_QR_CHUNK_CHARS).expect("chunk large token");
        assert!(frames.len() >= 10);

        let mut assembler = ChunkedQrAssembler::new();
        let mut completed = None;
        for frame in &frames {
            let (fw, fh, fluma) = render_qr_luma(frame, 4, 4);
            let scanned = decode_qr_from_luma(fw, fh, &fluma).expect("decode animated chunk frame");
            assert!(ChunkedQrAssembler::is_chunk_frame(&scanned));
            let prog = assembler.feed(&scanned).expect("feed animated chunk frame");
            if let Some(done) = prog.completed {
                completed = Some(done);
            }
        }
        assert_eq!(completed.as_deref(), Some(large_token.as_str()));
    }
}
