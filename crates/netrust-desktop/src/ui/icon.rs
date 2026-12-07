//! Embedded application icon.
//!
//! `icon.png` is compiled into the binary, so the window icon, tray icon, and
//! in-app brand texture never depend on an external file at runtime. The
//! Windows executable icon is generated from the same PNG by `build.rs`.

use std::sync::OnceLock;

use eframe::egui::{self, Color32, TextureHandle, TextureOptions};

/// The repository's official application icon, embedded at compile time.
pub const ICON_PNG: &[u8] = include_bytes!("../../icon.png");

/// Edge of the eframe window/taskbar icon. `egui::IconData` expects dimensions
/// that are a multiple of four, and 256 is what Windows and most Linux
/// taskbars request.
pub const WINDOW_ICON_SIZE: u32 = 256;
/// Resolution uploaded for the sidebar brand, high enough for 2x displays.
const BRAND_TEXTURE_SIZE: u32 = 128;
/// Edge of the tray bitmap shared by both tray back-ends.
pub const TRAY_ICON_SIZE: u32 = 32;

struct Source {
    width: u32,
    height: u32,
    rgba: Vec<u8>,
}

/// Decode the embedded PNG exactly once for the lifetime of the process.
fn source() -> &'static Source {
    static SOURCE: OnceLock<Source> = OnceLock::new();
    SOURCE.get_or_init(|| {
        let image = image::load_from_memory(ICON_PNG)
            .expect("the embedded icon.png must be a decodable PNG");
        let rgba = image.to_rgba8();
        Source {
            width: rgba.width(),
            height: rgba.height(),
            rgba: rgba.into_raw(),
        }
    })
}

/// Resize the embedded icon into a square RGBA8 bitmap.
pub fn rgba(size: u32) -> Vec<u8> {
    let size = size.max(1);
    let source = source();
    if source.width == size && source.height == size {
        return source.rgba.clone();
    }
    let pixels = image::RgbaImage::from_raw(source.width, source.height, source.rgba.clone())
        .expect("decoded icon dimensions must match its pixel buffer");
    resize_rgba(&pixels, size).into_raw()
}

/// Resize RGBA pixels with premultiplied alpha.
///
/// The source icon has transparent rounded corners; filtering straight RGBA
/// would blend their black RGB into the antialiased edge and leave a dark
/// fringe on light taskbars.
fn resize_rgba(source: &image::RgbaImage, size: u32) -> image::RgbaImage {
    let mut premultiplied = source.clone();
    for pixel in premultiplied.pixels_mut() {
        let alpha = u16::from(pixel[3]);
        for channel in &mut pixel.0[..3] {
            *channel = ((u16::from(*channel) * alpha + 127) / 255) as u8;
        }
    }
    let mut resized = image::imageops::resize(
        &premultiplied,
        size,
        size,
        image::imageops::FilterType::Lanczos3,
    );
    for pixel in resized.pixels_mut() {
        let alpha = u16::from(pixel[3]);
        for channel in &mut pixel.0[..3] {
            let numerator = u16::from(*channel) * 255 + alpha / 2;
            *channel = numerator.checked_div(alpha).unwrap_or(0).min(255) as u8;
        }
    }
    resized
}

/// RGBA pixels for the eframe window icon (titlebar, Alt-Tab, taskbar).
pub fn window_icon() -> egui::IconData {
    egui::IconData {
        rgba: rgba(WINDOW_ICON_SIZE),
        width: WINDOW_ICON_SIZE,
        height: WINDOW_ICON_SIZE,
    }
}

/// Tray bitmap with a connection-state dot in the lower-right corner.
///
/// The ring is opaque, so the badge stays readable over the icon's transparent
/// rounded corner as well as over the dark tile.
pub fn tray_rgba(size: u32, status: Color32) -> Vec<u8> {
    let size = size.max(8);
    let mut pixels = rgba(size);
    let radius = (size as f32 * 0.14).max(2.5);
    let center = size as f32 - radius - 2.5;
    let ring_radius = radius + 1.6;
    let ring = [12u8, 17, 24];
    let dot = [status.r(), status.g(), status.b()];
    for y in 0..size {
        for x in 0..size {
            let dx = x as f32 + 0.5 - center;
            let dy = y as f32 + 0.5 - center;
            let distance = (dx * dx + dy * dy).sqrt();
            let index = ((y * size + x) * 4) as usize;
            let ring_coverage = coverage(distance, ring_radius);
            if ring_coverage > 0.0 {
                over(&mut pixels[index..index + 4], ring, ring_coverage);
            }
            let dot_coverage = coverage(distance, radius);
            if dot_coverage > 0.0 {
                over(&mut pixels[index..index + 4], dot, dot_coverage);
            }
        }
    }
    pixels
}

/// Anti-aliased disc coverage for a pixel at `distance` from the center.
fn coverage(distance: f32, radius: f32) -> f32 {
    (radius + 0.5 - distance).clamp(0.0, 1.0)
}

/// Composite an opaque color over one straight-alpha RGBA pixel.
fn over(pixel: &mut [u8], color: [u8; 3], coverage: f32) {
    let destination_alpha = f32::from(pixel[3]) / 255.0;
    let output_alpha = coverage + destination_alpha * (1.0 - coverage);
    for (slot, channel) in pixel.iter_mut().zip(color) {
        let source = f32::from(channel) * coverage;
        let destination = f32::from(*slot) * destination_alpha * (1.0 - coverage);
        *slot = if output_alpha > 0.0 {
            ((source + destination) / output_alpha)
                .round()
                .clamp(0.0, 255.0) as u8
        } else {
            0
        };
    }
    pixel[3] = (output_alpha * 255.0).round().clamp(0.0, 255.0) as u8;
}

/// Load and cache the sidebar brand texture in the egui context.
pub fn brand_texture(ctx: &egui::Context) -> TextureHandle {
    let id = egui::Id::unique("netrust_brand_texture");
    if let Some(handle) = ctx
        .data(|data| data.get_temp::<Option<TextureHandle>>(id))
        .flatten()
    {
        return handle;
    }
    let size = BRAND_TEXTURE_SIZE;
    let image =
        egui::ColorImage::from_rgba_unmultiplied([size as usize, size as usize], &rgba(size));
    let handle = ctx.load_texture("netrust-brand", image, TextureOptions::LINEAR);
    ctx.data_mut(|data| data.insert_temp(id, Some(handle.clone())));
    handle
}

/// Release the cached brand texture while the window is in the tray.
///
/// The next visible frame calls [`brand_texture`] again, which reloads the
/// embedded bitmap from the already-decoded RGBA buffer.
pub fn drop_brand_texture(ctx: &egui::Context) {
    let id = egui::Id::unique("netrust_brand_texture");
    ctx.data_mut(|data| {
        let _ = data.remove_temp::<Option<TextureHandle>>(id);
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::{AMBER, GREEN, MUTED};

    #[test]
    fn embedded_icon_decodes_to_square_rgba() {
        let source = source();
        assert_eq!((source.width, source.height), (253, 253));
        assert_eq!(source.rgba.len(), 253 * 253 * 4);
        assert!(
            source
                .rgba
                .as_chunks::<4>()
                .0
                .iter()
                .any(|pixel| pixel[3] == 255),
            "the icon must contain opaque pixels"
        );
    }

    #[test]
    fn window_icon_uses_a_four_aligned_size() {
        let icon = window_icon();
        assert_eq!(icon.width, WINDOW_ICON_SIZE);
        assert_eq!(icon.height, WINDOW_ICON_SIZE);
        assert_eq!(icon.width % 4, 0);
        assert_eq!(
            icon.rgba.len(),
            (WINDOW_ICON_SIZE * WINDOW_ICON_SIZE * 4) as usize
        );
    }

    #[test]
    fn tray_icon_overlays_a_colored_status_dot() {
        let neutral = tray_rgba(TRAY_ICON_SIZE, MUTED);
        let connecting = tray_rgba(TRAY_ICON_SIZE, AMBER);
        let connected = tray_rgba(TRAY_ICON_SIZE, GREEN);
        assert_eq!(
            neutral.len(),
            (TRAY_ICON_SIZE * TRAY_ICON_SIZE * 4) as usize
        );
        assert_eq!(connecting.len(), neutral.len());
        assert_eq!(connected.len(), neutral.len());

        // The badge sits in the lower-right quadrant and differs per state.
        let dot_index =
            (((TRAY_ICON_SIZE - 6) * TRAY_ICON_SIZE + (TRAY_ICON_SIZE - 6)) * 4) as usize;
        let dot = |pixels: &[u8]| pixels[dot_index..dot_index + 4].to_vec();
        assert_ne!(dot(&neutral), dot(&connected));
        assert_ne!(dot(&connecting), dot(&neutral));
        assert_ne!(neutral, connected);
        assert_ne!(connecting, connected);

        // Outside the badge the three bitmaps stay identical.
        let base_index = ((4 * TRAY_ICON_SIZE + 4) * 4) as usize;
        assert_eq!(
            neutral[base_index..base_index + 4],
            connected[base_index..base_index + 4]
        );
    }

    #[test]
    fn brand_texture_is_cached_in_the_context() {
        let ctx = egui::Context::default();
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(200.0, 200.0),
            )),
            ..Default::default()
        };
        let mut first = None;
        let mut second = None;
        let output = ctx.run_ui(input, |ctx| {
            first = Some(brand_texture(ctx));
            second = Some(brand_texture(ctx));
        });
        let mut textures = output.textures_delta;
        textures.clear();
        assert_eq!(
            first.expect("first texture").id(),
            second.expect("cached texture").id()
        );
    }

    #[test]
    fn build_script_generates_a_multi_size_windows_ico() {
        let ico = include_bytes!(concat!(env!("OUT_DIR"), "/netrust.ico"));
        assert_eq!(u16::from_le_bytes([ico[0], ico[1]]), 0);
        assert_eq!(u16::from_le_bytes([ico[2], ico[3]]), 1);
        let count = usize::from(u16::from_le_bytes([ico[4], ico[5]]));
        assert_eq!(count, 4);

        let mut sizes = Vec::new();
        for frame in 0..count {
            let entry = &ico[6 + frame * 16..6 + (frame + 1) * 16];
            let width = entry[0];
            let size = if width == 0 { 256 } else { u32::from(width) };
            sizes.push(size);
            let length = u32::from_le_bytes(entry[8..12].try_into().expect("frame length"));
            let offset =
                u32::from_le_bytes(entry[12..16].try_into().expect("frame offset")) as usize;
            let png = &ico[offset..offset + length as usize];
            assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n");
            let png_width = u32::from_be_bytes(png[16..20].try_into().expect("PNG width"));
            let png_height = u32::from_be_bytes(png[20..24].try_into().expect("PNG height"));
            assert_eq!((png_width, png_height), (size, size));
        }
        assert_eq!(sizes, vec![16, 32, 48, 256]);
    }
}
