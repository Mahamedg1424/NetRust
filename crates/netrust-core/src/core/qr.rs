//! Shared QR generation and bounded image decoding.
//!
//! Both hosts render the returned matrix with a four-module black-on-white
//! quiet zone. Android uses its native QR toolkit for camera frames; desktop
//! decodes a dragged or dropped PNG through [`decode_greyscale`].

use std::fmt;

/// Mandatory light border around the symbol, in modules. Four modules is the
/// ISO/IEC 18004 quiet-zone minimum and keeps the finder patterns detectable
/// when the code is photographed from a screen.
pub const QR_QUIET_ZONE: usize = 4;
/// Largest byte-mode payload guaranteed to fit a version-40-M symbol
/// (2,331 bytes including mode and length headers). Keeping this lower bound
/// makes the "holds at most" error truthful for arbitrary UTF-8 byte content;
/// mixed-mode encoders can sometimes pack shorter strings past this bound.
pub const MAX_QR_TEXT_BYTES: usize = 2331;
/// Decoding dimensions and pixel caps prevent a compressed image from
/// expanding into an unbounded grayscale allocation.
pub const MAX_QR_IMAGE_SIDE: u32 = 4096;
pub const MAX_QR_IMAGE_PIXELS: usize = 16 * 1024 * 1024;
/// A single transfer cannot reasonably contain more grids; extra detections
/// are ignored.
const MAX_DECODED_SYMBOLS: usize = 8;

/// QR failure with a UI-safe message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QrError {
    /// The URI exceeds the symbol capacity.
    TooLong { bytes: usize, max: usize },
    /// The image dimensions or pixel buffer are invalid or too large.
    InvalidImage,
    /// No readable QR symbol was found.
    NotFound,
}

impl fmt::Display for QrError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLong { bytes, max } => {
                write!(
                    formatter,
                    "text is {bytes} bytes; a QR code holds at most {max}"
                )
            }
            Self::InvalidImage => formatter.write_str("image dimensions or pixels are invalid"),
            Self::NotFound => formatter.write_str("no readable QR code was found in the image"),
        }
    }
}

impl std::error::Error for QrError {}

/// A square QR symbol, including its four-module light border.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QrMatrix {
    pub width: usize,
    /// Row-major modules; `true` is black and `false` is white/light.
    pub modules: Vec<bool>,
}

impl QrMatrix {
    pub fn is_dark(&self, x: usize, y: usize) -> bool {
        x < self.width && y < self.width && self.modules[y * self.width + x]
    }

    /// Render crisp black/white grayscale pixels at an integer module scale.
    ///
    /// The scale is clamped to at least one pixel per module, which keeps the
    /// finder patterns sharp instead of introducing antialiasing at the code
    /// edge.
    pub fn to_greyscale(&self, module_pixels: usize) -> Vec<u8> {
        let scale = module_pixels.max(1);
        let side = self.width * scale;
        let mut pixels = vec![255u8; side * side];
        for y in 0..self.width {
            for x in 0..self.width {
                if !self.is_dark(x, y) {
                    continue;
                }
                for dy in 0..scale {
                    let start = (y * scale + dy) * side + x * scale;
                    pixels[start..start + scale].fill(0);
                }
            }
        }
        pixels
    }
}

/// Encode `text` as an error-correction-M QR matrix with a four-module quiet
/// zone. Capacity and content errors are returned rather than producing a
/// clipped or unreadable symbol.
pub fn generate_qr(text: &str) -> Result<QrMatrix, QrError> {
    if text.is_empty() || text.len() > MAX_QR_TEXT_BYTES {
        return Err(QrError::TooLong {
            bytes: text.len(),
            max: MAX_QR_TEXT_BYTES,
        });
    }
    let code = qrcode::QrCode::with_error_correction_level(text.as_bytes(), qrcode::EcLevel::M)
        .map_err(|_| QrError::TooLong {
            bytes: text.len(),
            max: MAX_QR_TEXT_BYTES,
        })?;
    let symbol_width = code.width();
    let width = symbol_width + QR_QUIET_ZONE * 2;
    let mut modules = vec![false; width * width];
    let colors = code.to_colors();
    for y in 0..symbol_width {
        for x in 0..symbol_width {
            if colors[y * symbol_width + x] == qrcode::Color::Dark {
                modules[(y + QR_QUIET_ZONE) * width + (x + QR_QUIET_ZONE)] = true;
            }
        }
    }
    Ok(QrMatrix { width, modules })
}

/// Decode every readable QR code in a row-major grayscale image.
///
/// Dimensions, buffer length and pixel count are checked before rqrr runs.
/// Duplicate decodes are collapsed and only UTF-8 text within the generation
/// capacity is returned; anything larger is ignored as untrusted input.
pub fn decode_qr_greyscale(width: u32, height: u32, pixels: &[u8]) -> Result<Vec<String>, QrError> {
    if width == 0
        || height == 0
        || width > MAX_QR_IMAGE_SIDE
        || height > MAX_QR_IMAGE_SIDE
        || width.saturating_mul(height) as usize > MAX_QR_IMAGE_PIXELS
        || pixels.len() != width as usize * height as usize
    {
        return Err(QrError::InvalidImage);
    }
    let w = width as usize;
    let mut prepared =
        rqrr::PreparedImage::prepare_from_greyscale(w, height as usize, |x, y| pixels[y * w + x]);
    let grids = prepared.detect_grids();
    let mut found: Vec<String> = Vec::new();
    for grid in grids {
        let Ok((_metadata, text)) = grid.decode() else {
            continue;
        };
        if text.is_empty() || text.len() > MAX_QR_TEXT_BYTES || found.contains(&text) {
            continue;
        }
        found.push(text);
        if found.len() >= MAX_DECODED_SYMBOLS {
            break;
        }
    }
    if found.is_empty() {
        Err(QrError::NotFound)
    } else {
        Ok(found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_symbol_has_a_white_four_module_quiet_zone() {
        let text = "vless://11111111-2222-4333-8444-555555555555@edge.example:443?security=tls&type=ws#Demo";
        let matrix = generate_qr(text).expect("encode");
        assert_eq!(matrix.modules.len(), matrix.width * matrix.width);
        assert!(matrix.width >= 21 + 2 * QR_QUIET_ZONE);
        for y in 0..matrix.width {
            for x in 0..matrix.width {
                let in_border = x < QR_QUIET_ZONE
                    || y < QR_QUIET_ZONE
                    || x >= matrix.width - QR_QUIET_ZONE
                    || y >= matrix.width - QR_QUIET_ZONE;
                if in_border {
                    assert!(!matrix.is_dark(x, y), "quiet-zone module ({x},{y}) is dark");
                }
            }
        }
        assert!(matrix.modules.iter().filter(|module| **module).count() > 50);
    }

    #[test]
    fn rendered_symbol_decodes_back_to_the_original_text() {
        let text = "vless://11111111-2222-4333-8444-555555555555@edge.example:443#Demo";
        let matrix = generate_qr(text).expect("encode");
        let scale = 4;
        let side = matrix.width as u32 * scale as u32;
        let pixels = matrix.to_greyscale(scale);
        let decoded = decode_qr_greyscale(side, side, &pixels).expect("decode");
        assert!(decoded.iter().any(|value| value == text), "{decoded:?}");
    }

    #[test]
    fn oversized_text_and_invalid_images_fail_closed() {
        assert!(matches!(
            generate_qr(&"x".repeat(MAX_QR_TEXT_BYTES + 1)),
            Err(QrError::TooLong { .. })
        ));
        assert!(matches!(generate_qr(""), Err(QrError::TooLong { .. })));
        assert_eq!(decode_qr_greyscale(0, 0, &[]), Err(QrError::InvalidImage));
        assert_eq!(
            decode_qr_greyscale(2, 2, &[255, 255, 255]),
            Err(QrError::InvalidImage)
        );
        assert_eq!(
            decode_qr_greyscale(MAX_QR_IMAGE_SIDE + 1, 1, &[255]),
            Err(QrError::InvalidImage)
        );
        assert_eq!(
            decode_qr_greyscale(16, 16, &vec![255; 256]),
            Err(QrError::NotFound)
        );
    }
}
