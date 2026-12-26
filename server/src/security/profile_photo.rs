use crate::security::profile_model::{ProfilePhoto, ProfilePhotoInput};
use base64::{Engine, engine::general_purpose::STANDARD};
use image::{
    DynamicImage, ImageFormat, ImageReader, Limits, RgbImage,
    codecs::jpeg::JpegEncoder,
    imageops::{self, FilterType},
};
use std::io::Cursor;

pub const MAX_PHOTO_INPUT_BYTES: usize = 128 * 1024;
pub const MAX_PHOTO_NORMALIZED_BYTES: usize = 96 * 1024;
pub const MAX_PHOTO_DIMENSION: u32 = 4096;
pub const MAX_PHOTO_PIXELS: u64 = 8_000_000;
const MAX_NORMALIZED_DIMENSION: u32 = 1024;
const MAX_DECODER_ALLOC_BYTES: u64 = 64 * 1024 * 1024;
const JPEG_QUALITIES: [u8; 5] = [84, 76, 68, 60, 52];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhotoError {
    Invalid,
    TooLarge,
}

pub fn normalize_photo(input: ProfilePhotoInput) -> Result<ProfilePhoto, PhotoError> {
    if input.data_base64.len() > MAX_PHOTO_INPUT_BYTES * 4 / 3 + 8 {
        return Err(PhotoError::TooLarge);
    }
    let encoded = STANDARD
        .decode(input.data_base64.as_bytes())
        .map_err(|_| PhotoError::Invalid)?;
    if encoded.is_empty() {
        return Err(PhotoError::Invalid);
    }
    if encoded.len() > MAX_PHOTO_INPUT_BYTES {
        return Err(PhotoError::TooLarge);
    }

    let reader = ImageReader::new(Cursor::new(encoded.as_slice()))
        .with_guessed_format()
        .map_err(|_| PhotoError::Invalid)?;
    let format = reader.format().ok_or(PhotoError::Invalid)?;
    if !matches!(
        format,
        ImageFormat::Jpeg | ImageFormat::Png | ImageFormat::WebP
    ) {
        return Err(PhotoError::Invalid);
    }
    let (width, height) = reader.into_dimensions().map_err(|_| PhotoError::Invalid)?;
    validate_dimensions(width, height)?;

    let mut reader = ImageReader::new(Cursor::new(encoded.as_slice()))
        .with_guessed_format()
        .map_err(|_| PhotoError::Invalid)?;
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_PHOTO_DIMENSION);
    limits.max_image_height = Some(MAX_PHOTO_DIMENSION);
    limits.max_alloc = Some(MAX_DECODER_ALLOC_BYTES);
    reader.limits(limits);
    let decoded = reader.decode().map_err(|_| PhotoError::Invalid)?;
    if decoded.width() != width || decoded.height() != height {
        return Err(PhotoError::Invalid);
    }

    let normalized = normalize_dimensions(decoded);
    let data = compress_bounded(&normalized)?;
    Ok(ProfilePhoto {
        mime_type: "image/jpeg".to_owned(),
        data_base64: STANDARD.encode(data),
    })
}

fn validate_dimensions(width: u32, height: u32) -> Result<(), PhotoError> {
    let pixels = u64::from(width)
        .checked_mul(u64::from(height))
        .ok_or(PhotoError::TooLarge)?;
    if width == 0
        || height == 0
        || width > MAX_PHOTO_DIMENSION
        || height > MAX_PHOTO_DIMENSION
        || pixels > MAX_PHOTO_PIXELS
    {
        return Err(PhotoError::TooLarge);
    }
    Ok(())
}

fn normalize_dimensions(decoded: DynamicImage) -> RgbImage {
    let resized = decoded.resize(
        MAX_NORMALIZED_DIMENSION,
        MAX_NORMALIZED_DIMENSION,
        FilterType::Lanczos3,
    );
    let rgba = resized.to_rgba8();
    let mut rgb = RgbImage::new(rgba.width(), rgba.height());
    for (x, y, pixel) in rgba.enumerate_pixels() {
        let alpha = u16::from(pixel[3]);
        let inverse = 255 - alpha;
        rgb.put_pixel(
            x,
            y,
            image::Rgb([
                ((u16::from(pixel[0]) * alpha + 255 * inverse + 127) / 255) as u8,
                ((u16::from(pixel[1]) * alpha + 255 * inverse + 127) / 255) as u8,
                ((u16::from(pixel[2]) * alpha + 255 * inverse + 127) / 255) as u8,
            ]),
        );
    }
    rgb
}

fn compress_bounded(image: &RgbImage) -> Result<Vec<u8>, PhotoError> {
    let mut current = image.clone();
    for _ in 0..5 {
        for quality in JPEG_QUALITIES {
            let mut output = Vec::with_capacity(MAX_PHOTO_NORMALIZED_BYTES);
            JpegEncoder::new_with_quality(&mut output, quality)
                .encode_image(&current)
                .map_err(|_| PhotoError::Invalid)?;
            if output.len() <= MAX_PHOTO_NORMALIZED_BYTES {
                return Ok(output);
            }
        }
        if current.width() <= 320 && current.height() <= 320 {
            break;
        }
        let width = (current.width() * 4 / 5).max(1);
        let height = (current.height() * 4 / 5).max(1);
        current = imageops::resize(&current, width, height, FilterType::Lanczos3);
    }
    Err(PhotoError::TooLarge)
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::{DynamicImage, ImageBuffer, ImageFormat, Rgb};

    fn encoded(format: ImageFormat) -> Vec<u8> {
        let image = DynamicImage::ImageRgb8(ImageBuffer::from_pixel(24, 16, Rgb([120, 140, 160])));
        let mut output = Cursor::new(Vec::new());
        image.write_to(&mut output, format).unwrap();
        output.into_inner()
    }

    fn upload(bytes: &[u8]) -> ProfilePhotoInput {
        ProfilePhotoInput {
            data_base64: STANDARD.encode(bytes),
        }
    }

    #[test]
    fn jpeg_png_and_webp_are_decoded_and_normalized_to_jpeg() {
        for format in [ImageFormat::Jpeg, ImageFormat::Png, ImageFormat::WebP] {
            let photo = normalize_photo(upload(&encoded(format))).unwrap();
            assert_eq!(photo.mime_type, "image/jpeg");
            let normalized = STANDARD.decode(photo.data_base64).unwrap();
            assert!(normalized.starts_with(&[0xff, 0xd8]));
        }
    }

    #[test]
    fn actual_content_is_checked_and_unsupported_formats_are_rejected() {
        let svg = STANDARD.encode(b"<svg xmlns='http://www.w3.org/2000/svg'></svg>");
        assert_eq!(
            normalize_photo(ProfilePhotoInput { data_base64: svg }),
            Err(PhotoError::Invalid)
        );
        assert_eq!(
            normalize_photo(ProfilePhotoInput {
                data_base64: "%%%".into()
            }),
            Err(PhotoError::Invalid)
        );
    }

    #[test]
    fn malformed_oversized_and_decompression_bomb_dimensions_fail_closed() {
        assert_eq!(
            normalize_photo(upload(b"not an image")),
            Err(PhotoError::Invalid)
        );
        assert_eq!(
            normalize_photo(ProfilePhotoInput {
                data_base64: STANDARD.encode(vec![0; MAX_PHOTO_INPUT_BYTES + 1])
            }),
            Err(PhotoError::TooLarge)
        );
        assert_eq!(
            validate_dimensions(MAX_PHOTO_DIMENSION + 1, 1),
            Err(PhotoError::TooLarge)
        );
        assert_eq!(validate_dimensions(4000, 3000), Err(PhotoError::TooLarge));
    }

    #[test]
    fn deterministic_malformed_image_inputs_never_panic_or_exceed_output_bounds() {
        let mut state = 0x6a09_e667_f3bc_c909_u64;
        for case in 0..256 {
            let length = (case * 97) % 4097;
            let mut bytes = Vec::with_capacity(length);
            for _ in 0..length {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                bytes.push((state >> 24) as u8);
            }

            match case % 4 {
                0 if bytes.len() >= 3 => bytes[..3].copy_from_slice(b"\xff\xd8\xff"),
                1 if bytes.len() >= 8 => {
                    bytes[..8].copy_from_slice(b"\x89PNG\r\n\x1a\n");
                }
                2 if bytes.len() >= 12 => {
                    bytes[..4].copy_from_slice(b"RIFF");
                    bytes[8..12].copy_from_slice(b"WEBP");
                }
                _ => {}
            }

            let result = std::panic::catch_unwind(|| normalize_photo(upload(&bytes)));
            let Ok(result) = result else {
                panic!("synthetic malformed image case {case} panicked");
            };
            if let Ok(photo) = result {
                assert_eq!(photo.mime_type, "image/jpeg");
                let normalized = STANDARD
                    .decode(photo.data_base64)
                    .expect("normalized photo should be valid base64");
                assert!(normalized.len() <= MAX_PHOTO_NORMALIZED_BYTES);
                let (width, height) = ImageReader::new(Cursor::new(normalized))
                    .with_guessed_format()
                    .expect("normalized JPEG format should be detectable")
                    .into_dimensions()
                    .expect("normalized JPEG dimensions should be readable");
                assert!(width <= MAX_NORMALIZED_DIMENSION);
                assert!(height <= MAX_NORMALIZED_DIMENSION);
            }
        }
    }

    #[test]
    fn jpeg_exif_metadata_is_removed_by_normalization() {
        let jpeg = encoded(ImageFormat::Jpeg);
        let marker = b"SyntheticGPSMetadata";
        let segment_length = marker.len() + 2;
        let mut with_metadata = vec![
            0xff,
            0xd8,
            0xff,
            0xe1,
            (segment_length >> 8) as u8,
            segment_length as u8,
        ];
        with_metadata.extend_from_slice(marker);
        with_metadata.extend_from_slice(&jpeg[2..]);

        let photo = normalize_photo(upload(&with_metadata)).unwrap();
        let normalized = STANDARD.decode(photo.data_base64).unwrap();
        assert!(
            !normalized
                .windows(marker.len())
                .any(|window| window == marker)
        );
    }
}
