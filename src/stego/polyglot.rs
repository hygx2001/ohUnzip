use super::{ProbeContext, ProbeCost, StegoCodec, StegoError, StegoMatch, StegoRestorer};
use crate::detector::{
    ArchiveFormat, FileSource, format_bytes, validate_7z_start_header, validate_rar5_header_at,
};
use crate::logger::{log_debug, log_info, log_warn};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

/// Codec for traditional polyglot / appended archives (e.g. `copy /b image.jpg+archive.zip`,
/// appended ZIP/7z/RAR inside JPEG/PNG/GIF/MP4/PDF/etc.).
pub struct PolyglotCodec;

pub struct OffsetRestorer {
    pub carrier: String,
    pub offset: u64,
    /// Optional exact payload byte length (trims any trailing anti-censor/padding bytes after the archive).
    pub length: Option<u64>,
}

impl StegoCodec for PolyglotCodec {
    fn id(&self) -> &'static str {
        "polyglot"
    }

    fn cost(&self) -> ProbeCost {
        ProbeCost::FallbackScan
    }

    fn probe(&self, ctx: &mut ProbeContext<'_>) -> Option<StegoMatch> {
        // Skip linear polyglot scanning on nested native binaries/installers inside software trees
        if ctx.is_nested && matches!(ctx.ext, "exe" | "dll" | "so" | "dylib" | "pyd" | "node") {
            return None;
        }

        let (fmt, offset, length) = scan_embedded_archive(ctx.file, ctx.file_len)?;
        let carrier = detect_carrier_kind(ctx.header, ctx.ext);
        log_debug!(
            "polyglot",
            "命中内嵌归档: path={}, fmt={:?}, carrier={}, offset={}, len={:?}",
            ctx.path.display(),
            fmt,
            carrier,
            offset,
            length
        );
        Some(StegoMatch {
            format: fmt,
            is_split: false,
            disguised_split: None,
            restorer: Arc::new(OffsetRestorer {
                carrier,
                offset,
                length,
            }),
        })
    }
}

impl StegoRestorer for OffsetRestorer {
    fn tool_id(&self) -> &'static str {
        "polyglot"
    }

    fn badge_text(&self, fmt: ArchiveFormat) -> String {
        format!(
            "隐写/{} ({} @ {})",
            self.carrier,
            fmt.display_name(),
            format_bytes(self.offset)
        )
    }

    fn stage_label(&self, fmt: ArchiveFormat) -> String {
        format!(
            "正在提取隐写载荷 ({} @ {})",
            fmt.display_name(),
            format_bytes(self.offset)
        )
    }

    fn restored_log(&self, fmt: ArchiveFormat) -> String {
        format!("已剥离隐写尾部载荷 → 临时文件 ({})", fmt.canonical_ext())
    }

    fn restore_to(
        &self,
        src: &Path,
        dst: &Path,
        cancel_flag: &AtomicBool,
        on_progress: &mut dyn FnMut(u8),
    ) -> Result<(), StegoError> {
        let started = Instant::now();
        let mut reader = File::open(src)
            .map_err(|e| StegoError::Message(format!("无法读取源文件: {e}")))?;
        let file_len = reader
            .metadata()
            .map_err(|e| StegoError::Message(format!("无法读取源文件大小: {e}")))?
            .len();
        if self.offset >= file_len {
            return Err(StegoError::Message("无效的隐写偏移位置".into()));
        }
        let max_avail = file_len - self.offset;
        let payload_len = self.length.map_or(max_avail, |l| l.min(max_avail));
        if payload_len == 0 {
            return Err(StegoError::Message("无效的隐写载荷长度".into()));
        }

        reader
            .seek(SeekFrom::Start(self.offset))
            .map_err(|e| StegoError::Message(format!("无法定位隐写偏移: {e}")))?;
        let mut writer = File::create(dst)
            .map_err(|e| StegoError::Message(format!("无法创建临时载荷文件: {e}")))?;
        let _ = writer.set_len(payload_len);

        let buf_size = (payload_len.min(4 * 1024 * 1024) as usize).max(4096);
        let mut buf = vec![0u8; buf_size];
        let mut copied = 0u64;
        while copied < payload_len {
            if cancel_flag.load(Ordering::Relaxed) {
                log_warn!("polyglot", "临时还原被取消: src={}", src.display());
                return Err(StegoError::Cancelled);
            }
            let want = ((payload_len - copied) as usize).min(buf.len());
            let n = reader
                .read(&mut buf[..want])
                .map_err(|e| StegoError::Message(format!("读取源文件失败: {e}")))?;
            if n == 0 {
                break;
            }
            writer
                .write_all(&buf[..n])
                .map_err(|e| StegoError::Message(format!("写入临时载荷文件失败: {e}")))?;
            copied += n as u64;
            on_progress(((copied.saturating_mul(100)) / payload_len).min(100) as u8);
        }
        writer
            .flush()
            .map_err(|e| StegoError::Message(format!("刷新临时文件失败: {e}")))?;

        log_info!(
            "polyglot",
            "临时剥离载荷完成: src={}, offset={}, bytes={}, elapsed_ms={}",
            src.display(),
            self.offset,
            copied,
            started.elapsed().as_millis()
        );
        Ok(())
    }

    fn restore_in_place(
        &self,
        path: &Path,
        cancel_flag: &AtomicBool,
        on_progress: &mut dyn FnMut(u8),
    ) -> Option<Result<(), StegoError>> {
        Some(restore_offset_in_place(
            path,
            self.offset,
            self.length,
            cancel_flag,
            on_progress,
        ))
    }
}

/// Strips leading carrier bytes `[0 .. offset)` and any trailing padding beyond `length`
/// directly in-place on `path`, avoiding a second full-file temporary copy on disk.
///
/// Forward chunk shifting (`[offset + copied ..]` -> `[copied ..]`) is strictly non-overlapping
/// whenever `offset > 0` because the write cursor never overtakes the unread tail.
fn restore_offset_in_place(
    path: &Path,
    offset: u64,
    length: Option<u64>,
    cancel_flag: &AtomicBool,
    on_progress: &mut dyn FnMut(u8),
) -> Result<(), StegoError> {
    if cancel_flag.load(Ordering::Relaxed) {
        return Err(StegoError::Cancelled);
    }
    let started = Instant::now();
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(|e| {
            StegoError::Message(format!(
                "无法以写入方式打开隐写源文件（可能只读或被占用）: {e}"
            ))
        })?;

    let file_len = file
        .metadata()
        .map_err(|e| StegoError::Message(format!("无法读取源文件大小: {e}")))?
        .len();
    if offset >= file_len {
        return Err(StegoError::Message("无效的隐写偏移位置".into()));
    }
    let max_avail = file_len - offset;
    let payload_len = length.map_or(max_avail, |l| l.min(max_avail));
    if payload_len == 0 {
        return Err(StegoError::Message("无效的隐写载荷长度".into()));
    }

    if cancel_flag.load(Ordering::Relaxed) {
        return Err(StegoError::Cancelled);
    }

    // Once mutation starts, complete the shift & truncate so the file is not left half-written.
    if offset > 0 {
        let buf_size = (payload_len.min(4 * 1024 * 1024) as usize).max(4096);
        let mut buf = vec![0u8; buf_size];
        let mut copied = 0u64;
        while copied < payload_len {
            let want = ((payload_len - copied) as usize).min(buf.len());
            file.seek(SeekFrom::Start(offset + copied))
                .map_err(|e| StegoError::Message(format!("定位隐写偏移失败: {e}")))?;
            file.read_exact(&mut buf[..want])
                .map_err(|e| StegoError::Message(format!("读取隐写源文件失败: {e}")))?;
            file.seek(SeekFrom::Start(copied))
                .map_err(|e| StegoError::Message(format!("定位源文件写入位置失败: {e}")))?;
            file.write_all(&buf[..want])
                .map_err(|e| StegoError::Message(format!("原地写入隐写源文件失败: {e}")))?;
            copied += want as u64;
            on_progress(((copied.saturating_mul(100)) / payload_len).min(100) as u8);
        }
    }

    if payload_len < file_len {
        file.set_len(payload_len)
            .map_err(|e| StegoError::Message(format!("截断隐写源文件尾部失败: {e}")))?;
    }
    file.flush()
        .map_err(|e| StegoError::Message(format!("刷新隐写源文件失败: {e}")))?;
    on_progress(100);

    log_info!(
        "polyglot",
        "原地剥离载荷完成: path={}, offset={}, payload_len={}, orig_file_len={}, elapsed_ms={}",
        path.display(),
        offset,
        payload_len,
        file_len,
        started.elapsed().as_millis()
    );
    Ok(())
}

fn detect_carrier_kind(header: &[u8], ext: &str) -> String {
    if header.len() >= 3 && header[0..3] == [0xFF, 0xD8, 0xFF] {
        return "JPEG图种".into();
    }
    if header.len() >= 8 && header[0..8] == [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A] {
        return "PNG图种".into();
    }
    if header.len() >= 6 && (&header[0..6] == b"GIF87a" || &header[0..6] == b"GIF89a") {
        return "GIF图种".into();
    }
    if header.len() >= 12 && &header[0..4] == b"RIFF" && &header[8..12] == b"WEBP" {
        return "WEBP图种".into();
    }
    if header.len() >= 2 && &header[0..2] == b"BM" {
        return "BMP图种".into();
    }
    if header.len() >= 12 && &header[4..8] == b"ftyp" {
        return "MP4视频种".into();
    }
    if header.len() >= 4 && header[0..4] == [0x1A, 0x45, 0xDF, 0xA3] {
        return "MKV视频种".into();
    }
    if header.len() >= 12 && &header[0..4] == b"RIFF" && &header[8..12] == b"AVI " {
        return "AVI视频种".into();
    }
    if header.len() >= 4 && &header[0..4] == b"%PDF" {
        return "PDF隐写".into();
    }
    if header.len() >= 3
        && (&header[0..3] == b"ID3" || (header[0] == 0xFF && (header[1] & 0xE0) == 0xE0))
    {
        return "音频隐写".into();
    }
    if header.len() >= 4 && &header[0..4] == b"fLaC" {
        return "FLAC隐写".into();
    }
    if header.len() >= 2 && &header[0..2] == b"MZ" {
        return "EXE自解压/捆绑".into();
    }
    if !ext.is_empty() {
        format!(".{ext}隐写")
    } else {
        "文件拼接隐写".into()
    }
}

/// Scans a non-archive carrier file for an embedded/appended ZIP, 7z, or RAR archive.
/// Returns `(format, start_offset, optional_exact_length)`.
fn scan_embedded_archive(file: &mut File, file_len: u64) -> Option<(ArchiveFormat, u64, Option<u64>)> {
    if let Some((zip_offset, zip_len)) = find_embedded_zip_eocd(file, file_len) {
        return Some((ArchiveFormat::Zip, zip_offset, Some(zip_len)));
    }

    if let Some((fmt, offset)) = scan_embedded_7z_or_rar(file, file_len) {
        return Some((fmt, offset, None));
    }

    None
}

fn find_embedded_zip_eocd(file: &mut File, file_len: u64) -> Option<(u64, u64)> {
    if file_len < 22 {
        return None;
    }
    // Search up to ~1 MB from the tail so ZIP polyglots followed by anti-censor padding
    // (e.g. random bytes + trailing MP4 `mdat` atom) are still found in O(1).
    const MAX_TAIL_SCAN: u64 = 1024 * 1024 + 65_536 + 22;
    let tail_len = file_len.min(MAX_TAIL_SCAN) as usize;
    let tail_start = file_len - tail_len as u64;
    let mut tail = vec![0u8; tail_len];
    file.seek(SeekFrom::Start(tail_start)).ok()?;
    file.read_exact(&mut tail).ok()?;

    let mut i = tail_len.saturating_sub(22);
    loop {
        if tail[i] == 0x50 && tail[i + 1] == 0x4B && tail[i + 2] == 0x05 && tail[i + 3] == 0x06 {
            let comment_len = u16::from_le_bytes([tail[i + 20], tail[i + 21]]) as usize;
            let remaining = tail_len - (i + 22);
            if comment_len <= remaining {
                let cd_size = u32::from_le_bytes([
                    tail[i + 12],
                    tail[i + 13],
                    tail[i + 14],
                    tail[i + 15],
                ]) as u64;
                let cd_offset = u32::from_le_bytes([
                    tail[i + 16],
                    tail[i + 17],
                    tail[i + 18],
                    tail[i + 19],
                ]) as u64;
                let eocd_abs = tail_start + i as u64;
                let zip_end = eocd_abs + 22 + comment_len as u64;

                if let Some(cd_abs) = eocd_abs.checked_sub(cd_size) {
                    if let Some(zip_start) = cd_abs.checked_sub(cd_offset) {
                        if zip_start > 0
                            && zip_end > zip_start
                            && verify_bytes_at(file, cd_abs, &[0x50, 0x4B, 0x01, 0x02])
                            && verify_bytes_at(file, zip_start, &[0x50, 0x4B, 0x03, 0x04])
                        {
                            return Some((zip_start, zip_end - zip_start));
                        }
                    }
                }

                if cd_offset > 0
                    && cd_offset + cd_size == eocd_abs
                    && verify_bytes_at(file, cd_offset, &[0x50, 0x4B, 0x01, 0x02])
                {
                    if let Some(local_off) = read_first_cd_local_offset(file, cd_offset) {
                        if local_off > 0
                            && zip_end > local_off
                            && verify_bytes_at(file, local_off, &[0x50, 0x4B, 0x03, 0x04])
                        {
                            return Some((local_off, zip_end - local_off));
                        }
                    }
                }
            }
        }
        if i == 0 {
            break;
        }
        i -= 1;
    }

    None
}

fn read_first_cd_local_offset(file: &mut File, cd_abs: u64) -> Option<u64> {
    let mut cd_hdr = [0u8; 46];
    file.seek(SeekFrom::Start(cd_abs)).ok()?;
    file.read_exact(&mut cd_hdr).ok()?;
    if cd_hdr[0..4] != [0x50, 0x4B, 0x01, 0x02] {
        return None;
    }
    let off = u32::from_le_bytes([cd_hdr[42], cd_hdr[43], cd_hdr[44], cd_hdr[45]]) as u64;
    Some(off)
}

fn verify_bytes_at(file: &mut File, offset: u64, expected: &[u8]) -> bool {
    let mut buf = vec![0u8; expected.len()];
    if file.seek(SeekFrom::Start(offset)).is_err() {
        return false;
    }
    if file.read_exact(&mut buf).is_err() {
        return false;
    }
    buf == expected
}

fn scan_embedded_7z_or_rar(file: &mut File, file_len: u64) -> Option<(ArchiveFormat, u64)> {
    const CHUNK_SIZE: usize = 2 * 1024 * 1024;
    const OVERLAP: usize = 64;
    let ranges: Vec<(u64, u64)> = if file_len <= 512 * 1024 * 1024 {
        vec![(1, file_len)]
    } else {
        vec![
            (1, 64 * 1024 * 1024),
            (file_len - 128 * 1024 * 1024, file_len),
        ]
    };

    let mut buf = vec![0u8; CHUNK_SIZE + OVERLAP];

    for (range_start, range_end) in ranges {
        let mut pos = range_start;
        while pos < range_end {
            let to_read = ((range_end - pos) as usize).min(CHUNK_SIZE + OVERLAP);
            if file.seek(SeekFrom::Start(pos)).is_err() {
                break;
            }
            if file.read_exact(&mut buf[..to_read]).is_err() {
                break;
            }
            let slice = &buf[..to_read];

            let mut idx = 0;
            while idx + 32 <= slice.len() {
                if slice[idx] == 0x37
                    && slice[idx + 1] == 0x7A
                    && slice[idx + 2] == 0xBC
                    && slice[idx + 3] == 0xAF
                    && slice[idx + 4] == 0x27
                    && slice[idx + 5] == 0x1C
                {
                    let hdr = &slice[idx..idx + 32];
                    if validate_7z_start_header(hdr) {
                        let next_off = u64::from_le_bytes(hdr[12..20].try_into().unwrap());
                        let next_size = u64::from_le_bytes(hdr[20..28].try_into().unwrap());
                        let abs_pos = pos + idx as u64;
                        if abs_pos
                            .checked_add(32)
                            .and_then(|v| v.checked_add(next_off))
                            .and_then(|v| v.checked_add(next_size))
                            .is_some_and(|end| end <= file_len)
                        {
                            return Some((ArchiveFormat::SevenZ, abs_pos));
                        }
                    }
                }

                if slice[idx] == 0x52
                    && slice[idx + 1] == 0x61
                    && slice[idx + 2] == 0x72
                    && slice[idx + 3] == 0x21
                    && slice[idx + 4] == 0x1A
                    && slice[idx + 5] == 0x07
                {
                    let abs_pos = pos + idx as u64;
                    if slice[idx + 6] == 0x01 && slice[idx + 7] == 0x00 {
                        let mut src = FileSource::new(file, file_len);
                        if validate_rar5_header_at(&mut src, abs_pos) {
                            return Some((ArchiveFormat::Rar, abs_pos));
                        }
                    } else if slice[idx + 6] == 0x00
                        && idx + 14 <= slice.len()
                        && slice[idx + 9] == 0x73
                    {
                        return Some((ArchiveFormat::Rar, abs_pos));
                    }
                }

                idx += 1;
            }

            if to_read <= OVERLAP {
                break;
            }
            pos += (to_read - OVERLAP) as u64;
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detector::{DetectOptions, detect_file};
    use std::fs;

    fn make_zip_with_comment(entry_name: &[u8], comment: &[u8]) -> Vec<u8> {
        let mut zip = Vec::new();
        zip.extend_from_slice(&[0x50, 0x4B, 0x03, 0x04]);
        zip.extend_from_slice(&[20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        zip.extend_from_slice(&[0; 12]);
        zip.extend_from_slice(&(entry_name.len() as u16).to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(entry_name);
        let cd_offset = zip.len() as u32;
        zip.extend_from_slice(&[0x50, 0x4B, 0x01, 0x02]);
        zip.extend_from_slice(&[20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        zip.extend_from_slice(&[0; 12]);
        zip.extend_from_slice(&(entry_name.len() as u16).to_le_bytes());
        zip.extend_from_slice(&[0; 14]);
        zip.extend_from_slice(&0u32.to_le_bytes());
        zip.extend_from_slice(entry_name);
        let cd_size = (zip.len() as u32) - cd_offset;
        zip.extend_from_slice(&[0x50, 0x4B, 0x05, 0x06]);
        zip.extend_from_slice(&[0, 0, 0, 0]);
        zip.extend_from_slice(&1u16.to_le_bytes());
        zip.extend_from_slice(&1u16.to_le_bytes());
        zip.extend_from_slice(&cd_size.to_le_bytes());
        zip.extend_from_slice(&cd_offset.to_le_bytes());
        zip.extend_from_slice(&(comment.len() as u16).to_le_bytes());
        zip.extend_from_slice(comment);
        zip
    }

    #[test]
    fn test_polyglot_zip_with_trailing_padding_and_exact_trim() {
        let dir = std::env::temp_dir().join("oh_unzip_polyglot_tail_tests");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let mut data = vec![
            0x00, 0x00, 0x00, 0x20, b'f', b't', b'y', b'p', b'i', b's', b'o', b'm', 0x00, 0x00,
            0x02, 0x00,
        ];
        data.resize(4096, 0x22);

        let zip_payload = make_zip_with_comment(b"AAA/inner.zip", b"SHA-256 Hash of 'AAA'");
        data.extend_from_slice(&zip_payload);

        // Append anti-censor trailing padding: decoy 7z header + noise + empty MP4 `mdat` atom
        data.extend_from_slice(b"7z\xBC\xAF\x27\x1C\xD7\x92");
        data.extend_from_slice(&vec![0x5Au8; 17_410]);
        data.extend_from_slice(&[0x00, 0x00, 0x00, 0x08, b'm', b'd', b'a', b't']);

        let src = dir.join("video_stego.mp4");
        let dst = dir.join("carved.zip");
        fs::write(&src, &data).unwrap();

        let det = detect_file(&src, DetectOptions::default()).expect("should detect polyglot zip");
        assert_eq!(det.format, ArchiveFormat::Zip);
        assert_eq!(det.stego_tool(), Some("polyglot"));

        let restorer = det.stego.as_ref().unwrap();
        let cancel = AtomicBool::new(false);
        restorer
            .restore_to(&src, &dst, &cancel, &mut |_| {})
            .expect("should carve clean zip");
        assert_eq!(fs::read(&dst).unwrap(), zip_payload);

        // In-place restoration on the same polyglot file strips both prefix and trailing padding
        restorer
            .restore_in_place(&src, &cancel, &mut |_| {})
            .expect("OffsetRestorer should support in-place")
            .expect("in-place carve should succeed");
        assert_eq!(fs::read(&src).unwrap(), zip_payload);

        let _ = fs::remove_dir_all(&dir);
    }
}
