//! Atomic, symlink-safe standard ZIP (Deflate + optional WinZip AE-2 AES-256)
//! and 7z (LZMA2 + optional AES-256-SHA256) compression and extraction with
//! strict Zip-Slip, symlink, and archive-bomb defenses.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use sevenz_rust::{
    AesEncoderOptions, Password as SevenZPassword, SevenZArchiveEntry, SevenZMethod, SevenZReader,
    SevenZWriter,
};
use tempfile::NamedTempFile;
use zip::result::ZipError;
use zip::write::SimpleFileOptions;
use zip::{AesMode, CompressionMethod, ZipArchive, ZipWriter};

use crate::error::{Result, VaultError};
use crate::fsio::{atomic_write_with, sync_dir};
use crate::vault::{EntryKind, Vault};

pub const MAX_ARCHIVE_ENTRIES: u64 = 50_000;
/// 2 GiB extracted-size cap to defend against zip/7z archive bombs.
pub const MAX_EXTRACTED_BYTES: u64 = 2 * 1024 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveReport {
    pub bytes: u64,
    pub entries: u64,
}

/// Strictly validate an archive-relative path against Zip-Slip traversal.
pub fn sanitize_rel_path(raw: &str) -> Result<PathBuf> {
    if raw.contains('\0') {
        return Err(VaultError::InvalidName);
    }
    let normalized = raw.replace('\\', "/");
    let mut clean = PathBuf::new();
    for comp in Path::new(&normalized).components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_str().ok_or(VaultError::InvalidName)?;
                if s.is_empty() || s == "." || s == ".." {
                    return Err(VaultError::InvalidName);
                }
                clean.push(s);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(VaultError::InvalidName);
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(VaultError::InvalidName);
    }
    Ok(clean)
}

fn format_archive_entry_name(rel: &Path) -> Result<String> {
    let mut parts = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(s) => {
                parts.push(s.to_str().ok_or(VaultError::InvalidName)?.to_string());
            }
            Component::CurDir => {}
            _ => return Err(VaultError::InvalidName),
        }
    }
    if parts.is_empty() {
        return Err(VaultError::InvalidName);
    }
    Ok(parts.join("/"))
}

fn add_path_recursive_zip(
    writer: &mut ZipWriter<File>,
    src: &Path,
    archive_prefix: &Path,
    dir_options: SimpleFileOptions,
    password: Option<&str>,
    report: &mut ArchiveReport,
) -> Result<()> {
    let meta = fs::symlink_metadata(src)?;
    if meta.file_type().is_symlink() {
        return Ok(());
    }

    if meta.is_dir() {
        let dir_name = format!("{}/", format_archive_entry_name(archive_prefix)?);
        writer
            .add_directory(dir_name, dir_options)
            .map_err(|_| VaultError::Integrity)?;
        report.entries = report.entries.saturating_add(1);

        let mut children: Vec<PathBuf> = fs::read_dir(src)?
            .filter_map(|e| e.ok().map(|entry| entry.path()))
            .collect();
        children.sort();
        for child in children {
            let Some(child_name) = child.file_name() else {
                continue;
            };
            let next_prefix = archive_prefix.join(child_name);
            add_path_recursive_zip(writer, &child, &next_prefix, dir_options, password, report)?;
        }
    } else if meta.is_file() {
        let entry_name = format_archive_entry_name(archive_prefix)?;
        let file_options = match password.filter(|p| !p.is_empty()) {
            Some(pw) => dir_options.with_aes_encryption(AesMode::Aes256, pw),
            None => dir_options,
        };
        writer
            .start_file(entry_name, file_options)
            .map_err(|_| VaultError::Integrity)?;
        let mut f = File::open(src)?;
        let copied = io::copy(&mut f, writer)?;
        report.bytes = report.bytes.saturating_add(copied);
        report.entries = report.entries.saturating_add(1);
    }
    Ok(())
}

/// Compress one or more local files or folders into a `.zip` file atomically.
/// Symlinks are ignored to prevent escape or cycles.
pub fn compress_paths_to_zip(src_paths: &[PathBuf], dst_zip_path: &Path) -> Result<ArchiveReport> {
    compress_paths_to_zip_with_password(src_paths, dst_zip_path, None)
}

/// Compress one or more local files or folders into a `.zip` file atomically,
/// optionally encrypting all file entries with standard WinZip AE-2 AES-256.
pub fn compress_paths_to_zip_with_password(
    src_paths: &[PathBuf],
    dst_zip_path: &Path,
    password: Option<&str>,
) -> Result<ArchiveReport> {
    if src_paths.is_empty() {
        return Err(VaultError::InvalidName);
    }
    let parent = dst_zip_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let tmp = NamedTempFile::new_in(parent)?;
    let tmp_file = tmp.reopen()?;
    let mut writer = ZipWriter::new(tmp_file);
    let dir_options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

    let mut report = ArchiveReport {
        bytes: 0,
        entries: 0,
    };
    let mut used_top_names = HashSet::new();

    for src in src_paths {
        let meta = fs::symlink_metadata(src).map_err(|_| VaultError::EntryNotFound)?;
        if meta.file_type().is_symlink() {
            continue;
        }
        let base_name = src
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| !n.is_empty())
            .unwrap_or("item")
            .to_string();
        let mut unique = base_name.clone();
        let mut suffix = 2u32;
        while !used_top_names.insert(unique.clone()) {
            unique = format!("{base_name}-{suffix}");
            suffix += 1;
        }
        add_path_recursive_zip(
            &mut writer,
            src,
            Path::new(&unique),
            dir_options,
            password,
            &mut report,
        )?;
    }

    let finished = writer.finish().map_err(|_| VaultError::Integrity)?;
    finished.sync_all()?;
    tmp.persist(dst_zip_path).map_err(|e| e.error)?;
    let _ = sync_dir(parent);
    Ok(report)
}

fn add_path_recursive_7z(
    writer: &mut SevenZWriter<File>,
    src: &Path,
    archive_prefix: &Path,
    report: &mut ArchiveReport,
) -> Result<()> {
    let meta = fs::symlink_metadata(src)?;
    if meta.file_type().is_symlink() {
        return Ok(());
    }

    let entry_name = format_archive_entry_name(archive_prefix)?;
    if meta.is_dir() {
        let entry = SevenZArchiveEntry::from_path(src, entry_name);
        writer
            .push_archive_entry::<&[u8]>(entry, None)
            .map_err(|_| VaultError::Integrity)?;
        report.entries = report.entries.saturating_add(1);

        let mut children: Vec<PathBuf> = fs::read_dir(src)?
            .filter_map(|e| e.ok().map(|entry| entry.path()))
            .collect();
        children.sort();
        for child in children {
            let Some(child_name) = child.file_name() else {
                continue;
            };
            let next_prefix = archive_prefix.join(child_name);
            add_path_recursive_7z(writer, &child, &next_prefix, report)?;
        }
    } else if meta.is_file() {
        let entry = SevenZArchiveEntry::from_path(src, entry_name);
        let f = File::open(src)?;
        let len = meta.len();
        writer
            .push_archive_entry(entry, Some(f))
            .map_err(|_| VaultError::Integrity)?;
        report.bytes = report.bytes.saturating_add(len);
        report.entries = report.entries.saturating_add(1);
    }
    Ok(())
}

/// Compress one or more local files or folders into a standard `.7z` archive
/// (LZMA2 + optional AES-256-SHA256) atomically, skipping symlinks.
pub fn compress_paths_to_7z(
    src_paths: &[PathBuf],
    dst_7z_path: &Path,
    password: Option<&str>,
) -> Result<ArchiveReport> {
    if src_paths.is_empty() {
        return Err(VaultError::InvalidName);
    }
    let parent = dst_7z_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let tmp = NamedTempFile::new_in(parent)?;
    let tmp_file = tmp.reopen()?;
    let mut writer = SevenZWriter::new(tmp_file).map_err(|_| VaultError::Integrity)?;
    if let Some(pw) = password.filter(|p| !p.is_empty()) {
        writer.set_content_methods(vec![
            AesEncoderOptions::new(SevenZPassword::from(pw)).into(),
            SevenZMethod::LZMA2.into(),
        ]);
    }

    let mut report = ArchiveReport {
        bytes: 0,
        entries: 0,
    };
    let mut used_top_names = HashSet::new();

    for src in src_paths {
        let meta = fs::symlink_metadata(src).map_err(|_| VaultError::EntryNotFound)?;
        if meta.file_type().is_symlink() {
            continue;
        }
        let base_name = src
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| !n.is_empty())
            .unwrap_or("item")
            .to_string();
        let mut unique = base_name.clone();
        let mut suffix = 2u32;
        while !used_top_names.insert(unique.clone()) {
            unique = format!("{base_name}-{suffix}");
            suffix += 1;
        }
        add_path_recursive_7z(&mut writer, src, Path::new(&unique), &mut report)?;
    }

    let finished = writer.finish().map_err(|_| VaultError::Integrity)?;
    finished.sync_all()?;
    tmp.persist(dst_7z_path).map_err(|e| e.error)?;
    let _ = sync_dir(parent);
    Ok(report)
}

/// Export an unlocked vault directory directly into an atomic `.zip` archive
/// without staging intermediate plaintext files on disk.
pub fn export_vault_folder_to_zip(
    vault: &Vault,
    vault_dir: &str,
    dst_zip_path: &Path,
) -> Result<ArchiveReport> {
    // Reject writing decrypted ZIP inside the encrypted vault directory itself.
    let vault_root =
        fs::canonicalize(vault.root_path()).unwrap_or_else(|_| vault.root_path().to_path_buf());
    let dst_parent_raw = dst_zip_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(dst_parent_raw)?;
    let dst_parent =
        fs::canonicalize(dst_parent_raw).unwrap_or_else(|_| dst_parent_raw.to_path_buf());
    if dst_parent.starts_with(&vault_root) {
        return Err(VaultError::ExportInsideVault);
    }

    let tmp = NamedTempFile::new_in(&dst_parent)?;
    let tmp_file = tmp.reopen()?;
    let mut writer = ZipWriter::new(tmp_file);
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
    let mut report = ArchiveReport {
        bytes: 0,
        entries: 0,
    };

    fn walk_vault_dir(
        vault: &Vault,
        vault_dir: &str,
        zip_prefix: &Path,
        writer: &mut ZipWriter<File>,
        options: SimpleFileOptions,
        report: &mut ArchiveReport,
    ) -> Result<()> {
        let entries = vault.list_dir(vault_dir)?;
        for entry in entries {
            let safe_name = sanitize_rel_path(&entry.name)?;
            let next_prefix = zip_prefix.join(safe_name);
            match entry.kind {
                EntryKind::Directory => {
                    let dir_name = format!("{}/", format_archive_entry_name(&next_prefix)?);
                    writer
                        .add_directory(dir_name, options)
                        .map_err(|_| VaultError::Integrity)?;
                    report.entries = report.entries.saturating_add(1);
                    walk_vault_dir(vault, &entry.path, &next_prefix, writer, options, report)?;
                }
                EntryKind::File => {
                    let file_name = format_archive_entry_name(&next_prefix)?;
                    writer
                        .start_file(file_name, options)
                        .map_err(|_| VaultError::Integrity)?;
                    let bytes = vault.export_file_to_writer(&entry.path, writer)?;
                    report.bytes = report.bytes.saturating_add(bytes);
                    report.entries = report.entries.saturating_add(1);
                }
                EntryKind::Unreadable => {
                    return Err(VaultError::Integrity);
                }
            }
        }
        Ok(())
    }

    let root_folder_name = vault_dir
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("vault-export");
    let root_prefix = sanitize_rel_path(root_folder_name)?;
    let root_zip_dir = format!("{}/", format_archive_entry_name(&root_prefix)?);
    writer
        .add_directory(root_zip_dir, options)
        .map_err(|_| VaultError::Integrity)?;
    report.entries = 1;

    walk_vault_dir(
        vault,
        vault_dir,
        &root_prefix,
        &mut writer,
        options,
        &mut report,
    )?;

    let finished = writer.finish().map_err(|_| VaultError::Integrity)?;
    finished.sync_all()?;
    tmp.persist(dst_zip_path).map_err(|e| e.error)?;
    let _ = sync_dir(&dst_parent);
    Ok(report)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArchiveFormat {
    Zip,
    SevenZ,
}

fn detect_archive_format(path: &Path) -> Result<ArchiveFormat> {
    let mut f = File::open(path)?;
    let mut magic = [0u8; 6];
    let n = f.read(&mut magic)?;
    if n >= 4 && (&magic[0..4] == b"PK\x03\x04" || &magic[0..4] == b"PK\x05\x06") {
        return Ok(ArchiveFormat::Zip);
    }
    if n >= 6 && magic == [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C] {
        return Ok(ArchiveFormat::SevenZ);
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_lowercase());
    match ext.as_deref() {
        Some("zip") => Ok(ArchiveFormat::Zip),
        Some("7z") => Ok(ArchiveFormat::SevenZ),
        _ => Err(VaultError::UnsupportedFormat(0)),
    }
}

fn map_zip_open_error(err: ZipError) -> VaultError {
    match err {
        ZipError::InvalidPassword => VaultError::InvalidCredentials,
        ZipError::UnsupportedArchive(msg) if msg.to_lowercase().contains("password") => {
            VaultError::InvalidCredentials
        }
        _ => VaultError::Integrity,
    }
}

fn extract_zip(src: &Path, dst_dir: &Path, password: Option<&str>) -> Result<ArchiveReport> {
    fs::create_dir_all(dst_dir)?;
    let file = File::open(src)?;
    let mut archive = ZipArchive::new(file).map_err(|_| VaultError::Integrity)?;
    let pw_bytes = password.filter(|p| !p.is_empty()).map(str::as_bytes);

    let mut report = ArchiveReport {
        bytes: 0,
        entries: 0,
    };

    for i in 0..archive.len() {
        if report.entries >= MAX_ARCHIVE_ENTRIES {
            return Err(VaultError::Integrity);
        }
        let mut entry = match pw_bytes {
            Some(pw) => archive
                .by_index_decrypt(i, pw)
                .map_err(map_zip_open_error)?,
            None => archive.by_index(i).map_err(map_zip_open_error)?,
        };
        // Reject symlinks stored in ZIP entries.
        if entry.is_symlink()
            || entry
                .unix_mode()
                .is_some_and(|mode| (mode & 0o170000) == 0o120000)
        {
            continue;
        }
        let rel = sanitize_rel_path(entry.name())?;
        let out_path = dst_dir.join(&rel);

        if entry.is_dir() {
            fs::create_dir_all(&out_path)?;
            report.entries = report.entries.saturating_add(1);
            continue;
        }
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)?;
        }

        let is_encrypted = entry.encrypted();
        let remaining = MAX_EXTRACTED_BYTES.saturating_sub(report.bytes);
        let written = atomic_write_with(&out_path, |writer| {
            let mut limited = (&mut entry).take(remaining.saturating_add(1));
            let copied = io::copy(&mut limited, writer).map_err(|e| {
                if is_encrypted {
                    VaultError::InvalidCredentials
                } else {
                    VaultError::Io(e)
                }
            })?;
            if copied > remaining {
                return Err(VaultError::Integrity);
            }
            Ok(copied)
        })?;
        report.bytes = report.bytes.saturating_add(written);
        report.entries = report.entries.saturating_add(1);
    }

    Ok(report)
}

fn is_sevenz_symlink(entry: &SevenZArchiveEntry) -> bool {
    // Windows FILE_ATTRIBUTE_REPARSE_POINT (0x400) or POSIX S_IFLNK in high 16 bits.
    let attrs = entry.windows_attributes;
    let is_reparse = (attrs & 0x0400) != 0;
    let unix_mode = (attrs >> 16) & 0o170000;
    let is_unix_symlink = unix_mode == 0o120000;
    is_reparse || is_unix_symlink
}

fn extract_sevenz(src: &Path, dst_dir: &Path, password: Option<&str>) -> Result<ArchiveReport> {
    fs::create_dir_all(dst_dir)?;
    let has_password = password.is_some_and(|p| !p.is_empty());
    let sevenz_pw = match password.filter(|p| !p.is_empty()) {
        Some(pw) => SevenZPassword::from(pw),
        None => SevenZPassword::empty(),
    };

    let mut reader = SevenZReader::open(src, sevenz_pw).map_err(|e| {
        let msg = e.to_string().to_lowercase();
        if msg.contains("password") || msg.contains("decrypt") || has_password {
            VaultError::InvalidCredentials
        } else {
            VaultError::Integrity
        }
    })?;

    let mut report = ArchiveReport {
        bytes: 0,
        entries: 0,
    };

    reader
        .for_each_entries(|entry, data_reader| {
            if report.entries >= MAX_ARCHIVE_ENTRIES {
                return Err(sevenz_rust::Error::other("archive entry limit exceeded"));
            }
            if is_sevenz_symlink(entry) {
                return Ok(true);
            }
            let rel = sanitize_rel_path(entry.name())
                .map_err(|_| sevenz_rust::Error::other("unsafe archive path rejected"))?;
            let out_path = dst_dir.join(&rel);
            if entry.is_directory() {
                fs::create_dir_all(&out_path).map_err(sevenz_rust::Error::io)?;
                report.entries = report.entries.saturating_add(1);
                return Ok(true);
            }
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent).map_err(sevenz_rust::Error::io)?;
            }
            let remaining = MAX_EXTRACTED_BYTES.saturating_sub(report.bytes);
            let written = atomic_write_with(&out_path, |writer| {
                let mut limited = data_reader.take(remaining.saturating_add(1));
                let copied = io::copy(&mut limited, writer)?;
                if copied > remaining {
                    return Err(VaultError::Integrity);
                }
                Ok(copied)
            })
            .map_err(|_| sevenz_rust::Error::other("atomic extraction failed"))?;
            report.bytes = report.bytes.saturating_add(written);
            report.entries = report.entries.saturating_add(1);
            Ok(true)
        })
        .map_err(|e| {
            let msg = e.to_string().to_lowercase();
            if msg.contains("password") || msg.contains("crc") || has_password {
                VaultError::InvalidCredentials
            } else {
                VaultError::Integrity
            }
        })?;

    Ok(report)
}

/// Extract a `.zip` or `.7z` archive into `dst_dir` atomically with strict
/// Zip-Slip, symlink, and archive-bomb protections.
pub fn extract_archive(src_archive_path: &Path, dst_dir: &Path) -> Result<ArchiveReport> {
    extract_archive_with_password(src_archive_path, dst_dir, None)
}

/// Extract a `.zip` or `.7z` archive (optionally password-protected with AES-256)
/// into `dst_dir` atomically with strict Zip-Slip, symlink, and archive-bomb defenses.
pub fn extract_archive_with_password(
    src_archive_path: &Path,
    dst_dir: &Path,
    password: Option<&str>,
) -> Result<ArchiveReport> {
    if !src_archive_path.is_file() {
        return Err(VaultError::EntryNotFound);
    }
    match detect_archive_format(src_archive_path)? {
        ArchiveFormat::Zip => extract_zip(src_archive_path, dst_dir, password),
        ArchiveFormat::SevenZ => extract_sevenz(src_archive_path, dst_dir, password),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::CipherSuite;
    use crate::kdf::Argon2Params;
    use std::io::Write;
    use tempfile::TempDir;

    #[test]
    fn zip_compress_and_extract_roundtrip() {
        let tmp = TempDir::new().unwrap();
        let src_dir = tmp.path().join("synthetic-folder");
        fs::create_dir_all(src_dir.join("nested")).unwrap();
        fs::write(src_dir.join("alpha.txt"), b"synthetic-alpha-payload").unwrap();
        fs::write(src_dir.join("nested/beta.bin"), [0x5Au8; 4096]).unwrap();

        let zip_path = tmp.path().join("bundle.zip");
        let rep = compress_paths_to_zip(std::slice::from_ref(&src_dir), &zip_path).unwrap();
        assert!(zip_path.is_file());
        assert!(rep.entries >= 3);
        assert_eq!(rep.bytes, 23 + 4096);

        let out_dir = tmp.path().join("extracted");
        let ext = extract_archive(&zip_path, &out_dir).unwrap();
        assert_eq!(ext.bytes, 23 + 4096);
        assert_eq!(
            fs::read(out_dir.join("synthetic-folder/alpha.txt")).unwrap(),
            b"synthetic-alpha-payload"
        );
        assert_eq!(
            fs::read(out_dir.join("synthetic-folder/nested/beta.bin")).unwrap(),
            vec![0x5Au8; 4096]
        );
    }

    #[test]
    fn zip_aes256_roundtrip_and_wrong_password_rejection() {
        let tmp = TempDir::new().unwrap();
        let src_dir = tmp.path().join("aes-zip-src");
        fs::create_dir_all(src_dir.join("deep")).unwrap();
        fs::write(
            src_dir.join("secret.txt"),
            b"winzip-ae2-aes256-synthetic-data",
        )
        .unwrap();
        fs::write(src_dir.join("deep/blob.bin"), [0xC3u8; 8192]).unwrap();

        let zip_path = tmp.path().join("encrypted.zip");
        let pw = "Strong-ZIP-AES256-Pass-2026!";
        let rep = compress_paths_to_zip_with_password(
            std::slice::from_ref(&src_dir),
            &zip_path,
            Some(pw),
        )
        .unwrap();
        assert!(zip_path.is_file());
        assert_eq!(rep.bytes, 32 + 8192);

        // Missing password must fail.
        let bad_out_1 = tmp.path().join("no-pw");
        assert!(extract_archive(&zip_path, &bad_out_1).is_err());
        assert!(!bad_out_1.join("aes-zip-src/secret.txt").exists());

        // Wrong password must fail and leave no extracted file.
        let bad_out_2 = tmp.path().join("wrong-pw");
        let err = extract_archive_with_password(&zip_path, &bad_out_2, Some("wrong-password-1234"));
        assert!(matches!(err, Err(VaultError::InvalidCredentials)));
        assert!(!bad_out_2.join("aes-zip-src/secret.txt").exists());

        // Correct password succeeds cleanly.
        let good_out = tmp.path().join("good-pw");
        let ext = extract_archive_with_password(&zip_path, &good_out, Some(pw)).unwrap();
        assert_eq!(ext.bytes, 32 + 8192);
        assert_eq!(
            fs::read(good_out.join("aes-zip-src/secret.txt")).unwrap(),
            b"winzip-ae2-aes256-synthetic-data"
        );
        assert_eq!(
            fs::read(good_out.join("aes-zip-src/deep/blob.bin")).unwrap(),
            vec![0xC3u8; 8192]
        );
    }

    #[test]
    fn sevenz_plain_and_aes256_roundtrip_and_wrong_password_rejection() {
        let tmp = TempDir::new().unwrap();
        let src_dir = tmp.path().join("sevenz-src");
        fs::create_dir_all(src_dir.join("sub")).unwrap();
        fs::write(src_dir.join("note.txt"), b"synthetic-7z-plain-payload").unwrap();
        fs::write(src_dir.join("sub/data.bin"), [0x7Bu8; 4096]).unwrap();

        // 1. Plain 7z roundtrip
        let plain_7z = tmp.path().join("plain.7z");
        let rep = compress_paths_to_7z(std::slice::from_ref(&src_dir), &plain_7z, None).unwrap();
        assert!(plain_7z.is_file());
        assert_eq!(rep.bytes, 26 + 4096);

        let plain_out = tmp.path().join("plain-out");
        let ext = extract_archive(&plain_7z, &plain_out).unwrap();
        assert_eq!(ext.bytes, 26 + 4096);
        assert_eq!(
            fs::read(plain_out.join("sevenz-src/note.txt")).unwrap(),
            b"synthetic-7z-plain-payload"
        );
        assert_eq!(
            fs::read(plain_out.join("sevenz-src/sub/data.bin")).unwrap(),
            vec![0x7Bu8; 4096]
        );

        // 2. AES-256 encrypted 7z roundtrip + wrong password rejection
        let enc_7z = tmp.path().join("encrypted.7z");
        let pw = "Strong-7Z-AES256-Pass-2026!";
        compress_paths_to_7z(std::slice::from_ref(&src_dir), &enc_7z, Some(pw)).unwrap();
        assert!(enc_7z.is_file());

        let wrong_out = tmp.path().join("enc-wrong");
        assert!(
            extract_archive_with_password(&enc_7z, &wrong_out, Some("incorrect-pass")).is_err()
        );
        assert!(!wrong_out.join("sevenz-src/note.txt").exists());

        let right_out = tmp.path().join("enc-right");
        let ext_enc = extract_archive_with_password(&enc_7z, &right_out, Some(pw)).unwrap();
        assert_eq!(ext_enc.bytes, 26 + 4096);
        assert_eq!(
            fs::read(right_out.join("sevenz-src/note.txt")).unwrap(),
            b"synthetic-7z-plain-payload"
        );
        assert_eq!(
            fs::read(right_out.join("sevenz-src/sub/data.bin")).unwrap(),
            vec![0x7Bu8; 4096]
        );
    }

    #[test]
    fn rejects_zip_slip_traversal_and_skips_symlinks() {
        let tmp = TempDir::new().unwrap();
        let evil_zip = tmp.path().join("evil.zip");
        {
            let f = File::create(&evil_zip).unwrap();
            let mut w = ZipWriter::new(f);
            w.start_file("../escape.txt", SimpleFileOptions::default())
                .unwrap();
            w.write_all(b"pwned").unwrap();
            w.finish().unwrap();
        }
        let out_dir = tmp.path().join("out");
        let res = extract_archive(&evil_zip, &out_dir);
        assert!(res.is_err());
        assert!(!tmp.path().join("escape.txt").exists());

        // Symlink inside ZIP must be skipped during extraction
        let symlink_zip = tmp.path().join("symlink.zip");
        {
            let f = File::create(&symlink_zip).unwrap();
            let mut w = ZipWriter::new(f);
            w.add_symlink("evil-link", "/etc/passwd", SimpleFileOptions::default())
                .unwrap();
            w.start_file("safe.txt", SimpleFileOptions::default())
                .unwrap();
            w.write_all(b"ok").unwrap();
            w.finish().unwrap();
        }
        let sym_out = tmp.path().join("sym-out");
        extract_archive(&symlink_zip, &sym_out).unwrap();
        assert!(!sym_out.join("evil-link").exists());
        assert_eq!(fs::read(sym_out.join("safe.txt")).unwrap(), b"ok");

        // Symlinks in source directories must be skipped during ZIP & 7z compression
        #[cfg(unix)]
        {
            let src = tmp.path().join("sym-src");
            fs::create_dir_all(&src).unwrap();
            let outside = tmp.path().join("outside-secret.txt");
            fs::write(&outside, b"must-not-be-archived").unwrap();
            fs::write(src.join("real.txt"), b"regular-file").unwrap();
            std::os::unix::fs::symlink(&outside, src.join("link-to-outside.txt")).unwrap();

            let z_path = tmp.path().join("no-sym.zip");
            compress_paths_to_zip(std::slice::from_ref(&src), &z_path).unwrap();
            let z_out = tmp.path().join("no-sym-zip-out");
            extract_archive(&z_path, &z_out).unwrap();
            assert!(z_out.join("sym-src/real.txt").is_file());
            assert!(!z_out.join("sym-src/link-to-outside.txt").exists());

            let s_path = tmp.path().join("no-sym.7z");
            compress_paths_to_7z(std::slice::from_ref(&src), &s_path, None).unwrap();
            let s_out = tmp.path().join("no-sym-7z-out");
            extract_archive(&s_path, &s_out).unwrap();
            assert!(s_out.join("sym-src/real.txt").is_file());
            assert!(!s_out.join("sym-src/link-to-outside.txt").exists());
        }
    }

    #[test]
    fn export_vault_folder_to_zip_roundtrip() {
        let tmp = TempDir::new().unwrap();
        let vault_root = tmp.path().join("vault");
        let (vault, _) = Vault::create(
            &vault_root,
            "synthetic-passphrase-1234",
            CipherSuite::XChaCha20Poly1305,
            Argon2Params::mobile(),
        )
        .unwrap();

        let src_file = tmp.path().join("doc.txt");
        fs::write(&src_file, b"vault-zip-export-test").unwrap();
        vault.create_dir("/Docs").unwrap();
        vault.import_file(&src_file, "/Docs/doc.txt", None).unwrap();

        let zip_out = tmp.path().join("docs-export.zip");
        let rep = export_vault_folder_to_zip(&vault, "/Docs", &zip_out).unwrap();
        assert_eq!(rep.bytes, 21);

        // Must reject exporting inside the vault root itself
        let bad_out = vault_root.join("leak.zip");
        assert!(export_vault_folder_to_zip(&vault, "/Docs", &bad_out).is_err());

        let extracted = tmp.path().join("unpacked");
        extract_archive(&zip_out, &extracted).unwrap();
        assert_eq!(
            fs::read(extracted.join("Docs/doc.txt")).unwrap(),
            b"vault-zip-export-test"
        );
    }
}
