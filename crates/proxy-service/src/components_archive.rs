use std::fs::{self, OpenOptions};
use std::io::{Read, Seek};
use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::os::windows::ffi::OsStrExt;
use std::process::Command;

use anyhow::{Context, Result, bail, ensure};
use flate2::read::GzDecoder;
use sha2::{Digest, Sha256};

const MAX_UNPACKED: u64 = 512 * 1024 * 1024;

/// Installer coordination: components_cli owns elevation and service stop/restart.
/// These functions only install files or invoke msiexec; they never stop a service
/// or a portable process, avoiding duplicate lifecycle operations.

/// Compare a stream's SHA-256 digest with a 64-character hexadecimal digest.
pub(crate) fn verify_sha256(mut input: impl Read, expected: &str) -> Result<()> {
    ensure!(expected.len() == 64 && expected.bytes().all(|b| b.is_ascii_hexdigit()), "invalid SHA-256 digest");
    let mut hash = Sha256::new();
    std::io::copy(&mut input, &mut hash)?;
    let actual = format!("{:x}", hash.finalize());
    ensure!(actual.eq_ignore_ascii_case(expected), "SHA-256 mismatch");
    Ok(())
}

fn checked_name(name: &str, directory: bool) -> Result<Vec<&str>> {
    ensure!(!name.is_empty() && !name.starts_with('/') && !name.starts_with('\\'), "absolute or empty archive path");
    ensure!(!name.contains('\\') && !name.contains(':'), "Windows archive path");
    let trimmed = if directory { name.strip_suffix('/').unwrap_or(name) } else { name };
    let parts: Vec<_> = trimmed.split('/').collect();
    for part in &parts {
        ensure!(!part.is_empty() && *part != "." && *part != "..", "invalid archive path component");
        ensure!(!part.ends_with('.') && !part.ends_with(' ') && !part.chars().any(|c| c.is_control() || "<>\"|?*".contains(c)), "invalid Windows filename");
        let stem = part.split('.').next().unwrap_or("").to_ascii_uppercase();
        let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
            || (stem.len() == 4 && (stem.starts_with("COM") || stem.starts_with("LPT")) && matches!(stem.as_bytes()[3], b'1'..=b'9'));
        ensure!(!reserved, "reserved Windows filename");
    }
    Ok(parts)
}

fn read_limited(mut input: impl Read, limit: u64) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    let mut buffer = [0u8; 8192];
    loop {
        let n = input.read(&mut buffer)?;
        if n == 0 { break; }
        ensure!((data.len() as u64).checked_add(n as u64).is_some_and(|size| size <= limit), "unpacked data exceeds limit");
        data.extend_from_slice(&buffer[..n]);
    }
    Ok(data)
}

/// Extract exactly one regular .exe entry from a ZIP into memory.
pub(crate) fn extract_zip_exe(input: impl Read + Seek, limit: u64) -> Result<Vec<u8>> {
    let mut archive = zip::ZipArchive::new(input).context("invalid ZIP")?;
    let mut result = None;
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i)?;
        let name = entry.name().to_owned();
        let directory = entry.is_dir();
        let parts = checked_name(&name, directory)?;
        if let Some(mode) = entry.unix_mode() {
            let kind = mode & 0o170000;
            ensure!(kind == 0 || (directory && kind == 0o040000) || (!directory && kind == 0o100000), "unsupported ZIP entry type");
        }
        if directory { continue; }
        ensure!(parts.last().is_some_and(|p| p.to_ascii_lowercase().ends_with(".exe")), "ZIP contains a non-executable file");
        ensure!(result.is_none(), "ZIP contains multiple files");
        ensure!(entry.size() <= limit, "unpacked data exceeds limit");
        result = Some(read_limited(&mut entry, limit)?);
    }
    result.context("ZIP contains no executable")
}

/// Extract regular files from a flat or single-root-directory tar.gz into memory.
/// Returned names are single filename components; duplicate names are rejected.
pub(crate) fn extract_tar_gz(input: impl Read, limit: u64) -> Result<Vec<(String, Vec<u8>)>> {
    let mut archive = tar::Archive::new(GzDecoder::new(input));
    let mut files = Vec::new();
    let mut root: Option<String> = None;
    let mut flat = false;
    let mut total = 0u64;
    for item in archive.entries()? {
        let mut entry = item?;
        let kind = entry.header().entry_type();
        ensure!(kind.is_file() || kind.is_dir(), "unsupported TAR entry type");
        let path = entry.path_bytes();
        let name = std::str::from_utf8(&path).context("non-UTF-8 TAR path")?;
        let parts = checked_name(name, kind.is_dir())?;
        ensure!(parts.len() <= 2, "TAR path too deep");
        if kind.is_dir() {
            ensure!(parts.len() == 1 && !flat, "unexpected TAR directory");
            if let Some(existing) = &root { ensure!(existing == parts[0], "multiple TAR root directories"); }
            else { root = Some(parts[0].to_owned()); }
            continue;
        }
        let filename = if parts.len() == 2 {
            ensure!(!flat, "mixed TAR layouts");
            if let Some(existing) = &root { ensure!(existing == parts[0], "multiple TAR root directories"); }
            else { root = Some(parts[0].to_owned()); }
            parts[1]
        } else {
            ensure!(root.is_none(), "mixed TAR layouts");
            flat = true;
            parts[0]
        }.to_owned();
        ensure!(!files.iter().any(|(name, _): &(String, Vec<u8>)| name.eq_ignore_ascii_case(&filename)), "duplicate TAR filename");
        let remaining = limit.checked_sub(total).context("unpacked data exceeds limit")?;
        ensure!(entry.size() <= remaining, "unpacked data exceeds limit");
        let data = read_limited(&mut entry, remaining)?;
        total += data.len() as u64;
        files.push((filename, data));
    }
    if files.is_empty() { bail!("TAR contains no files"); }
    Ok(files)
}

fn config(cfg_path: &Path) -> Result<proxy_common::config::AppConfig> {
    let bytes = fs::read(cfg_path).with_context(|| format!("failed to read {}", cfg_path.display()))?;
    toml::from_slice(&bytes).context("invalid TOML configuration")
}

fn resolved(path: &Path, config_path: &Path) -> PathBuf {
    if path.is_absolute() { path.to_path_buf() }
    else { config_path.parent().unwrap_or_else(|| Path::new(".")).join(path) }
}

/// Runs the downloaded MSI from a private temporary file. `msiexec` success,
/// success-with-reboot (1641), and reboot-required (3010) are accepted.
pub(crate) fn install_winpkfilter(bytes: &[u8]) -> Result<bool> {
    ensure!(!bytes.is_empty(), "empty WinpkFilter MSI");
    let temp = std::env::temp_dir().join(format!("vpn-winpkfilter-{}-{}.msi", std::process::id(), unique_nonce()));
    let result = (|| -> Result<bool> {
        let mut file = OpenOptions::new().write(true).create_new(true).open(&temp)?;
        use std::io::Write;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        let status = Command::new("msiexec.exe").args(["/i", temp.to_str().context("non-Unicode MSI path")?, "/passive", "/norestart"]).status().context("failed to launch msiexec")?;
        let code = status.code().context("msiexec terminated without an exit code")?;
        ensure!(matches!(code, 0 | 3010), "msiexec failed with exit code {code}");
        Ok(code == 3010)
    })();
    let _ = fs::remove_file(temp);
    result
}

/// Uninstalls WinpkFilter using its MSI product code discovered from installed products.
pub(crate) fn uninstall_winpkfilter() -> Result<bool> {
    let state = proxy_common::components::components_status(&proxy_common::config::AppConfig::default().mihomo, Path::new("config.toml")).winpkfilter;
    let product = state.product_code.context("WinpkFilter MSI product code was not found")?;
    ensure!(proxy_common::components::valid_guid(&product), "invalid WinpkFilter product code");
    let status = Command::new("msiexec.exe").args(["/x", &product, "/passive", "/norestart"]).status().context("failed to launch WinpkFilter uninstaller")?;
    let code = status.code().context("msiexec terminated without an exit code")?;
    ensure!(matches!(code, 0 | 1641 | 3010), "msiexec uninstall failed with exit code {code}");
    Ok(code == 1641 || code == 3010)
}

/// Installs the validated Mihomo executable at `mihomo.exe_path`. 
pub(crate) fn install_mihomo(bytes: &[u8], config_path: &Path) -> Result<()> {
    let cfg = config(config_path)?;
    let exe = resolved(&cfg.mihomo.exe_path, config_path);
    let data = extract_zip_exe(std::io::Cursor::new(bytes), MAX_UNPACKED)?;
    ensure!(!data.is_empty(), "Mihomo executable is empty");
    let parent = exe.parent().context("Mihomo executable has no parent")?;
    fs::create_dir_all(parent)?;
    ensure_safe_directory(parent)?;
    let staged = parent.join(format!(".mihomo-stage-{}-{}.exe", std::process::id(), unique_nonce()));
    let result = (|| -> Result<()> {
        fs::write(&staged, &data)?;
        let mut command = Command::new(&staged);
        command.arg("-v");
        #[cfg(windows)] {
            use std::os::windows::process::CommandExt;
            command.creation_flags(0x08000000);
        }
        let output = command.output().context("failed to validate staged Mihomo")?;
        ensure!(output.status.success() && proxy_common::components::parse_mihomo_version(&String::from_utf8_lossy(&output.stdout)).is_some(), "staged Mihomo failed version check");
        let source: Vec<u16> = staged.as_os_str().encode_wide().chain(Some(0)).collect();
        let destination: Vec<u16> = exe.as_os_str().encode_wide().chain(Some(0)).collect();
        unsafe { windows::Win32::Storage::FileSystem::MoveFileExW(windows::core::PCWSTR(source.as_ptr()), windows::core::PCWSTR(destination.as_ptr()), windows::Win32::Storage::FileSystem::MOVEFILE_REPLACE_EXISTING | windows::Win32::Storage::FileSystem::MOVEFILE_WRITE_THROUGH)?; }
        Ok(())
    })();
    if result.is_err() { let _ = fs::remove_file(staged); }
    result.with_context(|| format!("failed to install Mihomo at {}", exe.display()))
}

/// Stages and swaps metacubexd into the configured external UI directory.
pub(crate) fn install_external_ui(bytes: &[u8], config_path: &Path, version: &str) -> Result<()> {
    let cfg = config(config_path)?;
    ensure!(!cfg.mihomo.external_ui.trim().is_empty(), "mihomo.external_ui is empty");
    let (_, ui) = proxy_common::components::resolve_paths(&cfg.mihomo, config_path);
    let destination = ui.context("external UI path cannot be resolved")?;
    let files = extract_tar_gz(bytes, MAX_UNPACKED)?;
    ensure!(files.iter().any(|(name, _)| name.eq_ignore_ascii_case("index.html")), "UI archive has no root index.html");
    let parent = destination.parent().context("UI destination has no parent")?;
    fs::create_dir_all(parent)?;
    ensure_safe_directory(parent)?;
    if let Ok(meta) = fs::symlink_metadata(&destination) {
        ensure!(!meta.file_type().is_symlink() && meta.is_dir(), "unsafe UI destination");
    }
    let stage = parent.join(format!(".ui-stage-{}-{}", std::process::id(), unique_nonce()));
    fs::create_dir(&stage)?;
    let install = (|| -> Result<()> {
        for (name, data) in files {
            let path = stage.join(name);
            let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
            use std::io::Write;
            file.write_all(&data)?;
        }
        ensure!(stage.join("index.html").is_file(), "staged UI is missing index.html");
        ensure!(proxy_common::components::valid_version(version), "invalid UI release tag");
        fs::write(stage.join(".version"), version.as_bytes())?;
        let backup = parent.join(format!(".ui-backup-{}-{}", std::process::id(), unique_nonce()));
        let had_old = destination.exists();
        if had_old { fs::rename(&destination, &backup).context("failed to move old UI aside")?; }
        if let Err(error) = fs::rename(&stage, &destination) {
            if had_old { let _ = fs::rename(&backup, &destination); }
            return Err(error).context("failed to publish new UI");
        }
        if had_old { let _ = fs::remove_dir_all(backup); }
        Ok(())
    })();
    if install.is_err() { let _ = fs::remove_dir_all(&stage); }
    install
}

fn ensure_safe_directory(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path)?;
    ensure!(meta.is_dir() && !meta.file_type().is_symlink(), "unsafe directory {}", path.display());
    Ok(())
}

fn unique_nonce() -> u128 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Write};
    use flate2::{write::GzEncoder, Compression};
    use zip::{write::SimpleFileOptions, ZipWriter};

    fn zip_file(name: &str, data: &[u8]) -> Vec<u8> {
        let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
        zip.start_file(name, SimpleFileOptions::default()).unwrap();
        zip.write_all(data).unwrap();
        zip.finish().unwrap().into_inner()
    }
    fn tar_file(name: &str, data: &[u8], kind: tar::EntryType) -> Vec<u8> {
        let encoder = GzEncoder::new(Vec::new(), Compression::default());
        let mut tar = tar::Builder::new(encoder);
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(kind);
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.as_mut_bytes()[..name.len()].copy_from_slice(name.as_bytes());
        header.set_cksum();
        tar.append(&header, data).unwrap();
        tar.into_inner().unwrap().finish().unwrap()
    }
    #[test]
    fn hash_comparison() {
        let hash = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert!(verify_sha256(&b"abc"[..], hash).is_ok());
        assert!(verify_sha256(&b"abd"[..], hash).is_err());
        assert!(verify_sha256(&b"abc"[..], "bad").is_err());
    }
    #[test]
    fn zip_paths_and_limit() {
        assert_eq!(extract_zip_exe(Cursor::new(zip_file("app.exe", b"abc")), 3).unwrap(), b"abc");
        assert!(extract_zip_exe(Cursor::new(zip_file("app.exe", b"abc")), 2).is_err());
        for name in ["../app.exe", "/app.exe", "C:/app.exe", "a\\app.exe", "//host/app.exe"] {
            assert!(extract_zip_exe(Cursor::new(zip_file(name, b"x")), 10).is_err(), "{name}");
        }
    }
    #[test]
    fn tar_paths_types_and_limit() {
        assert_eq!(extract_tar_gz(&tar_file("dir/app", b"abc", tar::EntryType::Regular)[..], 3).unwrap()[0].1, b"abc");
        assert!(extract_tar_gz(&tar_file("app", b"abc", tar::EntryType::Regular)[..], 2).is_err());
        for name in ["../app", "/app", "C:/app", "a\\app", "//host/app"] {
            assert!(extract_tar_gz(&tar_file(name, b"x", tar::EntryType::Regular)[..], 10).is_err(), "{name}");
        }
        for kind in [tar::EntryType::Symlink, tar::EntryType::Link] {
            assert!(extract_tar_gz(&tar_file("app", b"", kind)[..], 10).is_err());
        }
    }
}
