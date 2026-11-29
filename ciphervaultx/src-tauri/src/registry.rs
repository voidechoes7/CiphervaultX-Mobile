use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use cvz_core::backup::{BackupJob, BackupManifest};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

const APP_DIR_NAME: &str = "ciphervaultx";
const VAULTS_FILE: &str = "vaults.json";
const SETTINGS_FILE: &str = "settings.json";
const BACKUPS_FILE: &str = "backups.json";
const MANIFESTS_DIR: &str = "backup-manifests";

static APP_BASE_DIR: OnceLock<PathBuf> = OnceLock::new();
static APP_DOCUMENTS_DIR: OnceLock<PathBuf> = OnceLock::new();

/// Initialize the platform-guaranteed writable app data directory from Tauri's
/// `PathResolver` (essential on Android & iOS where `dirs::config_dir()` is `None`).
pub fn init_base_dir(dir: PathBuf) {
    let _ = APP_BASE_DIR.set(dir);
}

/// Initialize the platform's live `Documents` directory (used on iOS for automatic
/// container UUID relocation after Sideloadly / AltStore reinstalls).
pub fn init_documents_dir(dir: PathBuf) {
    let _ = APP_DOCUMENTS_DIR.set(dir);
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KnownVault {
    pub id: String,
    pub name: String,
    pub path: String,
}

fn default_ui_style() -> String {
    "modern-vault".to_string()
}

fn default_true() -> bool {
    true
}

fn default_clipboard_clear_seconds() -> u32 {
    30
}

fn default_kdf_memory_mib() -> u32 {
    if cfg!(mobile) {
        64
    } else {
        256
    }
}

fn default_kdf_iterations() -> u32 {
    3
}

fn default_kdf_parallelism() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppSettings {
    pub theme: String,
    #[serde(default = "default_ui_style")]
    pub ui_style: String,
    pub auto_lock_minutes: u32,
    #[serde(default)]
    pub hide_recent_vaults: bool,
    #[serde(default)]
    pub hide_vault_paths: bool,
    #[serde(default = "default_true")]
    pub secure_wipe_originals: bool,
    #[serde(default = "default_true")]
    pub confirm_before_move: bool,
    #[serde(default = "default_clipboard_clear_seconds")]
    pub clipboard_clear_seconds: u32,
    #[serde(default = "default_kdf_memory_mib")]
    pub default_kdf_memory_mib: u32,
    #[serde(default = "default_kdf_iterations")]
    pub default_kdf_iterations: u32,
    #[serde(default = "default_kdf_parallelism")]
    pub default_kdf_parallelism: u32,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            theme: "neon-cyber".to_string(),
            ui_style: default_ui_style(),
            auto_lock_minutes: 10,
            hide_recent_vaults: false,
            hide_vault_paths: false,
            secure_wipe_originals: true,
            confirm_before_move: true,
            clipboard_clear_seconds: default_clipboard_clear_seconds(),
            default_kdf_memory_mib: default_kdf_memory_mib(),
            default_kdf_iterations: default_kdf_iterations(),
            default_kdf_parallelism: default_kdf_parallelism(),
        }
    }
}

pub fn cfg_dir() -> Result<PathBuf, String> {
    let dir = if let Some(base) = APP_BASE_DIR.get() {
        base.clone()
    } else {
        let base =
            dirs::config_dir().ok_or_else(|| "unable to locate config directory".to_string())?;
        base.join(APP_DIR_NAME)
    };
    if !dir.exists() {
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    }
    Ok(dir)
}

pub fn default_vaults_root() -> Result<PathBuf, String> {
    let dir = cfg_dir()?.join("vaults");
    if !dir.exists() {
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    }
    Ok(dir)
}

pub fn default_exports_root() -> Result<PathBuf, String> {
    let dir = cfg_dir()?.join("exports");
    if !dir.exists() {
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    }
    Ok(dir)
}

/// Extract the iOS sandbox container root (`/var/mobile/Containers/Data/Application/<UUID>`)
/// from a live directory inside the app container (`Documents` or `Library/...`).
fn ios_container_root_from(live_dir: &Path) -> Option<PathBuf> {
    let s = live_dir.to_string_lossy();
    for marker in ["/Documents", "/Library", "/tmp"] {
        if let Some(idx) = s.find(marker) {
            if idx > 0 {
                return Some(PathBuf::from(&s[..idx]));
            }
        }
    }
    None
}

/// Attempt to relocate an iOS vault or backup path whose sandbox container UUID
/// changed after a Sideloadly / AltStore reinstall.
///
/// Specifically handles paths under `/Documents/CipherVault/...`, `/Documents/...`,
/// `/Library/Application Support/...`, and `/vaults/...` inside an iOS Application
/// container. Returns `Some(new_path)` only when `stored_path` no longer exists on
/// disk and the relocated candidate exists.
pub fn relocate_ios_container_path(
    stored_path: &str,
    live_docs_dir: Option<&Path>,
    live_base_dir: Option<&Path>,
) -> Option<PathBuf> {
    let stored = Path::new(stored_path);
    if stored.exists() {
        return None;
    }

    let container_root = live_docs_dir
        .and_then(ios_container_root_from)
        .or_else(|| live_base_dir.and_then(ios_container_root_from));

    // 1. Primary iOS CipherVault Documents location: `/Documents/CipherVault/...`
    if let Some((_, tail)) = stored_path.split_once("/Documents/CipherVault/") {
        if !tail.is_empty() && !tail.contains("..") {
            if let Some(docs) = live_docs_dir {
                let candidate = docs.join("CipherVault").join(tail);
                if candidate.exists() && candidate != stored {
                    return Some(candidate);
                }
            }
            if let Some(root) = &container_root {
                let candidate = root.join("Documents").join("CipherVault").join(tail);
                if candidate.exists() && candidate != stored {
                    return Some(candidate);
                }
            }
        }
    }

    // 2. General iOS `/Documents/...` subtree
    if let Some((_, tail)) = stored_path.split_once("/Documents/") {
        if !tail.is_empty() && !tail.contains("..") {
            if let Some(docs) = live_docs_dir {
                let candidate = docs.join(tail);
                if candidate.exists() && candidate != stored {
                    return Some(candidate);
                }
            }
            if let Some(root) = &container_root {
                let candidate = root.join("Documents").join(tail);
                if candidate.exists() && candidate != stored {
                    return Some(candidate);
                }
            }
        }
    }

    // 3. App data `/Library/Application Support/...` subtree
    if let Some((_, tail)) = stored_path.split_once("/Library/Application Support/") {
        if !tail.is_empty() && !tail.contains("..") {
            if let Some(root) = &container_root {
                let candidate = root.join("Library").join("Application Support").join(tail);
                if candidate.exists() && candidate != stored {
                    return Some(candidate);
                }
            }
        }
    }

    // 4. Managed app vaults folder (`/Containers/Data/Application/<OLD-UUID>/.../vaults/<name>`)
    if stored_path.contains("/Containers/Data/Application/") {
        if let Some((_, tail)) = stored_path.split_once("/vaults/") {
            if !tail.is_empty() && !tail.contains("..") {
                if let Some(base) = live_base_dir {
                    let candidate = base.join("vaults").join(tail);
                    if candidate.exists() && candidate != stored {
                        return Some(candidate);
                    }
                }
            }
        }
    }

    None
}

fn relocate_path_live(stored_path: &str) -> Option<String> {
    let live_docs = APP_DOCUMENTS_DIR.get().cloned().or_else(dirs::document_dir);
    let live_base = APP_BASE_DIR.get().cloned().or_else(|| cfg_dir().ok());
    relocate_ios_container_path(stored_path, live_docs.as_deref(), live_base.as_deref())
        .map(|p| p.to_string_lossy().to_string())
}

pub fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T, String> {
    let raw = fs::read(path).map_err(|e| e.to_string())?;
    serde_json::from_slice(&raw).map_err(|e| e.to_string())
}

pub fn write_json<T: Serialize + ?Sized>(path: &Path, value: &T) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(value).map_err(|e| e.to_string())?;
    cvz_core::fsio::atomic_write_bytes(path, &bytes).map_err(|e| e.to_string())
}

pub fn load() -> Vec<KnownVault> {
    let Ok(dir) = cfg_dir() else {
        return Vec::new();
    };
    let mut vaults: Vec<KnownVault> = read_json(&dir.join(VAULTS_FILE)).unwrap_or_default();
    let mut changed = false;
    for v in &mut vaults {
        if let Some(relocated) = relocate_path_live(&v.path) {
            v.path = relocated;
            changed = true;
        }
    }
    if changed {
        let _ = save(&vaults);
    }
    vaults
}

pub fn save(vaults: &[KnownVault]) -> Result<(), String> {
    let dir = cfg_dir()?;
    write_json(&dir.join(VAULTS_FILE), vaults)
}

pub fn clear() -> Result<usize, String> {
    let existing = load();
    let count = existing.len();
    save(&[])?;
    Ok(count)
}

pub fn add(name: String, path: String) -> Result<KnownVault, String> {
    let mut vaults = load();
    if let Some(existing) = vaults.iter().find(|v| v.path == path) {
        return Ok(existing.clone());
    }
    let entry = KnownVault {
        id: uuid::Uuid::new_v4().to_string(),
        name,
        path,
    };
    vaults.push(entry.clone());
    save(&vaults)?;
    Ok(entry)
}

pub fn find(id: &str) -> Option<KnownVault> {
    load().into_iter().find(|v| v.id == id)
}

pub fn remove(id: &str) -> Result<bool, String> {
    let mut vaults = load();
    let before = vaults.len();
    vaults.retain(|v| v.id != id);
    if vaults.len() != before {
        save(&vaults)?;
        return Ok(true);
    }
    Ok(false)
}

pub fn safe_folder_name(path: &str) -> String {
    Path::new(path)
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("Vault")
        .to_string()
}

pub fn load_settings() -> AppSettings {
    let Ok(dir) = cfg_dir() else {
        return AppSettings::default();
    };
    read_json(&dir.join(SETTINGS_FILE)).unwrap_or_default()
}

pub fn save_settings(settings: &AppSettings) -> Result<(), String> {
    let dir = cfg_dir()?;
    write_json(&dir.join(SETTINGS_FILE), settings)
}

pub fn load_backup_jobs() -> Vec<BackupJob> {
    let Ok(dir) = cfg_dir() else {
        return Vec::new();
    };
    let mut jobs: Vec<BackupJob> = read_json(&dir.join(BACKUPS_FILE)).unwrap_or_default();
    let mut changed = false;
    for job in &mut jobs {
        if let Some(relocated) = relocate_path_live(&job.source_dir) {
            job.source_dir = relocated;
            changed = true;
        }
        if let Some(out) = &job.target_output_dir {
            if let Some(relocated) = relocate_path_live(out) {
                job.target_output_dir = Some(relocated);
                changed = true;
            }
        }
    }
    if changed {
        let _ = save_backup_jobs(&jobs);
    }
    jobs
}

pub fn save_backup_jobs(jobs: &[BackupJob]) -> Result<(), String> {
    let dir = cfg_dir()?;
    write_json(&dir.join(BACKUPS_FILE), jobs)
}

fn manifest_file_path(job_id: &str) -> Result<PathBuf, String> {
    let safe_id: String = job_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    if safe_id.is_empty() {
        return Err("invalid backup job id".to_string());
    }
    let dir = cfg_dir()?.join(MANIFESTS_DIR);
    if !dir.exists() {
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    }
    Ok(dir.join(format!("{safe_id}.json")))
}

pub fn load_backup_manifest(job_id: &str) -> BackupManifest {
    let Ok(path) = manifest_file_path(job_id) else {
        return BackupManifest::default();
    };
    read_json(&path).unwrap_or_default()
}

pub fn save_backup_manifest(job_id: &str, manifest: &BackupManifest) -> Result<(), String> {
    let path = manifest_file_path(job_id)?;
    write_json(&path, manifest)
}

pub fn remove_backup_manifest(job_id: &str) {
    if let Ok(path) = manifest_file_path(job_id) {
        let _ = fs::remove_file(path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn relocates_ios_documents_ciphervault_path_when_container_uuid_changes() {
        let tmp = TempDir::new().unwrap();
        let new_docs = tmp
            .path()
            .join("Containers/Data/Application/NEW-UUID-9999/Documents");
        let new_vault = new_docs.join("CipherVault/PersonalVault");
        fs::create_dir_all(&new_vault).unwrap();

        let old_stored = "/var/mobile/Containers/Data/Application/OLD-UUID-1111/Documents/CipherVault/PersonalVault";
        let relocated = relocate_ios_container_path(old_stored, Some(&new_docs), None);
        assert_eq!(relocated.as_deref(), Some(new_vault.as_path()));

        // Traversal segments must never be relocated.
        let evil = "/var/mobile/Containers/Data/Application/OLD-UUID-1111/Documents/CipherVault/../../etc/passwd";
        assert_eq!(
            relocate_ios_container_path(evil, Some(&new_docs), None),
            None
        );
    }
}
