use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use uuid::Uuid;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct QuarantineEntry {
    pub id: String,
    pub original_path: String,
    pub quarantine_path: String,
    pub threat_name: String,
    pub quarantined_at: DateTime<Utc>,
    pub file_size: u64,
}

pub struct QuarantineManager {
    index_path: PathBuf,
    quarantine_dir: PathBuf,
    entries: Vec<QuarantineEntry>,
}

impl QuarantineManager {
    pub fn new(quarantine_dir: PathBuf) -> Self {
        let index_path = quarantine_dir.join("index.json");
        let entries = if index_path.exists() {
            std::fs::read_to_string(&index_path)
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        Self {
            index_path,
            quarantine_dir,
            entries,
        }
    }

    pub fn entries(&self) -> &[QuarantineEntry] {
        &self.entries
    }

    pub fn quarantine(
        &mut self,
        source: &Path,
        threat_name: &str,
    ) -> Result<QuarantineEntry, String> {
        if !source.exists() {
            return Err("Source file does not exist".into());
        }

        let id = Uuid::new_v4().to_string();
        let file_name = source
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "unknown".into());

        let q_path = self.quarantine_dir.join(format!("{}_{}", id, file_name));

        std::fs::copy(source, &q_path).map_err(|e| e.to_string())?;
        std::fs::remove_file(source).map_err(|e| e.to_string())?;

        let size = q_path.metadata().map(|m| m.len()).unwrap_or(0);

        let entry = QuarantineEntry {
            id: id.clone(),
            original_path: source.display().to_string(),
            quarantine_path: q_path.display().to_string(),
            threat_name: threat_name.into(),
            quarantined_at: Utc::now(),
            file_size: size,
        };

        self.entries.push(entry.clone());
        self.save_index()?;
        Ok(entry)
    }

    pub fn restore(&mut self, id: &str) -> Result<PathBuf, String> {
        let idx = self
            .entries
            .iter()
            .position(|e| e.id == id)
            .ok_or("Entry not found")?;
        let entry = self.entries[idx].clone();

        let original = PathBuf::from(&entry.original_path);
        if let Some(parent) = original.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }

        if original.exists() {
            return Err("Original path already occupied".into());
        }

        std::fs::rename(&entry.quarantine_path, &original).map_err(|e| e.to_string())?;
        self.entries.remove(idx);
        self.save_index()?;
        Ok(original)
    }

    pub fn delete(&mut self, id: &str) -> Result<(), String> {
        let idx = self
            .entries
            .iter()
            .position(|e| e.id == id)
            .ok_or("Entry not found")?;
        let entry = self.entries.remove(idx);

        let q = PathBuf::from(&entry.quarantine_path);
        if q.exists() {
            std::fs::remove_file(&q).map_err(|e| e.to_string())?;
        }

        self.save_index()
    }

    fn save_index(&self) -> Result<(), String> {
        let json = serde_json::to_string_pretty(&self.entries).map_err(|e| e.to_string())?;
        std::fs::write(&self.index_path, json).map_err(|e| e.to_string())
    }
}
