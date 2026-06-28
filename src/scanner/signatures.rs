use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignatureDatabase {
    pub version: u32,
    pub updated: String,
    pub hashes: Vec<HashSignature>,
    pub patterns: Vec<PatternSignature>,
    pub extensions: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HashSignature {
    pub sha256: String,
    pub name: String,
    pub severity: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PatternSignature {
    pub name: String,
    pub bytes: String,
    pub severity: String,
}

impl Default for SignatureDatabase {
    fn default() -> Self {
        Self {
            version: 1,
            updated: String::new(),
            hashes: Vec::new(),
            patterns: Vec::new(),
            extensions: vec![
                ".scr".into(),
                ".pif".into(),
                ".hta".into(),
                ".vbs".into(),
                ".bat".into(),
                ".cmd".into(),
                ".ps1".into(),
            ],
        }
    }
}

impl SignatureDatabase {
    pub fn load(path: &Path) -> Result<Self, String> {
        if !path.exists() {
            return Err("File not found".to_string());
        }
        
        let content = std::fs::read_to_string(path)
            .map_err(|e| format!("Failed to read file: {}", e))?;
        
        serde_json::from_str(&content)
            .map_err(|e| format!("Failed to parse JSON: {}", e))
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| format!("Failed to serialize: {}", e))?;
        
        std::fs::write(path, json)
            .map_err(|e| format!("Failed to write file: {}", e))
    }

    pub fn match_hash(&self, hash: &str) -> Option<&HashSignature> {
        let h = hash.to_lowercase();
        self.hashes.iter().find(|s| s.sha256.to_lowercase() == h)
    }

    pub fn match_patterns(&self, data: &[u8]) -> Vec<&PatternSignature> {
        self.patterns
            .iter()
            .filter(|p| {
                if let Ok(bytes) = hex::decode(&p.bytes.replace(' ', "")) {
                    data.windows(bytes.len()).any(|w| w == bytes.as_slice())
                } else {
                    false
                }
            })
            .collect()
    }

    pub fn suspicious_extension(&self, path: &Path) -> bool {
        path.extension()
            .and_then(|e| e.to_str())
            .map(|e| {
                let ext = format!(".{}", e.to_lowercase());
                self.extensions.iter().any(|s| s.to_lowercase() == ext)
            })
            .unwrap_or(false)
    }
}

mod hex {
    pub fn decode(s: &str) -> Result<Vec<u8>, ()> {
        if s.len() % 2 != 0 {
            return Err(());
        }
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| ()))
            .collect()
    }
}
