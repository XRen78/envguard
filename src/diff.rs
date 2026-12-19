use crate::parser::EnvFile;
use crate::secrets::{is_secret_key_name, mask_value};
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiffKind {
    Added(String),
    Removed(String),
    Changed { old: String, new: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffItem {
    pub key: String,
    pub kind: DiffKind,
}

pub fn diff_env_files(left: &EnvFile, right: &EnvFile, mask_secrets: bool) -> Vec<DiffItem> {
    let mut keys: BTreeSet<&str> = BTreeSet::new();
    for entry in &left.entries {
        keys.insert(&entry.key);
    }
    for entry in &right.entries {
        keys.insert(&entry.key);
    }

    let mut out = Vec::new();
    for key in keys {
        let should_mask = mask_secrets
            && (is_secret_key_name(key)
                || left.get(key).map(|e| e.meta.secret).unwrap_or(false)
                || right.get(key).map(|e| e.meta.secret).unwrap_or(false));

        let fmt = |v: &str| {
            if should_mask {
                mask_value(v)
            } else {
                v.to_string()
            }
        };

        match (left.get(key), right.get(key)) {
            (None, Some(r)) => out.push(DiffItem {
                key: key.to_string(),
                kind: DiffKind::Added(fmt(&r.value)),
            }),
            (Some(l), None) => out.push(DiffItem {
                key: key.to_string(),
                kind: DiffKind::Removed(fmt(&l.value)),
            }),
            (Some(l), Some(r)) if l.value != r.value => out.push(DiffItem {
                key: key.to_string(),
                kind: DiffKind::Changed {
                    old: fmt(&l.value),
                    new: fmt(&r.value),
                },
            }),
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_env;

    #[test]
    fn diffs_and_masks_secrets() {
        let left = parse_env("PORT=3000\nAPI_SECRET=supersecretvalue1\nOLD=1\n");
        let right = parse_env("PORT=8080\nAPI_SECRET=supersecretvalue2\nNEW=2\n");
        let items = diff_env_files(&left, &right, true);
        assert_eq!(items.len(), 4);
        let secret_item = items.iter().find(|i| i.key == "API_SECRET").unwrap();
        assert_eq!(
            secret_item.kind,
            DiffKind::Changed {
                old: "su****e1".into(),
                new: "su****e2".into()
            }
        );
    }
}
