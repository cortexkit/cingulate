//! Folder choices leave the saved request readable by versions that do not know them.

use cingulate_grant::paths::WindowsPath;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{paths, Refusal};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SuggestedIs {
    Project,
    Folder,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderChoices {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested_is: Option<SuggestedIs>,
}

pub fn invalid_field(field: &str) -> Refusal {
    Refusal::new("invalid_params", json!({"field": field}).to_string())
        .reason("folder_choice_invalid")
}

impl FolderChoices {
    pub fn take(body: &mut Value, named_head: bool, home: Option<&str>) -> Result<Self, Refusal> {
        let Some(body) = body.as_object_mut() else {
            return Ok(Self::default());
        };
        let suggested_is = body.remove("suggested_is");
        let Some(scopes) = body.remove("scopes") else {
            return if suggested_is.is_some() {
                Err(invalid_field("suggested_is"))
            } else {
                Ok(Self::default())
            };
        };
        if body.get("kind").and_then(Value::as_str) != Some("tool_permission") || !named_head {
            return Err(invalid_field("scopes"));
        }
        if !matches!(
            body.get("operation").and_then(Value::as_str),
            Some("read" | "write")
        ) {
            return Err(invalid_field("operation"));
        }
        if !body
            .get("paths")
            .and_then(Value::as_array)
            .is_some_and(|paths| !paths.is_empty())
        {
            return Err(invalid_field("paths"));
        }
        let suggested_is = suggested_is
            .map(|value| serde_json::from_value(value).map_err(|_| invalid_field("suggested_is")))
            .transpose()?;
        let scopes = scopes
            .as_array()
            .filter(|items| (2..=8).contains(&items.len()))
            .ok_or_else(|| invalid_field("scopes"))?;
        let home = home.and_then(|home| Folder::unix(home.trim_end_matches('/')));
        let mut narrower: Option<Folder<'_>> = None;
        let mut patterns = Vec::with_capacity(scopes.len());
        for (index, scope) in scopes.iter().enumerate() {
            let invalid = || invalid_field(&format!("scopes[{index}]"));
            let pattern = scope.as_str().ok_or_else(invalid)?;
            let folder = paths::covered_folder(pattern)
                .and_then(Folder::parse)
                .ok_or_else(invalid)?;
            if folder.depth() == 0
                || home.as_ref().is_some_and(|home| folder.contains(home))
                || narrower
                    .as_ref()
                    .is_some_and(|child| folder.depth() >= child.depth() || !folder.contains(child))
            {
                return Err(invalid());
            }
            patterns.push(pattern.to_owned());
            narrower = Some(folder);
        }
        if !body
            .get("pattern")
            .and_then(Value::as_str)
            .is_some_and(|pattern| patterns.iter().any(|scope| scope == pattern))
        {
            return Err(invalid_field("pattern"));
        }
        Ok(Self {
            scopes: patterns,
            suggested_is,
        })
    }

    pub fn check_replay(&self, filed: &Self) -> Result<(), Refusal> {
        if self.scopes != filed.scopes {
            return Err(invalid_field("scopes"));
        }
        if self.suggested_is != filed.suggested_is {
            return Err(invalid_field("suggested_is"));
        }
        Ok(())
    }
}

enum Folder<'a> {
    Unix(Vec<&'a str>),
    Windows(WindowsPath<'a>),
}

impl<'a> Folder<'a> {
    fn parse(path: &'a str) -> Option<Self> {
        // The text before the suffix must be a folder, not another pattern.
        if path.contains(['*', '?', '[', ']', '{', '}']) {
            return None;
        }
        if path.starts_with('/') {
            if path.contains('\\') {
                return None;
            }
            Self::unix(path)
        } else {
            WindowsPath::parse(path).map(Self::Windows)
        }
    }

    fn unix(path: &'a str) -> Option<Self> {
        let tail = path.strip_prefix('/')?;
        if tail.is_empty() {
            return Some(Self::Unix(Vec::new()));
        }
        let parts = tail.split('/').collect::<Vec<_>>();
        (!path.contains('\0') && parts.iter().all(|part| paths::is_plain_part(part)))
            .then_some(Self::Unix(parts))
    }

    fn depth(&self) -> usize {
        match self {
            Self::Unix(parts) => parts.len(),
            Self::Windows(path) => path.parts().len(),
        }
    }

    fn contains(&self, child: &Self) -> bool {
        match (self, child) {
            (Self::Unix(parent), Self::Unix(child)) => child.starts_with(parent),
            (Self::Windows(parent), Self::Windows(child)) => {
                let same = |a: &str, b: &str| a.to_lowercase() == b.to_lowercase();
                same(parent.root(), child.root())
                    && parent.parts().len() <= child.parts().len()
                    && parent
                        .parts()
                        .iter()
                        .zip(child.parts())
                        .all(|(a, b)| same(a, b))
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filing(scopes: &[&str]) -> Value {
        json!({"kind":"tool_permission", "operation":"read", "paths":["/Users/alice/notes/plan.md"],
            "pattern":scopes.first(), "scopes":scopes})
    }

    fn field(body: Value, home: Option<&str>) -> String {
        let error = FolderChoices::take(&mut body.clone(), true, home).unwrap_err();
        assert_eq!(error.code, "invalid_params");
        serde_json::from_str::<Value>(&error.message).unwrap()["field"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    #[test]
    fn scopes_nest_by_whole_parts_on_unix_drives_and_shares() {
        for scopes in [
            ["/a/b/c/**", "/a/b/**"],
            [r"C:\Garden\Notes\**", r"C:\garden\**"],
            [
                r"\\server\share\garden\notes\**",
                r"\\SERVER\share\garden\**",
            ],
        ] {
            assert!(
                FolderChoices::take(&mut filing(&scopes), true, None).is_ok(),
                "{scopes:?}"
            );
        }
        for scopes in [
            ["/a/bc/**", "/a/b/**"],
            ["/a/b/**", "/a/b/c/**"],
            ["/a/b/**", "/a/b/**"],
            [r"C:\garden\**", r"C:\GARDEN\**"],
            [r"C:\garden\notes\**", r"D:\garden\**"],
            [r"C:\garden\notes\**", r"C:\gar\**"],
            [
                r"\\server\share\garden\notes\**",
                r"\\server\other\garden\**",
            ],
            [r"\\server\share\garden\notes\**", r"\\server\share\gar\**"],
        ] {
            assert_eq!(field(filing(&scopes), None), "scopes[1]", "{scopes:?}");
        }
    }

    #[test]
    fn a_root_or_any_folder_containing_home_cannot_be_chosen() {
        for (root, child) in [
            ("/**", "/garden/**"),
            (r"C:\**", r"C:\garden\**"),
            (r"\\server\share\**", r"\\server\share\garden\**"),
        ] {
            assert_eq!(field(filing(&[child, root]), None), "scopes[1]");
        }
        for (wide, child) in [
            ("/Users/alice/**", "/Users/alice/notes/**"),
            ("/Users/**", "/Users/yarrow/**"),
        ] {
            assert_eq!(
                field(filing(&[child, wide]), Some("/Users/alice")),
                "scopes[1]"
            );
        }
        let outside_home = ["/private/tmp/garden/notes/**", "/private/tmp/garden/**"];
        assert!(
            FolderChoices::take(&mut filing(&outside_home), true, Some("/Users/alice")).is_ok()
        );
    }

    #[test]
    fn a_scope_is_one_absolute_folder_without_other_pattern_parts() {
        for bad in [
            "src/notes/**",
            "/garden/*",
            "/garden/*/notes/**",
            "/garden/../notes/**",
            "/garden//notes/**",
            r"C:\garden/notes\**",
            r"C:\garden\notes/**",
        ] {
            assert_eq!(
                field(filing(&[bad, "/garden/**"]), None),
                "scopes[0]",
                "{bad}"
            );
        }
        let mut body = filing(&[r"C:\Garden\notes\**", r"C:\Garden\**"]);
        body["pattern"] = json!(r"C:\garden\**");
        assert_eq!(field(body, None), "pattern");
    }
}
