// SPDX-License-Identifier: MIT OR Apache-2.0
//! The field catalog (`icereport.catalog/1`, spec/catalog.md), loaded into typed entries.
//!
//! The standard catalog is embedded by `icereport-spec` and checked against its JSON Schema by
//! `tools/check_spec.py`; the loader here re-checks only what the core relies on, and refuses a
//! catalog it can't use instead of guessing.

use crate::json::{self, Value};
use core::fmt;

/// Sensitivity class (spec/catalog.md#sensitivity-classes). Ordered: `S0 < S1 < S2 < S3`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Class {
    /// Not about the user or device.
    S0,
    /// Device quasi-identifier.
    S1,
    /// Free or machine text that may hold PII.
    S2,
    /// High-risk content.
    S3,
}

impl Class {
    /// Parses `S0`…`S3`.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "S0" => Self::S0,
            "S1" => Self::S1,
            "S2" => Self::S2,
            "S3" => Self::S3,
            _ => return None,
        })
    }

    /// The class's wire name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::S0 => "S0",
            Self::S1 => "S1",
            Self::S2 => "S2",
            Self::S3 => "S3",
        }
    }
}

/// Value type (spec/catalog.md#value-encoding).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ValueType {
    /// One of a fixed list of strings.
    Enum,
    /// An integer within ±(2^53 − 1).
    Integer,
    /// `true` or `false`.
    Boolean,
    /// A version string.
    Version,
    /// A narrow token (no spaces, no `@`).
    Token,
    /// Up to 64 tokens.
    TokenList,
    /// Free text.
    Text,
    /// Log lines.
    Log,
    /// A stack trace.
    Stacktrace,
    /// Any JSON value.
    Json,
    /// A library report under a registered format.
    Attachment,
    /// An image.
    Binary,
}

impl ValueType {
    /// Parses a wire name.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "enum" => Self::Enum,
            "integer" => Self::Integer,
            "boolean" => Self::Boolean,
            "version" => Self::Version,
            "token" => Self::Token,
            "token_list" => Self::TokenList,
            "text" => Self::Text,
            "log" => Self::Log,
            "stacktrace" => Self::Stacktrace,
            "json" => Self::Json,
            "attachment" => Self::Attachment,
            "binary" => Self::Binary,
            _ => return None,
        })
    }

    /// Free-text types, which need at least S2 and are always fully scrubbed.
    #[must_use]
    pub fn is_free_text(self) -> bool {
        matches!(
            self,
            Self::Text | Self::Log | Self::Stacktrace | Self::Json | Self::Attachment
        )
    }

    /// The lowest class this type may be declared with (`REQ_CUSTOM_CLASS` below it).
    #[must_use]
    pub fn minimum_class(self) -> Class {
        if self == Self::Binary {
            Class::S3
        } else if self.is_free_text() {
            Class::S2
        } else {
            Class::S0
        }
    }
}

/// Where a value may come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// Only the host can supply it.
    Host,
    /// A binding's platform collector may supply it when the host doesn't.
    Platform,
}

/// How a value is scrubbed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScrubMode {
    /// Type-checked, then run past the detectors; dropped on any failure.
    Validate,
    /// Every scrubber stage.
    Full,
    /// Metadata stripped.
    Binary,
}

/// A request parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Param {
    /// A level of the field's granularity ladder.
    Granularity,
    /// A line count.
    Lines,
    /// A time window.
    WindowSeconds,
    /// A size cap.
    MaxBytes,
}

impl Param {
    /// Parses a wire name.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "granularity" => Self::Granularity,
            "lines" => Self::Lines,
            "window_seconds" => Self::WindowSeconds,
            "max_bytes" => Self::MaxBytes,
            _ => return None,
        })
    }

    /// The wire name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Granularity => "granularity",
            Self::Lines => "lines",
            Self::WindowSeconds => "window_seconds",
            Self::MaxBytes => "max_bytes",
        }
    }
}

/// One level of a granularity ladder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Level {
    /// The level's id (`major`, `band`, …).
    pub id: String,
    /// How values are generalized at this level.
    pub description: String,
    /// Identifying bits at this level (S1 fields).
    pub fingerprint_bits: Option<u32>,
}

/// A granularity ladder, coarsest first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Granularity {
    /// The levels, coarsest first.
    pub levels: Vec<Level>,
    /// Index of the default level in `levels`.
    pub default: usize,
}

impl Granularity {
    /// Index of the level named `id`.
    #[must_use]
    pub fn position(&self, id: &str) -> Option<usize> {
        self.levels.iter().position(|l| l.id == id)
    }
}

/// A catalog entry: one standard field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The field id.
    pub id: String,
    /// Plain-language name.
    pub title: String,
    /// Plain-language meaning.
    pub description: String,
    /// Sensitivity class.
    pub class: Class,
    /// Value type.
    pub value_type: ValueType,
    /// Who may supply the value.
    pub source: Source,
    /// How it is scrubbed.
    pub scrub: ScrubMode,
    /// Allowed values, for `enum`.
    pub values: Vec<String>,
    /// Allowed media types, for `binary`.
    pub media_types: Vec<String>,
    /// Accepted attachment formats, for `attachment`.
    pub formats: Vec<String>,
    /// The granularity ladder, if any.
    pub granularity: Option<Granularity>,
    /// Identifying bits, for an S1 field without a ladder.
    pub fingerprint_bits: Option<u32>,
    /// The request params the field accepts.
    pub params: Vec<Param>,
    /// Default line count, for log fields.
    pub default_lines: Option<u32>,
    /// Maximum line count, for log fields.
    pub max_lines: Option<u32>,
    /// The field's own size cap in bytes.
    pub max_bytes: u32,
}

impl Entry {
    /// Whether the field accepts `param`.
    #[must_use]
    pub fn accepts(&self, param: Param) -> bool {
        self.params.contains(&param)
    }
}

/// One field of a category baseline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselineField {
    /// The field id.
    pub id: String,
    /// The coarsest level usually enough, for a laddered field.
    pub granularity: Option<String>,
    /// The usual line count, for a log field.
    pub lines: Option<u32>,
}

/// A category profile (`icereport.profiles/1`, spec/profiles.md).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    /// The category's wire name.
    pub category: String,
    /// Only private destinations may receive it.
    pub private_only: bool,
    /// The budget the category usually needs.
    pub max_bytes: u32,
    /// The MIN-005 threshold.
    pub fingerprint_max_bits: u32,
    /// The fields usually needed.
    pub baseline: Vec<BaselineField>,
}

impl Profile {
    /// The baseline entry for `id`.
    #[must_use]
    pub fn baseline_field(&self, id: &str) -> Option<&BaselineField> {
        self.baseline.iter().find(|b| b.id == id)
    }
}

/// A loaded catalog, with the category profiles measured against it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Catalog {
    version: String,
    /// Entries sorted by id, for lookup.
    entries: Vec<Entry>,
    profiles_version: String,
    profiles: Vec<Profile>,
}

/// Why a catalog document can't be used. Names the member, never a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogError(&'static str);

impl fmt::Display for CatalogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unusable catalog: {}", self.0)
    }
}

impl core::error::Error for CatalogError {}

impl Catalog {
    /// The standard catalog shipped with this build (`spec/catalog/fields.json`).
    ///
    /// # Errors
    /// Only if the embedded catalog is broken, which `tests/` rules out for every build.
    pub fn standard() -> Result<Self, CatalogError> {
        Self::from_json(icereport_spec::CATALOG)?.with_profiles(icereport_spec::PROFILES)
    }

    /// Adds the category profiles (`icereport.profiles/1`); every baseline field must be in the
    /// catalog.
    ///
    /// # Errors
    /// [`CatalogError`] when the document isn't usable profiles for this catalog.
    pub fn with_profiles(mut self, text: &str) -> Result<Self, CatalogError> {
        let doc = json::parse(text).map_err(|_| CatalogError("profiles: not JSON"))?;
        if doc.get("schema").and_then(Value::as_str) != Some(icereport_spec::PROFILES_SCHEMA_ID) {
            return Err(CatalogError("profiles: schema"));
        }
        self.profiles_version = string(&doc, "version")?;
        let list = doc
            .get("profiles")
            .and_then(Value::as_array)
            .ok_or(CatalogError("profiles"))?;
        let mut profiles = Vec::with_capacity(list.len());
        for p in list {
            let baseline = p
                .get("baseline")
                .and_then(Value::as_array)
                .ok_or(CatalogError("baseline"))?
                .iter()
                .map(|b| {
                    let id = string(b, "id")?;
                    if self.get(&id).is_none() {
                        return Err(CatalogError("baseline field not in the catalog"));
                    }
                    Ok(BaselineField {
                        id,
                        granularity: b
                            .get("granularity")
                            .and_then(Value::as_str)
                            .map(str::to_owned),
                        lines: uint(b.get("lines"), "lines")?,
                    })
                })
                .collect::<Result<Vec<_>, CatalogError>>()?;
            profiles.push(Profile {
                category: string(p, "category")?,
                private_only: string(p, "visibility")? == "private_only",
                max_bytes: uint(p.get("max_bytes"), "max_bytes")?
                    .ok_or(CatalogError("max_bytes"))?,
                fingerprint_max_bits: uint(p.get("fingerprint_max_bits"), "fingerprint_max_bits")?
                    .ok_or(CatalogError("fingerprint_max_bits"))?,
                baseline,
            });
        }
        self.profiles = profiles;
        Ok(self)
    }

    /// The profiles' version (`1.0.0`), empty when none are loaded.
    #[must_use]
    pub fn profiles_version(&self) -> &str {
        &self.profiles_version
    }

    /// The profile of a category, by wire name.
    #[must_use]
    pub fn profile(&self, category: &str) -> Option<&Profile> {
        self.profiles.iter().find(|p| p.category == category)
    }

    /// Loads a catalog document.
    ///
    /// # Errors
    /// [`CatalogError`] when the document isn't a usable `icereport.catalog/1`.
    pub fn from_json(text: &str) -> Result<Self, CatalogError> {
        let doc = json::parse(text).map_err(|_| CatalogError("not JSON"))?;
        if doc.get("schema").and_then(Value::as_str) != Some(icereport_spec::CATALOG_SCHEMA_ID) {
            return Err(CatalogError("schema"));
        }
        let version = doc
            .get("version")
            .and_then(Value::as_str)
            .ok_or(CatalogError("version"))?
            .to_owned();
        let fields = doc
            .get("fields")
            .and_then(Value::as_array)
            .ok_or(CatalogError("fields"))?;
        let mut entries = fields.iter().map(entry).collect::<Result<Vec<_>, _>>()?;
        entries.sort_by(|a, b| a.id.cmp(&b.id));
        if entries.windows(2).any(|w| w[0].id == w[1].id) {
            return Err(CatalogError("duplicate field id"));
        }
        Ok(Self {
            version,
            entries,
            profiles_version: String::new(),
            profiles: Vec::new(),
        })
    }

    /// The catalog's version (`1.0.0`).
    #[must_use]
    pub fn version(&self) -> &str {
        &self.version
    }

    /// The entry for `id`.
    #[must_use]
    pub fn get(&self, id: &str) -> Option<&Entry> {
        self.entries
            .binary_search_by(|e| e.id.as_str().cmp(id))
            .ok()
            .map(|i| &self.entries[i])
    }

    /// All entries, sorted by id.
    #[must_use]
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }
}

fn string(v: &Value, key: &'static str) -> Result<String, CatalogError> {
    v.get(key)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or(CatalogError(key))
}

fn strings(v: &Value, key: &'static str) -> Result<Vec<String>, CatalogError> {
    match v.get(key) {
        None => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|i| i.as_str().map(str::to_owned).ok_or(CatalogError(key)))
            .collect(),
        Some(_) => Err(CatalogError(key)),
    }
}

fn uint(v: Option<&Value>, key: &'static str) -> Result<Option<u32>, CatalogError> {
    match v {
        None => Ok(None),
        Some(x) => x
            .as_safe_integer()
            .and_then(|n| u32::try_from(n).ok())
            .map(Some)
            .ok_or(CatalogError(key)),
    }
}

fn entry(v: &Value) -> Result<Entry, CatalogError> {
    let class = Class::parse(&string(v, "class")?).ok_or(CatalogError("class"))?;
    let value_type = ValueType::parse(&string(v, "type")?).ok_or(CatalogError("type"))?;
    let source = match string(v, "source")?.as_str() {
        "host" => Source::Host,
        "platform" => Source::Platform,
        _ => return Err(CatalogError("source")),
    };
    let scrub = match string(v, "scrub")?.as_str() {
        "validate" => ScrubMode::Validate,
        "full" => ScrubMode::Full,
        "binary" => ScrubMode::Binary,
        _ => return Err(CatalogError("scrub")),
    };
    let params = strings(v, "params")?
        .iter()
        .map(|p| Param::parse(p).ok_or(CatalogError("params")))
        .collect::<Result<Vec<_>, _>>()?;
    let granularity = match v.get("granularity") {
        None => None,
        Some(g) => {
            let levels = g
                .get("levels")
                .and_then(Value::as_array)
                .ok_or(CatalogError("granularity.levels"))?
                .iter()
                .map(|l| {
                    Ok(Level {
                        id: string(l, "id")?,
                        description: string(l, "description")?,
                        fingerprint_bits: uint(l.get("fingerprint_bits"), "fingerprint_bits")?,
                    })
                })
                .collect::<Result<Vec<_>, CatalogError>>()?;
            let default_id = string(g, "default")?;
            let default = levels
                .iter()
                .position(|l| l.id == default_id)
                .ok_or(CatalogError("granularity.default"))?;
            Some(Granularity { levels, default })
        }
    };
    let max_bytes = uint(v.get("max_bytes"), "max_bytes")?.ok_or(CatalogError("max_bytes"))?;
    let e = Entry {
        id: string(v, "id")?,
        title: string(v, "title")?,
        description: string(v, "description")?,
        class,
        value_type,
        source,
        scrub,
        values: strings(v, "values")?,
        media_types: strings(v, "media_types")?,
        formats: strings(v, "formats")?,
        granularity,
        fingerprint_bits: uint(v.get("fingerprint_bits"), "fingerprint_bits")?,
        params,
        default_lines: uint(
            v.get("defaults").and_then(|d| d.get("lines")),
            "defaults.lines",
        )?,
        max_lines: uint(v.get("max_lines"), "max_lines")?,
        max_bytes,
    };
    // The pairings the core's safety depends on (the schema enforces them too).
    if e.class < e.value_type.minimum_class() {
        return Err(CatalogError("class too low for type"));
    }
    if e.value_type.is_free_text() && e.scrub != ScrubMode::Full {
        return Err(CatalogError("free text must be fully scrubbed"));
    }
    if e.accepts(Param::Granularity) != e.granularity.is_some() {
        return Err(CatalogError("granularity param without a ladder"));
    }
    Ok(e)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_catalog_loads() {
        let c = Catalog::standard().expect("embedded catalog");
        assert_eq!(c.version(), "1.0.0");
        assert_eq!(c.entries().len(), 50);
        let gpu = c.get("hw.gpu").expect("hw.gpu");
        assert_eq!(gpu.class, Class::S1);
        let g = gpu.granularity.as_ref().expect("ladder");
        assert_eq!(g.levels[g.default].id, "family");
        let log = c.get("log.tail").expect("log.tail");
        assert_eq!((log.default_lines, log.max_lines), (Some(200), Some(5000)));
        assert!(c.get("os.mac_address").is_none());
        assert_eq!(c.profiles_version(), "1.0.0");
        let crash = c.profile("crash").expect("crash profile");
        assert_eq!(crash.fingerprint_max_bits, 12);
        assert_eq!(
            crash.baseline_field("log.tail").and_then(|b| b.lines),
            Some(200)
        );
        assert!(c.profile("security").expect("security").private_only);
    }
}
