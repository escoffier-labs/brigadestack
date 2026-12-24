use serde::{Deserialize, Deserializer};
use serde_json::Value;

use crate::paths::LEGACY_ENGINE_SCHEME;

/// Returns the frozen `adapter.v1` schema identifier shared with Go
/// `engines/evidence-ledger/internal/adapter/record.go`.
pub fn schema_v1() -> String {
    format!("{LEGACY_ENGINE_SCHEME}.adapter.v1")
}

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    let opt = Option::deserialize(deserializer)?;
    Ok(opt.unwrap_or_default())
}

fn deserialize_present_value<'de, D>(deserializer: D) -> Result<Option<Value>, D::Error>
where
    D: Deserializer<'de>,
{
    Value::deserialize(deserializer).map(Some)
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Record {
    #[serde(deserialize_with = "deserialize_null_default")]
    pub schema: String,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub source: Source,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub collection: Collection,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub item: Item,
    pub actor: Option<Actor>,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub artifacts: Vec<Artifact>,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub links: Vec<Link>,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub relations: Vec<Relation>,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub raw: RawRef,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Source {
    #[serde(deserialize_with = "deserialize_null_default")]
    pub kind: String,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub name: String,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub version: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Collection {
    #[serde(deserialize_with = "deserialize_null_default")]
    pub external_id: String,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub kind: String,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub name: String,
    #[serde(default, deserialize_with = "deserialize_present_value")]
    pub metadata: Option<Value>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Item {
    #[serde(deserialize_with = "deserialize_null_default")]
    pub external_id: String,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub kind: String,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub created_at: String,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub updated_at: String,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub text: String,
    pub summary: Option<String>,
    pub tags: Option<Vec<String>>,
    #[serde(default, deserialize_with = "deserialize_present_value")]
    pub metadata: Option<Value>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Actor {
    #[serde(deserialize_with = "deserialize_null_default")]
    pub external_id: String,
    #[serde(rename = "type", deserialize_with = "deserialize_null_default")]
    pub actor_type: String,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub name: String,
    #[serde(default, deserialize_with = "deserialize_present_value")]
    pub metadata: Option<Value>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Artifact {
    #[serde(deserialize_with = "deserialize_null_default")]
    pub external_id: String,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub kind: String,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub path: String,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub url: String,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub mime_type: String,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub text: String,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub hash: String,
    #[serde(default, deserialize_with = "deserialize_present_value")]
    pub metadata: Option<Value>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Link {
    #[serde(deserialize_with = "deserialize_null_default")]
    pub url: String,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub text: String,
}

/// Qualified cross-source relation target. When present, takes precedence over
/// the legacy same-source `target_external_id` field.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct RelationTarget {
    #[serde(deserialize_with = "deserialize_null_default")]
    pub source: String,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub collection: String,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub external_id: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Relation {
    pub target: Option<RelationTarget>,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub target_item_id: String,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub target_external_id: String,
    #[serde(rename = "type", deserialize_with = "deserialize_null_default")]
    pub relation_type: String,
    pub confidence: Option<f64>,
    #[serde(default, deserialize_with = "deserialize_present_value")]
    pub metadata: Option<Value>,
}

impl Relation {
    /// Returns the effective `(source, collection, external_id)` resolution key.
    /// Empty source/collection means legacy same-source external-id lookup.
    pub fn qualified(&self) -> (String, String, String) {
        let mut source = String::new();
        let mut collection = String::new();
        let mut external_id = String::new();
        if let Some(target) = &self.target {
            source = target.source.trim().to_string();
            collection = target.collection.trim().to_string();
            external_id = target.external_id.trim().to_string();
        }
        if external_id.is_empty() {
            external_id = self.target_external_id.trim().to_string();
        }
        (source, collection, external_id)
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct RawRef {
    #[serde(deserialize_with = "deserialize_null_default")]
    pub format: String,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub hash: String,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub path: String,
    pub ordinal: Option<i64>,
}

/// Parses and validates one `adapter.v1` JSONL line.
pub fn parse(line: &[u8]) -> Result<Record, String> {
    let rec: Record = serde_json::from_slice(line).map_err(|err| err.to_string())?;
    rec.validate()?;
    Ok(rec)
}

impl Record {
    pub fn validate(&self) -> Result<(), String> {
        let expected = schema_v1();
        if self.schema != expected {
            return Err(format!("unsupported schema {:?}", self.schema));
        }
        if self.source.kind.is_empty() {
            return Err("missing source.kind".to_string());
        }
        if self.collection.external_id.is_empty() {
            return Err("missing collection.external_id".to_string());
        }
        if self.collection.kind.is_empty() {
            return Err("missing collection.kind".to_string());
        }
        if self.item.external_id.is_empty() {
            return Err("missing item.external_id".to_string());
        }
        if self.item.kind.is_empty() {
            return Err("missing item.kind".to_string());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parse_valid_adapter_record_and_qualified_relation() {
        let line = json!({
            "schema": schema_v1(),
            "source": {"kind": "discrawl", "name": "Discrawl", "version": "0.6.0"},
            "collection": {"external_id": "c1", "kind": "channel", "name": "#general"},
            "item": {"external_id": "i1", "kind": "message", "text": "hello"},
            "relations": [
                {
                    "type": "references",
                    "target": {"source": " brigadestack ", "collection": " col ", "external_id": " ext "},
                    "target_external_id": "fallback"
                },
                {
                    "type": "replies_to",
                    "target_external_id": "legacy-ext"
                }
            ]
        })
        .to_string();
        let rec = parse(line.as_bytes()).expect("valid record");
        assert_eq!(rec.source.kind, "discrawl");
        assert_eq!(
            rec.relations[0].qualified(),
            (
                "brigadestack".to_string(),
                "col".to_string(),
                "ext".to_string()
            )
        );
        assert_eq!(
            rec.relations[1].qualified(),
            (String::new(), String::new(), "legacy-ext".to_string())
        );
    }

    #[test]
    fn validate_rejects_missing_required_fields_and_bad_schema() {
        let bad_schema = json!({
            "schema": "other.v1",
            "source": {"kind": "s"},
            "collection": {"external_id": "c", "kind": "k"},
            "item": {"external_id": "i", "kind": "k"}
        })
        .to_string();
        assert!(
            parse(bad_schema.as_bytes())
                .unwrap_err()
                .contains("unsupported schema")
        );

        let missing_item = json!({
            "schema": schema_v1(),
            "source": {"kind": "s"},
            "collection": {"external_id": "c", "kind": "k"},
            "item": {"kind": "k"}
        })
        .to_string();
        assert_eq!(
            parse(missing_item.as_bytes()).unwrap_err(),
            "missing item.external_id"
        );
    }
}
