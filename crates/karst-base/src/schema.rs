//! JSON Schema helpers shared by the crates that publish schemas.

use schemars::Schema;
use serde_json::{Map, Value};

/// A string schema, for the types whose serde form is hand-written.
pub fn string_schema(description: &str, pattern: &str, format: Option<&str>) -> Schema {
    let mut map = Map::new();
    map.insert("type".to_owned(), Value::from("string"));
    map.insert("description".to_owned(), Value::from(description));
    map.insert("pattern".to_owned(), Value::from(pattern));
    if let Some(format) = format {
        map.insert("format".to_owned(), Value::from(format));
    }
    Schema::from(map)
}
