use std::sync::OnceLock;
include!(concat!(env!("OUT_DIR"), "/embedded_schemas.rs"));

pub struct SchemaRegistry;
static REGISTRY: OnceLock<SchemaRegistry> = OnceLock::new();

pub fn registry() -> &'static SchemaRegistry { REGISTRY.get_or_init(|| SchemaRegistry) }
impl SchemaRegistry {
    pub fn index_json(&self) -> &'static str { SCHEMA_INDEX_JSON }
    pub fn get(&self, key: &str) -> Option<&'static str> { self.all().iter().find(|(id, _)| *id == key).map(|(_, text)| *text) }
    pub fn command(&self, name: &str) -> Option<&'static str> { self.get(&format!("commands/{name}")) }
    pub fn all(&self) -> &'static [(&'static str, &'static str)] { EMBEDDED_SCHEMAS }
    pub fn source_sha(&self) -> &'static str { BUILD_SOURCE_SHA }
}
