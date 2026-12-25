use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct BaselineRule {
    pub process: String,
    pub allowed_destinations: Option<Vec<String>>,
    pub allowed_files: Option<Vec<String>>,
    pub allowed_registry: Option<Vec<String>>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct Baseline {
    pub rules: Vec<BaselineRule>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct DetectionRule {
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub mitre_attack: Option<String>,
    pub event_id: i64,
    pub severity_score: i32,
    #[serde(default)]
    pub parent_image_any: Option<Vec<String>>,
    #[serde(default)]
    pub image_any: Option<Vec<String>>,
    #[serde(default)]
    pub command_line_contains_any: Option<Vec<String>>,
    #[serde(default)]
    pub target_object_contains_any: Option<Vec<String>>,
    #[serde(default)]
    pub destination_port_any: Option<Vec<String>>,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct RulePack {
    #[serde(default)]
    pub version: Option<String>,
    pub rules: Vec<DetectionRule>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub enum NodeType {
    Process,
    File,
    Network,
    Registry,
    Group,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Node {
    pub id: String,
    pub label: String,
    pub node_type: NodeType,
    pub details: HashMap<String, String>,
    pub timestamp: String,
    pub threat_score: i32,
    pub score_reasons: Vec<String>,
    pub is_anomaly: bool,
    pub anomaly_reasons: Vec<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub enum RelType {
    Spawned,
    Read,
    Wrote,
    Connected,
    Modified,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Relationship {
    pub id: String,
    pub source: String,
    pub target: String,
    pub rel_type: RelType,
    pub timestamp: String,
    pub is_anomaly: bool,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct GraphData {
    pub nodes: Vec<Node>,
    pub edges: Vec<Relationship>,
}
