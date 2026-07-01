use serde::{Deserialize, Serialize};
use evtx::EvtxParser;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;
use serde_json::Value;
use tauri::State;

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

#[derive(Default)]
pub struct AppState {
    pub baseline: Mutex<Option<Baseline>>,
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

#[derive(Serialize, Deserialize, Debug, Clone)]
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

fn get_i64(val: &Value) -> Option<i64> {
    if let Some(n) = val.as_i64() { return Some(n); }
    if let Some(n) = val.as_str().and_then(|s| s.parse::<i64>().ok()) { return Some(n); }
    if val.is_object() {
        if let Some(v) = val.get("#text") {
            if let Some(n) = v.as_i64() { return Some(n); }
            if let Some(n) = v.as_str().and_then(|s| s.parse::<i64>().ok()) { return Some(n); }
        }
    }
    None
}

fn get_string(val: &Value, key: &str) -> Option<String> {
    let field = val.get(key)?;
    if let Some(s) = field.as_str() {
        return Some(s.to_string());
    }
    if field.is_object() {
        if let Some(s) = field.get("#text").and_then(|v| v.as_str()) {
            return Some(s.to_string());
        }
    }
    // Standard Windows EventData might be an array of <Data Name="key">value</Data>
    // but typically evtx crate handles named tags in EventData as keys.
    None
}

fn extract_event_data(event_data: &Value, key: &str) -> Option<String> {
    // Sysmon manifest usually makes elements directly accessible
    get_string(event_data, key)
}

#[tauri::command]
fn load_baseline(path: String, state: State<'_, AppState>) -> Result<(), String> {
    let content = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
    let baseline: Baseline = serde_json::from_str(&content).map_err(|e| e.to_string())?;
    *state.baseline.lock().unwrap() = Some(baseline);
    Ok(())
}

#[tauri::command]
fn parse_evtx(path: String, state: State<'_, AppState>) -> Result<GraphData, String> {
    let baseline = state.baseline.lock().unwrap().clone();
    let has_baseline = baseline.is_some();
    
    let mut parser = EvtxParser::from_path(PathBuf::from(&path)).map_err(|e| e.to_string())?;
    
    let mut nodes: HashMap<String, Node> = HashMap::new();
    let mut edges: Vec<Relationship> = Vec::new();
    let mut edge_id_counter = 0;
    
    let mut add_edge = |source: String, target: String, rel_type: RelType, timestamp: String, is_anomaly: bool, edges: &mut Vec<Relationship>| {
        edge_id_counter += 1;
        edges.push(Relationship {
            id: format!("e{}", edge_id_counter),
            source,
            target,
            rel_type,
            timestamp,
            is_anomaly,
        });
    };
    
    let get_basename = |path: &str| -> String {
        std::path::Path::new(path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(path)
            .to_string()
    };

    let add_threat_score = |nodes_map: &mut HashMap<String, Node>, node_id: &str, score: i32, reason: &str| {
        if let Some(node) = nodes_map.get_mut(node_id) {
            node.threat_score += score;
            node.score_reasons.push(reason.to_string());
        }
    };

    let add_anomaly = |nodes_map: &mut HashMap<String, Node>, node_id: &str, reason: &str| {
        if let Some(node) = nodes_map.get_mut(node_id) {
            node.is_anomaly = true;
            node.anomaly_reasons.push(reason.to_string());
        }
    };
    
    let check_process_known = |proc_name: &str| -> bool {
        if let Some(bl) = &baseline {
            bl.rules.iter().any(|r| r.process.eq_ignore_ascii_case(proc_name))
        } else {
            true
        }
    };

    for record in parser.records_json_value() {
        let r = match record {
            Ok(r) => r,
            Err(_) => continue,
        };
        
        let val: Value = r.data;
        
        let event = match val.get("Event") {
            Some(e) => e,
            None => continue,
        };
        
        let system = match event.get("System") {
            Some(s) => s,
            None => continue,
        };
        
        let timestamp_str = system.get("TimeCreated")
            .and_then(|t| {
                if let Some(st) = t.get("SystemTime") {
                    if let Some(s) = st.as_str() { return Some(s); }
                }
                if let Some(attr) = t.get("#attributes") {
                    if let Some(st) = attr.get("SystemTime") {
                        if let Some(s) = st.as_str() { return Some(s); }
                    }
                }
                None
            })
            .unwrap_or("")
            .to_string();
            
        let event_id = match system.get("EventID").and_then(|v| get_i64(v)) {
            Some(id) => id,
            None => continue,
        };
        
        let event_data = match event.get("EventData") {
            Some(ed) => ed,
            None => continue,
        };

        match event_id {
            1 => {
                // Process Creation
                if let (Some(proc_guid), Some(image)) = (extract_event_data(event_data, "ProcessGuid"), extract_event_data(event_data, "Image")) {
                    let basename = get_basename(&image);
                    
                    let mut is_anomaly = false;
                    let mut anomaly_reasons = Vec::new();
                    if has_baseline && !check_process_known(&basename) {
                        is_anomaly = true;
                        anomaly_reasons.push("Unbaselined Process".to_string());
                    }

                    nodes.entry(proc_guid.clone()).or_insert_with(|| Node {
                        id: proc_guid.clone(),
                        label: basename.clone(),
                        node_type: NodeType::Process,
                        details: {
                            let mut d = HashMap::new();
                            d.insert("Image".to_string(), image.clone());
                            if let Some(cl) = extract_event_data(event_data, "CommandLine") { d.insert("CommandLine".to_string(), cl); }
                            d
                        },
                        timestamp: timestamp_str.clone(),
                        threat_score: 0,
                        score_reasons: Vec::new(),
                        is_anomaly,
                        anomaly_reasons,
                    });
                    
                    if basename.to_lowercase() == "cmd.exe" || basename.to_lowercase() == "powershell.exe" {
                        if let Some(parent_guid) = extract_event_data(event_data, "ParentProcessGuid") {
                            add_threat_score(&mut nodes, &parent_guid, 20, &format!("Spawned suspicious shell: {}", basename));
                        }
                    }
                    
                    if let Some(parent_guid) = extract_event_data(event_data, "ParentProcessGuid") {
                        if !parent_guid.is_empty() {
                            add_edge(parent_guid, proc_guid, RelType::Spawned, timestamp_str, false, &mut edges);
                        }
                    }
                }
            },
            3 => {
                // Network Connection
                if let (Some(proc_guid), Some(dest_ip), Some(dest_port)) = (
                    extract_event_data(event_data, "ProcessGuid"),
                    extract_event_data(event_data, "DestinationIp"),
                    extract_event_data(event_data, "DestinationPort")
                ) {
                    let net_id = format!("{}:{}", dest_ip, dest_port);
                    nodes.entry(net_id.clone()).or_insert_with(|| Node {
                        id: net_id.clone(),
                        label: net_id.clone(),
                        node_type: NodeType::Network,
                        details: {
                            let mut d = HashMap::new();
                            d.insert("DestinationIp".to_string(), dest_ip.clone());
                            d.insert("DestinationPort".to_string(), dest_port.clone());
                            d
                        },
                        timestamp: timestamp_str.clone(),
                        threat_score: 0,
                        score_reasons: Vec::new(),
                        is_anomaly: false,
                        anomaly_reasons: Vec::new(),
                    });
                    
                    let mut edge_anomaly = false;
                    if let Some(bl) = &baseline {
                        let proc_label = nodes.get(&proc_guid).map(|n| n.label.clone());
                        if let Some(label) = proc_label {
                            for rule in &bl.rules {
                                if rule.process.eq_ignore_ascii_case(&label) {
                                    if let Some(dests) = &rule.allowed_destinations {
                                        if !dests.iter().any(|d| d == &dest_ip) {
                                            edge_anomaly = true;
                                            add_anomaly(&mut nodes, &proc_guid, &format!("Connected to unbaselined IP: {}", dest_ip));
                                        }
                                    }
                                }
                            }
                        }
                    }

                    add_edge(proc_guid.clone(), net_id, RelType::Connected, timestamp_str, edge_anomaly, &mut edges);
                    add_threat_score(&mut nodes, &proc_guid, 10, &format!("Made network connection to {}:{}", dest_ip, dest_port));
                }
            },
            11 => {
                // File Create
                if let (Some(proc_guid), Some(target_file)) = (
                    extract_event_data(event_data, "ProcessGuid"),
                    extract_event_data(event_data, "TargetFilename")
                ) {
                    nodes.entry(target_file.clone()).or_insert_with(|| Node {
                        id: target_file.clone(),
                        label: get_basename(&target_file),
                        node_type: NodeType::File,
                        details: {
                            let mut d = HashMap::new();
                            d.insert("Path".to_string(), target_file.clone());
                            d
                        },
                        timestamp: timestamp_str.clone(),
                        threat_score: 0,
                        score_reasons: Vec::new(),
                        is_anomaly: false,
                        anomaly_reasons: Vec::new(),
                    });
                    
                    add_edge(proc_guid, target_file, RelType::Wrote, timestamp_str, false, &mut edges);
                }
            },
            12 | 13 | 14 => {
                // Registry Event
                if let (Some(proc_guid), Some(target_obj)) = (
                    extract_event_data(event_data, "ProcessGuid"),
                    extract_event_data(event_data, "TargetObject")
                ) {
                    nodes.entry(target_obj.clone()).or_insert_with(|| Node {
                        id: target_obj.clone(),
                        label: get_basename(&target_obj),
                        node_type: NodeType::Registry,
                        details: {
                            let mut d = HashMap::new();
                            d.insert("Path".to_string(), target_obj.clone());
                            d
                        },
                        timestamp: timestamp_str.clone(),
                        threat_score: 0,
                        score_reasons: Vec::new(),
                        is_anomaly: false,
                        anomaly_reasons: Vec::new(),
                    });
                    
                    add_edge(proc_guid.clone(), target_obj.clone(), RelType::Modified, timestamp_str, false, &mut edges);
                    add_threat_score(&mut nodes, &proc_guid, 5, &format!("Modified registry key: {}", get_basename(&target_obj)));
                }
            },
            _ => {}
        }
    }

    // High-Volume Grouping
    let mut grouped_edges = Vec::new();
    let mut nodes_to_remove = std::collections::HashSet::new();
    let mut group_nodes_to_add = Vec::new();
    
    let mut edges_by_source_rel: HashMap<(String, String), Vec<Relationship>> = HashMap::new();
    for edge in &edges {
        let key = (edge.source.clone(), format!("{:?}", edge.rel_type));
        edges_by_source_rel.entry(key).or_default().push(edge.clone());
    }
    
    for ((source_id, rel_str), rels) in edges_by_source_rel {
        if rels.len() > 3 {
            let group_id = format!("{}_group_{}", source_id, rel_str);
            let mut paths = Vec::new();
            
            for rel in &rels {
                nodes_to_remove.insert(rel.target.clone());
                if let Some(target_node) = nodes.get(&rel.target) {
                    paths.push(target_node.label.clone());
                }
            }
            
            let mut details = HashMap::new();
            details.insert("Action".to_string(), rel_str.clone());
            details.insert("Count".to_string(), rels.len().to_string());
            
            group_nodes_to_add.push(Node {
                id: group_id.clone(),
                label: format!("{} {} Actions", rels.len(), rel_str),
                node_type: NodeType::Group,
                details,
                timestamp: rels[0].timestamp.clone(),
                threat_score: 0,
                score_reasons: Vec::new(),
                is_anomaly: false,
                anomaly_reasons: Vec::new(),
            });
            
            grouped_edges.push(Relationship {
                id: format!("e_group_{}_{}", source_id, rel_str),
                source: source_id,
                target: group_id,
                rel_type: rels[0].rel_type.clone(),
                timestamp: rels[0].timestamp.clone(),
                is_anomaly: rels.iter().any(|r| r.is_anomaly),
            });
        } else {
            grouped_edges.extend(rels);
        }
    }
    
    let edges = grouped_edges;
    for gn in group_nodes_to_add {
        nodes.insert(gn.id.clone(), gn);
    }
    nodes.retain(|k, _| !nodes_to_remove.contains(k));

    let mut connected_node_ids = std::collections::HashSet::new();
    for edge in &edges {
        connected_node_ids.insert(edge.source.clone());
        connected_node_ids.insert(edge.target.clone());
    }

    Ok(GraphData {
        nodes: nodes.into_values().filter(|n| connected_node_ids.contains(&n.id)).collect(),
        edges,
    })
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .manage(AppState::default())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .invoke_handler(tauri::generate_handler![parse_evtx, load_baseline])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
