use crate::models::{Baseline, GraphData, Node, NodeType, RelType, Relationship, RulePack};
use crate::rules::{
    evaluate_network_rules, evaluate_process_create_rules, evaluate_registry_rules,
};
use evtx::EvtxParser;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::path::Path;

fn get_i64(val: &Value) -> Option<i64> {
    if let Some(n) = val.as_i64() {
        return Some(n);
    }
    if let Some(n) = val.as_str().and_then(|s| s.parse::<i64>().ok()) {
        return Some(n);
    }
    if val.is_object() {
        if let Some(v) = val.get("#text") {
            if let Some(n) = v.as_i64() {
                return Some(n);
            }
            if let Some(n) = v.as_str().and_then(|s| s.parse::<i64>().ok()) {
                return Some(n);
            }
        }
    }
    None
}

pub fn extract_event_data(event_data: &Value, key: &str) -> Option<String> {
    if let Some(field) = event_data.get(key) {
        if let Some(s) = field.as_str() {
            return Some(s.to_string());
        }
        if let Some(s) = field.get("#text").and_then(|v| v.as_str()) {
            return Some(s.to_string());
        }
    }
    if let Some(arr) = event_data.get("Data").and_then(|d| d.as_array()) {
        for item in arr {
            let name_matches = item
                .get("#attributes")
                .and_then(|a| a.get("Name"))
                .and_then(|n| n.as_str())
                .map(|n| n.eq_ignore_ascii_case(key))
                .unwrap_or(false);
            if name_matches {
                if let Some(text) = item.get("#text").and_then(|t| t.as_str()) {
                    return Some(text.to_string());
                }
            }
        }
    }
    None
}

pub fn get_basename(path: &str) -> String {
    path.rsplit(['\\', '/'])
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(path)
        .to_string()
}

pub fn parse_evtx_file(
    path: &Path,
    baseline: Option<&Baseline>,
    rule_pack: &RulePack,
) -> Result<GraphData, String> {
    let has_baseline = baseline.is_some();
    let mut parser = EvtxParser::from_path(path.to_path_buf()).map_err(|e| e.to_string())?;

    let mut nodes: HashMap<String, Node> = HashMap::new();
    let mut edges: Vec<Relationship> = Vec::new();
    let mut edge_id_counter = 0usize;

    let mut add_edge = |source: String,
                        target: String,
                        rel_type: RelType,
                        timestamp: String,
                        is_anomaly: bool,
                        edges_vec: &mut Vec<Relationship>| {
        edge_id_counter += 1;
        edges_vec.push(Relationship {
            id: format!("e{}", edge_id_counter),
            source,
            target,
            rel_type,
            timestamp,
            is_anomaly,
        });
    };

    let add_threat_score =
        |nodes_map: &mut HashMap<String, Node>, node_id: &str, score: i32, reason: String| {
            if let Some(node) = nodes_map.get_mut(node_id) {
                if !node.score_reasons.contains(&reason) {
                    node.threat_score += score;
                    node.score_reasons.push(reason);
                }
            }
        };

    let add_anomaly =
        |nodes_map: &mut HashMap<String, Node>, node_id: &str, reason: String| {
            if let Some(node) = nodes_map.get_mut(node_id) {
                node.is_anomaly = true;
                if !node.anomaly_reasons.contains(&reason) {
                    node.anomaly_reasons.push(reason);
                }
            }
        };

    let check_process_known = |proc_name: &str| -> bool {
        if let Some(bl) = baseline {
            bl.rules
                .iter()
                .any(|r| r.process.eq_ignore_ascii_case(proc_name))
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

        let timestamp_str = system
            .get("TimeCreated")
            .and_then(|t| {
                t.get("SystemTime")
                    .and_then(|s| s.as_str())
                    .or_else(|| {
                        t.get("#attributes")
                            .and_then(|a| a.get("SystemTime"))
                            .and_then(|s| s.as_str())
                    })
            })
            .unwrap_or("")
            .to_string();

        let event_id = match system.get("EventID").and_then(get_i64) {
            Some(id) => id,
            None => continue,
        };

        let event_data = match event.get("EventData") {
            Some(ed) => ed,
            None => continue,
        };

        match event_id {
            1 => {
                if let (Some(proc_guid), Some(image)) = (
                    extract_event_data(event_data, "ProcessGuid"),
                    extract_event_data(event_data, "Image"),
                ) {
                    let basename = get_basename(&image);
                    let cmd_line = extract_event_data(event_data, "CommandLine");
                    let parent_guid = extract_event_data(event_data, "ParentProcessGuid");
                    let parent_image = extract_event_data(event_data, "ParentImage");
                    let parent_basename = parent_image.as_deref().map(get_basename);

                    let mut is_anomaly = false;
                    let mut anomaly_reasons = Vec::new();
                    if has_baseline && !check_process_known(&basename) {
                        is_anomaly = true;
                        anomaly_reasons.push(format!("Unbaselined Process: {}", basename));
                    }

                    nodes.entry(proc_guid.clone()).or_insert_with(|| {
                        let mut d = HashMap::new();
                        d.insert("Image".to_string(), image.clone());
                        if let Some(cl) = &cmd_line {
                            d.insert("CommandLine".to_string(), cl.clone());
                        }
                        if let Some(user) = extract_event_data(event_data, "User") {
                            d.insert("User".to_string(), user);
                        }
                        if let Some(pi) = &parent_image {
                            d.insert("ParentImage".to_string(), pi.clone());
                        }
                        Node {
                            id: proc_guid.clone(),
                            label: basename.clone(),
                            node_type: NodeType::Process,
                            details: d,
                            timestamp: timestamp_str.clone(),
                            threat_score: 0,
                            score_reasons: Vec::new(),
                            is_anomaly,
                            anomaly_reasons,
                        }
                    });

                    if let (Some(p_guid), Some(p_img)) = (&parent_guid, &parent_image) {
                        if !p_guid.is_empty() {
                            let p_base = get_basename(p_img);
                            let mut p_anom = false;
                            let mut p_reasons = Vec::new();
                            if has_baseline && !check_process_known(&p_base) {
                                p_anom = true;
                                p_reasons.push(format!("Unbaselined Process: {}", p_base));
                            }
                            nodes.entry(p_guid.clone()).or_insert_with(|| {
                                let mut d = HashMap::new();
                                d.insert("Image".to_string(), p_img.clone());
                                Node {
                                    id: p_guid.clone(),
                                    label: p_base,
                                    node_type: NodeType::Process,
                                    details: d,
                                    timestamp: timestamp_str.clone(),
                                    threat_score: 0,
                                    score_reasons: Vec::new(),
                                    is_anomaly: p_anom,
                                    anomaly_reasons: p_reasons,
                                }
                            });
                        }
                    }

                    if basename.eq_ignore_ascii_case("cmd.exe")
                        || basename.eq_ignore_ascii_case("powershell.exe")
                        || basename.eq_ignore_ascii_case("pwsh.exe")
                    {
                        if let Some(p_guid) = &parent_guid {
                            add_threat_score(
                                &mut nodes,
                                p_guid,
                                20,
                                format!("Spawned interactive shell: {}", basename),
                            );
                        }
                    }

                    let rule_hits = evaluate_process_create_rules(
                        rule_pack,
                        parent_basename.as_deref(),
                        &basename,
                        cmd_line.as_deref(),
                    );
                    for hit in rule_hits {
                        add_threat_score(&mut nodes, &proc_guid, hit.score, hit.reason.clone());
                        if let Some(p_guid) = &parent_guid {
                            add_threat_score(&mut nodes, p_guid, hit.score / 2, hit.reason);
                        }
                    }

                    if let Some(p_guid) = parent_guid {
                        if !p_guid.is_empty() {
                            add_edge(
                                p_guid,
                                proc_guid,
                                RelType::Spawned,
                                timestamp_str,
                                is_anomaly,
                                &mut edges,
                            );
                        }
                    }
                }
            }
            3 => {
                if let (Some(proc_guid), Some(dest_ip), Some(dest_port)) = (
                    extract_event_data(event_data, "ProcessGuid"),
                    extract_event_data(event_data, "DestinationIp"),
                    extract_event_data(event_data, "DestinationPort"),
                ) {
                    let net_id = format!("{}:{}", dest_ip, dest_port);
                    nodes.entry(net_id.clone()).or_insert_with(|| {
                        let mut d = HashMap::new();
                        d.insert("DestinationIp".to_string(), dest_ip.clone());
                        d.insert("DestinationPort".to_string(), dest_port.clone());
                        Node {
                            id: net_id.clone(),
                            label: net_id.clone(),
                            node_type: NodeType::Network,
                            details: d,
                            timestamp: timestamp_str.clone(),
                            threat_score: 0,
                            score_reasons: Vec::new(),
                            is_anomaly: false,
                            anomaly_reasons: Vec::new(),
                        }
                    });

                    let mut edge_anomaly = false;
                    if let Some(bl) = baseline {
                        let proc_label = nodes.get(&proc_guid).map(|n| n.label.clone());
                        if let Some(label) = proc_label {
                            for rule in &bl.rules {
                                if rule.process.eq_ignore_ascii_case(&label) {
                                    if let Some(dests) = &rule.allowed_destinations {
                                        if !dests.iter().any(|d| d == &dest_ip) {
                                            edge_anomaly = true;
                                            add_anomaly(
                                                &mut nodes,
                                                &proc_guid,
                                                format!("Connected to unbaselined IP: {}", dest_ip),
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }

                    for hit in evaluate_network_rules(rule_pack, &dest_ip, &dest_port) {
                        add_threat_score(&mut nodes, &proc_guid, hit.score, hit.reason);
                    }

                    add_edge(
                        proc_guid.clone(),
                        net_id,
                        RelType::Connected,
                        timestamp_str,
                        edge_anomaly,
                        &mut edges,
                    );
                    add_threat_score(
                        &mut nodes,
                        &proc_guid,
                        10,
                        format!("Made network connection to {}:{}", dest_ip, dest_port),
                    );
                }
            }
            11 => {
                if let (Some(proc_guid), Some(target_file)) = (
                    extract_event_data(event_data, "ProcessGuid"),
                    extract_event_data(event_data, "TargetFilename"),
                ) {
                    nodes.entry(target_file.clone()).or_insert_with(|| {
                        let mut d = HashMap::new();
                        d.insert("Path".to_string(), target_file.clone());
                        Node {
                            id: target_file.clone(),
                            label: get_basename(&target_file),
                            node_type: NodeType::File,
                            details: d,
                            timestamp: timestamp_str.clone(),
                            threat_score: 0,
                            score_reasons: Vec::new(),
                            is_anomaly: false,
                            anomaly_reasons: Vec::new(),
                        }
                    });
                    add_edge(
                        proc_guid,
                        target_file,
                        RelType::Wrote,
                        timestamp_str,
                        false,
                        &mut edges,
                    );
                }
            }
            12..=14 => {
                if let (Some(proc_guid), Some(target_obj)) = (
                    extract_event_data(event_data, "ProcessGuid"),
                    extract_event_data(event_data, "TargetObject"),
                ) {
                    nodes.entry(target_obj.clone()).or_insert_with(|| {
                        let mut d = HashMap::new();
                        d.insert("Path".to_string(), target_obj.clone());
                        Node {
                            id: target_obj.clone(),
                            label: get_basename(&target_obj),
                            node_type: NodeType::Registry,
                            details: d,
                            timestamp: timestamp_str.clone(),
                            threat_score: 0,
                            score_reasons: Vec::new(),
                            is_anomaly: false,
                            anomaly_reasons: Vec::new(),
                        }
                    });

                    for hit in evaluate_registry_rules(rule_pack, event_id, &target_obj) {
                        add_threat_score(&mut nodes, &proc_guid, hit.score, hit.reason);
                    }

                    add_edge(
                        proc_guid.clone(),
                        target_obj.clone(),
                        RelType::Modified,
                        timestamp_str,
                        false,
                        &mut edges,
                    );
                    add_threat_score(
                        &mut nodes,
                        &proc_guid,
                        5,
                        format!("Modified registry key: {}", get_basename(&target_obj)),
                    );
                }
            }
            _ => {}
        }
    }

    let mut grouped_edges = Vec::new();
    let mut nodes_to_remove = HashSet::new();
    let mut group_nodes_to_add = Vec::new();

    let mut edges_by_source_rel: HashMap<(String, String), Vec<Relationship>> = HashMap::new();
    for edge in &edges {
        let key = (edge.source.clone(), format!("{:?}", edge.rel_type));
        edges_by_source_rel
            .entry(key)
            .or_default()
            .push(edge.clone());
    }

    for ((source_id, rel_str), rels) in edges_by_source_rel {
        if rels.len() > 3 {
            let group_id = format!("{}_group_{}", source_id, rel_str);
            for rel in &rels {
                if nodes
                    .get(&rel.target)
                    .map(|n| n.node_type != NodeType::Process)
                    .unwrap_or(false)
                {
                    nodes_to_remove.insert(rel.target.clone());
                }
            }

            let mut details = HashMap::new();
            details.insert("Action".to_string(), rel_str.clone());
            details.insert("Count".to_string(), rels.len().to_string());

            if !nodes_to_remove.is_empty()
                && rels
                    .iter()
                    .all(|r| nodes_to_remove.contains(&r.target))
            {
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
        } else {
            grouped_edges.extend(rels);
        }
    }

    let edges = grouped_edges;
    for gn in group_nodes_to_add {
        nodes.insert(gn.id.clone(), gn);
    }
    nodes.retain(|k, _| !nodes_to_remove.contains(k));

    let mut connected_node_ids = HashSet::new();
    for edge in &edges {
        connected_node_ids.insert(edge.source.clone());
        connected_node_ids.insert(edge.target.clone());
    }

    Ok(GraphData {
        nodes: nodes
            .into_values()
            .filter(|n| connected_node_ids.contains(&n.id))
            .collect(),
        edges,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::BaselineRule;
    use crate::rules::load_default_rule_pack;
    use std::path::PathBuf;

    #[test]
    fn get_basename_handles_windows_and_unix_paths() {
        assert_eq!(
            get_basename("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"),
            "powershell.exe"
        );
        assert_eq!(get_basename("/usr/bin/bash"), "bash");
    }

    #[test]
    fn parses_sample_evtx_and_applies_baseline_diff() {
        let sample = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("..")
            .join("samples")
            .join("sysmon_demo.evtx");
        assert!(sample.exists(), "Sample EVTX should exist at {:?}", sample);

        let rules = load_default_rule_pack();
        let graph = parse_evtx_file(&sample, None, &rules).expect("EVTX should parse cleanly");
        assert!(!graph.nodes.is_empty(), "Parsed graph should contain nodes");
        assert!(!graph.edges.is_empty(), "Parsed graph should contain edges");

        let strict_baseline = Baseline {
            rules: vec![BaselineRule {
                process: "only_this_process_is_allowed.exe".to_string(),
                allowed_destinations: Some(vec![]),
                allowed_files: None,
                allowed_registry: None,
            }],
        };
        let diff_graph =
            parse_evtx_file(&sample, Some(&strict_baseline), &rules).expect("Diff parse works");
        assert!(
            diff_graph.nodes.iter().any(|n| n.is_anomaly),
            "Strict baseline should flag unbaselined processes as anomalies"
        );
    }
}
