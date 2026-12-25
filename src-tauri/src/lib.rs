use std::path::Path;
use std::sync::Mutex;
use tauri::State;
pub use telemetrylens_core::{models, parser, rules};
use telemetrylens_core::{
    load_default_rule_pack, parse_evtx_file, parse_rule_pack, Baseline, GraphData, RulePack,
};

pub struct AppState {
    pub baseline: Mutex<Option<Baseline>>,
    pub rule_pack: Mutex<RulePack>,
}

impl Default for AppState {
    fn default() -> Self {
        Self {
            baseline: Mutex::new(None),
            rule_pack: Mutex::new(load_default_rule_pack()),
        }
    }
}

#[tauri::command]
fn load_baseline(path: String, state: State<'_, AppState>) -> Result<usize, String> {
    let content = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
    let baseline: Baseline = serde_json::from_str(&content).map_err(|e| e.to_string())?;
    let count = baseline.rules.len();
    *state.baseline.lock().map_err(|e| e.to_string())? = Some(baseline);
    Ok(count)
}

#[tauri::command]
fn load_rules(path: String, state: State<'_, AppState>) -> Result<usize, String> {
    let content = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
    let pack = parse_rule_pack(&content)?;
    let count = pack.rules.len();
    *state.rule_pack.lock().map_err(|e| e.to_string())? = pack;
    Ok(count)
}

#[tauri::command]
fn parse_evtx(path: String, state: State<'_, AppState>) -> Result<GraphData, String> {
    let baseline = state.baseline.lock().map_err(|e| e.to_string())?.clone();
    let rule_pack = state.rule_pack.lock().map_err(|e| e.to_string())?.clone();
    parse_evtx_file(Path::new(&path), baseline.as_ref(), &rule_pack)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .manage(AppState::default())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .invoke_handler(tauri::generate_handler![parse_evtx, load_baseline, load_rules])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
